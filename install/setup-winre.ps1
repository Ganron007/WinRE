#Requires -Version 5.1
<#
.SYNOPSIS
    setup-winre.ps1 - unified guided Host Control Plane + FlareVM setup wizard for WinRE.

.DESCRIPTION
    Single interactive entrypoint for first-time WinRE users (standalone or
    combined with RevAI on REMnux). Automates pre-flight checks, SSH probing,
    canonical config\llm.env + config\lab.env setup (dual-reading legacy .env;
    secrets strictly NEVER copied to FlareVM), public tool provisioning, repo
    sync, remote setup-flarevm.ps1 execution, verify-flarevm.ps1 verification,
    host analysis-plane setup, and smoke test.

    Snapshot creation and revert are strictly MANUAL operator actions (this
    script never invokes any hypervisor CLI).
#>
param(
    [ValidateSet("", "standalone", "combined")]
    [string]$Mode = "",
    [string]$FlareHost = "",
    [string]$FlareUser = "",
    [string]$FlareSshKey = "",
    [int]$FlareSshPort = 0,
    [string]$RevaiHost = "",
    [switch]$NonInteractive,
    [switch]$CheckMode,
    [switch]$SkipProvision,
    [switch]$SkipRemoteSetup
)

$ErrorActionPreference = "Continue"
$repo = Split-Path -Parent $PSScriptRoot
$configDir = Join-Path $repo "config"
$llmEnvPath = Join-Path $configDir "llm.env"
$labEnvPath = Join-Path $configDir "lab.env"
$legacyEnvPath = Join-Path $repo ".env"

function Hdr([string]$m)  { Write-Host "`n=== $m ===" -ForegroundColor Cyan }
function Ok([string]$m)   { Write-Host "  [OK]     $m" -ForegroundColor Green }
function Warn([string]$m) { Write-Host "  [WARN]   $m" -ForegroundColor Yellow }
function Fail([string]$m) { Write-Host "  [FAIL]   $m" -ForegroundColor Red }
function Info([string]$m) { Write-Host "  [INFO]   $m" -ForegroundColor DarkGray }
function Step([string]$m) { Write-Host "  [MANUAL] $m" -ForegroundColor Magenta }

function Read-DotEnv([string]$path) {
    $map = @{}
    if (Test-Path $path) {
        foreach ($ln in Get-Content $path) {
            if ($ln -match '^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.+?)\s*$') {
                $map[$Matches[1]] = $Matches[2].Trim("'`"")
            }
        }
    }
    return $map
}

function Load-CombinedEnv() {
    $merged = @{}
    foreach ($p in @($legacyEnvPath, $labEnvPath, $llmEnvPath)) {
        if (Test-Path $p) {
            $m = Read-DotEnv $p
            foreach ($k in $m.Keys) { $merged[$k] = $m[$k] }
        }
    }
    return $merged
}

function Set-DotEnvValue([string]$path, [string]$key, [string]$val) {
    $dir = Split-Path -Parent $path
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $lines = if (Test-Path $path) { @(Get-Content $path) } else { @() }
    $out = @()
    $found = $false
    foreach ($ln in $lines) {
        if ($ln -match "^\s*$([regex]::Escape($key))\s*=") {
            $out += "$key=$val"
            $found = $true
        } else {
            $out += $ln
        }
    }
    if (-not $found) { $out += "$key=$val" }
    Set-Content -Path $path -Value $out -Encoding utf8
}

function Show-SshHelp([string]$pubKeyText, [int]$port) {
    Write-Host ""
    Write-Host "  [FlareVM OpenSSH Remediation — run in Admin PowerShell on FlareVM]" -ForegroundColor Yellow
    Write-Host "    Start-Service sshd; Set-Service -Name sshd -StartupType Automatic"
    Write-Host "    Add-Content -Path C:\ProgramData\ssh\administrators_authorized_keys -Value '$pubKeyText'"
    Write-Host "    icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r /grant `"SYSTEM:F`" /grant `"Administrators:F`""
    Write-Host "    Restart-Service sshd"
    Write-Host "    Ensure Windows Firewall permits inbound TCP/$port from this host."
}

function Invoke-LlmProbe([string]$baseUrl, [string]$model, [string]$apiKey) {
    if (-not $baseUrl -or -not $model) { return }
    try {
        $trim = $baseUrl.TrimEnd('/')
        $endpoint = if ($trim -match '/chat/completions$') { $trim } else { "$trim/chat/completions" }
        $body = @{ model = $model; messages = @(@{ role = "user"; content = "ping" }); max_tokens = 1 } | ConvertTo-Json -Depth 4 -Compress
        $headers = @{ "Content-Type" = "application/json" }
        if ($apiKey) { $headers["Authorization"] = "Bearer $apiKey" }
        Invoke-RestMethod -Uri $endpoint -Method Post -Headers $headers -Body $body -TimeoutSec 15 | Out-Null
        Ok "LLM 1-token probe: PASS ($endpoint)"
    } catch {
        Warn "LLM 1-token probe: WARN ($($_.Exception.Message))"
    }
}

$dotenv = Load-CombinedEnv
if ((Test-Path $legacyEnvPath) -and -not (Test-Path $llmEnvPath) -and -not (Test-Path $labEnvPath)) {
    Info "Legacy .env detected at $legacyEnvPath (dual-read supported; new config goes to config\llm.env + config\lab.env)"
}

if (-not $NonInteractive) {
    Hdr "Here's What This Wizard Will Ask You"
    Write-Host "  1. Deployment mode (WinRE Standalone vs Combined with RevAI)"
    Write-Host "  2. FlareVM Host-Only VMnet IP, SSH user, port, and private key path"
    Write-Host "  3. Optional 3 LLM values (base URL, model, masked API key — zero-sample setup)"
}

# =========================================================================
Hdr "Step 1/6 — Host Pre-Flight Check"
# =========================================================================
$psVer = $PSVersionTable.PSVersion
if ($psVer.Major -ge 5) { Ok "PowerShell $psVer" } else { Fail "PowerShell 5.1+ required (found $psVer)"; exit 1 }

$preflightFail = $false
foreach ($cmd in @("ssh", "scp", "git")) {
    if (Get-Command $cmd -ErrorAction SilentlyContinue) { Ok "$cmd available" }
    else { Fail "$cmd missing on PATH (install OpenSSH Client / Git for Windows)"; $preflightFail = $true }
}

$hostPy = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $hostPy) { $hostPy = (Get-Command python3 -ErrorAction SilentlyContinue).Source }
if ($hostPy) {
    $hv = & $hostPy -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null
    if ($hv -eq "3.13") { Ok "Host Python $hv ($hostPy)" }
    else { Warn "Host Python is $hv (tested: 3.13; 3.14+ may warn on pydantic.v1 / wheel tags)" }
} else {
    Fail "Python 3.13 missing on Host (install Python 3.13 and re-run)"
    $preflightFail = $true
}

$cdb = @("C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe",
         "C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $cdb) {
    $cCmd = Get-Command cdb -ErrorAction SilentlyContinue
    if ($cCmd) { $cdb = $cCmd.Source }
}
if ($cdb) { Ok "Optional host cdb.exe (WinDbg) found -> $cdb" }
else { Warn "cdb.exe not found (install Windows SDK 'Debugging Tools for Windows' for host dump analysis)" }

try {
    $drive = (Get-Item $repo).PSDrive
    $freeGb = [math]::Round($drive.Free / 1GB, 1)
    if ($freeGb -ge 20) { Ok "Host free disk ($($drive.Name):): $freeGb GB" }
    else { Warn "Host free disk ($($drive.Name):): $freeGb GB (< 20 GB recommended for staged tool archives)" }
} catch { }

try {
    Invoke-WebRequest -Uri "https://api.github.com" -Headers @{ "User-Agent" = "winre-setup" } -UseBasicParsing -TimeoutSec 8 | Out-Null
    Ok "Host internet connectivity (GitHub API reachable)"
} catch {
    Warn "Host could not reach https://api.github.com (offline caches in dist\provision\ still work)"
}

if ($preflightFail) { Fail "Fix missing host prerequisites above and re-run install\setup-winre.ps1."; exit 1 }

# =========================================================================
Hdr "Step 2/6 — Deployment Mode"
# =========================================================================
if (-not $Mode) {
    if ($NonInteractive) {
        $Mode = "standalone"
    } else {
        Write-Host "  [1] WinRE Standalone Only (Host Control Plane Web UI :5001 + FlareVM)"
        Write-Host "  [2] Combined with RevAI (FlareVM provisioned now; also linked from RevAI on REMnux :5000)"
        $ans = Read-Host "  Choose mode [1]"
        $Mode = if ($ans -eq "2" -or $ans -eq "combined") { "combined" } else { "standalone" }
    }
}
Ok "Deployment mode: $Mode"

# =========================================================================
Hdr "Step 3/6 — FlareVM Connection & Remote Pre-Flight Gate"
# =========================================================================
if (-not $FlareHost) { $FlareHost = if ($env:FLARE_HOST) { $env:FLARE_HOST } else { $dotenv["FLARE_HOST"] } }
if (-not $FlareUser) { $FlareUser = if ($env:FLARE_USER) { $env:FLARE_USER } else { $dotenv["FLARE_USER"] } }
if (-not $FlareUser) { $FlareUser = "FLARE-VM" }
if (-not $FlareSshKey) { $FlareSshKey = if ($env:FLARE_SSH_KEY) { $env:FLARE_SSH_KEY } else { $dotenv["FLARE_SSH_KEY"] } }
if ($FlareSshPort -le 0) {
    $rp = if ($env:FLARE_SSH_PORT) { $env:FLARE_SSH_PORT } else { $dotenv["FLARE_SSH_PORT"] }
    $pp = 0
    $FlareSshPort = if ($rp -and [int]::TryParse($rp, [ref]$pp) -and $pp -gt 0) { $pp } else { 22 }
}

$sshReady = $false
while (-not $sshReady) {
    if (-not $NonInteractive) {
        Write-Host "  [NOTE] If FlareVM has both NAT and Host-Only NICs during setup, enter the Host-Only VMnet IP (not NAT)." -ForegroundColor DarkGray
        $inH = Read-Host "  FlareVM host-only IP [$FlareHost]"; if ($inH) { $FlareHost = $inH }
        $inU = Read-Host "  FlareVM SSH user [$FlareUser]"; if ($inU) { $FlareUser = $inU }
        $inP = Read-Host "  FlareVM SSH port [$FlareSshPort]"; if ($inP -and [int]::TryParse($inP, [ref]$pp)) { $FlareSshPort = $pp }
        $inK = Read-Host "  SSH private key path [$FlareSshKey]"; if ($inK) { $FlareSshKey = $inK }
    }
    if (-not $FlareHost) {
        Fail "FLARE_HOST is required."
        if ($NonInteractive) { exit 1 }
        continue
    }
    if (-not $FlareSshKey -or -not (Test-Path $FlareSshKey)) {
        Warn "SSH private key not found: '$FlareSshKey'"
        if ($NonInteractive) {
            Show-SshHelp "<your public key>" $FlareSshPort
            exit 1
        }
        $gen = Read-Host "  Generate a new ed25519 key at '$env:USERPROFILE\.ssh\winre_ed25519'? [Y/n]"
        if ($gen -ne "n" -and $gen -ne "N") {
            $newKey = Join-Path $env:USERPROFILE ".ssh\winre_ed25519"
            New-Item -ItemType Directory -Force -Path (Split-Path $newKey) | Out-Null
            ssh-keygen -t ed25519 -N '""' -f $newKey | Out-Null
            $FlareSshKey = $newKey
            $pub = (Get-Content "$newKey.pub" -Raw).Trim()
            Ok "Generated $newKey"
            Show-SshHelp $pub $FlareSshPort
            Read-Host "  Press Enter once the key is added on FlareVM" | Out-Null
        } else { continue }
    }

    $sshBase = @("-p", "$FlareSshPort", "-i", $FlareSshKey, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=accept-new")
    Write-Host "  [TEST] Probing ${FlareUser}@${FlareHost}:${FlareSshPort} ..." -ForegroundColor DarkGray
    ssh @sshBase "${FlareUser}@${FlareHost}" "echo WINRE_SSH_OK" 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Ok "SSH connected: ${FlareUser}@${FlareHost}:${FlareSshPort}"
        $sshReady = $true
    } else {
        Fail "BatchMode SSH failed for ${FlareUser}@${FlareHost}:${FlareSshPort}"
        $pubText = if (Test-Path "$FlareSshKey.pub") { (Get-Content "$FlareSshKey.pub" -Raw).Trim() } else { "<your public key>" }
        Show-SshHelp $pubText $FlareSshPort
        if ($NonInteractive) { exit 1 }
        $retry = Read-Host "  Retry SSH connection (re-enter IP/user/key)? [Y/n]"
        if ($retry -eq "n" -or $retry -eq "N") { exit 1 }
    }
}

# Remote FlareVM Pre-Flight Gate
$detectedIda = "absent"
$detectedMalcat = "absent"
$remoteProbe = @'
$os = Get-CimInstance Win32_OperatingSystem
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$disk = Get-PSDrive C
$def = $null
try { $def = Get-MpComputerStatus -ErrorAction SilentlyContinue } catch {}
$idaPro = @(Get-ChildItem "C:\Program Files" -Directory -Filter "IDA Professional*" -ErrorAction SilentlyContinue).Count
$idaFree = @(Get-ChildItem "C:\Program Files" -Directory -Filter "IDA Free*" -ErrorAction SilentlyContinue).Count
[PSCustomObject]@{
  caption = $os.Caption
  version = $os.Version
  is_admin = $isAdmin
  py313 = (Test-Path "C:\Python313\python.exe")
  free_gb = [math]::Round($disk.Free / 1GB, 1)
  has_winre = (Test-Path "C:\WinRE\winre\pipeline.py")
  has_marker = (Test-Path "C:\WinRE\.clean_snapshot")
  defender_rtp = if ($def) { $def.RealTimeProtectionEnabled } else { $null }
  ida_pro = $idaPro
  ida_free = $idaFree
  malcat = (Test-Path "C:\Tools\malcat\bin\malcat.mcp.py")
} | ConvertTo-Json -Compress
'@
$encProbe = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($remoteProbe))
$probeJson = ssh @sshBase "${FlareUser}@${FlareHost}" "powershell -NoProfile -EncodedCommand $encProbe" 2>$null
if ($probeJson) {
    try {
        $rpObj = $probeJson | ConvertFrom-Json
        if ($rpObj.caption -match "Windows 11") { Warn "Remote OS is '$($rpObj.caption)' (WinRE is certified on Windows 10 x64)" }
        else { Ok "Remote OS: $($rpObj.caption) ($($rpObj.version))" }
        if ($rpObj.is_admin) { Ok "Remote SSH session is elevated (Admin)" } else { Fail "Remote SSH user is NOT Administrator" }
        if ($rpObj.py313) { Ok "All-users Python 3.13 present (C:\Python313\python.exe)" } else { Warn "C:\Python313\python.exe missing (install all-users Python 3.13 on FlareVM)" }
        if ($rpObj.free_gb -ge 25) { Ok "FlareVM C: free space: $($rpObj.free_gb) GB" } else { Warn "FlareVM C: free space: $($rpObj.free_gb) GB (< 25 GB recommended)" }
        if ($rpObj.defender_rtp -eq $true) { Warn "Windows Defender Real-Time Protection is ON (may quarantine samples; disable via Tamper Protection off)" }
        else { Ok "Windows Defender Real-Time Protection off/absent" }
        if ($rpObj.ida_pro -gt 0 -and $rpObj.ida_free -gt 0) {
            Warn "BOTH IDA Professional and IDA Free detected (IDA Free can shadow IDAPython/idasql!)"
            $detectedIda = "Pro + Free (shadow warning)"
        } elseif ($rpObj.ida_pro -gt 0) {
            Ok "Optional IDA Professional detected (no IDA Free shadowing)"
            $detectedIda = "Pro"
        } else {
            Info "Optional IDA Pro absent (Ghidra-primary works fully without it)"
        }
        if ($rpObj.malcat) { Ok "Optional Malcat detected"; $detectedMalcat = "present" }
        else { Info "Optional Malcat absent (capa/FLOSS fallback)" }
        if ($rpObj.has_winre) { Info "Existing C:\WinRE installation detected (idempotent upgrade/verify)" }
        if ($rpObj.has_marker) { Info "Clean snapshot marker C:\WinRE\.clean_snapshot already present" }
    } catch {
        Warn "Could not parse remote pre-flight JSON: $probeJson"
    }
}

# =========================================================================
Hdr "Step 4/6 — Host config\llm.env & config\lab.env (NEVER copied to FlareVM)"
# =========================================================================
$llmUrlVal = $dotenv["WINRE_LLM_BASE_URL"]
$llmModelVal = $dotenv["WINRE_LLM_MODEL"]
$llmKeyPresent = [bool]$dotenv["WINRE_LLM_API_KEY"]

if (-not $CheckMode) {
    if (-not (Test-Path $configDir)) { New-Item -ItemType Directory -Force -Path $configDir | Out-Null }
    if (-not (Test-Path $labEnvPath) -and (Test-Path (Join-Path $configDir "lab.env.template"))) {
        Copy-Item (Join-Path $configDir "lab.env.template") $labEnvPath
    }
    Set-DotEnvValue $labEnvPath "FLARE_HOST" $FlareHost
    Set-DotEnvValue $labEnvPath "FLARE_USER" $FlareUser
    Set-DotEnvValue $labEnvPath "FLARE_SSH_KEY" $FlareSshKey
    Set-DotEnvValue $labEnvPath "FLARE_SSH_PORT" "$FlareSshPort"
    Set-DotEnvValue $labEnvPath "WINRE_SNAPSHOT_GATE" "enforce"
    if ($RevaiHost) { Set-DotEnvValue $labEnvPath "REVAI_HOST" $RevaiHost }

    if (Test-Path $llmEnvPath) {
        Ok "Preserving existing $llmEnvPath (not overwritten)"
        $existingLlm = Read-DotEnv $llmEnvPath
        $llmUrlVal = $existingLlm["WINRE_LLM_BASE_URL"]
        $llmModelVal = $existingLlm["WINRE_LLM_MODEL"]
        $llmKeyPresent = [bool]$existingLlm["WINRE_LLM_API_KEY"]
        Invoke-LlmProbe $llmUrlVal $llmModelVal $existingLlm["WINRE_LLM_API_KEY"]
    } elseif (-not $NonInteractive) {
        if (Test-Path (Join-Path $configDir "llm.env.template")) {
            Copy-Item (Join-Path $configDir "llm.env.template") $llmEnvPath
        }
        Write-Host "  Press Enter to leave any LLM value blank and edit config\llm.env later." -ForegroundColor DarkGray
        $inUrl = Read-Host "  WINRE_LLM_BASE_URL (base or full /chat/completions) [$llmUrlVal]"
        if ($inUrl) { $llmUrlVal = $inUrl; Set-DotEnvValue $llmEnvPath "WINRE_LLM_BASE_URL" $inUrl }
        $inModel = Read-Host "  WINRE_LLM_MODEL [$llmModelVal]"
        if ($inModel) { $llmModelVal = $inModel; Set-DotEnvValue $llmEnvPath "WINRE_LLM_MODEL" $inModel }
        $inKeySec = Read-Host "  WINRE_LLM_API_KEY (hidden; blank OK for local Ollama/vLLM)" -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($inKeySec)
        try {
            $plainKey = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
            if ($plainKey) { Set-DotEnvValue $llmEnvPath "WINRE_LLM_API_KEY" $plainKey; $llmKeyPresent = $true }
            Invoke-LlmProbe $llmUrlVal $llmModelVal $plainKey
        } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
    $savedFiles = @($labEnvPath, $llmEnvPath) | Where-Object { Test-Path $_ }
    if ($savedFiles.Count -gt 0) {
        Ok "Config saved strictly on Host ($($savedFiles -join ', ')); never synced to FlareVM"
    } else {
        Info "No new config files written (using existing env/legacy .env)"
    }
} else {
    Info "CheckMode: skipping config write"
}

if ($CheckMode) {
    Hdr "CheckMode Complete"
    Ok "Pre-flight and FlareVM SSH probe succeeded without modifying either machine."
    exit 0
}

if (-not $NonInteractive) {
    Hdr "Confirmation Summary"
    Write-Host "  Mode:     $Mode"
    Write-Host "  FlareVM:  ${FlareUser}@${FlareHost}:${FlareSshPort} (key: $FlareSshKey)"
    Write-Host "  Optional: IDA=$detectedIda | Malcat=$detectedMalcat"
    Write-Host "  LLM:      url=$(if ($llmUrlVal) { $llmUrlVal } else { '(blank)' }) | model=$(if ($llmModelVal) { $llmModelVal } else { '(blank)' }) | key=$(if ($llmKeyPresent) { 'set' } else { 'blank' })"
    $go = Read-Host "  Proceed with installation? [Y/n]"
    if ($go -eq "n" -or $go -eq "N") { Info "Aborted by user before modifying either machine."; exit 0 }
}

# =========================================================================
Hdr "Step 5/6 — Automated End-to-End Provisioning & Verification"
# =========================================================================
$setupVenv = Join-Path $repo "ops\setup_host_venv.ps1"
if (Test-Path $setupVenv) {
    Write-Host "`n  [5.1] Setting up Host Python venv ..." -ForegroundColor Cyan
    & powershell -ExecutionPolicy Bypass -File $setupVenv
    if ($LASTEXITCODE -ne 0) {
        Fail "setup_host_venv.ps1 failed ($LASTEXITCODE) — aborting before staging/syncing with a broken venv."
        exit 1
    }
}

if (-not $SkipProvision) {
    Write-Host "`n  [5.2] Provisioning public free tools -> C:\Tools-staged\ ..." -ForegroundColor Cyan
    & powershell -ExecutionPolicy Bypass -File (Join-Path $repo "ops\provision_tools.ps1") `
        -FlareHost $FlareHost -User $FlareUser -SshKey $FlareSshKey -SshPort $FlareSshPort
    if ($LASTEXITCODE -ne 0) { Warn "provision_tools.ps1 reported gaps (review DOWNLOAD FAILURES above)" }
}

Write-Host "`n  [5.3] Syncing WinRE repo -> C:\WinRE (excluding .venv, .env, config\*.env, internal/) ..." -ForegroundColor Cyan
& powershell -ExecutionPolicy Bypass -File (Join-Path $repo "ops\sync_to_flare.ps1") `
    -FlareHost $FlareHost -User $FlareUser -SshKey $FlareSshKey -SshPort $FlareSshPort
if ($LASTEXITCODE -ne 0) { Fail "sync_to_flare.ps1 failed ($LASTEXITCODE)"; exit 1 }

if (-not $SkipRemoteSetup) {
    Write-Host "`n  [5.4] Running remote C:\WinRE\install\setup-flarevm.ps1 ..." -ForegroundColor Cyan
    $rFlag = if ($NonInteractive) { "-NonInteractive" } else { "" }
    $rOut = ssh @sshBase "${FlareUser}@${FlareHost}" "powershell -ExecutionPolicy Bypass -File C:\WinRE\install\setup-flarevm.ps1 $rFlag"
    $rOut | ForEach-Object { Write-Host $_ }
    if ($rOut -match "SETUP_REBOOT_REQUIRED=1") {
        Warn "FlareVM requires a reboot (e.g. UAC disabled). Reboot FlareVM manually, then re-run install\setup-winre.ps1 -SkipProvision -SkipRemoteSetup."
        exit 2
    }
}

Write-Host "`n  [5.5] Running remote C:\WinRE\install\verify-flarevm.ps1 ..." -ForegroundColor Cyan
ssh @sshBase "${FlareUser}@${FlareHost}" "powershell -ExecutionPolicy Bypass -File C:\WinRE\install\verify-flarevm.ps1"
$verifyExit = $LASTEXITCODE
if ($verifyExit -ne 0) { Warn "verify-flarevm.ps1 reported failures (exit $verifyExit) — inspect output above before snapshotting." }

Write-Host "`n  [5.6] Provisioning host analysis plane + running smoke_flare.py ..." -ForegroundColor Cyan
& powershell -ExecutionPolicy Bypass -File (Join-Path $repo "ops\provision_host.ps1") `
    -FlareHost $FlareHost -User $FlareUser -SshKey $FlareSshKey -SshPort $FlareSshPort
$venvPy = Join-Path $repo ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPy)) { $venvPy = $hostPy }
& $venvPy (Join-Path $repo "ops\smoke_flare.py")
if ($LASTEXITCODE -ne 0) { Warn "smoke_flare.py exited $LASTEXITCODE" }

# =========================================================================
Hdr "Step 6/6 — Manual Operator Checklist (Final Safety Gate)"
# =========================================================================
Step "1. Disconnect FlareVM NAT / external internet adapter (keep ONLY the isolated host-only adapter)."
Step "2. Confirm C:\WinRE\.env and C:\WinRE\config\*.env do NOT exist on FlareVM."
Step "3. In your hypervisor, take a clean snapshot named e.g. CLEAN-GOLD (snapshot management is strictly manual)."
Step "4. Attest the clean snapshot on the Host:"
Write-Host "       .venv\Scripts\python.exe -m winre.snapshot_gate attest --action restored"
if ($Mode -eq "standalone") {
    Step "5. Start the WinRE Web UI (http://127.0.0.1:5001):"
    Write-Host "       powershell -ExecutionPolicy Bypass -File winre\ui\start_ui.ps1"
} else {
    Step "5. Link RevAI on REMnux (works for both Order A and Order B):"
    Write-Host "       sudo ./install/setup-remnux.sh --link-winre --flare-host $FlareHost --flare-user $FlareUser --flare-ssh-port $FlareSshPort"
}
Write-Host ""
if ($verifyExit -ne 0) {
    Warn "Setup completed with verification failure(s) (verify-flarevm.ps1 exit $verifyExit)."
    exit $verifyExit
}
Ok "WinRE Host setup wizard completed."
