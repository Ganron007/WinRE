#Requires -Version 5.1
<#
.SYNOPSIS
    provision_host.ps1 - provision the CONTROL PLANE (the analysis host).

.DESCRIPTION
    The analysis plane runs on the control plane, not the VM:
    winre/findings.py, winre/analysis.py, winre/pcap_beacon.py and
    winre/enrich_pcap_tshark.py all execute here, over evidence PULLED off the
    VM. They need real tools on this box.

    The FlareVM was fully provisioned (43/43, 0 FAIL) - and the control plane
    was provisioned by nobody. ops/provision_tools.ps1 uses this host only as a
    download proxy for the air-gapped VM; install/setup-flarevm.ps1 is
    explicitly "Usage (ON the FlareVM)". So the machine that does the analysis
    had no installer, and the gaps surfaced as "yara is not installed on the
    analysis host" in every findings.json - a limitation that never said the VM
    has yara-x at C:\Tools\yara-x\yr.exe, or that this box simply was never
    provisioned.

    This script closes that gap:

      pip   : yara-python (the rules engine), flare-floss, capa
      rules : the curated rule set, copied from the FlareVM (it is the
              authority - 57 files at C:\Tools\yara-rules)

    Everything is idempotent and re-runnable. Run it again after a host
    rebuild or a Python upgrade.

    Usage (on the control plane):
      powershell -ExecutionPolicy Bypass -File ops\provision_host.ps1
      powershell -ExecutionPolicy Bypass -File ops\provision_host.ps1 -Check   # report only
#>
param(
    [string]$FlareHost = $env:FLARE_HOST,
    [string]$User      = $env:FLARE_USER,
    [string]$SshKey    = $env:FLARE_SSH_KEY,
    [int]$SshPort      = 0,
    [string]$RulesDest = "C:\Tools\yara-rules",
    [switch]$Check
)

$ErrorActionPreference = "Continue"
$repo = Split-Path -Parent $PSScriptRoot
$fails = @()

# dotenv: FLARE_* live in .env on this host (explicit params still win). Without
# this the rule fetch cannot find the VM even though .env knows where it is.
$dotenvPath = Join-Path $repo ".env"
if (Test-Path $dotenvPath) {
    foreach ($ln in Get-Content $dotenvPath) {
        if ($ln -match '^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.+?)\s*$') {
            $k = $Matches[1]; $v = $Matches[2].Trim("'`"")
            if (-not (Test-Path "Env:$k") -or -not (Get-Item "Env:$k").Value) {
                Set-Item -Path "Env:$k" -Value $v
            }
        }
    }
}
if (-not $FlareHost) { $FlareHost = $env:FLARE_HOST }
if (-not $User)      { $User      = $env:FLARE_USER }
if (-not $SshKey)    { $SshKey    = $env:FLARE_SSH_KEY }
if ($SshPort -le 0) {
    $envPort = 0
    if ($env:FLARE_SSH_PORT -and [int]::TryParse($env:FLARE_SSH_PORT, [ref]$envPort) -and $envPort -gt 0) {
        $SshPort = $envPort
    } else {
        $SshPort = 22
    }
}

function Ok($m)   { Write-Host "  [OK]     $m" -ForegroundColor Green }
function Skip($m) { Write-Host "  [skip]   $m" -ForegroundColor DarkGray }
function Bad($m)  { Write-Host "  [MISS]   $m" -ForegroundColor Red; $script:fails += $m }

"  === control-plane provisioning $($(if ($Check) { '(CHECK MODE - no changes)' } else { '' })) ==="

# ---------------------------------------------------------------- python
# Prefer the repo's isolated Python 3.13 venv, then `py -3.13`, before falling
# back to system python/python3 (avoids picking Python 3.14 on hosts that have it).
$py = $null
$pyArgs = @()
$isWin = ($env:OS -eq "Windows_NT" -or [IO.Path]::DirectorySeparatorChar -eq '\')
$venvCand = if ($isWin) { Join-Path $repo ".venv\Scripts\python.exe" } else { Join-Path $repo ".venv/bin/python" }
if (Test-Path -LiteralPath $venvCand) {
    $py = $venvCand
} elseif ($isWin -and (Get-Command py -EA SilentlyContinue)) {
    & py -3.13 -c "import sys" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $py = (Get-Command py -EA SilentlyContinue).Source
        $pyArgs = @("-3.13")
    }
}
if (-not $py) { $py = (Get-Command python -EA SilentlyContinue).Source }
if (-not $py) { $py = (Get-Command python3 -EA SilentlyContinue).Source }
if (-not $py) { Bad "python not on PATH - the analysis plane is Python"; exit 1 }
Ok "python -> $py$(if ($pyArgs.Count) { ' ' + ($pyArgs -join ' ') })"
# The tested host interpreter is 3.13: langchain-core still imports the
# pydantic.v1 shim (incompatible with 3.14+) and the staged floss wheel set
# is cp313. Warn — do not block — so the drift is visible (2026-11-07 review).
$pyVer = & $py @pyArgs -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ($pyVer -ne "3.13") {
    Write-Host "  [WARN]   host python is $pyVer; the tested interpreter is 3.13" -ForegroundColor Yellow
    Write-Host "           (langchain-core emits a pydantic-v1 warning on 3.14+; floss/binary2strings wheels are cp313)" -ForegroundColor Yellow
}

# ---------------------------------------------------------------- pip pkgs
# Pinned host dependencies are declared in requirements-host.txt. For an isolated
# virtual environment, see ops\setup_host_venv.ps1.
$reqHost = Join-Path $repo "requirements-host.txt"

# Each entry: pip name, import name, why the analysis plane needs it.
$pipPkgs = @(
    @{ name = "yara-python"; imp = "yara";  why = "memory-dump YARA triage - the only thing that can triage the 121-306 MB of pulled memory evidence" },
    @{ name = "flare-floss"; imp = "floss"; why = "static string de-obfuscation" },
    @{ name = "flare-capa";  imp = "capa";  why = "capability extraction (weighted in compose)" },
    @{ name = "flask";       imp = "flask"; why = "the UI console (winre/ui/app.py) runs HERE on the control plane - it was only ever installed on the guest, which uses nothing of it (2026-11-07 review)" }
)

foreach ($p in $pipPkgs) {
    $have = & $py @pyArgs -c "import $($p.imp)" 2>$null
    if ($LASTEXITCODE -eq 0) {
        Ok "$($p.name) already importable"
        continue
    }
    if ($Check) { Bad "$($p.name) not importable"; continue }
    "  .... installing $($p.name)"
    if (Test-Path $reqHost) {
        & $py @pyArgs -m pip install --quiet -r $reqHost 2>&1 | Out-Null
    } else {
        & $py @pyArgs -m pip install --quiet --upgrade $p.name 2>&1 | Out-Null
    }
    & $py @pyArgs -c "import $($p.imp)" 2>$null
    if ($LASTEXITCODE -eq 0) { Ok "$($p.name) installed" }
    else { Bad "$($p.name) failed to install - $($p.why)" }
}

# ---------------------------------------------------------------- the rules
# The FlareVM holds the curated set and is the authority for it. Copy it here
# rather than re-downloading: the box is air-gapped, so this is the only path.
$localProvisionRules = Join-Path $repo "dist\provision\yara-rules"
if (Test-Path $RulesDest) {
    $n = @(Get-ChildItem $RulesDest -Recurse -File -EA SilentlyContinue).Count
    Ok "rules already staged at $RulesDest ($n files)"
} elseif ($Check) {
    Bad "no curated YARA rules at $RulesDest"
} elseif (Test-Path $localProvisionRules) {
    "  .... copying public YARA rules from dist\provision\yara-rules -> $RulesDest"
    New-Item -ItemType Directory -Force -Path $RulesDest | Out-Null
    Copy-Item (Join-Path $localProvisionRules "*") $RulesDest -Recurse -Force
    $n = @(Get-ChildItem $RulesDest -Recurse -File -EA SilentlyContinue).Count
    Ok "rules staged at $RulesDest ($n files)"
} else {
    if (-not $FlareHost -or -not $SshKey) {
        Bad "cannot fetch rules: FLARE_HOST / FLARE_SSH_KEY not set (they live in .env)"
    } else {
        "  .... fetching the curated rule set from the FlareVM"
        New-Item -ItemType Directory -Force -Path $RulesDest | Out-Null
        $remote = "${User}@${FlareHost}:C:/Tools/yara-rules"
        & scp -P $SshPort -i $SshKey -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=no -r $remote $RulesDest 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $n = @(Get-ChildItem $RulesDest -Recurse -File -EA SilentlyContinue).Count
            Ok "rules staged at $RulesDest ($n files)"
        } else {
            Bad "could not copy the rule set from the FlareVM - copy C:\Tools\yara-rules by hand"
        }
    }
}

# ---------------------------------------------------------------- report
""
"  --- debugging tools: the WinDbg dump analysis runs HERE now ---"
# windbg_post used to run on the VM because mcp-windbg is localhost-bound there.
# It is passive analysis of a file, so it moved to this host - which means this
# host needs cdb. It is usually already present in the Windows SDK's Debuggers
# directory, not on PATH, so a PATH-only probe would miss it.
$cdb = $null
foreach ($c in @("C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe",
                 "C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe")) {
    if (Test-Path $c) { $cdb = $c; break }
}
if (-not $cdb) { $cdb = (Get-Command cdb -EA SilentlyContinue).Source }
if ($cdb) { Ok "cdb -> $cdb" } else {
    Bad "cdb.exe missing - install the Windows SDK 'Debugging Tools for Windows'"
}

"  === what the analysis plane will now find on this host ==="
& $py @pyArgs -c @"
import shutil, sys
need = {
    'yara (python)':  lambda: __import__('yara'),
    'capa (python)':  lambda: __import__('capa'),
    'floss (python)': lambda: __import__('floss'),
    'tshark':         lambda: shutil.which('tshark'),
    'strings':        lambda: shutil.which('strings'),
    '7z':             lambda: shutil.which('7z'),
}
import pathlib
rules = pathlib.Path(r'C:\Tools\yara-rules')
need['yara rules'] = lambda: rules if rules.is_dir() else None
missing = []
for label, probe in need.items():
    try:
        v = probe()
    except Exception:
        v = None
    print(('    [OK]     ' if v else '    [MISS]   ') + label)
    if not v: missing.append(label)
print()
print('    analysis plane: ' + ('READY' if not missing else 'MISSING ' + ', '.join(missing)))
sys.exit(1 if missing else 0)
"@
if ($LASTEXITCODE -ne 0) { $fails += "analysis plane still incomplete" }

""
if ($fails.Count -eq 0) {
    Write-Host "  control plane provisioned." -ForegroundColor Green
    exit 0
} else {
    Write-Host "  $($fails.Count) item(s) outstanding:" -ForegroundColor Red
    foreach ($f in $fails) { Write-Host "    - $f" -ForegroundColor Red }
    exit 1
}
