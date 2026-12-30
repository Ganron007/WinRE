#Requires -Version 5.1
<#
.SYNOPSIS
    setup-flarevm.ps1 - one-shot WinRE bootstrap for a FlareVM.

.DESCRIPTION
    Idempotent bootstrap for the Windows side of the WinRE lab (mirror of
    RevAI's install/setup-remnux.sh). Safe to re-run: existing components
    are detected and left alone; repo-owned items (directories, launcher,
    marker, env template) are created only when missing.

    What it DOES automate:
      - C:\WinRE layout + C:\samples
      - Python module install (frida, flask) when missing
      - MCP autostart (Startup launcher + scheduled task) via
        install\install_mcp_autostart.ps1
      - clean-snapshot marker (C:\WinRE\.clean_snapshot)

    What it DETECTS and instructs (commercial / manual - never scripted):
      - FlareVM base, Ghidra + CADRE loader, Malcat + license,
        IDA Professional + idasql, x64dbg + MCP plugin build (Zig),
        FakeNet / Procmon / pe-sieve / hollows_hunter

    Usage (ON the FlareVM, after syncing the repo via ops\sync_to_flare.ps1):
      powershell -ExecutionPolicy Bypass -File C:\WinRE\install\setup-flarevm.ps1
      powershell -ExecutionPolicy Bypass -File C:\WinRE\install\setup-flarevm.ps1 -CheckMode       # dry-run, changes nothing
      powershell -ExecutionPolicy Bypass -File C:\WinRE\install\setup-flarevm.ps1 -NonInteractive  # skip prompts (unattended)
      # UAC is DISABLED by default (lab VM); pass -KeepUAC to leave it on. Reboot after the change.
#>
param(
    [switch]$CheckMode,
    [switch]$NonInteractive,
    [switch]$KeepUAC,
    [switch]$DisableUAC,  # legacy no-op: UAC-off is now the default
    [string]$LegacyAnalysisGatewayAddress = "",
    [string]$OriginalHostOnlyGatewayAddress = "",
    [string]$AnalysisInterfaceAlias = ""
)

$ErrorActionPreference = "Continue"
$script:ERR = 0
$script:ACT = 0
$script:RebootRequired = $false

function Ok([string]$m)     { Write-Host "  [OK]   $m" -ForegroundColor Green }
function Act([string]$m)    { Write-Host "  [DO]   $m$(if ($CheckMode) { '  (dry-run)' })" -ForegroundColor Cyan; $script:ACT++ }
function Warn([string]$m)   { Write-Host "  [WARN] $m" -ForegroundColor Yellow }
function Fail([string]$m)   { Write-Host "  [FAIL] $m" -ForegroundColor Red; $script:ERR++ }
function Manual([string]$m) { Write-Host "  [MANUAL] $m" -ForegroundColor Magenta }
function Info([string]$m)   { Write-Host "  [INFO] $m" -ForegroundColor DarkGray }

function Ensure-Dir([string]$p) {
    if (Test-Path $p) { Ok "dir exists: $p" }
    else { Act "create dir: $p"; if (-not $CheckMode) { New-Item -ItemType Directory -Force -Path $p | Out-Null } }
}

function Ensure-FileFromRepo([string]$repo, [string]$dest) {
    if (Test-Path $dest) { Ok "exists: $dest" }
    elseif (Test-Path $repo) { Act "copy $(Split-Path $repo -Leaf) -> $dest"; if (-not $CheckMode) { Copy-Item $repo $dest -Force } }
    else { Warn "repo source missing: $repo" }
}

Write-Host "=== WinRE / FlareVM setup $(if ($CheckMode) { '(CHECK MODE - no changes)' }) ===" -ForegroundColor Cyan

# --- 0. repo present ---------------------------------------------------------
Write-Host ""
Write-Host "--- Repo (C:\WinRE) ---"
if (-not (Test-Path "C:\WinRE\winre\pipeline.py")) {
    Fail "C:\WinRE repo incomplete (winre\pipeline.py missing)."
    Manual "From the control plane run: ops\sync_to_flare.ps1  - then re-run this script."
} else { Ok "repo present (winre\pipeline.py)" }

# --- 0b. upfront interactive tool inventory ---------------------------------
Write-Host ""
Write-Host "--- Tool Inventory (FlareVM base vs staged vs optional commercial) ---"
function Inv-Row([string]$label, [string]$status) {
    Write-Host ("  {0,-28} {1}" -f $label, $status)
}
$invFree = @(
    @{ n = "Ghidra (primary free)"; p = @("C:\Tools\ghidra_*\ghidraRun.bat", "C:\ProgramData\chocolatey\lib\ghidra\tools\ghidra_*\ghidraRun.bat") },
    @{ n = "x64dbg (free)";         p = @("C:\Tools\x64dbg\release\x64\x64dbg.exe") },
    @{ n = "Detect It Easy (free)"; p = @("C:\Tools\die\diec.exe") },
    @{ n = "yara-x (free)";         p = @("C:\Tools\yara-x\yr.exe", "C:\Tools\yr\yr.exe") },
    @{ n = "GoReSym (free)";        p = @("C:\Tools\GoReSym\GoReSym.exe", "C:\Tools\goresym\goresym.exe") },
    @{ n = "scdbg (free)";          p = @("C:\Tools\scdbg\scdbg.exe") },
    @{ n = "radare2 (free)";        p = @("C:\Tools\radare2\radare2.exe") },
    @{ n = "capa-rules (free)";     p = @("C:\Tools\capa-rules") },
    @{ n = "pe-sieve (free)";       p = @("C:\ProgramData\chocolatey\bin\pe-sieve.exe", "C:\Tools\pe-sieve\pe-sieve.exe") },
    @{ n = "hollows_hunter (free)"; p = @("C:\Tools\hollows_hunter\hollows_hunter.exe") },
    @{ n = "zig (MCP build, free)"; p = @("C:\Tools\zig\zig.exe") },
    @{ n = "ghidrasql (free)";      p = @("C:\Tools\ghidrasql\ghidrasql.exe") }
)
foreach ($it in $invFree) {
    $found = $false
    foreach ($pat in $it.p) { if (Get-Item -Path $pat -ErrorAction SilentlyContinue | Select-Object -First 1) { $found = $true; break } }
    Inv-Row $it.n $(if ($found) { "PRESENT" } else { "MISSING (will extract if staged)" })
}

$script:CustomMalcatDir = $null
$script:IdaPresentHint = $false
$script:MalcatPresentHint = $false
Write-Host ""
Info "Optional commercial tools (Ghidra-primary works fully without them):"
$invIdaCands = @()
if ($env:WINRE_IDA_DIR) { $invIdaCands += $env:WINRE_IDA_DIR }
$invIdaCands += @("C:\Program Files\IDA Professional 9.3", "C:\Program Files\IDA Professional 9.2",
                  "C:\Program Files\IDA Free 9.3", "C:\Program Files\IDA Professional 8.3",
                  "C:\Tools\IDA Pro 9.3", "C:\Tools\IDA Free 9.3")
$invIda = $invIdaCands | Where-Object { Test-Path (Join-Path $_ "idat.exe") } | Select-Object -First 1
if (-not $invIda -and -not $NonInteractive -and -not $CheckMode) {
    $idaIn = Read-Host "  IDA Pro not detected. Enter custom IDA dir (WINRE_IDA_DIR) or press Enter to skip"
    if ($idaIn -and (Test-Path (Join-Path $idaIn "idat.exe"))) {
        $env:WINRE_IDA_DIR = $idaIn
        $invIda = $idaIn
    } elseif ($idaIn) {
        Warn "idat.exe not found in '$idaIn' - skipping IDA/idasql wiring"
    }
}
if ($invIda) {
    $script:IdaPresentHint = $true
    Inv-Row "IDA Pro (commercial)" "PRESENT ($invIda)"
} else {
    Inv-Row "IDA Pro (commercial)" "ABSENT (skipping idasql; Ghidra-primary)"
}

$invMalcatCands = @("C:\Tools\malcat\bin", "C:\Program Files\Malcat\bin", "C:\Users\$env:USERNAME\Downloads\malcat\bin")
$invMalcat = $invMalcatCands | Where-Object { Test-Path (Join-Path $_ "malcat.mcp.py") } | Select-Object -First 1
if (-not $invMalcat -and -not $NonInteractive -and -not $CheckMode) {
    $mcIn = Read-Host "  Malcat not detected. Enter custom Malcat dir or press Enter to skip"
    if ($mcIn) {
        $mcProbe = if (Test-Path (Join-Path $mcIn "bin\malcat.mcp.py")) { Join-Path $mcIn "bin" } elseif (Test-Path (Join-Path $mcIn "malcat.mcp.py")) { $mcIn } else { $null }
        if ($mcProbe) { $script:CustomMalcatDir = $mcProbe; $invMalcat = $mcProbe }
        else { Warn "malcat.mcp.py not found under '$mcIn' - skipping Malcat MCP wiring" }
    }
}
if ($invMalcat) {
    $script:MalcatPresentHint = $true
    Inv-Row "Malcat (commercial)" "PRESENT ($invMalcat)"
} else {
    Inv-Row "Malcat (commercial)" "ABSENT (skipping Malcat MCP wiring)"
}

# --- 0c. auto-extract/place staged free tools from C:\Tools-staged ----------
$stageRoot = "C:\Tools-staged"
if (Test-Path $stageRoot) {
    Write-Host ""
    Write-Host "--- Auto-extracting staged free tools ($stageRoot) ---"
    function Expand-StagedZip([string]$zipPath, [string]$destDir, [string]$markerName = "") {
        if (-not (Test-Path $zipPath)) { return }
        if ($markerName -and (Get-ChildItem -Path $destDir -Recurse -Filter $markerName -ErrorAction SilentlyContinue | Select-Object -First 1)) {
            Ok "already placed: $destDir ($markerName)"
            return
        }
        Act "extract $(Split-Path $zipPath -Leaf) -> $destDir"
        if ($CheckMode) { return }
        $tmp = Join-Path $env:TEMP ("winre-stage-" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $tmp | Out-Null
        try {
            Expand-Archive -Path $zipPath -DestinationPath $tmp -Force -ErrorAction Stop
            New-Item -ItemType Directory -Force -Path $destDir | Out-Null
            if ($markerName) {
                $hit = Get-ChildItem -Path $tmp -Recurse -Filter $markerName -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($hit) {
                    $srcCopy = if ($hit.PSIsContainer) { $hit.FullName } else { $hit.DirectoryName }
                    Copy-Item (Join-Path $srcCopy "*") $destDir -Recurse -Force
                    return
                }
            }
            $topDirs = @(Get-ChildItem -Path $tmp -Directory -ErrorAction SilentlyContinue)
            $topFiles = @(Get-ChildItem -Path $tmp -File -ErrorAction SilentlyContinue)
            if ($topDirs.Count -eq 1 -and $topFiles.Count -eq 0) {
                Copy-Item (Join-Path $topDirs[0].FullName "*") $destDir -Recurse -Force
            } else {
                Copy-Item (Join-Path $tmp "*") $destDir -Recurse -Force
            }
        } catch {
            Warn "failed extracting $(Split-Path $zipPath -Leaf): $($_.Exception.Message)"
        } finally {
            Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # Ghidra
    $hasGhidra = (Get-ChildItem "C:\Tools" -Directory -EA SilentlyContinue | Where-Object Name -match "^ghidra_\d" | Select-Object -First 1) -or
                 (Test-Path "C:\ProgramData\chocolatey\lib\ghidra\tools")
    $ghidraZip = Get-ChildItem $stageRoot -File -Filter "ghidra_*.zip" -EA SilentlyContinue | Select-Object -First 1
    if (-not $hasGhidra -and $ghidraZip) {
        $gVerName = ($ghidraZip.BaseName -replace '_PUBLIC.*$', '')
        Expand-StagedZip $ghidraZip.FullName (Join-Path "C:\Tools" $gVerName) "ghidraRun.bat"
    }
    # x64dbg
    $x64Zip = Get-ChildItem $stageRoot -File -Filter "x64dbg*.zip" -EA SilentlyContinue | Select-Object -First 1
    if (-not (Test-Path "C:\Tools\x64dbg\release\x64\x64dbg.exe") -and $x64Zip) {
        Expand-StagedZip $x64Zip.FullName "C:\Tools\x64dbg"
    }
    # zig
    $zigZipTop = Get-ChildItem $stageRoot -File -Filter "zig*.zip" -EA SilentlyContinue | Select-Object -First 1
    if (-not (Test-Path "C:\Tools\zig\zig.exe") -and $zigZipTop) {
        Expand-StagedZip $zigZipTop.FullName "C:\Tools\zig" "zig.exe"
    }
    # pe-sieve
    if (-not (Test-Path "C:\ProgramData\chocolatey\bin\pe-sieve.exe") -and -not (Test-Path "C:\Tools\pe-sieve\pe-sieve.exe")) {
        $psExe = Get-ChildItem $stageRoot -File -Filter "pe-sieve*.exe" -EA SilentlyContinue | Select-Object -First 1
        $psZip = Get-ChildItem $stageRoot -File -Filter "pe-sieve*.zip" -EA SilentlyContinue | Select-Object -First 1
        if ($psExe) {
            $psDest = if (Test-Path "C:\ProgramData\chocolatey\bin") { "C:\ProgramData\chocolatey\bin\pe-sieve.exe" } else { "C:\Tools\pe-sieve\pe-sieve.exe" }
            Act "place $($psExe.Name) -> $psDest"
            if (-not $CheckMode) {
                New-Item -ItemType Directory -Force -Path (Split-Path $psDest) | Out-Null
                Copy-Item $psExe.FullName $psDest -Force
            }
        } elseif ($psZip) {
            Expand-StagedZip $psZip.FullName "C:\Tools\pe-sieve" "pe-sieve.exe"
        }
    }
    # hollows_hunter
    if (-not (Test-Path "C:\Tools\hollows_hunter\hollows_hunter.exe")) {
        $hhExe = Get-ChildItem $stageRoot -File -Filter "hollows_hunter*.exe" -EA SilentlyContinue | Select-Object -First 1
        $hhZip = Get-ChildItem $stageRoot -File -Filter "hollows_hunter*.zip" -EA SilentlyContinue | Select-Object -First 1
        if ($hhExe) {
            Act "place $($hhExe.Name) -> C:\Tools\hollows_hunter\hollows_hunter.exe"
            if (-not $CheckMode) {
                New-Item -ItemType Directory -Force -Path "C:\Tools\hollows_hunter" | Out-Null
                Copy-Item $hhExe.FullName "C:\Tools\hollows_hunter\hollows_hunter.exe" -Force
            }
        } elseif ($hhZip) {
            Expand-StagedZip $hhZip.FullName "C:\Tools\hollows_hunter" "hollows_hunter.exe"
        }
    }
    # Detect It Easy
    $dieZip = Get-ChildItem $stageRoot -File -Filter "die_win32_portable*.zip" -EA SilentlyContinue | Select-Object -First 1
    if (-not (Test-Path "C:\Tools\die\diec.exe") -and $dieZip) {
        Expand-StagedZip $dieZip.FullName "C:\Tools\die" "diec.exe"
    }
    # GoReSym
    if (-not (Test-Path "C:\Tools\GoReSym\GoReSym.exe") -and -not (Test-Path "C:\Tools\goresym\goresym.exe")) {
        $gsExe = Get-ChildItem $stageRoot -File -Filter "GoReSym*.exe" -EA SilentlyContinue | Select-Object -First 1
        $gsZip = Get-ChildItem $stageRoot -File -Filter "GoReSym*.zip" -EA SilentlyContinue | Select-Object -First 1
        if ($gsExe) {
            Act "place $($gsExe.Name) -> C:\Tools\GoReSym\GoReSym.exe"
            if (-not $CheckMode) {
                New-Item -ItemType Directory -Force -Path "C:\Tools\GoReSym" | Out-Null
                Copy-Item $gsExe.FullName "C:\Tools\GoReSym\GoReSym.exe" -Force
            }
        } elseif ($gsZip) {
            Expand-StagedZip $gsZip.FullName "C:\Tools\GoReSym" "GoReSym.exe"
        }
    }
    # scdbg
    $scZip = Get-ChildItem $stageRoot -File -Filter "scdbg*.zip" -EA SilentlyContinue | Select-Object -First 1
    if (-not (Test-Path "C:\Tools\scdbg\scdbg.exe") -and $scZip) {
        Expand-StagedZip $scZip.FullName "C:\Tools\scdbg" "scdbg.exe"
    }
    # yara-x
    $yrZip = Get-ChildItem $stageRoot -File -Filter "yr-*.zip" -EA SilentlyContinue | Select-Object -First 1
    if (-not (Test-Path "C:\Tools\yara-x\yr.exe") -and -not (Test-Path "C:\Tools\yr\yr.exe") -and $yrZip) {
        Expand-StagedZip $yrZip.FullName "C:\Tools\yara-x" "yr.exe"
    }
    # capa-rules dir
    $stagedCapa = Join-Path $stageRoot "capa-rules"
    if (-not (Test-Path "C:\Tools\capa-rules") -and (Test-Path $stagedCapa)) {
        Act "place capa-rules -> C:\Tools\capa-rules"
        if (-not $CheckMode) {
            New-Item -ItemType Directory -Force -Path "C:\Tools\capa-rules" | Out-Null
            Copy-Item (Join-Path $stagedCapa "*") "C:\Tools\capa-rules" -Recurse -Force
        }
    }
    # x64dbg-mcp-server dir
    $stagedMcp = Join-Path $stageRoot "x64dbg-mcp-server"
    if (-not (Test-Path "C:\WinRE\integrations\x64dbg-mcp-server") -and (Test-Path $stagedMcp)) {
        Act "place x64dbg-mcp-server -> C:\WinRE\integrations\x64dbg-mcp-server"
        if (-not $CheckMode) {
            New-Item -ItemType Directory -Force -Path "C:\WinRE\integrations\x64dbg-mcp-server" | Out-Null
            Copy-Item (Join-Path $stagedMcp "*") "C:\WinRE\integrations\x64dbg-mcp-server" -Recurse -Force
        }
    }
    # ghidrasql.exe (idasql.exe is placed ONLY when IDA Pro is installed)
    function Test-PeMagic([string]$p) {
        if (-not (Test-Path -LiteralPath $p)) { return $false }
        try {
            $fs = [System.IO.File]::OpenRead($p)
            try { return ($fs.Length -ge 2 -and $fs.ReadByte() -eq 0x4D -and $fs.ReadByte() -eq 0x5A) }
            finally { $fs.Dispose() }
        } catch { return $false }
    }
    function Install-GhidraSql([string]$src, [string]$dst) {
        New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null
        $fs = [System.IO.File]::OpenRead($src)
        $isZip = $false
        try { $isZip = ($fs.Length -ge 2 -and $fs.ReadByte() -eq 0x50 -and $fs.ReadByte() -eq 0x4B) } finally { $fs.Dispose() }
        if ($isZip) {
            $tz = Join-Path $env:TEMP "winre_ghidrasql_extract.zip"
            $td = Join-Path $env:TEMP "winre_ghidrasql_extract"
            Remove-Item $tz, $td -Recurse -Force -ErrorAction SilentlyContinue
            Copy-Item $src $tz -Force
            Expand-Archive -Path $tz -DestinationPath $td -Force
            $exe = Get-ChildItem $td -Recurse -Filter "ghidrasql.exe" | Select-Object -First 1
            if ($exe) { Copy-Item $exe.FullName $dst -Force }
            Remove-Item $tz, $td -Recurse -Force -ErrorAction SilentlyContinue
        } else {
            Copy-Item $src $dst -Force
        }
        if (-not (Test-PeMagic $dst)) {
            Remove-Item $dst -Force -ErrorAction SilentlyContinue
            throw "ghidrasql.exe failed MZ PE magic check after install from $src"
        }
    }
    $stagedGrsEarly = @("$stageRoot\sql\ghidrasql.exe", "$stageRoot\ghidrasql.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not (Test-PeMagic "C:\Tools\ghidrasql\ghidrasql.exe") -and $stagedGrsEarly) {
        Act "install/replace ghidrasql.exe -> C:\Tools\ghidrasql\ghidrasql.exe"
        if (-not $CheckMode) {
            try { Install-GhidraSql $stagedGrsEarly "C:\Tools\ghidrasql\ghidrasql.exe" }
            catch { Warn "ghidrasql install failed: $($_.Exception.Message)" }
        }
    }
}

# --- 1. layout ---------------------------------------------------------------
Write-Host ""
Write-Host "--- Layout ---"
foreach ($d in @("C:\WinRE", "C:\WinRE\winre", "C:\WinRE\tools", "C:\WinRE\logs",
                 "C:\WinRE\lock", "C:\WinRE\ops", "C:\WinRE\sessions", "C:\samples")) {
    Ensure-Dir $d
}

# --- 2. python + modules ------------------------------------------------------
Write-Host ""
Write-Host "--- Python ---"
$py = "C:\Python313\python.exe"
if (-not (Test-Path $py)) {
    # Self-heal for public users: FlareVM base ships Python 3.11; WinRE needs
    # 3.13 all-users at C:\Python313 (baked into MCP launcher + helpers).
    $pyCmd = Get-Command py -ErrorAction SilentlyContinue
    if ($pyCmd) {
        Act "install Python 3.13 (all users) via chocolatey"
        if (-not $CheckMode) {
            # Repeat-safe: only shell out to choco when the interpreter is
            # actually absent. A re-run used to print a scary "installing…"
            # block for an already-present Python (no-op, but it reads like a
            # fresh change and costs minutes on a slow link).
            if (-not (Test-Path $py)) {
                if (Get-Command choco -ErrorAction SilentlyContinue) {
                    & choco install python313 -y --no-progress 2>$null | Out-Null
                }
            } else {
                Info "python 3.13 already present at $py - skipping choco"
            }
            if (-not (Test-Path $py) -and $pyCmd) {
                # launcher fallback: resolve the 3.13 interpreter path
                $resolved = (& py -3.13 -c "import sys; print(sys.executable)" 2>$null)
                if ($resolved -and (Test-Path $resolved.Trim())) {
                    $py = $resolved.Trim()
                    Info "using py -3.13 interpreter at $py (preferred: C:\Python313 all-users)"
                }
            }
        }
    }
}
if (Test-Path $py) { Ok "python -> $py" }
else {
    Fail "python missing at $py"
    Manual "Install Python 3.13 for ALL USERS to C:\Python313 (python.org), then re-run."
}
if (Test-Path $py) {
    # Static-analysis Python dependencies (supplemental tools + parity wrappers).
    # Air-gapped friendly: when the host staged wheels under
    # C:\Tools-staged\wheels, try --no-index first; only fall back to the
    # network when the local wheel set does not satisfy the module.
    $wheelDir = "C:\Tools-staged\wheels"
    # import name -> PyPI package name (needed where they differ)
    $pipNames = @{ "z3" = "z3-solver"; "speakeasy" = "speakeasy-emulator"; "mcp_windbg" = "mcp-windbg"; "floss" = "flare-floss" }
    # angr needs sdist-only deps (cooldict/cppheaderparser/mulpyplexer) - no
    # offline wheel set exists; the deobf helper degrades gracefully, so a
    # miss is Info, not Warn.
    $optionalMods = @("angr")
    foreach ($mod in @("frida", "flask", "pefile", "psutil", "oletools",
                       "pypdf", "dnfile", "z3", "speakeasy", "mcp_windbg",
                       "floss", "angr")) {
        & $py -c "import $mod" 2>$null
        if ($LASTEXITCODE -eq 0) { Ok "module $mod present"; continue }
        $pipName = if ($pipNames.ContainsKey($mod)) { $pipNames[$mod] } else { $mod }
        Act "pip install $pipName"
        if (-not $CheckMode) {
            if (Test-Path $wheelDir) {
                & $py -m pip install --quiet --no-index --find-links $wheelDir $pipName 2>$null
                & $py -c "import $mod" 2>$null
                if ($LASTEXITCODE -ne 0) {
                    # sdist-only deps (e.g. flare-floss -> binary2strings, halo)
                    # cannot resolve build isolation offline: reuse the box's
                    # setuptools/pybind11 instead of the network.
                    & $py -m pip install --quiet --no-index --find-links $wheelDir --no-build-isolation $pipName 2>$null
                    & $py -c "import $mod" 2>$null
                }
            }
            if ($LASTEXITCODE -ne 0) { & $py -m pip install --quiet $pipName }
            & $py -c "import $mod" 2>$null
            if ($LASTEXITCODE -eq 0) { Ok "module $mod installed" }
            elseif ($optionalMods -contains $mod) { Info "optional module $mod not installed (helper will skip it)" }
            else { Warn "module $mod still not importable - install manually (pip install $pipName)" }
        }
    }
    # speakeasy + floss import setuptools.pkg_resources. Two traps:
    #   - Python 3.12+ does not bundle setuptools at all (absent on fresh 3.13)
    #   - setuptools>=81 removed pkg_resources (deprecated).
    # Ensure setuptools<81 is importable either way.
    $stv = & $py -c "import setuptools; print(setuptools.__version__)" 2>$null
    $needPin = (-not $stv) -or ([version]$stv -ge [version]"81.0.0")
    if ($needPin) {
        Act "install/pin setuptools<81 (speakeasy pkg_resources; not bundled on Py3.12+)"
        if (-not $CheckMode) {
            if (Test-Path $wheelDir) {
                & $py -m pip install --quiet --no-index --find-links $wheelDir "setuptools<81" 2>$null
            }
            $stv2 = & $py -c "import setuptools; print(setuptools.__version__)" 2>$null
            if ((-not $stv2) -or ([version]$stv2 -ge [version]"81.0.0")) { & $py -m pip install --quiet "setuptools<81" }
            $stv3 = & $py -c "import setuptools; print(setuptools.__version__)" 2>$null
            if ($stv3) { Ok "setuptools $($stv3.Trim()) (<81)" } else { Warn "setuptools<81 still not importable" }
        }
    } else { Ok "setuptools $($stv.Trim()) (<81)" }
}

if (Test-Path $py) {
    & $py -m pip --version 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Act "bootstrap pip (ensurepip)"
        if (-not $CheckMode) { & $py -m ensurepip --upgrade 2>$null | Out-Null }
    }
}

# --- 3. commercial/static tools: detect + instruct ----------------------------
Write-Host ""
Write-Host "--- Static tooling (detect + instruct) ---"

if ((Get-Command choco -ErrorAction SilentlyContinue) -or (Test-Path "C:\ProgramData\chocolatey\bin")) { Ok "chocolatey present" }
else { Manual "FlareVM base not detected (no chocolatey). Install FlareVM via its install.ps1 - see docs\PREREQUISITES.md." }

$ghidra = Get-ChildItem "C:\Tools" -Directory -ErrorAction SilentlyContinue |
    Where-Object Name -match "^ghidra_\d" | Select-Object -First 1
if (-not $ghidra) {
    # FlareVM 2026: the `ghidra` choco package installs under ProgramData
    $gdRoot = "C:\ProgramData\chocolatey\lib\ghidra\tools"
    if (Test-Path $gdRoot) {
        $ghidra = Get-ChildItem $gdRoot -Directory -ErrorAction SilentlyContinue |
            Where-Object Name -match "^ghidra_\d" | Select-Object -First 1
    }
}
if ($ghidra) {
    Ok "Ghidra -> $($ghidra.FullName)"
    $curGhidraEnv = [Environment]::GetEnvironmentVariable("GHIDRA_INSTALL_DIR", "Machine")
    if ($curGhidraEnv -ne $ghidra.FullName) {
        Act "set Machine GHIDRA_INSTALL_DIR -> $($ghidra.FullName) (pyghidra fast-path)"
        if (-not $CheckMode) {
            [Environment]::SetEnvironmentVariable("GHIDRA_INSTALL_DIR", $ghidra.FullName, "Machine")
            $env:GHIDRA_INSTALL_DIR = $ghidra.FullName
        }
    } else {
        Ok "GHIDRA_INSTALL_DIR set ($curGhidraEnv)"
    }
    # Ghidra headless needs a SUPPORTED JDK. FlareVM 2026 ships OpenJDK 25,
    # which hangs Ghidra 12's launcher (batch lands on 'Press any key').
    # Pin a Ghidra-supported JDK (21) via support\launch.properties.
    $lp = Join-Path $ghidra.FullName "support\launch.properties"
    if (Test-Path $lp) {
        $jdk21 = @(Get-ChildItem "C:\Program Files\Eclipse Adoptium",
                                   "C:\Program Files\Java",
                                   "C:\Program Files\OpenJDK" -Directory -ErrorAction SilentlyContinue |
            Where-Object Name -match "^jdk-21") | Select-Object -First 1
        if (-not $jdk21 -and (Get-Command choco -ErrorAction SilentlyContinue)) {
            Act "install temurin21 (Ghidra-supported JDK; FlareVM ships JDK25 which hangs Ghidra)"
            if (-not $CheckMode) { & choco install temurin21 -y --no-progress 2>$null | Out-Null }
            $jdk21 = @(Get-ChildItem "C:\Program Files\Eclipse Adoptium" -Directory -ErrorAction SilentlyContinue |
                Where-Object Name -match "^jdk-21") | Select-Object -First 1
        }
        if ($jdk21) {
            $cur = (Select-String -Path $lp -Pattern "^JAVA_HOME_OVERRIDE=(.*)$" |
                Select-Object -First 1).Matches.Groups[1].Value
            if ($cur -ne $jdk21.FullName) {
                Act "pin Ghidra JAVA_HOME_OVERRIDE -> $($jdk21.FullName)"
                if (-not $CheckMode) {
                    Copy-Item $lp "$lp.winre.bak" -Force -ErrorAction SilentlyContinue
                    $txt = Get-Content $lp -Raw
                    if ($txt -match "(?m)^JAVA_HOME_OVERRIDE=") {
                        $txt = $txt -replace "(?m)^JAVA_HOME_OVERRIDE=.*$", "JAVA_HOME_OVERRIDE=$($jdk21.FullName)"
                    } else {
                        $txt += "`nJAVA_HOME_OVERRIDE=$($jdk21.FullName)`n"
                    }
                    Set-Content -Path $lp -Value $txt -Encoding ASCII
                }
            } else { Ok "Ghidra JAVA_HOME_OVERRIDE pinned ($($jdk21.Name))" }
        } else {
            Manual "Ghidra needs a supported JDK (21): choco install temurin21, then set JAVA_HOME_OVERRIDE=<jdk-21 dir> in $lp (FlareVM ships JDK25 -> analyzeHeadless hangs)."
        }
    }
    $extDir = Join-Path $ghidra.FullName "Ghidra\Extensions"
    $loader = Get-ChildItem $extDir -Directory -ErrorAction SilentlyContinue |
        Where-Object Name -match "CADRE" | Select-Object -First 1
    if (-not $loader -and (Test-Path "C:\Tools-staged\cadre-pe-loader")) {
        Act "install CADRE PE loader -> $extDir\CADRE"
        if (-not $CheckMode) {
            New-Item -ItemType Directory -Force -Path $extDir | Out-Null
            Copy-Item "C:\Tools-staged\cadre-pe-loader" (Join-Path $extDir "CADRE") -Recurse -Force
        }
        $loader = Get-Item (Join-Path $extDir "CADRE") -ErrorAction SilentlyContinue
    }
    if ($loader) { Ok "CADRE PE loader -> $($loader.Name)" }
    else { Manual "Copy the CADRE PE loader into $extDir (stage RevAI\extensions\cadre-pe-loader via ops\reapply_after_revert.ps1, or build RevEng\Tools\cadre-ghidra-loader)." }
    # SQL-first (RevAI parity): Ghidra SQL is served by the real engine -
    # LibGhidraHost extension (RPC host) + ghidrasql.exe (SQLite SQL, HTTP
    # :18080). No fallback stub. Staged artifacts live under
    # C:\Tools-staged\sql\ (LibGhidraHost.zip, ghidrasql.exe).
    $stagedSql = @("C:\Tools-staged\sql", "C:\Tools-staged") |
        Where-Object { Test-Path (Join-Path $_ "LibGhidraHost.zip") } | Select-Object -First 1
    if (-not (Test-Path (Join-Path $extDir "LibGhidraHost"))) {
        if ($stagedSql) {
            Act "install LibGhidraHost extension -> $extDir\LibGhidraHost"
            if (-not $CheckMode) {
                New-Item -ItemType Directory -Force -Path $extDir | Out-Null
                $tmp = Join-Path $env:TEMP "LibGhidraHost-$(Get-Random)"
                Expand-Archive -Path (Join-Path $stagedSql "LibGhidraHost.zip") -DestinationPath $tmp -Force
                # normalize: find a dir carrying lib/ (top-level or nested one level)
                $inner = Get-ChildItem $tmp -Directory | Where-Object { Test-Path (Join-Path $_.FullName "lib") } | Select-Object -First 1
                if (-not $inner) {
                    # double-zipped artifact (observed): unwrap a single inner zip
                    $innerZip = Get-ChildItem $tmp -Filter *.zip | Select-Object -First 1
                    if ($innerZip) {
                        $tmp2 = "$tmp-2"
                        Expand-Archive -Path $innerZip.FullName -DestinationPath $tmp2 -Force
                        $inner = Get-ChildItem $tmp2 -Directory -EA SilentlyContinue |
                            Where-Object { Test-Path (Join-Path $_.FullName "lib") } | Select-Object -First 1
                        if ($inner) { $tmp = $tmp2 }
                    }
                }
                $target = Join-Path $extDir "LibGhidraHost"
                if ($inner) {
                    Copy-Item $inner.FullName $target -Recurse -Force
                } else {
                    # flat layout (lib/, extension.properties at root)
                    New-Item -ItemType Directory -Force -Path $target | Out-Null
                    Copy-Item (Join-Path $tmp "*") $target -Recurse -Force
                }
                if (-not (Test-Path (Join-Path $target "lib"))) {
                    Warn "LibGhidraHost extraction looks wrong (no lib/) - check C:\Tools-staged\sql\LibGhidraHost.zip"
                }
                Remove-Item $tmp, "$tmp-2" -Recurse -Force -EA SilentlyContinue
            }
        } elseif (Test-Path "C:\Tools-staged\libghidra-src\ghidra-extension") {
            Act "build LibGhidraHost extension via Ghidra Gradle wrapper -> $extDir\LibGhidraHost"
            if (-not $CheckMode) {
                $gw = Join-Path $ghidra.FullName "support\gradle\gradlew.bat"
                Push-Location "C:\Tools-staged\libghidra-src\ghidra-extension"
                try {
                    if (Test-Path $gw) {
                        & $gw installExtension "-PGHIDRA_INSTALL_DIR=$($ghidra.FullName)"
                    } else {
                        & gradle installExtension "-PGHIDRA_INSTALL_DIR=$($ghidra.FullName)"
                    }
                } finally {
                    Pop-Location
                }
            }
        } else {
            Manual "LibGhidraHost extension missing - run ops\provision_tools.ps1 (fetches pinned 0xeb/libghidra v0.0.8) or build via Ghidra's Gradle wrapper (docs\SQL-GHIDRA.md)."
        }
    }
    if (Test-Path (Join-Path $extDir "LibGhidraHost")) { Ok "LibGhidraHost (Ghidra SQL host) present" }
    else { Warn "LibGhidraHost NOT installed - ghidra_query will fail (SQL-first requires it)" }

    $stagedGrs = @("C:\Tools-staged\sql\ghidrasql.exe", "C:\Tools-staged\ghidrasql.exe") |
        Where-Object { Test-Path $_ } | Select-Object -First 1
    $grsValid = Test-Path "C:\Tools\ghidrasql\ghidrasql.exe"
    if ($grsValid) {
        try {
            $fsG = [System.IO.File]::OpenRead("C:\Tools\ghidrasql\ghidrasql.exe")
            try { $grsValid = ($fsG.Length -ge 2 -and $fsG.ReadByte() -eq 0x4D -and $fsG.ReadByte() -eq 0x5A) }
            finally { $fsG.Dispose() }
        } catch { $grsValid = $false }
        if (-not $grsValid) { Warn "Existing C:\Tools\ghidrasql\ghidrasql.exe is invalid (missing MZ magic; e.g. unextracted ZIP) - replacing" }
    }
    if (-not $grsValid) {
        if ($stagedGrs) {
            Act "install ghidrasql.exe -> C:\Tools\ghidrasql"
            if (-not $CheckMode) {
                try { Install-GhidraSql $stagedGrs "C:\Tools\ghidrasql\ghidrasql.exe" }
                catch { Warn "ghidrasql install failed: $($_.Exception.Message)" }
            }
        } else {
            Manual "ghidrasql.exe missing or invalid - stage it (ops\provision_tools.ps1) or build ghidrasql 0.0.7 against pinned libxsql (docs\SQL-GHIDRA.md)."
        }
    }
    if (Test-Path "C:\Tools\ghidrasql\ghidrasql.exe") {
        Ok "ghidrasql engine -> C:\Tools\ghidrasql\ghidrasql.exe"
    } else { Warn "ghidrasql engine NOT installed - ghidra_query will fail (SQL-first requires it)" }

    # Project ownership: Ghidra records the project owner from java user.name;
    # SSH vs Task Scheduler contexts differ in case (flare-vm vs FLARE-VM) and
    # a mismatch aborts the headless host with NotOwnerException. Pin it.
    $lp = Join-Path $ghidra.FullName "support\launch.properties"
    if ((Test-Path $lp) -and -not (Select-String -Path $lp -Pattern "user\.name=flare-vm" -Quiet)) {
        Act "pin Ghidra VMARGS=-Duser.name=flare-vm (project ownership)"
        if (-not $CheckMode) {
            Add-Content -Path $lp -Value "VMARGS=-Duser.name=flare-vm" -Encoding ASCII
        }
    }
} else { Manual "Install Ghidra 11/12.x to C:\Tools\ghidra_<version> (docs\PREREQUISITES.md)." }

$malcatCands = @()
if ($script:CustomMalcatDir) { $malcatCands += $script:CustomMalcatDir }
$malcatCands += @("C:\Tools\malcat\bin", "C:\Program Files\Malcat\bin",
                  "C:\Users\$env:USERNAME\Downloads\malcat\bin")
$malcatBin = $malcatCands |
    Where-Object { Test-Path (Join-Path $_ "malcat.mcp.py") } | Select-Object -First 1
if ($malcatBin) {
    Ok "Malcat -> $malcatBin"
    if ($malcatBin -ne "C:\Tools\malcat\bin") {
        Info "canonical Malcat location is C:\Tools\malcat (folder name 'malcat') - move it there for consistency"
    }
    $malcatPy = Join-Path $malcatBin "python313\python.exe"
    if (-not (Test-Path $malcatPy)) { $malcatPy = "C:\Python313\python.exe" }
    $licOut = & $malcatPy -c "import sys; sys.path.insert(0, r'$malcatBin'); import malcat; print(malcat.env.flavor)" 2>$null
    $licVal = if ($licOut) { $licOut.Trim() } else { "unknown" }
    if ($licOut -match "FULL|OEM|PRO") { Ok "Malcat license ACTIVE ($($licOut.Trim()))" }
    else { Manual "Activate the Malcat license: open C:\Tools\malcat\bin\malcat.exe -> Preferences -> License, paste the license (it writes %APPDATA%\Malcat\license.dat). Headless API currently reports: $licVal." }
} else {
    Manual "Install the portable Malcat at C:\Tools\malcat (keep the folder name 'malcat'; expected C:\Tools\malcat\bin\malcat.exe + malcat.mcp.py), then activate the license -> %APPDATA%\Malcat\license.dat. Also probed: C:\Program Files\Malcat, %USERPROFILE%\Downloads\malcat. docs\PREREQUISITES.md."
}

$idaDir = if ($env:WINRE_IDA_DIR) { $env:WINRE_IDA_DIR } else { "C:\Program Files\IDA Professional 9.3" }
$idaCands = @()
if ($env:WINRE_IDA_DIR) { $idaCands += $env:WINRE_IDA_DIR }
$idaCands += @("C:\Program Files\IDA Professional 9.3", "C:\Program Files\IDA Free 9.3",
               "C:\Program Files\IDA Professional 8.3", "C:\Tools\IDA Pro 9.3",
               "C:\Tools\IDA Free 9.3")
$idaResolved = $idaCands | Where-Object { Test-Path (Join-Path $_ "idat.exe") } | Select-Object -First 1
if ($idaResolved) {
    Ok "IDA -> $idaResolved"
    $idasqlPath = Join-Path $idaResolved "idasql.exe"
    $stagedIda = @("C:\Tools-staged\sql\idasql.exe", "C:\Tools-staged\idasql.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (Test-Path $idasqlPath) { Ok "idasql present" }
    elseif ($stagedIda) {
        Act "install idasql.exe -> $idaResolved"
        if (-not $CheckMode) {
            Copy-Item $stagedIda $idasqlPath -Force
            if (Test-Path $idasqlPath) { Ok "idasql installed (from staged copy)" }
            else { Manual "copy failed - place idasql.exe next to idat.exe manually" }
        }
    } else {
        Manual "idasql.exe missing (IDA SQL; FREE release github.com/allthingsida/idasql): run ops\provision_tools.ps1 on the host (auto-downloads + stages), or place a copy at C:\Tools-staged\idasql.exe - setup installs it next to idat.exe."
    }
    # license-flavor resolution (same order IDA itself uses: profile first).
    # A stale FREE license in AppData SHADOWS a real PRO license in the
    # install dir for headless runs — the #1 user-side IDA integration trap.
    $proLic = Get-ChildItem $idaResolved -Filter "idapro*.hexlic" -ErrorAction SilentlyContinue | Select-Object -First 1
    $freeLic = Get-ChildItem (Join-Path $env:APPDATA "Hex-Rays\IDA Pro") -Filter "idafree*.hexlic" -ErrorAction SilentlyContinue | Select-Object -First 1
    # hygiene: stale Free license backups (we move them aside on shadowing;
    # once IDA Free is uninstalled they are dead weight + confusing)
    if (-not $freeLic) {
        Get-ChildItem (Join-Path $env:APPDATA "Hex-Rays\IDA Pro") -Filter "*.bak.stale-*" -ErrorAction SilentlyContinue |
            ForEach-Object { Act "remove stale IDA license backup $($_.Name)"; if (-not $CheckMode) { Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue } }
    }
    # hygiene: broken desktop shortcut to an uninstalled IDA Free
    $idaLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "Tools\Disassemblers\ida.lnk"
    if (Test-Path $idaLnk) {
        try {
            $shc = New-Object -ComObject WScript.Shell
            $tgt = $shc.CreateShortcut($idaLnk).TargetPath
            if ($tgt -and -not (Test-Path $tgt)) {
                Act "remove broken shortcut $idaLnk (points at $tgt)"
                if (-not $CheckMode) { Remove-Item $idaLnk -Force -ErrorAction SilentlyContinue }
            }
        } catch {}
    }
    if ($proLic -and -not $freeLic) {
        Ok "IDA PRO license present ($($proLic.Name)) - headless ida_query/.i64 fully supported"
    } elseif ($proLic -and $freeLic) {
        # AUTO-FIX (idempotent, reversible): a stale FREE license in the user
        # profile shadows the PRO license for headless runs (profile is
        # checked first) - idalib then fails and idasql hangs. Move it aside
        # with a timestamped backup so Pro is visible.
        $stamp = Get-Date -Format "yyyy-MM-dd"
        $bak = "$($freeLic.FullName).bak.stale-$stamp"
        Act "IDA license SHADOWING: PRO ($($proLic.Name)) shadowed by stale FREE ($($freeLic.Name)) - moving aside to $bak"
        if (-not $CheckMode) {
            Move-Item $freeLic.FullName $bak -Force -ErrorAction SilentlyContinue
            if (-not (Test-Path $freeLic.FullName)) { Ok "stale free license moved aside (backup: $bak)" }
            else { Manual "Could not move $($freeLic.FullName) - move/rename it manually (keep a backup) so idalib sees Pro." }
        }
    } elseif ($freeLic) {
        Warn "IDA FREE license only ($($freeLic.Name)) - headless ida_query/.i64 unsupported (GUI-only). Ghidra stays canonical; activate Pro to enable IDA participation."
    } else {
        Info "no *.hexlic found in install dir or profile - IDA will prompt/need activation; headless ida_query requires a Pro license."
    }
} else {
    Warn "IDA not detected (optional - deep degrades to Ghidra+Malcat)."
    if (-not $env:WINRE_IDA_DIR) { Info "Installed IDA somewhere else? Set WINRE_IDA_DIR (and IDASQL) so the pipeline finds it - see docs\TOOL-PATHS.md." }
}

# --- 3b. free static tooling (FlareVM base ships some; detect + instruct) -----
Write-Host ""
Write-Host "--- Free static tooling ---"
# Tool locations drift between FlareVM releases (2026: yara-x -> Tools\yara-x,
# UPX -> Tools\upx\upx-<ver>\, ilspycmd -> Tools\ilspycmd) - resolve + PATH.
function Resolve-Tool([string[]]$paths, [string[]]$names) {
    foreach ($p in $paths) { if ($p -and (Test-Path $p)) { return $p } }
    foreach ($n in $names) {
        $c = Get-Command $n -ErrorAction SilentlyContinue
        if ($c -and $c.Source) { return $c.Source }
    }
    return $null
}
# radare2 (2nd disasm engine: r2_decompile in agentic + deterministic deep).
# FlareVM 2026 dropped the package; provision_tools.ps1 stages the official
# Windows build as C:\Tools-staged\radare2.zip and setup installs it here.
if (Test-Path "C:\Tools\radare2\radare2.exe") { Ok "radare2 present -> C:\Tools\radare2\radare2.exe" }
elseif (Test-Path "C:\Tools-staged\radare2.zip") {
    Act "install radare2 -> C:\Tools\radare2"
    if (-not $CheckMode) {
        $tmp = Join-Path $env:TEMP "radare2-stage"
        Remove-Item $tmp -Recurse -Force -EA SilentlyContinue
        Expand-Archive -Path "C:\Tools-staged\radare2.zip" -DestinationPath $tmp -Force
        New-Item -ItemType Directory -Force -Path "C:\Tools\radare2" | Out-Null
        $binDir = Get-ChildItem $tmp -Recurse -Directory -Filter "bin" -EA SilentlyContinue | Select-Object -First 1
        $exe = Get-ChildItem $tmp -Recurse -Filter "radare2.exe" -EA SilentlyContinue | Select-Object -First 1
        if ($exe) { Copy-Item (Join-Path $exe.DirectoryName "*") "C:\Tools\radare2" -Recurse -Force }
        elseif ($binDir) { Copy-Item (Join-Path $binDir.FullName "*") "C:\Tools\radare2" -Recurse -Force }
        Remove-Item $tmp -Recurse -Force -EA SilentlyContinue
    }
}
if (-not (Test-Path "C:\Tools\yara-rules") -and (Test-Path "C:\Tools-staged\yara-rules")) {
    Act "install staged YARA rules -> C:\Tools\yara-rules"
    if (-not $CheckMode) {
        New-Item -ItemType Directory -Force -Path "C:\Tools\yara-rules" | Out-Null
        Copy-Item "C:\Tools-staged\yara-rules\*" "C:\Tools\yara-rules" -Recurse -Force
    }
}
# Quarantine YARA rules that fail yara-x strict typing (e.g. APT_CrashOverride.yar)
$yrBin = Resolve-Tool @("C:\Tools\yr\yr.exe", "C:\Tools\yara-x\yr.exe") @("yr.exe", "yara-x.exe")
if ($yrBin -and (Test-Path "C:\Tools\yara-rules") -and -not $CheckMode) {
    $badDir = "C:\Tools\yara-rules\_quarantined"
    $probeFile = Join-Path $env:TEMP "winre_yr_probe.bin"
    if (-not (Test-Path $probeFile)) { [IO.File]::WriteAllBytes($probeFile, [byte[]](0x4D, 0x5A)) }
    Get-ChildItem "C:\Tools\yara-rules" -Filter "*.yar" -File -EA SilentlyContinue | ForEach-Object {
        $rf = $_
        if ($rf.Name -eq "APT_CrashOverride.yar") {
            $txt = Get-Content $rf.FullName -Raw -EA SilentlyContinue
            if ($txt -and $txt -match 'pe\.exports\("Crash"\)\s*&') {
                $fixed = $txt -replace 'pe\.exports\("Crash"\)\s*&', '(pe.exports("Crash") != 0) and'
                Set-Content -Path $rf.FullName -Value $fixed -NoNewline
            } elseif ($txt -and $txt -match '\(pe\.exports\("Crash"\)\s*!=\s*0\)\s*&') {
                $fixed = $txt -replace '\(pe\.exports\("Crash"\)\s*!=\s*0\)\s*&', '(pe.exports("Crash") != 0) and'
                Set-Content -Path $rf.FullName -Value $fixed -NoNewline
            }
        }
        & $yrBin scan $rf.FullName $probeFile 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) {
            New-Item -ItemType Directory -Force -Path $badDir | Out-Null
            Move-Item -Path $rf.FullName -Destination (Join-Path $badDir $rf.Name) -Force -EA SilentlyContinue
            Warn "quarantined invalid yara-x rule -> $($rf.Name)"
        }
    }
    Remove-Item $probeFile -Force -EA SilentlyContinue
}
# Stage pdfid.py (DidierStevens, Py3) when provided in C:\Tools-staged\peepdf
if (-not (Test-Path "C:\Tools\peepdf\pdfid.py") -and (Test-Path "C:\Tools-staged\peepdf\pdfid.py")) {
    Act "install staged pdfid.py -> C:\Tools\peepdf\pdfid.py"
    if (-not $CheckMode) {
        New-Item -ItemType Directory -Force -Path "C:\Tools\peepdf" | Out-Null
        Copy-Item "C:\Tools-staged\peepdf\pdfid.py" "C:\Tools\peepdf\pdfid.py" -Force
    }
}
if (-not (Test-Path "C:\Tools\peepdf\pdfid.py")) {
    Info "pdfid.py absent (WinRE built-in pure-Python PDF structural parser remains active)"
}
foreach ($t in @(
        @("capa (REQUIRED free; pip fallback auto-used)", @("C:\Tools\capa\capa.exe"), @("capa.exe")),
        @("capa-rules dir (REQUIRED free; mandiant/capa-rules)", @("C:\Tools\capa-rules"), @()),
        @("Detect It Easy diec (REQUIRED free)", @("C:\Tools\die\diec.exe"), @("diec.exe")),
        @("yara-x scanner (REQUIRED free)", @("C:\Tools\yr\yr.exe", "C:\Tools\yara-x\yr.exe"), @("yr.exe", "yara-x.exe")),
        @("curated YARA rules dir (REQUIRED free)", @("C:\Tools\yara-rules"), @()),
        @("scdbg shellcode emulator (free)", @("C:\Tools\scdbg\scdbg.exe"), @("scdbg.exe")),
        @("Sysinternals strings64 (free)", @("C:\Tools\sysinternals\strings64.exe"), @("strings64.exe")))) {
    $hit = Resolve-Tool $t[1] $t[2]
    if ($hit) { Ok "$($t[0]) present -> $hit" }
    else { Manual "Install $($t[0]) - run install\flarevm\flarevm-postfix.ps1 (online) or stage via ops\provision_tools.ps1 (host); see docs\TOOL-PATHS.md." }
}
# UPX ships in a versioned subdir on FlareVM 2026
$upxHit = Resolve-Tool @("C:\Tools\upx\upx.exe") @("upx.exe")
if (-not $upxHit) {
    $upxHit = Get-ChildItem "C:\Tools\upx" -Recurse -Filter "upx.exe" -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
}
if ($upxHit) { Ok "UPX (free) present -> $upxHit" }
else { Manual "Install UPX - run install\flarevm\flarevm-postfix.ps1 or stage via ops\provision_tools.ps1." }
# radare2 is absent from FlareVM 2026 package sets - optional
$r2Hit = Resolve-Tool @("C:\Tools\radare2\radare2.exe") @("radare2.exe", "r2.exe")
if ($r2Hit) { Ok "radare2 (free, optional) present -> $r2Hit" }
else { Info "radare2 not present (optional; absent in FlareVM 2026 - r2_decompile degrades)" }
$goHit = Resolve-Tool @("C:\Tools\goresym\goresym.exe", "C:\Tools\GoReSym\GoReSym.exe") @("GoReSym.exe", "goresym.exe")
if ($goHit) { Ok "goresym (free; Go samples only) present -> $goHit" }
else { Manual "Install goresym - stage via ops\provision_tools.ps1." }
$ilspyHit = Resolve-Tool @("$env:USERPROFILE\.dotnet\tools\ilspycmd.exe", "C:\Tools\ilspycmd\ilspycmd.exe") @("ilspycmd.exe")
if ($ilspyHit) { Ok "ilspycmd (.NET) present -> $ilspyHit" }
else { Manual "Install ILSpy CLI: dotnet tool install -g ilspycmd (see docs\TOOL-PATHS.md)." }

$x64 = "C:\Tools\x64dbg\release\x64\x64dbg.exe"
if (Test-Path $x64) {
    Ok "x64dbg -> $x64"
    # Arch-aware: x64dbg.exe (64-bit) loads only .dp64; x32dbg.exe loads .dp32.
    # Checking with Select -First 1 used to "satisfy" the check with the dp32
    # and skip the build, leaving :9094 dead (fresh-VM bug, 2026-09-17).
    $plugDir64 = "C:\Tools\x64dbg\release\x64\plugins"
    $plugDir32 = "C:\Tools\x64dbg\release\x32\plugins"
    $plug64 = Join-Path $plugDir64 "x64dbg-MCP-Server.dp64"
    $plug32 = Join-Path $plugDir32 "x64dbg-MCP-Server.dp32"
    if ((Test-Path $plug64) -and (Test-Path $plug32)) {
        Ok "MCP plugin dp64 -> $plug64"
        Ok "MCP plugin dp32 -> $plug32"
    }
    else {
        # ---- fresh-VM plugin chain: source -> patch -> zig -> build ----
        # source: repo integrations\ OR the host-staged clone (provision_tools)
        $srcDir = Get-ChildItem "C:\WinRE\integrations" -Directory -ErrorAction SilentlyContinue |
            Where-Object Name -match "^x64dbg-mcp-server" | Select-Object -First 1
        if (-not $srcDir) {
            $stagedSrc = Get-ChildItem "C:\Tools-staged" -Directory -ErrorAction SilentlyContinue |
                Where-Object Name -match "^x64dbg-mcp-server" | Select-Object -First 1
            if ($stagedSrc) {
                Act "copy staged plugin source -> C:\WinRE\integrations\x64dbg-mcp-server"
                if (-not $CheckMode) {
                    New-Item -ItemType Directory -Force -Path "C:\WinRE\integrations" | Out-Null
                    Copy-Item $stagedSrc.FullName "C:\WinRE\integrations\x64dbg-mcp-server" -Recurse -Force
                    $srcDir = Get-Item "C:\WinRE\integrations\x64dbg-mcp-server" -ErrorAction SilentlyContinue
                } else {
                    $srcDir = $stagedSrc
                }
            }
        }
        # our one-line patch (hardware-BP failures must surface)
        if ($srcDir -and (Test-Path "C:\WinRE\tools\x64dbg-mcp-winre.patch")) {
            $toolsZig = Join-Path $srcDir.FullName "src\mcp\tools.zig"
            if ((Test-Path $toolsZig) -and
                -not (Select-String -Path $toolsZig -Pattern "WinRE" -Quiet)) {
                Act "apply tools\x64dbg-mcp-winre.patch"
                if (-not $CheckMode) {
                    Push-Location $srcDir.FullName
                    git apply "C:\WinRE\tools\x64dbg-mcp-winre.patch" 2>&1 | Select-Object -Last 2
                    Pop-Location
                    if (Select-String -Path $toolsZig -Pattern "WinRE" -Quiet) { Ok "patch applied" }
                    else { Manual "git apply failed - apply tools\x64dbg-mcp-winre.patch manually (docs\X64DBG-MCP.md)." }
                }
            }
        }
        # zig: on PATH, else auto-unzip the staged toolchain to C:\Tools\zig
        $zigCmd = Get-Command zig -ErrorAction SilentlyContinue
        if (-not $zigCmd -and -not (Test-Path "C:\Tools\zig\zig.exe")) {
            $zigZip = Get-ChildItem "C:\Tools-staged" -File -ErrorAction SilentlyContinue |
                Where-Object Name -match "^zig.*\.zip$" | Select-Object -First 1
            if ($zigZip) {
                Act "unzip $($zigZip.Name) -> C:\Tools\zig"
                if (-not $CheckMode) {
                    Expand-Archive -Path $zigZip.FullName -DestinationPath "C:\Tools\zig-tmp" -Force -ErrorAction SilentlyContinue
                    $inner = Get-ChildItem "C:\Tools\zig-tmp" -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
                    if ($inner) { Move-Item $inner.FullName "C:\Tools\zig" -Force }
                    Remove-Item "C:\Tools\zig-tmp" -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
        if (Test-Path "C:\Tools\zig\zig.exe") { $env:PATH = "C:\Tools\zig;$env:PATH" }
        $zigCmd = Get-Command zig -ErrorAction SilentlyContinue
        if ($srcDir -and $zigCmd) {
            Act "build x64dbg MCP plugin (zig build) from $($srcDir.FullName)"
            if (-not $CheckMode) {
                Push-Location $srcDir.FullName
                & $zigCmd.Path build 2>&1 | Select-Object -Last 3
                $cands = @()
                foreach ($r in @("zig-out", "dist")) {
                    if (Test-Path $r) {
                        $cands += Get-ChildItem $r -Recurse -Include "*.dp64", "*.dp32" -ErrorAction SilentlyContinue |
                            Where-Object Name -match "^x64dbg-MCP-Server"
                    }
                }
                $d64 = $cands | Where-Object Extension -eq ".dp64" | Select-Object -First 1
                $d32 = $cands | Where-Object Extension -eq ".dp32" | Select-Object -First 1
                if ($d64) {
                    New-Item -ItemType Directory -Force -Path $plugDir64 | Out-Null
                    Copy-Item $d64.FullName $plugDir64 -Force
                    Ok "plugin deployed: $($d64.Name) -> $plugDir64"
                } else { Manual "dp64 plugin missing after build - build manually (docs\X64DBG-MCP.md)." }
                if ($d32) {
                    New-Item -ItemType Directory -Force -Path $plugDir32 | Out-Null
                    Copy-Item $d32.FullName $plugDir32 -Force
                    Ok "plugin deployed: $($d32.Name) -> $plugDir32"
                }
                Pop-Location
            }
        } else {
            if (-not $srcDir) { Manual "MCP plugin source missing - clone duty1g/x64dbg-mcp-server into C:\WinRE\integrations, or run ops\provision_tools.ps1 on the host (docs\X64DBG-MCP.md)." }
            if (-not $zigCmd) { Manual "zig missing - stage C:\Tools-staged\zig-*.zip via ops\provision_tools.ps1 (zig 0.14+, build.zig.zon minimum) or install manually (docs\X64DBG-MCP.md)." }
        }
    }
} else { Manual "REQUIRED (free): install x64dbg to C:\Tools\x64dbg - run the FlareVM base installer (brings it) or download the release; then re-run setup. docs\PREREQUISITES.md." }

# --- VMnet2 guest networking --------------------------------------------------
# Flare stays a standalone Windows analysis guest. Preserve its route/DNS
# configuration; remove only a legacy gateway route/resolver if explicitly
# supplied via -LegacyAnalysisGatewayAddress.
$networkRulePrefix = "WinRE isolated analysis network"
$ifAlias = $null
if ($CheckMode) {
    Act "preserve Flare's route/DNS, remove legacy gateway rules if configured, and permit host-only SSH/x64dbg from LocalSubnet"
} elseif (-not $LegacyAnalysisGatewayAddress) {
    try {
        $activeDefaults = @(Get-NetRoute -PolicyStore ActiveStore -AddressFamily IPv4 `
            -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue)
        if ($activeDefaults) {
            $routeSummary = ($activeDefaults | ForEach-Object { $_.NextHop }) -join ", "
            Ok "preserved existing default route(s): $routeSummary"
        } else {
            Ok "no default route is configured (air-gapped host-only mode)"
        }
        Ok "no legacy gateway address specified; skipping legacy route/DNS migration"
    } catch {
        Warn "could not inspect guest routes: $($_.Exception.Message)"
    }
} else {
    try {
        $legacyGateway = [System.Net.IPAddress]::Parse($LegacyAnalysisGatewayAddress).ToString()
        $originalHostOnlyGateway = if ($OriginalHostOnlyGatewayAddress) {
            [System.Net.IPAddress]::Parse($OriginalHostOnlyGatewayAddress).ToString()
        } else { "" }
        $gatewayOctets = $legacyGateway.Split('.')
        $vmnetPrefix = ($gatewayOctets[0..2] -join '.') + '.'
        $candidateAddresses = @(Get-NetIPAddress -AddressFamily IPv4 -Type Unicast -ErrorAction Stop |
            Where-Object { $_.IPAddress.StartsWith($vmnetPrefix) -and $_.PrefixLength -eq 24 })
        if ($AnalysisInterfaceAlias) {
            $candidateAddresses = @($candidateAddresses | Where-Object { $_.InterfaceAlias -eq $AnalysisInterfaceAlias })
        }
        if ($candidateAddresses.Count -gt 1) {
            throw "Multiple VMnet2 /24 interfaces found in $vmnetPrefix; set -AnalysisInterfaceAlias explicitly"
        }
        $guestAddress = if ($candidateAddresses.Count -eq 1) { $candidateAddresses[0] } else { $null }
        $ifIndex = if ($guestAddress) { [int]$guestAddress.InterfaceIndex } else { $null }
        $ifAlias = if ($guestAddress) { [string]$guestAddress.InterfaceAlias } else { $null }

        $removedLegacyDefault = $false
        foreach ($store in @("ActiveStore", "PersistentStore")) {
            $legacyRoutes = @(Get-NetRoute -PolicyStore $store -AddressFamily IPv4 `
                -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
                Where-Object { $_.NextHop -eq $legacyGateway })
            foreach ($route in $legacyRoutes) {
                Remove-NetRoute -PolicyStore $store -DestinationPrefix $route.DestinationPrefix `
                    -InterfaceIndex $route.InterfaceIndex -NextHop $route.NextHop `
                    -Confirm:$false -ErrorAction Stop
                $removedLegacyDefault = $true
            }
        }
        $activeDefaults = @(Get-NetRoute -PolicyStore ActiveStore -AddressFamily IPv4 `
            -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue)
        if ($activeDefaults) {
            $routeSummary = ($activeDefaults | ForEach-Object { $_.NextHop }) -join ", "
            Ok "preserved existing default route(s): $routeSummary"
        } elseif ($removedLegacyDefault -and $ifIndex) {
            if ($originalHostOnlyGateway) {
                New-NetRoute -DestinationPrefix "0.0.0.0/0" -InterfaceIndex $ifIndex `
                    -NextHop $originalHostOnlyGateway -RouteMetric 25 -ErrorAction Stop | Out-Null
                Ok "restored the host-only default route through $originalHostOnlyGateway after removing legacy $legacyGateway"
            } else {
                Ok "removed legacy $legacyGateway default route; no fallback gateway specified"
            }
        } else {
            Ok "no default route is configured; no route was created"
        }

        if ($ifIndex) {
            $adapter = Get-NetAdapter -InterfaceIndex $ifIndex -ErrorAction Stop
            $adapterGuid = ([Guid]$adapter.InterfaceGuid).ToString("B")
            $tcpipKey = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$adapterGuid"
            $registryDns = if (Test-Path -LiteralPath $tcpipKey) {
                (Get-ItemProperty -LiteralPath $tcpipKey -Name NameServer -ErrorAction SilentlyContinue).NameServer
            } else { $null }
            if ($registryDns -eq $legacyGateway) {
                Remove-ItemProperty -LiteralPath $tcpipKey -Name NameServer -ErrorAction Stop
            }
            $dnsServers = (Get-DnsClientServerAddress -InterfaceIndex $ifIndex `
                -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
            if ($dnsServers -contains $legacyGateway) {
                Set-DnsClientServerAddress -InterfaceIndex $ifIndex -ResetServerAddresses -ErrorAction Stop
            }
            Ok "preserved VMnet2 adapter $ifAlias and its DNS configuration; removed only legacy .43 resolver settings"
        } else {
            Warn "VMnet2 adapter not found; legacy DNS settings could not be inspected"
        }

        # Remove every firewall rule this gateway policy created. Do not set
        # firewall profile state or isolate other VMnet2 peers here.
        Get-NetFirewallRule -DisplayName "$networkRulePrefix -*" -ErrorAction SilentlyContinue |
            Remove-NetFirewallRule -ErrorAction SilentlyContinue
        foreach ($legacyRuleName in @(
            "$networkRulePrefix - SSH from management host",
            "$networkRulePrefix - block outbound to management host",
            "WinRE isolated analysis network - SSH from gateway",
            "WinRE x64dbg MCP (lab subnet)"
        )) {
            Remove-NetFirewallRule -DisplayName $legacyRuleName -ErrorAction SilentlyContinue
        }
    } catch {
        Fail "VMnet2 network restoration failed: $($_.Exception.Message)"
    }
}

# --- Host-only firewall-off policy + SSH :22 + x64dbg MCP :9094/:9095 --------
# Always enforce FLARE-VM's firewall-off policy and defense-in-depth LocalSubnet
# allow rules even when -LegacyAnalysisGatewayAddress is empty (default on fresh installs).
if ($CheckMode) {
    Act "disable Windows Firewall on every profile and pin policy (FLARE-VM default)"
} else {
    try {
        # FLARE-VM ships with Windows Firewall OFF, and this lab needs it off:
        # a Public-profile adapter makes Windows prompt "allow x64dbg access?"
        # and, when nobody answers, silently create a per-program inbound
        # BLOCK rule that overrides our allow rules (measured 2026-10-23: the
        # debugger MCP bound 0.0.0.0:9095 and the driver could not reach it).
        $policyRoot = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall"
        foreach ($profileName in @("DomainProfile", "PrivateProfile", "PublicProfile", "StandardProfile")) {
            $profilePath = Join-Path $policyRoot $profileName
            if (-not (Test-Path $profilePath)) {
                New-Item -Path $profilePath -Force | Out-Null
            }
            New-ItemProperty -LiteralPath $profilePath -Name "EnableFirewall" -Value 0 -PropertyType DWord -Force | Out-Null
            New-ItemProperty -LiteralPath $profilePath -Name "DisableNotifications" -Value 1 -PropertyType DWord -Force | Out-Null
        }
        Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False `
            -NotifyOnListen False -ErrorAction Stop
        Ok "Windows Firewall disabled on every profile and pinned by policy (FLARE-VM default); no allow/block prompt can shadow the lab rules"
    } catch {
        Warn "could not enforce Windows Firewall-off policy: $($_.Exception.Message)"
    }
}

$sshRuleName = "WinRE SSH (VMnet2 LocalSubnet)"
if ($CheckMode) {
    Act "allow TCP 22 from VMnet2 LocalSubnet"
} else {
    Get-NetFirewallRule -DisplayName "WinRE SSH *" -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
    $sshRule = @{ DisplayName = $sshRuleName; Direction = "Inbound"; Action = "Allow";
        Protocol = "TCP"; LocalPort = 22; RemoteAddress = "LocalSubnet"; Profile = "Any";
        ErrorAction = "Stop" }
    if ($ifAlias) { $sshRule.InterfaceAlias = $ifAlias }
    try {
        New-NetFirewallRule @sshRule | Out-Null
        Ok "TCP 22 allowed from VMnet2 LocalSubnet"
    } catch { Warn "firewall allow rule for TCP 22 not created: $($_.Exception.Message)" }
}

$x64dbgRules = @(
    @{ DisplayName = "WinRE x64dbg MCP (VMnet2 x64)"; Port = 9094 },
    @{ DisplayName = "WinRE x64dbg MCP (VMnet2 x86)"; Port = 9095 }
)
if (-not $CheckMode) {
    Get-NetFirewallRule -DisplayName "WinRE x64dbg MCP *" -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
}
foreach ($item in $x64dbgRules) {
    if ($CheckMode) {
        Act "allow TCP $($item.Port) from VMnet2 LocalSubnet"
        continue
    }
    Remove-NetFirewallRule -DisplayName $item.DisplayName -ErrorAction SilentlyContinue
    $rule = @{ DisplayName = $item.DisplayName; Direction = "Inbound"; Action = "Allow";
        Protocol = "TCP"; LocalPort = $item.Port; RemoteAddress = "LocalSubnet";
        Profile = "Any"; ErrorAction = "Stop" }
    if ($ifAlias) { $rule.InterfaceAlias = $ifAlias }
    try {
        New-NetFirewallRule @rule | Out-Null
        Ok "TCP $($item.Port) allowed from VMnet2 LocalSubnet"
    } catch { Warn "firewall allow rule for TCP $($item.Port) not created: $($_.Exception.Message)" }
}

# Windows creates a per-program inbound BLOCK rule (display name "x64dbg") the
# first time each debugger binds a listening socket on a Public-profile
# adapter. Block wins over Allow regardless of rule order, so the allow rules
# above become inert - measured 2026-10-23: the plugin bound 0.0.0.0:9095 and
# the control-plane driver could not reach it, which is why the agentic-dbg
# run had no debugger at all. Windows re-creates the rule on the next cold
# launch, so the debug-session preflight (winre/mcp/x64dbg_manager.py) heals
# it again before every session; this keeps a fresh deploy clean as well.
if ($CheckMode) {
    Act "no enabled inbound block rule shadows the debugger MCP allow rules"
} else {
    $dbgBlocks = @(Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object { $_.Direction -eq "Inbound" -and $_.Action -eq "Block" -and $_.Enabled -eq "True" } |
        Where-Object {
            $af = $_ | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue
            $af.Program -match "(?i)\\(x64dbg|x32dbg)\.exe$"
        })
    foreach ($r in $dbgBlocks) {
        Disable-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue
        Ok "disabled Windows auto-block rule for the debugger: $($r.DisplayName) [$($r.Profile)]"
    }
    if (-not $dbgBlocks) { Ok "no debugger auto-block rule present" }
}

if (-not (Test-Path "C:\Tools\yara-rules") -and (Test-Path "C:\Tools-staged\yara-rules")) {
    Act "install staged YARA rules -> C:\Tools\yara-rules"
    if (-not $CheckMode) {
        New-Item -ItemType Directory -Force -Path "C:\Tools\yara-rules" | Out-Null
        Copy-Item "C:\Tools-staged\yara-rules\*" "C:\Tools\yara-rules" -Recurse -Force
    }
}
# Quarantine YARA rules that fail yara-x strict typing (e.g. APT_CrashOverride.yar)
$yrBin = Resolve-Tool @("C:\Tools\yr\yr.exe", "C:\Tools\yara-x\yr.exe") @("yr.exe", "yara-x.exe")
if ($yrBin -and (Test-Path "C:\Tools\yara-rules") -and -not $CheckMode) {
    $badDir = "C:\Tools\yara-rules\_quarantined"
    $probeFile = Join-Path $env:TEMP "winre_yr_probe.bin"
    if (-not (Test-Path $probeFile)) { [IO.File]::WriteAllBytes($probeFile, [byte[]](0x4D, 0x5A)) }
    Get-ChildItem "C:\Tools\yara-rules" -Filter "*.yar" -File -EA SilentlyContinue | ForEach-Object {
        $rf = $_
        if ($rf.Name -eq "APT_CrashOverride.yar") {
            $txt = Get-Content $rf.FullName -Raw -EA SilentlyContinue
            if ($txt -and $txt -match 'pe\.exports\("Crash"\)\s*&') {
                $fixed = $txt -replace 'pe\.exports\("Crash"\)\s*&', '(pe.exports("Crash") != 0) and'
                Set-Content -Path $rf.FullName -Value $fixed -NoNewline
            } elseif ($txt -and $txt -match '\(pe\.exports\("Crash"\)\s*!=\s*0\)\s*&') {
                $fixed = $txt -replace '\(pe\.exports\("Crash"\)\s*!=\s*0\)\s*&', '(pe.exports("Crash") != 0) and'
                Set-Content -Path $rf.FullName -Value $fixed -NoNewline
            }
        }
        & $yrBin scan $rf.FullName $probeFile 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) {
            New-Item -ItemType Directory -Force -Path $badDir | Out-Null
            Move-Item -Path $rf.FullName -Destination (Join-Path $badDir $rf.Name) -Force -EA SilentlyContinue
            Warn "quarantined invalid yara-x rule -> $($rf.Name)"
        }
    }
    Remove-Item $probeFile -Force -EA SilentlyContinue
}
# Stage pdfid.py (DidierStevens, Py3) when provided in C:\Tools-staged\peepdf
if (-not (Test-Path "C:\Tools\peepdf\pdfid.py") -and (Test-Path "C:\Tools-staged\peepdf\pdfid.py")) {
    Act "install staged pdfid.py -> C:\Tools\peepdf\pdfid.py"
    if (-not $CheckMode) {
        New-Item -ItemType Directory -Force -Path "C:\Tools\peepdf" | Out-Null
        Copy-Item "C:\Tools-staged\peepdf\pdfid.py" "C:\Tools\peepdf\pdfid.py" -Force
    }
}
if (-not (Test-Path "C:\Tools\peepdf\pdfid.py")) {
    Info "pdfid.py absent (WinRE built-in pure-Python PDF structural parser remains active)"
}
foreach ($t in @(@("FakeNet-NG (REQUIRED free)", @("C:\Tools\fakenet\fakenet3.5\fakenet.exe"), @("fakenet.exe")),
                 @("Procmon (REQUIRED free)", @("C:\Tools\sysinternals\Procmon64.exe"), @("Procmon64.exe")),
                 @("procdump", @("C:\Tools\sysinternals\Procdump64.exe", "C:\Tools\sysinternals\procdump64.exe"), @("procdump64.exe")),
                 @("cdb (classic debugger; WinDbg MCP/post-mortem)", @("C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe", "C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe"), @("cdb.exe")),
                 @("pe-sieve (REQUIRED free)", @("C:\ProgramData\chocolatey\bin\pe-sieve.exe"), @("pe-sieve.exe", "pe-sieve64.exe")),
                 @("hollows_hunter (REQUIRED free)", @("C:\Tools\hollows_hunter\hollows_hunter.exe"), @("hollows_hunter.exe", "hollows_hunter64.exe")))) {
    $hit = Resolve-Tool $t[1] $t[2]
    if ($hit) { Ok "$($t[0]) present -> $hit" }
    else { Manual "REQUIRED: install $($t[0]) - run install\flarevm\flarevm-postfix.ps1 (online) or stage via ops\provision_tools.ps1 (host). docs\PREREQUISITES.md." }
}

# --- 4. repo-owned: autostart + task ------------------------------------------
Write-Host ""
Write-Host "--- MCP autostart ---"
$autostart = "C:\WinRE\install\install_mcp_autostart.ps1"
if (Test-Path $autostart) {
    if ($CheckMode) { Act "run install_mcp_autostart.ps1 (idempotent)" }
    else {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $autostart
        if ($LASTEXITCODE -eq 0) { Ok "autostart installer ran (idempotent)" }
        else { Warn "autostart installer exit=$LASTEXITCODE" }
    }
} else { Warn "install_mcp_autostart.ps1 missing from repo" }

$task = Get-ScheduledTask -TaskName "WinRE-X64dbg-Once" -ErrorAction SilentlyContinue
if ($task) { Ok "scheduled task WinRE-X64dbg-Once present" }
else { Warn "scheduled task WinRE-X64dbg-Once absent - x64dbg MCP needs a console-session kick; create it per docs\X64DBG-MCP.md or let the on-demand manager launch x64dbg." }

# Ensure x64dbg-MCP-Server mcp_config.json binds 0.0.0.0 with a persistent token
# (the Zig plugin defaults to 127.0.0.1 and generates a random token every launch).
foreach ($dbgSpec in @(
    @{ Dir = "C:\Tools\x64dbg\release\x64"; Port = 9094 },
    @{ Dir = "C:\Tools\x64dbg\release\x32"; Port = 9095 }
)) {
    if (Test-Path -LiteralPath $dbgSpec.Dir) {
        $cfgPath = Join-Path $dbgSpec.Dir "mcp_config.json"
        if ($CheckMode) {
            if (Test-Path -LiteralPath $cfgPath) { Ok "x64dbg mcp_config.json present -> $cfgPath" }
            else { Act "write $cfgPath (0.0.0.0:$($dbgSpec.Port) + persistent AuthToken)" }
        } else {
            $cur = $null
            if (Test-Path -LiteralPath $cfgPath) {
                try { $cur = Get-Content -LiteralPath $cfgPath -Raw | ConvertFrom-Json } catch { $cur = $null }
            }
            $tok = if ($cur -and $cur.AuthToken -and "$($cur.AuthToken)".Length -ge 8) { "$($cur.AuthToken)" } else { [Guid]::NewGuid().ToString("N") }
            $ip = if ($cur -and $cur.IpAddress -and "$($cur.IpAddress)" -ne "127.0.0.1") { "$($cur.IpAddress)" } else { "0.0.0.0" }
            $obj = [ordered]@{ IpAddress = $ip; Port = $dbgSpec.Port; AutoStart = $true; AuthToken = $tok }
            $obj | ConvertTo-Json -Compress | Set-Content -LiteralPath $cfgPath -Encoding ASCII
            Ok "x64dbg mcp_config.json configured -> $cfgPath (0.0.0.0:$($dbgSpec.Port))"
        }
    }
}

# --- 4b. logon hygiene (idempotent) -------------------------------------------
# FlareVM's BinDiff installer leaves a machine Run entry (BinDiffPerUserSetup)
# that HANGS at every logon (GUI-ish setup, observed >20s) and produces
# "bindiff_config_setup.exe - Application Error 0xc0000142" popups when the
# session ends during its init. Remove it; per-user setup can be re-run
# manually if ever needed.
$runKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
$bindiffRun = (Get-ItemProperty $runKey -ErrorAction SilentlyContinue).BinDiffPerUserSetup
if ($bindiffRun) {
    Act "remove stale BinDiff per-user setup Run entry (hangs at logon)"
    if (-not $CheckMode) { Remove-ItemProperty -Path $runKey -Name "BinDiffPerUserSetup" -ErrorAction SilentlyContinue }
} else { Ok "no stale BinDiff logon Run entry" }

# --- 5. repo-owned: env template + gate marker ---------------------------------
Write-Host ""
Write-Host "--- Env template + snapshot gate ---"
$template = "C:\WinRE\.env.template"
$tmplBody = @"
# WinRE control-plane LLM config (copy to .env on the CONTROL PLANE, never commit .env)
WINRE_LLM_BASE_URL=
WINRE_LLM_MODEL=
# On the Agnes endpoint's Chat Completions API, use enabled/disabled;
# effort labels are legacy on aliases.
WINRE_LLM_REASONING=
WINRE_LLM_API_KEY=
"@
if (Test-Path $template) { Ok "env template present" }
else { Act "write $template"; if (-not $CheckMode) { [System.IO.File]::WriteAllText($template, $tmplBody, (New-Object System.Text.UTF8Encoding($true))) } }
Info "LLM keys live on the CONTROL PLANE (.env next to the repo there) - the VM does not need them."

$marker = "C:\WinRE\.clean_snapshot"
if (Test-Path $marker) { Ok "clean-snapshot marker present" }
else {
    Act "create marker $marker"
    if (-not $CheckMode) {
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        Set-Content -LiteralPath $marker -Encoding ASCII `
            -Value ("created=" + (Get-Date -Format o) + ";boot_epoch=" + $boot.ToString("o"))
    }
}
if (-not $CheckMode) { Manual "TAKE/UPDATE the VM snapshot NOW so the marker is baked in (restores re-create it)." }

# --- 5b. Clock sync + machine-readable clock state -------------------------
# RevAI handoff 2026-09-27 item 4: a 5h-fast CONTROL PLANE made every
# detonation read dynamic=not-run (freshness used to compare timestamps).
# Flare's own clock was right, but the VM must not stay a second suspect:
# w32time runs Automatic + resynced, and the facts are written where the
# control plane can read them (C:\WinRE\vm_clock.json -> remote_driver
# .clock_skew_s). Freshness itself no longer depends on clocks
# (winre/run_nonce.py) - this is diagnosis, not the gate.
Write-Host ""
Write-Host "--- clock sync ---"
$clockFile = "C:\WinRE\vm_clock.json"
if ($CheckMode) {
    if (Test-Path $clockFile) { Ok "clock state file present" }
    else { Warn "clock state file missing (re-run setup)" }
} else {
    Act "w32time -> Automatic + resync"
    try {
        Set-Service -Name w32time -StartupType Automatic -ErrorAction Stop
        Start-Service -Name w32time -ErrorAction SilentlyContinue
        & w32tm.exe /resync /force 2>&1 | Out-Null
        $svc = Get-Service -Name w32time
        Ok ("w32time {0}" -f $svc.StartType)
    } catch {
        Warn ("w32time config failed: {0}" -f $_.Exception.Message)
    }
    # record Get-Date -Format o + w32tm /query /status for the control plane.
    # Resolve the service ONCE and stay null-safe: the old inline
    # (Get-Service ...).StartType.ToString() threw "cannot call a method on a
    # null-valued expression" when w32time was absent, which aborted setup
    # AFTER the marker was already written - a half-deployed box that still
    # looked armed (found by the code audit 2026-09-28).
    $status = (& w32tm.exe /query /status 2>&1 | Out-String).Trim()
    $w32svc = Get-Service -Name w32time -ErrorAction SilentlyContinue
    $w32start = if ($w32svc) { $w32svc.StartType.ToString() } else { "absent" }
    $state = [ordered]@{
        vm_time        = (Get-Date -Format o)
        vm_time_utc    = (Get-Date).ToUniversalTime().ToString("o")
        timezone       = (Get-TimeZone).Id
        w32time_start  = $w32start
        w32time_status = $status
        collected_at   = (Get-Date -Format o)
        collected_by   = "install/setup-flarevm.ps1"
    }
    if (-not $w32svc) {
        Warn "w32time service not found on this image - clock state recorded as 'absent'; enable it for trustworthy timestamps"
    }
    New-Item -ItemType Directory -Force -Path (Split-Path $clockFile) | Out-Null
    Set-Content -LiteralPath $clockFile -Encoding UTF8 `
        -Value ($state | ConvertTo-Json -Depth 4)
    Ok "clock state -> $clockFile"
}

# --- 6. VM desktop status shortcut ---------------------------------------------
Write-Host ""
Write-Host "--- VM desktop status shortcut ---"
$desktop = [Environment]::GetFolderPath("Desktop")
$statusBat = Join-Path $desktop "WinRE-Status.bat"
$batBody = "@echo off`r`n" +
           "title WinRE Status`r`n" +
           "powershell -NoProfile -ExecutionPolicy Bypass -File `"C:\WinRE\install\verify-flarevm.ps1`"`r`n" +
           "echo.`r`n" +
           "pause`r`n"
if ((Test-Path $statusBat) -and ((Get-Item $statusBat).Length -gt 100)) { Ok "desktop WinRE-Status.bat present" }
else { Act "create $statusBat"; if (-not $CheckMode) { [System.IO.File]::WriteAllText($statusBat, $batBody, (New-Object System.Text.UTF8Encoding($true))) } }
Info "double-click it anytime for the full VM-side PASS/FAIL battery"

# --- 6b. UAC / debugger elevation ----------------------------------------------
# x64dbg carries an admin manifest. Scheduled-task launches already use
# RunLevel=Highest (no prompt); disabling UAC additionally makes MANUAL
# launches silent. Lab VM only - never do this on a daily-driver host.
Write-Host ""
Write-Host "--- UAC / debugger elevation ---"
$uacKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
$enableLua = (Get-ItemProperty -Path $uacKey -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA
if ($KeepUAC) {
    if ($enableLua -eq 0) { Ok "UAC disabled (EnableLUA=0)" }
    else { Warn "UAC enabled (-KeepUAC): manual x64dbg launches will prompt (task launches are Highest)." }
} elseif ($enableLua -eq 0) {
    Ok "UAC disabled (EnableLUA=0) - x64dbg manual launches run elevated silently"
} else {
    Act "disable UAC (EnableLUA=0; ConsentPromptBehaviorAdmin=0; PromptOnSecureDesktop=0)"
    if (-not $CheckMode) {
        Set-ItemProperty -Path $uacKey -Name EnableLUA -Value 0 -Type DWord
        Set-ItemProperty -Path $uacKey -Name ConsentPromptBehaviorAdmin -Value 0 -Type DWord
        Set-ItemProperty -Path $uacKey -Name PromptOnSecureDesktop -Value 0 -Type DWord
        $script:RebootRequired = $true
    }
    Manual "REBOOT the VM so UAC-off takes effect, THEN take/refresh the snapshot."
}

# --- 7. verify -----------------------------------------------------------------
Write-Host ""
if ($CheckMode) {
    Write-Host "=== Check mode complete: $script:ACT action(s) would be taken, $script:ERR blocker(s) ===" -ForegroundColor Cyan
} else {
    Write-Host "--- Final verification ---"
    & powershell -NoProfile -ExecutionPolicy Bypass -File "C:\WinRE\install\verify-flarevm.ps1"
    $script:ERR += $LASTEXITCODE
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "  SETUP COMPLETE — WinRE / FlareVM" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "  verify-flarevm.ps1: $script:ERR FAIL(s), $script:ACT action(s) taken"
    Write-Host "  IDA/idasql wiring:  $(if ($script:IdaPresentHint) { 'enabled (IDA present)' } else { 'skipped (Ghidra-primary)' })"
    Write-Host "  Malcat MCP wiring:  $(if ($script:MalcatPresentHint) { 'enabled (Malcat present)' } else { 'skipped (absent; WinDbg MCP still starts)' })"
    Write-Host ""
    Write-Host "  Operator checklist:"
    Write-Host "    1. Confirm verify-flarevm.ps1 reports 0 FAIL above."
    Write-Host "    2. [MANUAL OPERATOR STEP] Take/refresh the clean GOLD snapshot now."
    Write-Host "       ALWAYS revert to the clean GOLD snapshot immediately after every"
    Write-Host "       detonation/dynamic/debugger run (never leave a VM infected)."
    Write-Host "    3. On the control plane, attest clean state:"
    Write-Host "         python -m winre.snapshot_gate attest --action restored"
    Write-Host "    4. Launch the standalone WinRE Web UI on the control plane:"
    Write-Host "         powershell -ExecutionPolicy Bypass -File winre\ui\start_ui.ps1"
    Write-Host ""
}
if ($script:RebootRequired) { Write-Output "SETUP_REBOOT_REQUIRED=1" }
else { Write-Output "SETUP_REBOOT_REQUIRED=0" }
exit ([int]($script:ERR -gt 0))
