#Requires -Version 5.1
param(
  [Parameter(Mandatory = $true)][string]$Sha256,
  [string]$SamplePath = "",
  [int]$MaxSeconds = 45,
  [int]$MaxChildren = 16,
  [string]$WorkRoot = "",
  [string]$Python = "C:\Python313\python.exe",
  [string]$FridaScript = "C:\WinRE\tools\frida_api_trace.py",
  [string]$FakeNetExe = "C:\Tools\fakenet\fakenet3.5\fakenet.exe",
  [string]$ProcmonExe = "C:\Tools\sysinternals\Procmon64.exe",
  [string]$PeSieveExe = "C:\ProgramData\chocolatey\bin\pe-sieve.exe",
  [string]$HollowsHunterExe = "C:\Tools\hollows_hunter\hollows_hunter.exe",
  [string]$ProcdumpExe = "C:\Tools\sysinternals\Procdump64.exe",
  [switch]$EnablePeSieve,
  # The local Windows orchestrator copies OutDir directly; it does not need an archive.
  [switch]$SkipZip,
  [switch]$Adaptive,
  [int]$IdleStopSeconds = 0,
  # Behaviour-gated window (RevAI handoff item 9). The 2026-09-11 measurement:
  # a 45 s window gave 497 Frida events and no DGA, a 150 s window gave 694,692
  # events and live HTTP POST C2 - so the window followed a fixed guess and the
  # interesting part of a run was a coin flip. The gate keeps tracing until the
  # sample does something notable, then lets it settle.
  [string]$StopOn = "network,file",
  [int]$StopOnSettle = 20,
  [ValidateSet("fakenet", "passive")][string]$NetworkMode = "fakenet",
  # A DLL cannot be spawned - Frida refuses it with "unsupported file
  # format". It is loaded through a host instead (rundll32 -<File>,<Entry>).
  # Empty means: derive the entry point from the file's own export directory.
  [string]$DllEntry = "",
  [string]$Apis = "CreateFileW,CreateFileA,NtCreateFile,WriteFile,ReadFile,DeleteFileW,RegOpenKeyExW,RegCreateKeyExW,RegSetValueExW,RegSetValueExA,OpenSCManagerW,CreateServiceW,CreateServiceA,StartServiceW,VirtualAlloc,VirtualProtect,NtAllocateVirtualMemory,WriteProcessMemory,CreateRemoteThread,NtCreateUserProcess,WinHttpOpen,InternetOpenW,connect,send,recv,LoadLibraryW,GetProcAddress,CreateProcessW,CreateProcessA,ShellExecuteW,ShellExecuteExW,WinExec"
)

$ErrorActionPreference = "Continue"
$networkModeEnv = ($env:WINRE_NETWORK_MODE -as [string]).Trim().ToLowerInvariant()
if ($networkModeEnv -eq "passive") { $NetworkMode = $networkModeEnv }
$Sha256 = $Sha256.Trim().ToLower()
if (-not $WorkRoot) { $WorkRoot = "C:\samples\$Sha256" }
if (-not $SamplePath) { $SamplePath = Join-Path $WorkRoot "sample.exe" }
$OutDir = Join-Path $WorkRoot "out"
$LogFile = Join-Path $WorkRoot "job.log"
$ZipPath = Join-Path $WorkRoot "artifacts.zip"
$deadlineEpoch = 0
$deadlineUtc = $null
try {
  if ($env:WINRE_DEADLINE_EPOCH) { $deadlineEpoch = [double]$env:WINRE_DEADLINE_EPOCH }
  if ($env:WINRE_DEADLINE_UTC) { $deadlineUtc = [string]$env:WINRE_DEADLINE_UTC }
} catch { }

function Log {
  param([string]$Message)
  $line = "[{0}] {1}" -f (Get-Date -Format "o"), $Message
  Add-Content -Path $LogFile -Value $line -Encoding UTF8
  Write-Host $line
}

# SSH mode normalizes the sample to sample.exe; LOCAL mode passes the real
# name (e.g. invoice.exe). Derive the process name so pe-sieve wait and
# target cleanup work in both modes.
$SampleProcName = [IO.Path]::GetFileNameWithoutExtension($SamplePath)
# A DLL is hosted by rundll32, so the process on the box is NOT named after
# the sample - it is named rundll32. Deriving the tracking name from the file
# name only works for an executable. Detect the DLL from its own FILE header
# (the Characteristics bit, not the extension - the corpus paths are hashes)
# and track the host instead. Without this, everything downstream of the pid
# sweep silently finds nothing: no sample_pid, no memory dump, and a stage
# that reports "not observed" for a detonation that actually ran.
$IsDllSample = $false
try {
  $fs = [IO.File]::OpenRead($SamplePath)
  try {
    $hdr = New-Object byte[] 512
    $null = $fs.Read($hdr, 0, 512)
    if ($hdr[0] -eq 0x4d -and $hdr[1] -eq 0x5a) {
      $pe = [BitConverter]::ToInt32($hdr, 0x3c)
      if ($pe -gt 0 -and ($pe + 24) -le 512 -and $hdr[$pe] -eq 0x50 -and $hdr[$pe+1] -eq 0x45) {
        $chars = [BitConverter]::ToUInt16($hdr, $pe + 22)
        $machine = [BitConverter]::ToUInt16($hdr, $pe + 4)
        if ($chars -band 0x2000) { $IsDllSample = $true }
        $DllIs64 = ($machine -eq 0x8664 -or $machine -eq 0xAA64)
      }
    }
  } finally { $fs.Close() }
} catch { }
if ($IsDllSample) {
  $SampleProcName = if ($DllIs64) { "rundll32" } else { "rundll32" }
  Log ("sample is a DLL ({0}-bit) - will be hosted by rundll32" -f $(if ($DllIs64) { "64" } else { "32" }))
}

# -Adaptive used to mean "stop after IdleStopSeconds of quiet" and defaulted
# that to 10s. Keep that meaning for anyone who passes it, but do NOT make it
# the default: a sleeping sample looks idle, so idle-stop cuts the window right
# before the sample wakes up and beacons (RevAI handoff item 9). The default
# path uses the behaviour gate instead.
if ($Adaptive -and $IdleStopSeconds -le 0) {
  $IdleStopSeconds = 10
  Log "note: -Adaptive without -IdleStopSeconds -> using the historical 10s idle cutoff"
}

function Kill-Image {
  param([string]$Image)
  Start-Process -FilePath "taskkill.exe" -ArgumentList "/F","/IM",$Image,"/T" -Wait -WindowStyle Hidden -ErrorAction SilentlyContinue | Out-Null
}

function Stop-ProcessTree {
  param([int]$ProcessId, [string]$Reason = "")
  if (-not $ProcessId -or $ProcessId -le 0) { return }
  if ($Reason) { Log ("terminating process tree pid={0} reason={1}" -f $ProcessId, $Reason) }
  try { & taskkill.exe /F /T /PID $ProcessId 2>$null | Out-Null } catch { }
  try { Stop-Process -Id $ProcessId -Force -ErrorAction SilentlyContinue } catch { }
}

function Wait-BoundedProcess {
  param([System.Diagnostics.Process]$Process, [int]$TimeoutSeconds, [string]$Reason = "")
  if (-not $Process) { return $true }
  # PowerShell 5.1 Start-Process -PassThru returns $null for .ExitCode unless
  # .Handle is touched while the process handle is open and refreshed after exit.
  try { $null = $Process.Handle } catch { }
  try {
    if ($Process.HasExited) {
      try { $Process.Refresh() } catch { }
      return $true
    }
  } catch { }
  $exited = $false
  try { $exited = $Process.WaitForExit([Math]::Max(1, $TimeoutSeconds) * 1000) } catch { $exited = $false }
  if (-not $exited) {
    Log ("WARN: pid={0} exceeded {1}s wait ({2}); killing tree" -f $Process.Id, $TimeoutSeconds, $Reason)
    Stop-ProcessTree -ProcessId $Process.Id -Reason $Reason
    try { $null = $Process.WaitForExit(10000) } catch { }
    try { $Process.Refresh() } catch { }
    return $false
  }
  try { $Process.Refresh() } catch { }
  return $true
}

# Job object owned for the sample tree. Every process spawned by Frida
# inherits membership; closing/terminating the job kills any survivor even
# when a watchdog/interrupt path exits without running per-PID cleanup.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WinREJob {
  [StructLayout(LayoutKind.Sequential)]
  struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    public long PerProcessUserTimeLimit;
    public long PerJobUserTimeLimit;
    public uint LimitFlags;
    public UIntPtr MinimumWorkingSetSize;
    public UIntPtr MaximumWorkingSetSize;
    public uint ActiveProcessLimit;
    public UIntPtr Affinity;
    public uint PriorityClass;
    public uint SchedulingClass;
  }
  [StructLayout(LayoutKind.Sequential)]
  struct IO_COUNTERS {
    public ulong ReadOperationCount;
    public ulong WriteOperationCount;
    public ulong OtherOperationCount;
    public ulong ReadTransferCount;
    public ulong WriteTransferCount;
    public ulong OtherTransferCount;
  }
  [StructLayout(LayoutKind.Sequential)]
  struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
    public IO_COUNTERS IoInfo;
    public UIntPtr ProcessMemoryLimit;
    public UIntPtr JobMemoryLimit;
    public UIntPtr PeakProcessMemoryUsed;
    public UIntPtr PeakJobMemoryUsed;
  }
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string lpName);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, IntPtr lpInfo, uint cbInfo);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool CloseHandle(IntPtr hObject);
  public static IntPtr Create() {
    IntPtr job = CreateJobObject(IntPtr.Zero, null);
    if (job == IntPtr.Zero) return job;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
    info.BasicLimitInformation.LimitFlags = 0x2000; // KILL_ON_JOB_CLOSE
    int len = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
    IntPtr ptr = Marshal.AllocHGlobal(len);
    try {
      Marshal.StructureToPtr(info, ptr, false);
      if (!SetInformationJobObject(job, 9, ptr, (uint)len)) {
        CloseHandle(job);
        return IntPtr.Zero;
      }
    } finally {
      Marshal.FreeHGlobal(ptr);
    }
    return job;
  }
  public static bool Assign(IntPtr job, IntPtr processHandle) {
    if (job == IntPtr.Zero || processHandle == IntPtr.Zero) return false;
    return AssignProcessToJobObject(job, processHandle);
  }
  public static void Terminate(IntPtr job) {
    if (job != IntPtr.Zero) { TerminateJobObject(job, 1); }
  }
  public static void Close(IntPtr job) {
    if (job != IntPtr.Zero) { CloseHandle(job); }
  }
}
'@ -ErrorAction SilentlyContinue | Out-Null
$script:SampleJob = [IntPtr]::Zero
try { $script:SampleJob = [WinREJob]::Create() } catch { Log ("WARN: job object unavailable: {0}" -f $_.Exception.Message) }
function Close-SampleJob {
  if ($script:SampleJob -ne [IntPtr]::Zero) {
    try { [WinREJob]::Terminate($script:SampleJob) } catch { }
    try { [WinREJob]::Close($script:SampleJob) } catch { }
    $script:SampleJob = [IntPtr]::Zero
  }
}

function Kill-Stale {
  # Full leftover coverage: detonation workers + stale MCP/debug hosts.
  # Deliberately NOT ida64.exe (static engine — dynamic runs after static).
  foreach ($im in @("sample.exe","frida-helper-64.exe","frida-helper-32.exe",
                    "fakenet.exe","Procmon64.exe","Procmon.exe","Procdump64.exe",
                    "hollows_hunter.exe","pe-sieve.exe",
                    "idasql.exe","ghidrasql.exe","java.exe",
                    "windbg.exe","x64dbg.exe","x32dbg.exe")) {
    Kill-Image $im
  }
  try {
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
      Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match '_monitor_suspended|_input_jiggle|_delayed_procdump' } |
      ForEach-Object { Stop-ProcessTree -ProcessId $_.ProcessId -Reason "stale job helper" }
  } catch { }
  Start-Sleep -Seconds 1
}

function Snapshot-Processes {
  param([string]$Label)
  $rows = @()
  try {
    $rows = @(Get-CimInstance Win32_Process | ForEach-Object {
      [pscustomobject]@{
        label = $Label
        pid = $_.ProcessId
        ppid = $_.ParentProcessId
        name = $_.Name
        cmdline = $_.CommandLine
      }
    })
  } catch {
    $rows = @([pscustomobject]@{ label = $Label; error = "$_" })
  }
  return $rows
}

New-Item -ItemType Directory -Force -Path $WorkRoot | Out-Null
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
# job.log size cap: rotate a runaway previous log instead of appending forever
if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5MB)) {
  Move-Item $LogFile (Join-Path $WorkRoot "job.prev.log") -Force -ErrorAction SilentlyContinue
}
if (Test-Path $LogFile) { Remove-Item $LogFile -Force }
Log "START sha=$Sha256 max_seconds=$MaxSeconds"
Log "network_mode=$NetworkMode"
Log "sample=$SamplePath"
if ($deadlineEpoch -gt 0) { Log ("deadline_epoch={0} deadline_utc={1}" -f $deadlineEpoch, $deadlineUtc) }

if (-not (Test-Path $SamplePath)) {
  Log "FATAL: sample missing"
  @{ ok = $false; error = "sample missing"; sha256 = $Sha256 } | ConvertTo-Json | Set-Content (Join-Path $OutDir "META.job.json")
  exit 2
}
foreach ($req in @(@{p=$Python;n="python"},@{p=$FridaScript;n="frida"},@{p=$ProcmonExe;n="procmon"})) {
  if (-not (Test-Path $req.p)) {
    Log ("FATAL: {0} missing: {1}" -f $req.n, $req.p)
    exit 3
  }
}
if (-not (Test-Path $FakeNetExe)) {
  Log ("FATAL: fakenet missing: {0}" -f $FakeNetExe)
  exit 3
}

Kill-Stale

$pre = Snapshot-Processes "pre"
$pre | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $OutDir "process_snapshot_pre.json") -Encoding UTF8
Log ("pre_snapshot processes={0}" -f $pre.Count)

$fnWork = Join-Path $WorkRoot "fakenet"
New-Item -ItemType Directory -Force -Path $fnWork | Out-Null
$fnProc = $null
Copy-Item "C:\Tools\fakenet\fakenet3.5\configs\default.ini" (Join-Path $fnWork "default.ini") -Force
Log "starting FakeNet..."
try {
  $fnProc = Start-Process -FilePath $FakeNetExe -WorkingDirectory $fnWork -PassThru -WindowStyle Minimized
  Start-Sleep -Seconds 4
  if ($fnProc.HasExited) {
    Log ("WARN: FakeNet exited early rc={0}" -f $fnProc.ExitCode)
    $fnProc = $null
  } else {
    Log ("FakeNet pid={0}" -f $fnProc.Id)
  }
} catch {
  Log "WARN: FakeNet start failed: $_"
  $fnProc = $null
}

$pml = Join-Path $OutDir "procmon.pml"
$csv = Join-Path $OutDir "procmon.csv"
if (Test-Path $pml) { Remove-Item $pml -Force -ErrorAction SilentlyContinue }
Log "starting Procmon"
Start-Process -FilePath $ProcmonExe -ArgumentList "/AcceptEula","/Terminate" -Wait -WindowStyle Hidden -ErrorAction SilentlyContinue | Out-Null
Start-Sleep -Seconds 1
$pmProc = Start-Process -FilePath $ProcmonExe -ArgumentList "/AcceptEula","/Quiet","/Minimized","/BackingFile",$pml -PassThru
Start-Sleep -Seconds 3
Log ("Procmon pid={0}" -f $pmProc.Id)

$trace = Join-Path $OutDir "frida_trace.jsonl"
$memDir = Join-Path $OutDir "memory"
# Resume gate: when pe-sieve is enabled the tracer keeps the spawned sample
# SUSPENDED until this file exists. The EnablePeSieve block below scans the
# suspended process (reliable, even for fast-exiting samples) and then
# creates the file, so Frida's resume cannot collide with pe-sieve's own
# thread suspend/resume (which hung s03.exe mid-startup).
$resumeGate = Join-Path $OutDir "pesieve_resume_go"
# Pack hygiene: drop dump dirs from PREVIOUS runs sharing this work root —
# stale process_* evidence must never masquerade as this run's capture.
if (Test-Path $memDir) {
  Get-ChildItem $memDir -Directory -Filter "process_*" -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
  Get-ChildItem $memDir -File -Filter "sample_*.dmp" -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue
}
$peSieveRan = $false
$peSievePid = $null
$peSieveRc = $null
$psReportValid = $false
$psReportValidEarly = $false
$psReportValidRetry = $false
$psReportValidLate = $false
$psReports = @{}
$hollowsRequested = [bool]($EnablePeSieve -and (Test-Path $HollowsHunterExe))
$hollowsRan = $false
$hollowsReportValid = $false
$samplePid = $null
Log ("Frida start EnablePeSieve={0} Adaptive={1}" -f [bool]$EnablePeSieve, [bool]$Adaptive)
$fridaExit = -1
$fridaStart = $null
try {
  # Non-blocking Frida so we can pe-sieve mid-run when enabled
  $fridaArgs = @(
    $FridaScript,
    "--target", $SamplePath,
    "--apis", $Apis,
    "--out", $trace,
    "--max-seconds", "$MaxSeconds",
    "--max-calls", "5000",
    "--max-children", "$MaxChildren"
  )
  if ($Adaptive) {
    # adaptive window: max-seconds is the CAP, idle-stop ends a quiet run
    $fridaArgs += @("--idle-stop", "$IdleStopSeconds")
  }
  if ($StopOn) {
    # behaviour gate (RevAI item 9). Independent of -Adaptive: the gate is the
    # mechanism that actually solves "the window is a guess". Idle-stop is NOT
    # enabled by default because a sleeping sample looks idle and would be cut
    # off right before it wakes up and beacons.
    $fridaArgs += @("--stop-on", "$StopOn", "--stop-on-settle", "$StopOnSettle")
  }
    if ($DllEntry) {
      # only meaningful for a DLL target; the tracer decides that from the
      # PE header and ignores it for an executable
      $fridaArgs += @("--dll-entry", "$DllEntry")
    }
  if ($EnablePeSieve) {
    Remove-Item $resumeGate -Force -ErrorAction SilentlyContinue
    $fridaArgs += @("--resume-gate", $resumeGate)
  }
  $fridaStart = Get-Date
  $fridaProc = Start-Process -FilePath $Python -ArgumentList $fridaArgs -PassThru -NoNewWindow `
    -RedirectStandardError (Join-Path $OutDir "frida.stderr.txt") `
    -RedirectStandardOutput (Join-Path $OutDir "frida.stdout.txt")
  if ($script:SampleJob -ne [IntPtr]::Zero) {
    try {
      if (-not [WinREJob]::Assign($script:SampleJob, $fridaProc.Handle)) {
        Log ("WARN: could not assign Frida pid={0} to job object" -f $fridaProc.Id)
      }
    } catch { Log ("WARN: job object assign failed: {0}" -f $_.Exception.Message) }
  }

  # Capture the SAMPLE pid while it is ALIVE. (Previously the pid was only
  # resolved at META-write time - after Kill-Image - so sample_pid was always
  # null, which disabled the post-mortem memory harvest + ntdll integrity.)
  $deadline = (Get-Date).AddSeconds([Math]::Min(20, [Math]::Max(5, $MaxSeconds / 2)))
  while ((Get-Date) -lt $deadline) {
    # The tracer reports the pid it spawned. Authoritative when a DLL is hosted
    # by rundll32, whose name is shared with every other rundll32 on the box.
    if (-not $samplePid) {
      $spErr = Join-Path $OutDir "frida.stderr.txt"
      if (Test-Path $spErr) {
        $se = (Get-Content $spErr -Raw)
        if ($se -match "(?m)^spawned_pid=(\d+)") { $samplePid = [int]$Matches[1] }
      }
    }
    if (-not $samplePid -and $fridaProc.HasExited) {
      # Name-based fallback only once the tracer has exited: while it is
      # still retrying its own spawn+attach, a suspended attempt process
      # named after the sample must not be mistaken for the attached pid.
      $sp = Get-Process -Name $SampleProcName -ErrorAction SilentlyContinue | Select-Object -First 1
      if ($sp) { $samplePid = $sp.Id }
    }
    if ($samplePid) {
      Log ("sample pid={0}" -f $samplePid)
      break
    }
    # Poll fast: the tracer prints spawned_pid while the sample is still
    # suspended, then attaches hooks and resumes ~0.3-0.5s later. A 500ms
    # poll burned most of that window, so pe-sieve used to start only after
    # resume - and a fast-exiting sample (s03.exe writes its payloads within
    # ~0.1s and exits) made pe-sieve return -1 with no report. A 50ms poll
    # lets pe-sieve scan the suspended process (verified: rc=1, JSON report).
    Start-Sleep -Milliseconds 50
  }
  if (-not $samplePid) { Log "WARN: sample process not observed (fast exit?)" }

  # Full process dumps while ALIVE. Two passes, because the behaviour gate
  # stops the window wherever the sample acts instead of where the cap said:
  # 20.8s on b108, 2.8s on b104, against a 150s cap. A single dump scheduled
  # at 70% of the cap therefore always lands after the sample has left -
  # b108's own log is "procdump scheduled in 105s" -> "procdump done (0 dmp)",
  # and it had dropped b.wnry/c.wnry and exited inside the first second.
  #   early immediate : launch ProcDump directly when the PID is observed.
  #               Do not add a PowerShell child between detection and attach:
  #               fast-exiting samples can be gone before that child starts.
  #   late  70% : retain a delayed pass for samples that stay up for the whole
  #               window and unpack in memory later.
  $pdProcs = @()
  $delayLate = 0
  if ($samplePid -and (Test-Path $ProcdumpExe)) {
    New-Item -ItemType Directory -Force -Path $memDir | Out-Null
    $delayEarly = 0
    $delayLate = [Math]::Max($delayEarly + 5, [Math]::Floor($MaxSeconds * 0.7))
    $earlyOut = Join-Path $memDir "sample_early"
    try {
      # Start ProcDump itself, not a second PowerShell that will start it later.
      # Keep both streams as evidence if the process has already exited or
      # access to the target PID is denied.
      $earlyArgs = '-accepteula -ma {0} "{1}"' -f [int]$samplePid, $earlyOut
      $earlyProc = Start-Process -FilePath $ProcdumpExe -ArgumentList $earlyArgs `
        -PassThru -WindowStyle Hidden -ErrorAction Stop `
        -RedirectStandardOutput "$earlyOut.stdout.txt" `
        -RedirectStandardError "$earlyOut.stderr.txt"
      if ($earlyProc) { $pdProcs += $earlyProc }
      Log ("procdump[early] launched immediately pid={0} collector_pid={1}" -f $samplePid, $earlyProc.Id)
    } catch {
      Log ("WARN: procdump[early] launch failed pid={0}: {1}" -f $samplePid, $_.Exception.Message)
    }

    # The late pass intentionally sleeps in a separate process so the main
    # collector remains free to monitor Frida and the behavior gate. The
    # helper exits as soon as the target PID disappears, so a fast-exiting
    # sample does not hold up post-processing until the late deadline.
    $lateOut = Join-Path $memDir "sample_late"
    $lateScript = Join-Path $OutDir "_delayed_procdump.ps1"
    @"
param([int]`$TargetPid, [string]`$ProcdumpPath, [string]`$DumpPath, [int]`$DelaySeconds)
`$deadline = (Get-Date).AddSeconds(`$DelaySeconds)
while ((Get-Date) -lt `$deadline) {
  if (-not (Get-Process -Id `$TargetPid -ErrorAction SilentlyContinue)) { exit 0 }
  Start-Sleep -Milliseconds 250
}
if (-not (Get-Process -Id `$TargetPid -ErrorAction SilentlyContinue)) { exit 0 }
& `$ProcdumpPath -accepteula -ma `$TargetPid `$DumpPath
exit `$LASTEXITCODE
"@ | Set-Content $lateScript -Encoding ASCII
    $lateArgs = '"{0}" -TargetPid {1} -ProcdumpPath "{2}" -DumpPath "{3}" -DelaySeconds {4}' -f `
      $lateScript, [int]$samplePid, $ProcdumpExe, $lateOut, [int]$delayLate
    $lateProc = Start-Process -FilePath "powershell.exe" -ArgumentList @(
      "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $lateArgs
    ) -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue `
      -RedirectStandardOutput "$lateOut.stdout.txt" `
      -RedirectStandardError "$lateOut.stderr.txt"
    if ($lateProc) { $pdProcs += $lateProc }
    Log ("procdump[late] scheduled in {0}s pid={1}" -f $delayLate, $samplePid)
    if (-not $lateProc) { Log "WARN: procdump[late] scheduler did not start" }
  } elseif ($samplePid) {
    Log ("WARN: procdump executable missing: {0}" -f $ProcdumpExe)
  }

  if (-not $samplePid) {
    Log "WARN: no sample PID for in-run memory capture"
  }

  # ---- Early-Bird/APC-aware capture + sandbox input jiggle ---------------
  # Start CONCURRENT with Frida (not after the run) so the monitor can catch
  # suspended/injected child processes during the live detonation window.
  $monitor = Join-Path $OutDir "_monitor_suspended.ps1"
  $jiggle = Join-Path $OutDir "_input_jiggle.ps1"
  @"
param(`$SampleName, `$PeSieveExe, `$MemDir, `$MaxSeconds, `$SkipPid = "")
`$deadline = (Get-Date).AddSeconds(`$MaxSeconds)
`$seen = @{}
while ((Get-Date) -lt `$deadline) {
  Get-Process -Name `$SampleName -ErrorAction SilentlyContinue | ForEach-Object {
    `$procId = `$_.Id
    # The EnablePeSieve block already scans the ROOT sample pid (with /json
    # report). Scanning the same pid twice at once made the main pe-sieve
    # fail on fast-exiting samples; this monitor only needs NEW pids.
    `$isRoot = (`$SkipPid -ne "") -and (`$procId -eq [int]`$SkipPid)
    if ((-not `$isRoot) -and (-not `$seen.ContainsKey(`$procId))) {
      `$seen[`$procId] = `$true
      `$psm = Start-Process -FilePath `$PeSieveExe -ArgumentList @("/pid", "`$procId", "/dir", `$MemDir, "/quiet", "/minidmp", "/shellc", "A", "/dnet", "4", "/data", "3") -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue
      if (`$psm) {
        `$psmDone = `$false
        try { `$psmDone = `$psm.WaitForExit(60000) } catch { }
        if (-not `$psmDone) { & taskkill.exe /F /T /PID `$psm.Id 2>`$null | Out-Null }
      }
    }
  }
  Start-Sleep -Seconds 3
}
"@ | Set-Content $monitor -Encoding ASCII
  @"
param(`$Seconds)
`$sig = '[DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);'
`$t = Add-Type -MemberDefinition `$sig -Name J -Namespace W -PassThru
`$deadline = (Get-Date).AddSeconds(`$Seconds)
`$r = New-Object System.Random
while ((Get-Date) -lt `$deadline) {
  `$t::SetCursorPos(`$r.Next(100, 1500), `$r.Next(100, 800)) | Out-Null
  Start-Sleep -Milliseconds 400
}
"@ | Set-Content $jiggle -Encoding ASCII
  $monProc = $null
  $jigProc = $null
  if ((Test-Path $PeSieveExe) -and (Test-Path $monitor)) {
    New-Item -ItemType Directory -Force -Path $memDir | Out-Null
    $monProc = Start-Process powershell -ArgumentList @(
      "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $monitor,
      "$SampleProcName", $PeSieveExe, $memDir, "$MaxSeconds", "$samplePid"
    ) -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue
    Log ("suspended-process monitor started pid={0}" -f $monProc.Id)
  }
  if (Test-Path $jiggle) {
    $jigProc = Start-Process powershell -ArgumentList @(
      "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $jiggle,
      "$MaxSeconds"
    ) -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue
    Log ("input jiggle started pid={0}" -f $jigProc.Id)
  }

  if ($EnablePeSieve) {
    New-Item -ItemType Directory -Force -Path $memDir | Out-Null
    # Wait for the SAMPLE process to appear (name derived from SamplePath)
    if ($samplePid) { $peSievePid = $samplePid }
    else {
      $deadline = (Get-Date).AddSeconds([Math]::Min(20, [Math]::Max(5, $MaxSeconds / 2)))
      while ((Get-Date) -lt $deadline) {
        $sp = Get-Process -Name $SampleProcName -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($sp) {
          $peSievePid = $sp.Id
          break
        }
        Start-Sleep -Seconds 1
      }
    }
    if ($peSievePid -and (Test-Path $PeSieveExe)) {
      Log ("pe-sieve /pid {0} /dir {1}" -f $peSievePid, $memDir)
      # Each pass gets its own stdout/stderr/report files; a later pass can
      # never truncate or overwrite an earlier valid report. $psReport is a
      # compatibility copy of the first pass that validated.
      $psReport = Join-Path $memDir "pe_sieve_report.json"
      $psEarlyReport = Join-Path $memDir "pe_sieve.early.json"
      $psLog = Join-Path $memDir "pe_sieve.early.stdout.txt"
      $psErr = Join-Path $memDir "pe_sieve.early.stderr.txt"
      $psProc = Start-Process -FilePath $PeSieveExe -ArgumentList @(
        "/pid", "$peSievePid",
        "/dir", $memDir,
        "/quiet",
        "/json",
        "/jlvl", "1",
        "/minidmp",
        "/refl",
        "/ofilter", "0",
        "/shellc", "A",
        "/data", "3",
        "/dnet", "4"
      ) -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $psLog `
        -RedirectStandardError $psErr
      # bounded wait: a hung pe-sieve must not stall the whole job
      $null = Wait-BoundedProcess -Process $psProc -TimeoutSeconds 60 -Reason "pe-sieve early"
      $peSieveRc = $psProc.ExitCode
      # A fast-exiting target can make pe-sieve return -1 (no report) in its
      # first attempt even while the pid still exists; retry once immediately.
      if (($peSieveRc -eq -1) -and (Get-Process -Id $peSievePid -ErrorAction SilentlyContinue)) {
        Log ("pe-sieve retry after exit=-1 while pid={0} still alive" -f $peSievePid)
        Start-Sleep -Milliseconds 100
        $psRetryReport = Join-Path $memDir "pe_sieve.retry.json"
        $psRetryLog = Join-Path $memDir "pe_sieve.retry.stdout.txt"
        $psRetryErr = Join-Path $memDir "pe_sieve.retry.stderr.txt"
        $psProc2 = Start-Process -FilePath $PeSieveExe -ArgumentList @(
          "/pid", "$peSievePid", "/dir", $memDir, "/quiet", "/json", "/jlvl", "1",
          "/minidmp", "/refl", "/ofilter", "0", "/shellc", "A", "/data", "3", "/dnet", "4"
        ) -PassThru -WindowStyle Hidden `
          -RedirectStandardOutput $psRetryLog `
          -RedirectStandardError $psRetryErr
        if ($psProc2) {
          $null = Wait-BoundedProcess -Process $psProc2 -TimeoutSeconds 60 -Reason "pe-sieve retry"
          $peSieveRc = $psProc2.ExitCode
        }
      }
      $peSieveRan = $true
      # Validate each pass independently. Non-JSON stdout is quarantined as
      # .invalid.txt and never copied into a valid report path.
      $psReportValidEarly = $false
      if ((Test-Path $psLog) -and ((Get-Item $psLog).Length -gt 0)) {
        Copy-Item $psLog $psEarlyReport -Force -ErrorAction SilentlyContinue
        try {
          $null = Get-Content $psEarlyReport -Raw | ConvertFrom-Json
          $psReportValidEarly = $true
        } catch {
          Move-Item $psEarlyReport (Join-Path $memDir "pe_sieve.early.invalid.txt") -Force -ErrorAction SilentlyContinue
          Log ("WARN: pe-sieve early report not valid JSON: {0}" -f $_.Exception.Message)
        }
      }
      $psReportValidRetry = $false
      if ((Test-Path variable:psRetryLog) -and (Test-Path $psRetryLog) -and ((Get-Item $psRetryLog).Length -gt 0)) {
        Copy-Item $psRetryLog $psRetryReport -Force -ErrorAction SilentlyContinue
        try {
          $null = Get-Content $psRetryReport -Raw | ConvertFrom-Json
          $psReportValidRetry = $true
        } catch {
          Move-Item $psRetryReport (Join-Path $memDir "pe_sieve.retry.invalid.txt") -Force -ErrorAction SilentlyContinue
          Log ("WARN: pe-sieve retry report not valid JSON: {0}" -f $_.Exception.Message)
        }
      }
      $psReportValid = $psReportValidEarly -or $psReportValidRetry
      if ($psReportValidEarly) {
        Copy-Item $psEarlyReport $psReport -Force -ErrorAction SilentlyContinue
      } elseif ($psReportValidRetry) {
        Copy-Item $psRetryReport $psReport -Force -ErrorAction SilentlyContinue
      }
      Log ("pe-sieve early exit={0} report={1} valid={2} retry_valid={3} log={4}" -f $peSieveRc, (Test-Path $psEarlyReport), $psReportValidEarly, $psReportValidRetry, (Test-Path $psLog))
      # Release the tracer: the suspended-process scan is done, so Frida may
      # resume the sample now (see $resumeGate above).
      New-Item -ItemType File -Path $resumeGate -Force -ErrorAction SilentlyContinue | Out-Null
      # Second pe-sieve pass after brief settle so fast unpackers/injectors (e.g.
      # shellcode written seconds after launch) are captured while still alive.
      Start-Sleep -Seconds 5
      if (Get-Process -Id $peSievePid -ErrorAction SilentlyContinue) {
        Log ("pe-sieve[late] /pid {0} /dir {1}" -f $peSievePid, $memDir)
        $psLateReport = Join-Path $memDir "pe_sieve.late.json"
        $psLateLog = Join-Path $memDir "pe_sieve.late.stdout.txt"
        $psLateErr = Join-Path $memDir "pe_sieve.late.stderr.txt"
        $psLateProc = Start-Process -FilePath $PeSieveExe -ArgumentList @(
          "/pid", "$peSievePid", "/dir", $memDir, "/quiet", "/json", "/jlvl", "1",
          "/minidmp", "/refl", "/ofilter", "0", "/shellc", "A", "/data", "3", "/dnet", "4"
        ) -PassThru -WindowStyle Hidden `
          -RedirectStandardOutput $psLateLog `
          -RedirectStandardError $psLateErr
        if ($psLateProc) {
          $null = Wait-BoundedProcess -Process $psLateProc -TimeoutSeconds 60 -Reason "pe-sieve late"
        }
        $psReportValidLate = $false
        if ((Test-Path $psLateLog) -and ((Get-Item $psLateLog).Length -gt 0)) {
          Copy-Item $psLateLog $psLateReport -Force -ErrorAction SilentlyContinue
          try {
            $null = Get-Content $psLateReport -Raw | ConvertFrom-Json
            $psReportValidLate = $true
          } catch {
            Move-Item $psLateReport (Join-Path $memDir "pe_sieve.late.invalid.txt") -Force -ErrorAction SilentlyContinue
            Log ("WARN: pe-sieve late report not valid JSON: {0}" -f $_.Exception.Message)
          }
        }
        if ($psReportValidLate) {
          $psReportValid = $true
          if (-not (Test-Path $psReport)) { Copy-Item $psLateReport $psReport -Force -ErrorAction SilentlyContinue }
        }
        Log ("pe-sieve late report={0} valid={1}" -f (Test-Path $psLateReport), $psReportValidLate)
      }
      $psReports = @{
        early = @{ report = "pe_sieve.early.json"; valid = $psReportValidEarly; rc = $peSieveRc }
        retry = @{ report = "pe_sieve.retry.json"; valid = $psReportValidRetry }
        late = @{ report = "pe_sieve.late.json"; valid = $psReportValidLate }
      }
      # Optional hollows_hunter on same PID (best-effort, bounded, separate report)
      if ((Test-Path $HollowsHunterExe) -and $peSievePid) {
        $hhOut = Join-Path $memDir "hollows_hunter"
        New-Item -ItemType Directory -Force -Path $hhOut | Out-Null
        Log ("hollows_hunter /pid {0}" -f $peSievePid)
        $hhLog = Join-Path $memDir "hollows_hunter.stdout.txt"
        $hhErr = Join-Path $memDir "hollows_hunter.stderr.txt"
        $hhProc = Start-Process -FilePath $HollowsHunterExe -ArgumentList @(
          "/pid", "$peSievePid",
          "/dir", $hhOut,
          "/quiet",
          "/json"
        ) -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue `
          -RedirectStandardOutput $hhLog `
          -RedirectStandardError $hhErr
        if ($hhProc) {
          $null = Wait-BoundedProcess -Process $hhProc -TimeoutSeconds 60 -Reason "hollows_hunter"
          $hollowsRan = $true
          $hhReport = Join-Path $memDir "hollows_hunter_report.json"
          if ((Test-Path $hhLog) -and ((Get-Item $hhLog).Length -gt 0)) {
            $hhRaw = Get-Content $hhLog -Raw -ErrorAction SilentlyContinue
            # HollowsHunter prepends a 4-line text banner before the JSON object.
            $hhStart = if ($hhRaw) { $hhRaw.IndexOf('{') } else { -1 }
            $hhEnd = if ($hhRaw) { $hhRaw.LastIndexOf('}') } else { -1 }
            if ($hhStart -ge 0 -and $hhEnd -gt $hhStart) {
              $hhJson = $hhRaw.Substring($hhStart, $hhEnd - $hhStart + 1)
              try {
                $null = $hhJson | ConvertFrom-Json
                [System.IO.File]::WriteAllText($hhReport, $hhJson, [System.Text.UTF8Encoding]::new($false))
                $hollowsReportValid = $true
              } catch {
                Copy-Item $hhLog (Join-Path $memDir "hollows_hunter_report.invalid.txt") -Force -ErrorAction SilentlyContinue
                Log ("WARN: hollows_hunter report not valid JSON: {0}" -f $_.Exception.Message)
              }
            } else {
              Copy-Item $hhLog (Join-Path $memDir "hollows_hunter_report.invalid.txt") -Force -ErrorAction SilentlyContinue
              Log "WARN: hollows_hunter stdout contained no JSON object"
            }
          }
        }
      }
    } else {
      Log ("WARN: pe-sieve skipped (pid={0} exe={1})" -f $peSievePid, (Test-Path $PeSieveExe))
      New-Item -ItemType File -Path $resumeGate -Force -ErrorAction SilentlyContinue | Out-Null
    }
  }

  # bounded Frida wait: the script has its own watchdog; this backstop
  # stops a hung Frida (and its whole process tree) from stalling the job
  $null = Wait-BoundedProcess -Process $fridaProc -TimeoutSeconds ($MaxSeconds + 90) -Reason "frida backstop"
  try { $fridaProc.Refresh() } catch { }
  if (-not $fridaProc.HasExited) {
    Log "WARN: Frida still running past backstop - killing tree"
    Stop-ProcessTree -ProcessId $fridaProc.Id -Reason "frida backstop"
  }
  try { $fridaExit = $fridaProc.ExitCode } catch { $fridaExit = 1 }
  if ($null -eq $fridaExit) { $fridaExit = 0 }
} catch {
  Log "Frida launch error: $_"
} finally {
  if ($EnablePeSieve) {
    # Never leave the tracer blocked on the resume gate.
    New-Item -ItemType File -Path $resumeGate -Force -ErrorAction SilentlyContinue | Out-Null
  }
}
Log ("Frida exit={0}" -f $fridaExit)

# adaptive-window telemetry: effective run length + stop reason (Frida
# writes frida_trace.jsonl.run.json; wall time is the fallback)
$windowEffective = $null
$windowReason = "unknown"
$windowGate = @{ }
if ($fridaStart) {
  $windowEffective = [Math]::Round(((Get-Date) - $fridaStart).TotalSeconds, 1)
}
$frRun = Join-Path $OutDir "frida_trace.jsonl.run.json"
if (Test-Path $frRun) {
  try {
    $rj = Get-Content $frRun -Raw | ConvertFrom-Json
    if ($rj.stop_reason) { $windowReason = [string]$rj.stop_reason }
    if ($rj.elapsed_s) { $windowEffective = [double]$rj.elapsed_s }
    # the gate verdict travels with the pack: a reader can tell "the sample
    # never did anything interesting" from "we stopped right after it did"
    if ($null -ne $rj.gate_fired) {
      $windowGate = @{
        fired       = [bool]$rj.gate_fired
        kind        = [string]$rj.gate_kind
        api         = [string]$rj.gate_api
        path        = [string]$rj.gate_path
        arg0        = [string]$rj.gate_arg0
        invocation_id = [string]$rj.gate_invocation_id
        at_s        = $rj.gate_at_s
        settle_s    = $rj.gate_settle_s
        spec        = [string]$StopOn
      }
    }
  } catch { $windowReason = "unparsable" }
}
Log ("window effective={0}s reason={1} adaptive={2} gate={3}/{4}" -f $windowEffective, $windowReason, [bool]$Adaptive, [string]$StopOn, $(if ($windowGate.fired) { [string]$windowGate.kind } else { "not-fired" }))

# The delayed in-run procdumps (scheduled at capture time) should be done or
# nearly done - bounded wait, then report how many dumps landed. Both passes
# are reported separately: a behaviour-gated window stops early, so the EARLY
# pass is the one that survives and logging only a combined 0 would hide it.
$lateRemaining = 0
if ($delayLate -gt 0 -and $windowEffective -ne $null) {
  $lateRemaining = [Math]::Max(0, $delayLate - [double]$windowEffective)
} elseif ($delayLate -gt 0) {
  $lateRemaining = $delayLate
}
$pdWaitTimeout = [int][Math]::Max(90, [Math]::Ceiling($lateRemaining + 60))
foreach ($d in $pdProcs) {
  if (-not (Wait-BoundedProcess -Process $d -TimeoutSeconds $pdWaitTimeout -Reason "procdump collector")) {
    Log ("WARN: procdump collector pid={0} exceeded {1}s wait; terminated tree" -f $d.Id, $pdWaitTimeout)
  }
}
foreach ($collector in @(
  @{ tag = "early"; process = $earlyProc },
  @{ tag = "late"; process = $lateProc }
)) {
  $collectorProcess = $collector.process
  if ($collectorProcess) {
    try {
      $collectorProcess.Refresh()
      if ($collectorProcess.HasExited) {
        Log ("procdump[{0}] collector exit={1}" -f $collector.tag, $collectorProcess.ExitCode)
      }
    } catch { Log ("WARN: procdump[{0}] collector status unavailable: {1}" -f $collector.tag, $_.Exception.Message) }
  }
}
foreach ($tag in @("early", "late")) {
  $n = (Get-ChildItem $memDir -Filter "sample_$tag*.dmp" -ErrorAction SilentlyContinue | Measure-Object).Count
  Log ("procdump[$tag] done ({0} dmp)" -f $n)
}
Log ("procdump total ({0} dmp)" -f (Get-ChildItem $memDir -Filter "sample_*.dmp" -ErrorAction SilentlyContinue | Measure-Object).Count)

Kill-Image "$SampleProcName.exe"
Kill-Image "frida-helper-64.exe"
Close-SampleJob

function Invoke-BoundedProcmon {
  param([string[]]$ProcmonArgs, [int]$TimeoutSeconds, [string]$Reason)
  $p = Start-Process -FilePath $ProcmonExe -ArgumentList $ProcmonArgs -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue
  if ($p) {
    $null = Wait-BoundedProcess -Process $p -TimeoutSeconds $TimeoutSeconds -Reason $Reason
  }
}

Log "stopping Procmon"
Invoke-BoundedProcmon -ProcmonArgs @("/AcceptEula","/Terminate") -TimeoutSeconds 20 -Reason "procmon terminate"
Start-Sleep -Seconds 3
if (Test-Path $pml) {
  Log "exporting PML to CSV"
  Invoke-BoundedProcmon -ProcmonArgs @("/AcceptEula","/OpenLog",$pml,"/SaveAs",$csv,"/SaveApplyFilter") -TimeoutSeconds 120 -Reason "procmon csv export"
  $deadline = (Get-Date).AddSeconds(60)
  while ((Get-Date) -lt $deadline) {
    if ((Test-Path $csv) -and ((Get-Item $csv).Length -gt 0)) { break }
    Start-Sleep -Seconds 2
  }
  $csvSize = 0
  if (Test-Path $csv) { $csvSize = (Get-Item $csv).Length }
  Log ("csv exists={0} size={1}" -f (Test-Path $csv), $csvSize)
} else {
  Log "WARN: PML missing"
}
Invoke-BoundedProcmon -ProcmonArgs @("/AcceptEula","/Terminate") -TimeoutSeconds 20 -Reason "procmon terminate final"
if ($pmProc -and -not $pmProc.HasExited) {
  Stop-ProcessTree -ProcessId $pmProc.Id -Reason "procmon main"
}

# Stop the auxiliary monitors/jiggle within a bounded wait.
foreach ($aux in @($monProc, $jigProc)) {
  if ($aux) {
    Stop-ProcessTree -ProcessId $aux.Id -Reason "aux monitor"
  }
}
Remove-Item $monitor, $jiggle -Force -ErrorAction SilentlyContinue

if ($fnProc -and -not $fnProc.HasExited) {
  Log "stopping FakeNet"
  Stop-ProcessTree -ProcessId $fnProc.Id -Reason "fakenet"
  Start-Sleep -Seconds 2
}
Kill-Image "fakenet.exe"

$fnOut = Join-Path $OutDir "network_raw"
New-Item -ItemType Directory -Force -Path $fnOut | Out-Null
# Flatten FakeNet output with unique names. FakeNet-NG writes per-service
# logs/pcaps into subdirectories that share common filenames (e.g.
# capture.pcap) — a flat copy would silently overwrite earlier captures.
$fnFiles = Get-ChildItem $fnWork -Recurse -File -ErrorAction SilentlyContinue
foreach ($p in $fnFiles) {
  $rel = $p.FullName.Substring($fnWork.Length).TrimStart('\', '/')
  $dest = Join-Path $fnOut ($rel -replace '[\\/]', '_')
  Copy-Item $p.FullName $dest -Force -ErrorAction SilentlyContinue
}
$fnCopied = @(Get-ChildItem $fnOut -File -ErrorAction SilentlyContinue).Count
Log ("network_raw copied files={0}" -f $fnCopied)

$post = Snapshot-Processes "post"
$post | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $OutDir "process_snapshot_post.json") -Encoding UTF8
$preNames = @{}
foreach ($r in $pre) {
  if ($r.name) { $preNames[("{0}:{1}" -f $r.pid, $r.name)] = $true }
}
$newProcs = @()
foreach ($r in $post) {
  $k = ("{0}:{1}" -f $r.pid, $r.name)
  if ($r.name -and -not $preNames.ContainsKey($k)) { $newProcs += $r }
}
@{
  pre_count = $pre.Count
  post_count = $post.Count
  new_processes = $newProcs
} | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $OutDir "process_snapshot.json") -Encoding UTF8
Log ("new_processes={0}" -f $newProcs.Count)

$summaryPy = Join-Path $PSScriptRoot "summarize_dynamic.py"
if (-not (Test-Path $summaryPy)) { $summaryPy = "C:\tools\reveng-dynamic\summarize_dynamic.py" }
$summaryErrors = @()
if (Test-Path $summaryPy) {
  Log "running summarize_dynamic.py"
  $stagedLeaf = if ($SamplePath) { Split-Path -Leaf $SamplePath } else { "$SampleProcName.exe" }
  $summaryArgs = @("--out-dir", $OutDir, "--sample-name", $stagedLeaf)
  if ($SamplePid) {
    $summaryArgs += @("--sample-pids", "$SamplePid")
  }
  # bounded invocation replaces the historical direct call:
  # & $Python $summaryPy @summaryArgs
  $sumOut = Join-Path $OutDir "summarize_dynamic.stdout.txt"
  $sumErr = Join-Path $OutDir "summarize_dynamic.stderr.txt"
  $sumProc = Start-Process -FilePath $Python -ArgumentList (@($summaryPy) + $summaryArgs) -PassThru -WindowStyle Hidden -RedirectStandardOutput $sumOut -RedirectStandardError $sumErr -ErrorAction SilentlyContinue
  $sumRc = -1
  if ($sumProc) {
    try { $null = $sumProc.Handle } catch { }
    if (Wait-BoundedProcess -Process $sumProc -TimeoutSeconds 300 -Reason "summarize_dynamic") {
      try { $sumProc.Refresh() } catch { }
      $sumRc = if ($null -ne $sumProc.ExitCode) { [int]$sumProc.ExitCode } else { -1 }
    }
  }
  foreach ($sf in @($sumOut, $sumErr)) {
    if (Test-Path $sf) { Get-Content $sf -ErrorAction SilentlyContinue | ForEach-Object { Log "$_" } }
  }
  if ($sumRc -ne 0) {
    $summaryErrors += "summarize_dynamic.py exited $sumRc"
  }
} else {
  Log "WARN: summarize_dynamic.py missing"
  $summaryErrors += "summarize_dynamic.py missing"
  @{ status = "partial"; reason = "summarizer missing" } | ConvertTo-Json | Set-Content (Join-Path $OutDir "network.json") -Encoding UTF8
}
foreach ($summaryName in @("frida_summary.json", "procmon_summary.json")) {
  $summaryPath = Join-Path $OutDir $summaryName
  if (-not (Test-Path $summaryPath)) {
    $summaryErrors += "$summaryName missing"
    @{ status = "partial"; reason = "derived summary missing" } |
      ConvertTo-Json | Set-Content $summaryPath -Encoding UTF8
    continue
  }
  $summaryRaw = Get-Content $summaryPath -Raw
  try {
    $summaryRecord = $summaryRaw | ConvertFrom-Json
    if ($summaryRecord.status -ne "ok") {
      $summaryErrors += "$summaryName status=$($summaryRecord.status)"
    }
  } catch {
    # Windows PowerShell's ConvertFrom-Json backs its object with a
    # CASE-INSENSITIVE dictionary, so it rejects a JSON object whose keys
    # differ only by case -- even though JSON allows that and the Python
    # consumer accepts it. Frida's registry-path harvest legitimately
    # produces both `Software\Microsoft\OLE` and `SOFTWARE\Microsoft\OLE`
    # (2026-11-13, RevAI run S1: the control-plane audit failed the whole
    # dynamic/job coverage row on this, turning a complete pack red).
    # This check only needs the `status` field, so read it directly from
    # the text instead of failing the collection on key casing. A summary
    # that is genuinely broken (no status field) still fails closed.
    $statusMatch = [regex]::Match($summaryRaw, '"status"\s*:\s*"(?<s>[^"]*)"')
    if (-not $statusMatch.Success) {
      $summaryErrors += "$summaryName unreadable: $($_.Exception.Message)"
    } elseif ($statusMatch.Groups["s"].Value -ne "ok") {
      $summaryErrors += "$summaryName status=$($statusMatch.Groups["s"].Value)"
    } else {
      Log ("NOTE: {0} has keys differing only by case (PowerShell ConvertFrom-Json limitation); status=ok confirmed by field scan" -f $summaryName)
    }
  }
}
$summaryError = if ($summaryErrors.Count -gt 0) {
  $summaryErrors -join "; "
} else { $null }
if ($summaryError) { Log "ERROR: required dynamic summaries incomplete: $summaryError" }

if (Test-Path $trace) {
  Log "copying Frida trace into output"
  Copy-Item $trace (Join-Path $OutDir "frida_trace.json") -Force
  Log ("Frida trace copied bytes={0}" -f (Get-Item (Join-Path $OutDir "frida_trace.json")).Length)
}

  # How the sample was launched. Frida prints "loader=<direct|rundll32>
  # entry=<x>" to stderr; read it back so the pack is self-describing without
  # a second probe (b105 was a DLL and nothing in the pack said so).
  $launchLoader = $null
  $launchLoaderEntry = $null
  if (Test-Path (Join-Path $OutDir "frida.stderr.txt")) {
    Log "reading Frida launch metadata"
    $se = (Get-Content (Join-Path $OutDir "frida.stderr.txt") -Raw)
    if ($se -match "loader=(rundll32|direct)") { $launchLoader = $Matches[1] }
    if ($se -match "(?m)^loader=(?:rundll32|direct) entry=(.*)$") {
      $launchLoaderEntry = $Matches[1].Trim()
    }
    Log "Frida launch metadata read"
  }
  # A detonation that never spawned the sample is not a green detonation.
  # b105 (2026-10-06) was a DLL masquerading as .exe: Frida's device.spawn
  # raised ExecutableNotSupportedError, exited 0 anyway, Procmon then recorded
  # a perfectly healthy 217k rows, and the stage reported ok=true with
  # events=None. Procmon being alive is not evidence the sample ran.
  $detonation_ran = [bool]$samplePid
  $detonation_err = $null
  if (-not $detonation_ran) {
    $spawnErr = $null
    if (Test-Path (Join-Path $OutDir "frida.stderr.txt")) {
      $spawnErr = (Get-Content (Join-Path $OutDir "frida.stderr.txt") -Raw)
    }
    $reason = "sample process was never observed (no pid)"
    if ($spawnErr -and $spawnErr -match "ExecutableNotSupportedError|unsupported file format") {
      $reason = ("Frida could not spawn the sample: unsupported file format. The file " +
                 "is a DLL, not an executable - it must be loaded through a host " +
                 "(rundll32/regsvr32), not spawned directly.")
    } elseif ($spawnErr -and $spawnErr.Trim()) {
      $reason = "Frida failed to spawn the sample: " + $spawnErr.Trim().Split("`n")[-1].Trim()
    }
    $detonation_err = $reason
  }
  Log "writing META.job.json"
  $jobErrorParts = @()
  if ($detonation_err) { $jobErrorParts += $detonation_err }
  if ($summaryError) { $jobErrorParts += $summaryError }
  $jobError = if ($jobErrorParts.Count -gt 0) {
    $jobErrorParts -join "; "
  } else { $null }
  $jobOk = (-not $jobError)
  @{
    ok = $jobOk
    error = $jobError
    summary_error = $summaryError
    sha256 = $Sha256
  max_seconds = $MaxSeconds
  window = @{
    requested_s = $MaxSeconds
    effective_s = $windowEffective
    adaptive = [bool]$Adaptive
    idle_stop_s = if ($Adaptive -and $IdleStopSeconds -gt 0) { $IdleStopSeconds } else { $null }
    stop_reason = $windowReason
    # RevAI handoff item 9: why this window and not a shorter one
    gate_spec = if ($StopOn) { [string]$StopOn } else { $null }
    gate_settle_s = if ($StopOn) { $StopOnSettle } else { $null }
    gate = $windowGate
  }
  frida_exit = $fridaExit
  fakenet_started = [bool]$fnProc
  network_mode = $NetworkMode
  external_capture_requested = ($NetworkMode -eq "passive")
  procmon_pml = (Test-Path $pml)
  procmon_csv = (Test-Path $csv)
  pe_sieve_enabled = [bool]$EnablePeSieve
  pe_sieve_ran = $peSieveRan
  pe_sieve_pid = $peSievePid
  pe_sieve_rc = $peSieveRc
  pe_sieve_report_valid = $psReportValid
  pe_sieve_report_valid_early = $psReportValidEarly
  pe_sieve_report_valid_retry = $psReportValidRetry
  pe_sieve_report_valid_late = $psReportValidLate
  pe_sieve_reports = $psReports
  hollows_hunter_requested = [bool]$hollowsRequested
  hollows_hunter_ran = [bool]$hollowsRan
  hollows_hunter_report_valid = [bool]$hollowsReportValid
  hollows_hunter_report = $(if (Test-Path (Join-Path $memDir "hollows_hunter_report.json")) { "hollows_hunter_report.json" } else { $null })
  deadline_epoch = $(if ($deadlineEpoch -gt 0) { $deadlineEpoch } else { $null })
  deadline_utc = $deadlineUtc
  sample_pid = if ($samplePid) { $samplePid } elseif ($peSievePid) { $peSievePid } else { $null }
  memory_dir = if (Test-Path $memDir) { $memDir } else { $null }
  snapshot_restore_required = $true
  detonation_reason = if ($detonation_ran) { $null } else { $detonation_err }
  # how the sample was launched: "direct" (spawned) or "rundll32" (a DLL
  # hosted by rundll32.exe <file>,<entry> - Frida prints it to stderr.)
  loader = $launchLoader
  loader_entry = $launchLoaderEntry
  finished_at = (Get-Date).ToUniversalTime().ToString("o")
} | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $OutDir "META.job.json") -Encoding UTF8
Log "META.job.json written"

if ($SkipZip) {
  Log "ZIP skipped: local caller collects the output directory directly"
  Log ("DONE ok={0} zip_skipped=true" -f $jobOk)
} else {
  # Drop huge PML from zip (CSV is enough); keep PML on disk for optional forensics
  $pmlZip = Join-Path $OutDir "procmon.pml"
  if (Test-Path $pmlZip) {
    Log "excluding procmon.pml from zip (size large)"
  }
  if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
  Log "zipping artifacts"
  Log "copying current job log into archive"
  Copy-Item $LogFile (Join-Path $OutDir "job.log") -Force -ErrorAction SilentlyContinue
  Add-Type -AssemblyName System.IO.Compression
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
  # Compression runs in a bounded background job so a huge/stalled archive
  # cannot outlive the job deadline.
  $zipJob = Start-Job -ScriptBlock {
    param($OutDir, $ZipPath)
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
    $zip = [System.IO.Compression.ZipFile]::Open($ZipPath, 'Create')
    try {
      Get-ChildItem $OutDir -Recurse -File | ForEach-Object {
        # procmon.pml: huge binary, CSV suffices (PML stays on disk).
        # frida_trace.json: byte-duplicate of frida_trace.jsonl — zip the
        # canonical .jsonl only, skip the compat copy.
        if ($_.Name -ieq "procmon.pml") { return }
        if ($_.Name -ieq "frida_trace.json") { return }
        $rel = $_.FullName.Substring($OutDir.Length).TrimStart('\', '/').Replace('\', '/')
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
          $zip, $_.FullName, $rel,
          [System.IO.Compression.CompressionLevel]::Fastest) | Out-Null
      }
    } finally {
      $zip.Dispose()
    }
  } -ArgumentList $OutDir, $ZipPath
  $zipDone = $false
  if ($zipJob) {
    try { $null = Wait-Job -Job $zipJob -Timeout 300; if ($zipJob.State -eq "Completed") { $zipDone = $true } } catch { }
    if (-not $zipDone) {
      Log "WARN: zip job exceeded 300s; terminating"
      Stop-Job -Job $zipJob -ErrorAction SilentlyContinue
      Remove-Item $ZipPath -Force -ErrorAction SilentlyContinue
    }
    try { Receive-Job -Job $zipJob -ErrorAction SilentlyContinue | ForEach-Object { Log "$_" } } catch { }
    Remove-Job -Job $zipJob -Force -ErrorAction SilentlyContinue
  }
  $zipSize = if (Test-Path $ZipPath) { (Get-Item $ZipPath).Length } else { 0 }
  Log ("DONE ok={0} zip_size={1}" -f $jobOk, $zipSize)
}
# Keep the local caller's copied log current through the terminal record.
Copy-Item $LogFile (Join-Path $OutDir "job.log") -Force -ErrorAction SilentlyContinue
Close-SampleJob
exit 0
