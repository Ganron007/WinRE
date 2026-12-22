#Requires -Version 5.1
<#
.SYNOPSIS
    Start the WinRE UI console (control plane).

.DESCRIPTION
    Serves the dashboard + pipeline runner on the operator host. Drives the
    FlareVM execution plane through winre/remote_driver (SSH + HTTP MCP).

    Usage:
      powershell -ExecutionPolicy Bypass -File winre\ui\start_ui.ps1
      # options: -Port 5001 -Host 127.0.0.1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File winre\ui\start_ui.ps1 -Port 5001
#>
param(
    [int]$Port = 5001,
    [string]$HostAddr = "127.0.0.1"
)

$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $Repo
$VenvPy = Join-Path $Repo ".venv\Scripts\python.exe"
$PyExe = if (Test-Path $VenvPy) { $VenvPy } else { "python" }
Write-Host "[winre-ui] starting on http://$HostAddr`:$Port using $PyExe  (ctrl+c to stop)" -ForegroundColor Cyan
& $PyExe -m winre.ui.app --port $Port --host $HostAddr
