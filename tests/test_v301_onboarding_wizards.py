"""Offline tests for WinRE v3.0.1 onboarding wizards and public provisioning."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

PS_SCRIPTS = [
    "install/setup-winre.ps1",
    "install/setup-flarevm.ps1",
    "install/verify-flarevm.ps1",
    "ops/provision_tools.ps1",
    "ops/provision_host.ps1",
]

BANNED_HYPERVISOR_TOKENS = ("vmrun", "VBoxManage", "revertToSnapshot", "Restore-Snapshot")


@pytest.mark.parametrize("rel", PS_SCRIPTS)
def test_powershell_scripts_parse_cleanly(rel: str):
    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    if not pwsh:
        pytest.skip("PowerShell not available")
    path = REPO_ROOT / rel
    assert path.is_file(), f"Missing script: {path}"
    ps_cmd = (
        f"$errs = $null; "
        f"[System.Management.Automation.Language.Parser]::ParseFile('{str(path).replace(chr(39), chr(39)*2)}', [ref]$null, [ref]$errs) | Out-Null; "
        f"if ($errs -and $errs.Count -gt 0) {{ $errs | ForEach-Object {{ Write-Error $_.Message }}; exit 1 }}"
    )
    proc = subprocess.run([pwsh, "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"AST parse failed for {rel}: {proc.stderr}\n{proc.stdout}"


@pytest.mark.parametrize("rel", PS_SCRIPTS)
def test_no_banned_hypervisor_revert_commands_in_onboarding_scripts(rel: str):
    text = (REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace")
    low = text.lower()
    for tok in BANNED_HYPERVISOR_TOKENS:
        assert tok.lower() not in low, f"Forbidden hypervisor token '{tok}' found in {rel}"


def test_no_hardcoded_lab_ips_in_flarevm_setup_or_verify():
    for rel in ("install/setup-flarevm.ps1", "install/verify-flarevm.ps1"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace")
        assert "192.168.77." not in text, f"Hardcoded 192.168.77.x found in {rel}"


def test_provision_tools_honors_ssh_port_and_public_zero_internal_fallbacks():
    text = (REPO_ROOT / "ops/provision_tools.ps1").read_text(encoding="utf-8", errors="replace")
    assert "FLARE_SSH_PORT" in text
    assert "-SshPort" in text or "[int]$SshPort" in text
    assert "0xeb/ghidrasql" in text
    assert "0xeb/libghidra" in text
    assert "Ganron007/RevAI" in text
    assert "Yara-Rules/rules" in text
    assert "WINRE_SSH_OK" in text


def test_provision_host_honors_ssh_port_and_local_provision_rules():
    text = (REPO_ROOT / "ops/provision_host.ps1").read_text(encoding="utf-8", errors="replace")
    assert "FLARE_SSH_PORT" in text
    assert "-P $SshPort" in text
    assert r"dist\provision\yara-rules" in text


def test_snapshot_gate_default_snapshot_is_generic():
    from winre import snapshot_gate

    assert snapshot_gate.DEFAULT_SNAPSHOT == "CLEAN-GOLD"
    assert "GOLD-2026-11-30" not in snapshot_gate.DEFAULT_SNAPSHOT
