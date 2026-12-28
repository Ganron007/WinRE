"""Offline regression tests for WinRE v3.1.1 clean-VM deployment fixes."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from ops import smoke_flare

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(
    "rel",
    [
        "ops/provision_tools.ps1",
        "install/setup-flarevm.ps1",
        "install/setup-winre.ps1",
    ],
)
def test_powershell_ast_parses_cleanly(rel: str):
    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    if not pwsh:
        pytest.skip("PowerShell unavailable")
    escaped = str(REPO_ROOT / rel).replace("'", "''")
    cmd = (
        f"$errs = $null; "
        f"[System.Management.Automation.Language.Parser]::ParseFile('{escaped}', [ref]$null, [ref]$errs) | Out-Null; "
        f"if ($errs -and $errs.Count -gt 0) {{ $errs | ForEach-Object {{ Write-Error $_.Message }}; exit 1 }}"
    )
    proc = subprocess.run([pwsh, "-NoProfile", "-Command", cmd], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"AST parse failed for {rel}: {proc.stderr}\n{proc.stdout}"


def test_provision_tools_detects_zip_magic_and_validates_mz():
    text = (REPO_ROOT / "ops/provision_tools.ps1").read_text(encoding="utf-8")
    assert "Test-MagicBytes" in text
    assert "0x50 0x4B" in text
    assert "0x4D 0x5A" in text
    assert "_tmp_ghidrasql_extract.zip" in text
    assert "failed MZ PE magic check" in text
    assert '$tmpAsset -match \'\\.zip$\'' not in text


def test_setup_flarevm_replaces_non_mz_ghidrasql_and_always_creates_ssh_rule():
    text = (REPO_ROOT / "install/setup-flarevm.ps1").read_text(encoding="utf-8")
    assert "Install-GhidraSql" in text
    assert "0x4D" in text and "0x5A" in text
    assert "0x50" in text and "0x4B" in text
    assert "$ifAlias = $null" in text

    # The TCP 22 LocalSubnet allow rule must live OUTSIDE the LegacyAnalysisGatewayAddress guard.
    idx_legacy_else = text.index("} else {\n") if "} else {\n" in text else text.index("} else {")
    idx_ssh_rule = text.index('$sshRuleName = "WinRE SSH (VMnet2 LocalSubnet)"')
    idx_x64dbg_rules = text.index("$x64dbgRules = @(")
    idx_legacy_catch = text.index('Fail "VMnet2 network restoration failed:')
    assert idx_legacy_else < idx_legacy_catch < idx_ssh_rule < idx_x64dbg_rules


def test_setup_winre_filters_config_message_and_exits_nonzero_on_verify_fail():
    text = (REPO_ROOT / "install/setup-winre.ps1").read_text(encoding="utf-8")
    assert "$savedFiles = @($labEnvPath, $llmEnvPath) | Where-Object { Test-Path $_ }" in text
    assert "$verifyExit = $LASTEXITCODE" in text
    assert "Setup completed with verification failure(s)" in text
    assert "exit $verifyExit" in text


def test_smoke_flare_advisory_llm_check_is_warn_with_detail_and_nonfatal(monkeypatch, capsys):
    fake_results = [
        {"name": "ssh probe", "ok": True, "state": "PASS", "detail": "", "critical": True},
        smoke_flare._check("LLM endpoint (advisory)", False, "probe timed out", critical=False),
    ]
    assert fake_results[1]["state"] == "WARN"
    assert fake_results[1]["detail"] == "probe timed out"

    monkeypatch.setattr(smoke_flare, "run_smoke", lambda: fake_results)
    assert smoke_flare.main([]) == 0
    out = capsys.readouterr().out
    assert "WARN" in out
    assert "probe timed out" in out
    assert "advisory warning" in out
    assert smoke_flare.main(["--strict"]) == 1

    assert smoke_flare.main(["--help"]) == 0
    help_out = capsys.readouterr().out
    assert "--strict" in help_out
    assert "advisory warnings do not fail" in help_out


def test_provision_host_prefers_venv_then_py313_and_firewall_off_always_runs():
    ph = (REPO_ROOT / "ops/provision_host.ps1").read_text(encoding="utf-8")
    idx_venv = ph.index('Join-Path $repo ".venv\\Scripts\\python.exe"')
    idx_py313 = ph.index("elseif ($isWin -and (Get-Command py ")
    idx_sys = ph.index("if (-not $py) { $py = (Get-Command python ")
    assert idx_venv < idx_py313 < idx_sys
    assert "& $py @pyArgs -m pip install" in ph

    sf = (REPO_ROOT / "install/setup-flarevm.ps1").read_text(encoding="utf-8")
    idx_legacy_catch = sf.index('Fail "VMnet2 network restoration failed:')
    idx_fw_off = sf.index("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False")
    idx_ssh_rule = sf.index('$sshRuleName = "WinRE SSH (VMnet2 LocalSubnet)"')
    assert idx_legacy_catch < idx_fw_off < idx_ssh_rule


def test_llm_client_empty_retry_logs_one_line_without_secrets(monkeypatch, capsys):
    from winre import llm_client

    secret = "sk-test-super-secret-value-12345"
    monkeypatch.setattr(llm_client, "API_KEY", secret)
    calls = []

    def fake_post(path, payload, timeout=120):
        calls.append(1)
        if len(calls) == 1:
            return {"choices": [{"message": {"role": "assistant", "content": ""}, "finish_reason": "stop"}]}
        return {"choices": [{"message": {"role": "assistant", "content": "OK"}, "finish_reason": "stop"}]}

    monkeypatch.setattr(llm_client, "_post", fake_post)
    monkeypatch.setattr(llm_client.time, "sleep", lambda *_a: None)
    out = llm_client.chat_result([{"role": "user", "content": "ping"}])
    assert out["content"] == "OK"
    stdout = capsys.readouterr().out
    assert "[llm_client] attempt 1 returned neither text nor tool calls; retrying" in stdout
    assert secret not in stdout
