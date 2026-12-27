"""Offline tests for WinRE v3.1.0 release hardening & blind-test fixes."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from winre import envfile, llm_client

REPO_ROOT = Path(__file__).resolve().parent.parent

PS_FILES = [
    "ops/setup_host_venv.ps1",
    "ops/sync_to_flare.ps1",
    "ops/provision_tools.ps1",
    "install/setup-winre.ps1",
    "install/setup-flarevm.ps1",
]


@pytest.mark.parametrize("rel", PS_FILES)
def test_powershell_ast_parses_cleanly(rel: str):
    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    if not pwsh:
        pytest.skip("PowerShell unavailable")
    path = REPO_ROOT / rel
    escaped = str(path).replace("'", "''")
    cmd = (
        f"$errs = $null; "
        f"[System.Management.Automation.Language.Parser]::ParseFile('{escaped}', [ref]$null, [ref]$errs) | Out-Null; "
        f"if ($errs -and $errs.Count -gt 0) {{ $errs | ForEach-Object {{ Write-Error $_.Message }}; exit 1 }}"
    )
    proc = subprocess.run([pwsh, "-NoProfile", "-Command", cmd], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"AST parse failed for {rel}: {proc.stderr}\n{proc.stdout}"


def test_setup_host_venv_uses_windows_scripts_python_and_reresolves():
    text = (REPO_ROOT / "ops/setup_host_venv.ps1").read_text(encoding="utf-8")
    assert "Resolve-VenvPython" in text
    assert 'Scripts\\python.exe' in text
    assert "$createRc = $LASTEXITCODE" in text
    assert "exit 1" in text


def test_sync_to_flare_excludes_venvs_and_split_config_secrets():
    text = (REPO_ROOT / "ops/sync_to_flare.ps1").read_text(encoding="utf-8")
    for token in ('".venv"', '"venv"', '"config\\llm.env"', '"config\\lab.env"', '"llm.env"', '"lab.env"'):
        assert token in text, f"Missing exclude {token} in sync_to_flare.ps1"


def test_setup_winre_fails_fast_on_venv_and_shows_ssh_help_noninteractive():
    text = (REPO_ROOT / "install/setup-winre.ps1").read_text(encoding="utf-8")
    assert "aborting before staging/syncing with a broken venv" in text
    assert 'Show-SshHelp "<your public key>" $FlareSshPort' in text
    assert "Confirmation Summary" in text
    assert "Host-Only VMnet IP" in text
    assert "Here's What This Wizard Will Ask You" in text


def test_provision_tools_uses_hyphenated_pe_sieve_and_pinned_libghidra():
    text = (REPO_ROOT / "ops/provision_tools.ps1").read_text(encoding="utf-8")
    assert "pe_sieve64.exe" not in text
    assert "pe-sieve64.exe" in text
    assert "libghidra-extension-" in text
    assert '"v0.0.8"' in text
    assert '"v0.0.7"' in text
    assert "libghidra-src" in text


def test_envfile_dual_read_precedence_and_legacy_notice(monkeypatch, tmp_path: Path, capsys):
    for k in ("WINRE_ENV", "WINRE_LLM_ENV", "WINRE_LAB_ENV", "TEST_X_KEY", "TEST_Y_KEY", "TEST_LEG"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(envfile, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(envfile, "_LEGACY_NOTICE_EMITTED", False)
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "llm.env").write_text("TEST_X_KEY=from_llm\n", encoding="utf-8")
    (tmp_path / "config" / "lab.env").write_text("TEST_Y_KEY=from_lab\nTEST_X_KEY=ignored\n", encoding="utf-8")
    (tmp_path / ".env").write_text("TEST_LEG=from_legacy\nTEST_Y_KEY=ignored\n", encoding="utf-8")
    monkeypatch.setenv("TEST_X_KEY", "from_env")

    loaded = envfile.load_dotenv()
    assert envfile.os.environ["TEST_X_KEY"] == "from_env"
    assert loaded["TEST_Y_KEY"] == "from_lab"
    assert loaded["TEST_LEG"] == "from_legacy"
    err = capsys.readouterr().err
    assert "deprecation notice" in err.lower()
    # Second load does NOT spam another deprecation notice
    envfile.load_dotenv()
    assert capsys.readouterr().err == ""


def test_llm_client_url_normalization_and_provider_matrix(monkeypatch):
    assert llm_client._chat_completions_url("http://127.0.0.1:11434/v1") == "http://127.0.0.1:11434/v1/chat/completions"
    assert (
        llm_client._chat_completions_url("http://127.0.0.1:11434/v1/chat/completions")
        == "http://127.0.0.1:11434/v1/chat/completions"
    )
    monkeypatch.delenv("WINRE_LLM_MAX_OUTPUT_TOKENS", raising=False)
    assert llm_client.default_max_output_tokens("https://api.openai.com/v1") == 32768

    monkeypatch.setattr(llm_client, "REASONING", "disabled")
    assert llm_client._reasoning_field("https://api.deeprelay.ai/v1") == {"reasoning_effort": "none"}
    assert llm_client._reasoning_field("https://api.openai.com/v1") == {}
    assert llm_client._reasoning_field("https://apihub.agnes-ai.com/v1") == {
        "chat_template_kwargs": {"enable_thinking": False}
    }
    monkeypatch.setattr(llm_client, "REASONING", "minimal")
    assert llm_client._reasoning_field("https://api.stepfun.ai/v1") == {"reasoning_effort": "low"}
