"""Process-tree teardown, deadline hierarchy and atomic artifacts (P0-3/P0-4)."""
from __future__ import annotations

import string
import time
import types
from pathlib import Path

import pytest

from winre.process_util import run_bounded


def _wait_dead(pid: int, timeout: float = 3.0) -> bool:
    import psutil
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not psutil.pid_exists(pid):
            return True
        time.sleep(0.05)
    return not psutil.pid_exists(pid)


def test_run_bounded_timeout_kills_descendant_tree_and_reaps(tmp_path):
    script = (
        "import subprocess, sys, time, pathlib\n"
        "child = subprocess.Popen([sys.executable, '-c', "
        "'import time; time.sleep(60)'])\n"
        "pathlib.Path(sys.argv[1], 'child.pid').write_text(str(child.pid))\n"
        "pathlib.Path(sys.argv[1], 'parent.pid').write_text(str(__import__('os').getpid()))\n"
        "time.sleep(60)\n"
    )
    import sys
    res = run_bounded([sys.executable, "-c", script, str(tmp_path)],
                      timeout=2.5)
    assert getattr(res, "timed_out", False) is True
    assert res.returncode == -1
    assert "timeout" in res.stderr.lower()
    parent_pid = int((tmp_path / "parent.pid").read_text())
    child_pid = int((tmp_path / "child.pid").read_text())
    assert _wait_dead(parent_pid), "timed-out parent survived"
    assert _wait_dead(child_pid), "descendant child outlived timed-out parent"


def test_run_bounded_caps_output_bytes():
    import sys
    script = "print('x' * 20000)"
    res = run_bounded([sys.executable, "-c", script], timeout=10,
                      max_output_bytes=1024)
    assert getattr(res, "timed_out", False) is False
    assert len(res.stdout) <= 1024


def test_helper_orchestrator_job_timeout_hierarchy_and_bounded_collectors():
    from winre import orchestrator
    root = Path(__file__).resolve().parents[1]
    helper = (root / "winre" / "_remote_dynamic_helper.py").read_text(
        encoding="utf-8")
    for needle in ("WINRE_DEADLINE_EPOCH", "WINRE_DEADLINE_UTC", "_stale_sweep",
                   "Procdump64.exe", "run_bounded", "raise_on_timeout=True",
                   "_monitor_suspended"):
        assert needle in helper, needle
    runners = (root / "winre" / "orch" / "runners.py").read_text(
        encoding="utf-8")
    assert "int(max_seconds) + 600" in runners
    assert "kill_process_tree(proc.pid" in runners
    assert "_delayed_procdump" in runners
    assert "legacy orchestrator SSH dynamic branch retired" in runners
    shared = (root / "winre" / "orch" / "_shared.py").read_text(
        encoding="utf-8")
    assert "Procdump64.exe" in shared
    job = (root / "winre" / "flare_dynamic_job.ps1").read_text(
        encoding="utf-8")
    for needle in (
            "Wait-BoundedProcess", "Stop-ProcessTree", "taskkill.exe /F /T /PID",
            "pe_sieve.early.json", "pe_sieve.retry.json", "pe_sieve.late.json",
            "hollows_hunter_requested", "hollows_hunter_ran",
            "Wait-Job -Job $zipJob -Timeout 300",
            "pe_sieve_reports", "WinREJob", "KILL_ON_JOB_CLOSE"):
        assert needle in job, needle


def test_ida_partial_tmp_is_not_promoted_on_failure_or_timeout(tmp_path,
                                                               monkeypatch):
    from tools import ida_sql_client as ida
    from tools import flarevm_ida_query as fq

    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    cache_dir = tmp_path / "ida_cache"
    monkeypatch.setattr(ida, "IDA_CACHE_DIR", cache_dir)
    i64 = ida._isolated_i64_path(sample)
    tmp_i64 = i64.with_name(i64.name + ".tmp.i64")
    legacy_i64 = sample.with_suffix(sample.suffix + ".i64")

    def make_fake(rc):
        def fake(cmd, timeout, **kw):
            target = next((a[2:] for a in cmd if str(a).startswith("-o")), None)
            if target:
                Path(target).write_bytes(b"partial-ida-database")
            return types.SimpleNamespace(returncode=rc, stdout="err",
                                         stderr="failed", timed_out=False)
        return fake

    monkeypatch.setattr(ida, "IDAT_BIN", Path("idat.exe"))
    monkeypatch.setattr(ida, "run_bounded", make_fake(1))
    res = ida.ensure_i64(sample)
    assert res["ok"] is False
    assert not i64.exists() and not tmp_i64.exists() and not legacy_i64.exists(), (
        "failed idat left/promoted a partial .i64")

    # Success atomically renames the temp database into the isolated cache dir.
    monkeypatch.setattr(ida, "run_bounded", make_fake(0))
    res = ida.ensure_i64(sample)
    assert res["ok"] is True and i64.is_file() and not tmp_i64.exists() and not legacy_i64.exists()

    # Same atomicity contract in the other IDA wrapper.
    i64.unlink()
    monkeypatch.setenv("WINRE_IDA_CACHE", str(cache_dir))
    monkeypatch.setattr(fq, "_find_ida_exe", lambda name: "idat.exe")
    monkeypatch.setattr(fq, "_ida_edition_note", lambda: {"edition": "pro"})
    monkeypatch.setattr(fq, "run_bounded", make_fake(1))
    ok, err = fq._ensure_i64(str(sample))
    assert ok is False and "failed" in err
    assert not i64.exists() and not tmp_i64.exists()


def test_ghidra_server_startup_timeout_kills_tree_and_never_registers(
        tmp_path, monkeypatch):
    from tools import ghidra_sql_client as g

    monkeypatch.setattr(g, "AUDIT_LOG", tmp_path / "audit.log")
    monkeypatch.setattr(g, "STARTUP_TIMEOUT", 0.05)
    monkeypatch.setattr(g, "GHIDRASQL_BIN", Path("ghidrasql.exe"))
    monkeypatch.setattr(g, "JAVA_HOME", "java")
    monkeypatch.setattr(g, "_probe", lambda *a, **k: False)
    monkeypatch.setattr(g, "_port_in_use", lambda *a, **k: False)
    monkeypatch.setattr(g, "_registry_get", lambda *a, **k: None)
    registered = []
    monkeypatch.setattr(g, "_registry_put",
                        lambda *a, **k: registered.append(a))
    killed = []
    monkeypatch.setattr(g, "kill_process_tree",
                        lambda pid, **k: killed.append(pid))
    monkeypatch.delenv("WINRE_SQL_KILL", raising=False)

    class FakeProc:
        pid = 424242
        returncode = None

        def poll(self):
            return None

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(g.subprocess, "Popen",
                        lambda *a, **k: FakeProc())
    proj_dir = tmp_path / "project"
    proj_dir.mkdir()
    client = g.GhidraSqlClient()
    with pytest.raises(RuntimeError, match="did not become healthy"):
        client._ensure_server({"project_dir": str(proj_dir),
                               "project_name": "proj",
                               "program": str(proj_dir / "p.bin")},
                              _retry=False)
    assert killed == [424242], "startup timeout leaked the server"
    assert registered == [] and client._servers == {}


def test_flare_dynamic_job_caches_handle_and_refreshes_exitcode():
    """PowerShell 5.1 Start-Process -PassThru returns $null ExitCode without .Handle/.Refresh()."""
    from pathlib import Path

    text = Path(__file__).resolve().parents[1].joinpath(
        "winre", "flare_dynamic_job.ps1").read_text(encoding="utf-8")
    assert "$null = $Process.Handle" in text
    assert "$Process.Refresh()" in text
    assert "$null = $sumProc.Handle" in text
    assert "$sumProc.Refresh()" in text
