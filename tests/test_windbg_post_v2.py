"""WinDbg host-path selection, timeout, hashes and dbg stub (P1-3)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import types
from pathlib import Path

from winre import analysis, pipeline
from winre import findings as F
from winre import windbg_post as W


def _dyn(tmp_path: Path) -> Path:
    d = tmp_path / "dynamic"
    (d / "memory").mkdir(parents=True)
    return d


def test_mdmp_selection_order_and_pe_named_dmp_rejection(tmp_path):
    d = _dyn(tmp_path)
    mem = d / "memory"
    (mem / "sample_late.dmp").write_bytes(b"MDMP" + b"L" * 32)
    (mem / "sample_early.dmp").write_bytes(b"MDMP" + b"E" * 32)
    (mem / "sample.dmp").write_bytes(b"MDMP" + b"S" * 32)
    (mem / "700000.packed.dmp").write_bytes(b"MZ" + b"\x00" * 64)
    assert W.find_dump(d).name == "sample_late.dmp"
    (mem / "sample_late.dmp").unlink()
    assert W.find_dump(d).name == "sample_early.dmp"
    (mem / "sample_early.dmp").unlink()
    assert W.find_dump(d).name == "sample.dmp"
    assert W.find_dump(d, dump="700000.packed.dmp") is None
    (mem / "sample.dmp").unlink()
    assert W.find_dump(d) is None  # MZ named .dmp is never selected


def test_analyze_dump_records_sha_size_and_available_dumps(tmp_path,
                                                         monkeypatch):
    d = _dyn(tmp_path)
    dump = d / "memory" / "sample_early.dmp"
    dump.write_bytes(b"MDMP" + b"\x00" * 128)
    monkeypatch.setattr(W, "local_cdb", lambda: None)
    res = W.analyze_dump(d)
    assert res["skipped"] and "cdb" in res["skipped"]
    assert res["dump"] == "sample_early.dmp"
    assert res["dump_size"] == dump.stat().st_size
    assert res["dump_sha256"] == hashlib.sha256(dump.read_bytes()).hexdigest()
    assert res["available_dumps"][0]["dump"] == "sample_early.dmp"
    assert res["per_dump"][0]["selected"] is True


def test_cdb_timeout_recorded_and_cdb_uses_bounded_isolated_symbols(
        tmp_path, monkeypatch):
    d = _dyn(tmp_path)
    dump = d / "memory" / "sample_late.dmp"
    dump.write_bytes(b"MDMP" + b"\x01" * 128)
    monkeypatch.setattr(W, "local_cdb", lambda: Path("cdb.exe"))
    monkeypatch.setattr(W, "_run_cdb", lambda *a, **k: {
        "ok": False, "error": "cdb timed out on this dump",
        "timed_out": True})
    res = W.analyze_dump(d)
    assert res["timed_out"] is True
    assert "process tree killed" in (res.get("note") or "")
    assert res["dump_sha256"]

    seen = {}

    def fake_bounded(argv, timeout, **kw):
        seen["argv"] = argv
        seen["timeout"] = timeout
        seen["env"] = kw.get("env") or {}
        text = (
            "0:000> ...\n===WINRE_CMD_0===\nEXCEPTION_RECORD: x\n"
            "===WINRE_CMD_1===\nrax=0\n"
        )
        return types.SimpleNamespace(returncode=0, stdout=text, stderr="",
                                     timed_out=False)

    monkeypatch.setattr("winre.process_util.run_bounded", fake_bounded)
    out = W._run_cdb_commands(Path("cdb.exe"), dump, ("!analyze -v", ".ecxr"),
                              30)
    assert out["ok"] is True
    argv = seen["argv"]
    assert "-y" in argv and "-z" in argv and "-n" in argv
    assert seen["env"]["_NT_SYMBOL_PATH"] == ""
    assert seen["timeout"] == 60  # floor
    assert any(".winre-no-symbols" in str(a) for a in argv)


def test_host_auto_analysis_and_rebuild_hook(tmp_path, monkeypatch):
    d = _dyn(tmp_path)
    (d / "memory" / "sample_late.dmp").write_bytes(b"MDMP" + b"\x00" * 64)
    monkeypatch.setattr(W, "local_cdb", lambda: Path("cdb.exe"))
    monkeypatch.setattr(W, "analyze_dump", lambda *a, **k: {
        "ok": True, "dump": "sample_late.dmp", "highlights": {"process": "x"}})
    monkeypatch.setattr(W, "ntdll_integrity_off_vm", lambda *a, **k: {
        "status": "intact", "ok": True})
    out = analysis.ensure_host_dump_analysis(d)
    assert out["ok"] is True and out["dump"] == "sample_late.dmp"
    src = Path(pipeline.__file__).read_text(encoding="utf-8")
    assert "ensure_host_dump_analysis(pack.stages[\"dynamic\"])" in src


def test_dbg_stub_is_honest_and_loop_no_longer_calls_it(tmp_path):
    from winre.agentic import ToolRegistry
    reg = ToolRegistry("sample.exe", "a" * 64, cfg={"host": "flare"})
    res = reg.windbg_analyze_dump()
    assert res["status"] == "not_applicable"
    assert res["reason_code"] == "no_current_run_minidump"
    assert "control-plane host" in res["skipped"]
    loop_src = Path(__file__).resolve().parents[1] / "winre" / "tools_agent" / "loop.py"
    assert 'registry.call("windbg_analyze_dump"' not in loop_src.read_text(
        encoding="utf-8")


def test_cdb_unavailable_becomes_limitation_only_with_minidumps(tmp_path):
    sha = "d" * 64
    root = tmp_path / sha / "dynamic"
    dyn = root / "dynamic"
    mem = dyn / "memory"
    mem.mkdir(parents=True)
    (mem / "sample_early.dmp").write_bytes(b"MDMP" + b"\x00" * 64)
    (dyn / "META.json").write_text(json.dumps({
        "ok": True, "detonation_ran": True, "sample_pid": 1}), encoding="utf-8")
    (dyn / "STAGE.json").write_text(json.dumps({
        "ok": True, "detonation_ran": True, "sample_pid": 1}), encoding="utf-8")
    (dyn / "windbg_analysis.json").write_text(json.dumps({
        "ok": False, "skipped": "no cdb.exe on this host",
        "dump": "sample_early.dmp"}), encoding="utf-8")
    res = F.dynamic_findings(root, sha=sha)
    assert res["findings"]["memory"]["memory_minidumps"] == 1
    assert any("WinDbg host analysis unavailable" in x
               for x in res["limitations"])
