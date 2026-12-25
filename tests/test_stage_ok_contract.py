"""Stage ok contract: stage_trace == stage META, quick/deep explicit ok (P1-8)."""
from __future__ import annotations

import json
from pathlib import Path

from winre import pipeline
from winre.evidence import EvidencePack, stage_result
from winre.transport import stages as tstages


def test_quick_returns_explicit_ok_false_on_required_failure(tmp_path,
                                                             monkeypatch):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    pack = EvidencePack(tmp_path / "logs", "a" * 64, mode="agentic").ensure()
    monkeypatch.setattr(pipeline, "_malcat_installed", lambda: False)
    monkeypatch.setattr(pipeline, "_run_sql", lambda *a, **k: {
        "ok": False, "error": "ghidra down"})
    monkeypatch.setattr(pipeline, "run_bounded", lambda *a, **k: type(
        "P", (), {"stdout": json.dumps({}), "stderr": "", "returncode": 0,
                  "timed_out": False})())
    res = pipeline._quick(sample, pack)
    assert res["ok"] is False
    assert "error" in res
    meta = json.loads((pack.root / "quick" / "META.json").read_text(
        encoding="utf-8"))
    assert meta["ok"] is False


def test_remote_quick_staging_failure_has_explicit_ok_and_matching_meta(
        tmp_path, monkeypatch):
    pack = EvidencePack(tmp_path / "logs", "b" * 64, mode="agentic").ensure()
    monkeypatch.setattr(tstages, "_verified_remote_sample",
                        lambda *a, **k: (_ for _ in ()).throw(
                            RuntimeError("bad staging")))
    res = tstages.remote_quick("x.exe", pack, {"python": "python"},
                               remote_sample="C:/x.exe")
    assert res["ok"] is False
    meta = json.loads((pack.root / "quick" / "META.json").read_text(
        encoding="utf-8"))
    assert meta["ok"] is False


def test_remote_deep_returns_ok_false_when_no_verdict(tmp_path, monkeypatch):
    sha = "c" * 64
    pack = EvidencePack(tmp_path / "logs", sha, mode="agentic").ensure()
    monkeypatch.setattr(tstages, "_verified_remote_sample",
                        lambda *a, **k: "C:/samples/x.exe")
    monkeypatch.setattr(tstages, "ensure_mcp_servers", lambda *a, **k: {})
    monkeypatch.setattr(tstages, "remote_mcp_health", lambda *a, **k: {})
    monkeypatch.setattr(tstages, "malcat_installed", lambda *a, **k: False)
    import winre.agentic as agentic
    monkeypatch.setattr(agentic, "run_langgraph_deep_dive",
                        lambda *a, **k: {
                            "verdict": None, "source": "deterministic_fallback",
                            "history": [], "llm_analysis": "no verdict",
                            "fallback_reason": "no verdict",
                            "capability_census": None, "tool_failures": [],
                            "llm_roles": {}, "debug_run": None})
    res = tstages.remote_deep("x.exe", pack, {"host": "flare"}, True,
                              sha=sha, mode="agentic",
                              run_id="d" * 32)
    assert res["ok"] is False
    meta = json.loads((pack.root / "deep" / "META.json").read_text(
        encoding="utf-8"))
    assert meta["ok"] is False


def test_stage_trace_ok_matches_stage_meta_for_every_stage(tmp_path,
                                                           monkeypatch):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    logs = tmp_path / "logs"
    monkeypatch.setattr(pipeline, "LOGS_DIR", logs)
    # Avoid the live vm_gate SSH probe and heavy stages; keep the real stage
    # handler wrapper and trace writer under test.
    import winre.vm_gate as vmg
    monkeypatch.setattr(vmg, "require_clean_vm",
                        lambda *a, **k: (True, None))

    def fake_quick(sample, pack):
        rec = stage_result("quick", False, error="quick failed")
        pack.write("quick", "quick.json", {"evidence": {}, "verdict": "unknown"})
        pack.write("quick", "META.json", rec)
        return {**rec, "evidence": {}}

    def fake_deep(sample, pack, quick, **kw):
        rec = stage_result("deep", False, error="no verdict")
        pack.write("deep", "deep.json", {
            "agent": {"source": "deterministic_fallback", "verdict": None,
                      "history": []}, "verdict": None, "no_verdict": True})
        pack.write("deep", "META.json", rec)
        return rec

    def fake_yara(pack, quick, dynamic):
        rec = stage_result("yara", True, summary="rule")
        pack.write("yara", "META.json", rec)
        return rec

    def fake_report(pack, sha, quick, dynamic, deep, composition=None):
        rec = stage_result("report", False, error="no verdict")
        pack.write("report", "report.json", {
            "source": "deterministic_fallback", "verdict": None,
            "phase": "static", "analyst_next": []})
        pack.write("report", "META.json", rec)
        return {**rec, "source": "deterministic_fallback",
                "phase": "static", "analyst_next": [], "verdict": None}

    monkeypatch.setattr(pipeline, "_quick", fake_quick)
    monkeypatch.setattr(pipeline, "_deep", fake_deep)
    monkeypatch.setattr(pipeline, "_yara", fake_yara)
    monkeypatch.setattr(pipeline, "_report", fake_report)
    import hashlib
    sample_sha = hashlib.sha256(sample.read_bytes()).hexdigest()
    monkeypatch.setattr(pipeline, "_build_findings", lambda *a, **k: {
        "schema": "winre-findings/v1", "mode": "agentic", "sha256": sample_sha,
        "run_id": "f" * 32, "ok": True, "verdict": {"level": "unknown"}})
    import winre.compose as compose_mod
    monkeypatch.setattr(compose_mod, "compose_for_sample",
                        lambda *a, **k: {"level": "unknown", "basis": [],
                                         "confidence": "low"})
    import winre.reporting as reporting_mod
    monkeypatch.setattr(reporting_mod, "generate_all", lambda *a, **k: {})
    import winre.manifest as manifest_mod
    monkeypatch.setattr(manifest_mod, "write_pack_manifests",
                        lambda *a, **k: {"ok": True})
    audit_sentinel = {"truly_green": False, "all_green": False,
                      "unmet_expectations": ["synthetic"]}
    monkeypatch.setattr(pipeline.audit_mod, "audit",
                        lambda *a, **k: dict(audit_sentinel))

    res = pipeline.run_pipeline(sample, dry_llm=True, mode="agentic",
                                run_id="f" * 32)
    assert not res.get("aborted")
    # Locate the mode section created by the run.
    section = logs / sample_sha / "agentic"
    assert section.is_dir(), list(logs.rglob("META.json"))
    trace = json.loads((section / "stage_trace.json").read_text(
        encoding="utf-8"))
    by_stage = {row["stage"]: row for row in trace["stages"]}
    for stage in ("intake", "quick", "deep", "dynamic", "yara", "report"):
        meta_path = section / stage / "META.json"
        if not meta_path.is_file():
            continue
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        assert by_stage[stage]["ok"] == bool(meta.get("ok")), (
            f"stage_trace ok differs from {stage}/META ok: "
            f"{by_stage[stage]} vs {meta}")
