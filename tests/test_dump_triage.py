"""Bounded, cached, classified dump triage (P0-2 / audit gate)."""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path

from winre import findings as F
from winre import memory_classifier as mc
from winre.finding_parts import static_dbg
from winre.finding_parts import dynamic as dyn_mod


def _rules_dir(tmp_path: Path) -> Path:
    d = tmp_path / "rules"
    d.mkdir(exist_ok=True)
    (d / "probe.yar").write_text("rule probe { condition: false }\n",
                                 encoding="utf-8")
    return d


def _fake_yara(monkeypatch, match):
    mod = types.ModuleType("yara")

    class Rules:
        def match(self, path, timeout=0):
            return match(path, timeout)

    class YaraError(Exception):
        pass

    def compile(*, filepaths):
        return Rules()

    mod.compile = compile
    mod.Rules = Rules
    mod.Error = YaraError
    monkeypatch.setitem(sys.modules, "yara", mod)


def _dyn_pack(tmp_path: Path, sha: str = "a" * 64):
    root = tmp_path / sha / "dynamic"
    dyn = root / "dynamic"
    (dyn / "memory").mkdir(parents=True)
    (root / "quick").mkdir(parents=True)
    (root / "quick" / "quick.json").write_text(
        json.dumps({"evidence": {}}), encoding="utf-8")
    (dyn / "META.json").write_text(
        json.dumps({"ok": True, "detonation_ran": True, "sample_pid": 1}),
        encoding="utf-8")
    return root, dyn


def test_minidump_cap_and_cache_and_no_os_frida_scan(tmp_path, monkeypatch):
    root, dyn = _dyn_pack(tmp_path)
    mem = dyn / "memory"
    (mem / "sample_late.dmp").write_bytes(b"MDMP" + b"\x00" * 64)
    (mem / "sample_early.dmp").write_bytes(b"MDMP" + b"\x01" * 64)
    fake_os = mem / "72630000.ws2_32.dll"
    fake_os.write_bytes(b"MZ" + b"\x00" * 32)

    static_dbg._TRIAGE_CACHE.clear()
    scanned: list[str] = []

    def match(path, timeout):
        scanned.append(Path(path).name)
        return []

    _fake_yara(monkeypatch, match)
    monkeypatch.setattr(static_dbg, "_yara_rules_dir",
                        lambda: _rules_dir(tmp_path))

    manifest = mc.discover_artifacts(root, dyn)
    assert [p for p in (r["path"] for r in manifest["excluded_artifacts"])
            if "ws2_32.dll" in p]
    out = static_dbg._triage_dumps(
        dyn, [], memory_manifest=manifest, run_id="r1", sha="a" * 64)
    assert out["ran"] is True
    assert out["candidates_total"] == 1, out
    assert out["candidate_kinds"] == ["memory_minidump"]
    assert scanned == ["sample_late.dmp"]
    assert "ws2_32.dll" not in scanned
    # report rebuild with identical manifest signature reuses the cached scan.
    out2 = static_dbg._triage_dumps(
        dyn, [], memory_manifest=manifest, run_id="r1", sha="a" * 64)
    assert out2.get("cached") is True
    assert scanned == ["sample_late.dmp"]


def test_timeout_is_recorded_and_short_circuits(tmp_path, monkeypatch):
    root, dyn = _dyn_pack(tmp_path, "b" * 64)
    mem = dyn / "memory"
    (mem / "a.shc").write_bytes(b"\x90" * 64)
    (mem / "b.shc").write_bytes(b"\x90" * 64)

    static_dbg._TRIAGE_CACHE.clear()
    calls = []

    def match(path, timeout):
        calls.append((Path(path).name, timeout))
        raise TimeoutError("yara timeout")

    _fake_yara(monkeypatch, match)
    monkeypatch.setattr(static_dbg, "_yara_rules_dir",
                        lambda: _rules_dir(tmp_path))
    manifest = mc.discover_artifacts(root, dyn)
    out = static_dbg._triage_dumps(
        dyn, [], memory_manifest=manifest, run_id="r-timeout",
        sha="b" * 64)
    assert out["ran"] is True
    assert out["timed_out"] is True
    assert len(calls) == 1, "timeout must break the outer loop"
    assert "not 'no hits'" in (out.get("note") or "")

    # Findings surface the timeout as a limitation.
    orig = dyn_mod._triage_dumps
    try:
        dyn_mod._triage_dumps = lambda *a, **k: dict(out)
        res = dyn_mod.dynamic_findings(root, sha="b" * 64)
    finally:
        dyn_mod._triage_dumps = orig
    assert any("triage hit its wall/time budget" in x
               for x in res["limitations"])


def test_audit_marks_timed_out_triage_as_unmet(tmp_path):
    from winre import audit
    from winre.evidence import EvidencePack

    sha = "c" * 64
    pack = EvidencePack(tmp_path, sha, mode="agentic").ensure()
    (pack.root / "findings.json").write_text(json.dumps({
        "schema": "winre-findings/v1", "mode": "agentic", "sha256": sha,
        "ok": True,
        "findings": {"memory": {"triage": {"ran": True, "timed_out": True},
                                "memory_minidumps": 2, "dumps": 2}},
    }), encoding="utf-8")
    res = audit.audit(pack.root)
    assert res["truly_green"] is False
    assert any("memory dump YARA triage timed out" in x
               for x in res.get("unmet_expectations") or [])
