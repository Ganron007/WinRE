"""Compose floor, dynamic-benign protection and YARA hit parsing (P1-1)."""
from __future__ import annotations

import json
from pathlib import Path

from winre import audit, compose
from winre import findings as F
from winre.finding_parts import static_dbg


def _f(mode, level, conf="medium", basis=None, findings=None):
    return {"mode": mode, "run_id": "r" * 32,
            "verdict": {"level": level, "confidence": conf,
                        "basis": basis or [f"{mode}:x"]},
            "findings": findings or {}}


def test_dynamic_benign_cannot_clear_static_malicious_and_records_conflict():
    out = compose.compose({"static": _f("static", "malicious"),
                           "dynamic": _f("dynamic", "benign", conf="high")})
    assert out["level"] == "malicious"
    assert out["deciding_mode"] == "static"
    assert any(c.get("kind") == "downgrade" and "dynamic" in (c.get("from"), c.get("to"))
               for c in out["conflicts"])


def test_dynamic_suspicious_downgrading_static_malicious_is_flagged():
    out = compose.compose({"static": _f("static", "malicious"),
                           "dynamic": _f("dynamic", "suspicious")})
    assert out["level"] == "suspicious"
    down = [c for c in out["conflicts"]
            if c.get("kind") == "downgrade" and "dynamic" in (c.get("from"), c.get("to"))]
    assert down, out["conflicts"]
    assert down[0]["levels"] == ["malicious", "suspicious"]


def test_dynamic_only_curated_hit_sets_floor_in_dynamic_findings(tmp_path):
    sha = "a" * 64
    root = tmp_path / sha / "dynamic"
    dyn = root / "dynamic"
    dyn.mkdir(parents=True)
    (root / "quick").mkdir()
    (root / "quick" / "quick.json").write_text(json.dumps({
        "evidence": {"yarascan": {
            "high_signal": ["EvilFamily_Loader /samples/x.exe"],
            "auto_generated": ["CADRE_v2_auto /x"],
        }}
    }), encoding="utf-8")
    (dyn / "META.json").write_text(json.dumps({
        "ok": True, "detonation_ran": True, "sample_pid": 1}),
        encoding="utf-8")
    (dyn / "STAGE.json").write_text(json.dumps({
        "ok": True, "detonation_ran": True, "sample_pid": 1}),
        encoding="utf-8")
    res = F.dynamic_findings(root, sha=sha)
    floor = res["findings"]["curated_yara_floor"]
    assert floor["applied"] is True
    assert floor["rules"] == ["EvilFamily_Loader /samples/x.exe"]
    out = compose.compose({"dynamic": res})
    assert out["level"] == "malicious"
    assert out["curated_yara_floor"]["applied"] is True


def test_static_findings_parses_string_and_dict_yara_hits(tmp_path):
    root = tmp_path / ("b" * 64) / "static"
    (root / "quick").mkdir(parents=True)
    (root / "deep").mkdir()
    (root / "quick" / "quick.json").write_text(json.dumps({
        "evidence": {"yarascan": {
            "hits": ["EvilFamily_Loader /x.exe", "AutoRule /x.exe"],
            "high_signal": ["EvilFamily_Loader /x.exe"],
            "auto_generated": ["AutoRule /x.exe"],
        }}
    }), encoding="utf-8")
    res = static_dbg.static_findings(root, sha="b" * 64)
    hits = {h["id"]: h for h in res["findings"]["yara"]}
    assert hits["EvilFamily_Loader"]["reliability"] == 80
    assert hits["AutoRule"]["reliability"] == 35
    assert res["findings"]["curated_yara_floor"]["applied"] is True
    assert res["verdict"]["level"] == "malicious"


def test_audit_independently_requires_curated_floor_malicious(tmp_path):
    from winre.evidence import EvidencePack

    sha = "c" * 64
    pack = EvidencePack(tmp_path, sha, mode="agentic").ensure()
    pack.write("quick", "quick.json", {
        "evidence": {"yarascan": {
            "high_signal": ["EvilFamily_Loader /x.exe"],
        }}, "verdict": "unknown"})
    (pack.root / "composite.json").write_text(json.dumps({
        "level": "suspicious", "confidence": "low", "basis": [],
        "deciding_mode": "agentic", "run_id": "d" * 32,
        "curated_yara_floor": {"applied": False},
    }), encoding="utf-8")
    res = audit.audit(pack.root)
    assert res["truly_green"] is False
    assert any("curated-YARA malicious floor" in u
               for u in res.get("unmet_expectations") or [])
