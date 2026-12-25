"""Generated YARA compile/Sigma/empty-rule validation (P1-5)."""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path

from winre import pipeline, yara_gen


def _ev(tmp_path: Path, strings: list[str] | None = None) -> Path:
    ev = tmp_path / "pack"
    (ev / "quick").mkdir(parents=True, exist_ok=True)
    (ev / "META.json").write_text(json.dumps({"sha256": "e" * 64}),
                                  encoding="utf-8")
    (ev / "quick" / "quick.json").write_text(json.dumps({
        "evidence": {"strings": {"strings": strings or []}}
    }), encoding="utf-8")
    return ev


def test_valid_rule_compiles_and_records_hash_and_sigma_validity(tmp_path):
    ev = _ev(tmp_path, ["UniqueMarkerAlpha_123", "UniqueMarkerBeta_456"])
    out = tmp_path / "out"
    rep = yara_gen.generate_rules(ev, out)
    assert rep["compiled"] is True
    assert rep["compile_error"] is None
    assert rep["empty_rule"] is False
    assert rep["match_condition"] == "2 of ($s*)"
    assert rep["sigma_valid"] is True
    yar = Path(rep["yara"]).read_bytes()
    import hashlib
    assert rep["rule_sha256"] == hashlib.sha256(yar).hexdigest()
    on_disk = json.loads((out / "rule_report.json").read_text(encoding="utf-8"))
    assert on_disk["compiled"] is True
    assert on_disk["rule_sha256"] == rep["rule_sha256"]


def test_one_string_no_import_is_unsatisfiable_empty_rule(tmp_path):
    ev = _ev(tmp_path, ["OnlyOneMarker_XYZ"])
    rep = yara_gen.generate_rules(ev, tmp_path / "out")
    assert rep["empty_rule"] is True
    assert rep["match_condition"] == "false"
    assert rep["compiled"] is True, rep["compile_error"]
    yar = Path(rep["yara"]).read_text(encoding="utf-8")
    assert "condition:\n        false" in yar


def test_stale_mode_named_rules_are_removed_and_sigma_parses(tmp_path):
    ev = _ev(tmp_path, ["UniqueMarkerAlpha_123", "UniqueMarkerBeta_456"])
    out = tmp_path / "out"
    out.mkdir()
    for ext in (".yar", ".yml"):
        (out / f"CADRE_dynamic{ext}").write_text("stale", encoding="utf-8")
    rep = yara_gen.generate_rules(ev, out)
    assert not (out / "CADRE_dynamic.yar").exists()
    assert not (out / "CADRE_dynamic.yml").exists()
    assert rep["sigma_valid"] is True
    assert (out / f"{rep['rule_id']}.yml").is_file()


def test_mock_compile_failure_fails_yara_stage_and_audit(tmp_path, monkeypatch):
    ev = _ev(tmp_path, ["UniqueMarkerAlpha_123", "UniqueMarkerBeta_456"])
    mod = types.ModuleType("yara")

    class Bad:
        def __init__(self, *a, **k):
            raise RuntimeError("boom syntax error")

    mod.compile = Bad
    monkeypatch.setitem(sys.modules, "yara", mod)
    rep = yara_gen.generate_rules(ev, tmp_path / "out")
    assert rep["compiled"] is False
    assert "boom" in (rep["compile_error"] or "")

    # Stage fails closed with META ok=false.
    from winre.evidence import EvidencePack
    pack = EvidencePack(tmp_path / "logs", "e" * 64, mode="agentic").ensure()
    monkeypatch.setattr(yara_gen, "generate_rules",
                        lambda *a, **k: dict(rep))
    res = pipeline._yara(pack, {}, None)
    assert res["ok"] is False
    meta = json.loads((pack.root / "yara" / "META.json").read_text(
        encoding="utf-8"))
    assert meta["ok"] is False

    # Audit is not green over a failed compile.
    from winre import audit
    audit_res = audit.audit(pack.root)
    assert audit_res["truly_green"] is False
    assert any("failed compilation" in u
               for u in audit_res.get("unmet_expectations") or [])
