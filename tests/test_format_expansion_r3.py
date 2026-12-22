"""Offline format-routing & R3 coverage tests (.NET, DLL --dll-entry, scripts).

Note: Windows 11 guest detonation remains explicitly unsupported in v2.0.0;
supported dynamic detonation targets Windows 10 FlareVM only.
"""
from __future__ import annotations

from pathlib import Path

from winre import agentic, orchestrator
from winre.manifest import classify


def test_dotnet_assembly_routing(tmp_path: Path):
    """A PE with CLR directory magic / session format routes as managed .NET."""
    assert agentic._is_managed_quick({"evidence": {"pe_parse": {"is_dotnet": True}}}) is True
    assert agentic._is_managed_quick({"evidence": {"pe": {"is_dotnet": False}}}) is False


def test_dll_entry_flag_accepted_by_orchestrator():
    """orchestrator CLI accepts --dll-entry for export/ordinal DLL hosting."""
    import subprocess, sys
    proc = subprocess.run(
        [sys.executable, "-m", "winre.orchestrator", "--help"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0
    assert "--dll-entry" in proc.stdout


def test_script_and_document_format_detection(tmp_path: Path):
    """Non-PE script/PDF/ELF inputs classify cleanly without executing them."""
    ps1 = tmp_path / "dropper.ps1"
    ps1.write_text("Write-Host 'benign fixture'\n", encoding="utf-8")
    pdf = tmp_path / "doc.pdf"
    pdf.write_bytes(b"%PDF-1.7\n%%EOF\n")
    elf = tmp_path / "bin.elf"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 60)

    assert orchestrator._sample_format({}, str(pdf)) == "pdf"
    assert orchestrator._sample_format({}, str(elf)) == "elf"
    cat = classify("script_decode.json", stage_name="quick")
    assert isinstance(cat, tuple) and len(cat) == 3
    # Confirm ps1 fixture exists and is not treated as PE/ELF/PDF
    assert orchestrator._sample_format({}, str(ps1)) == "unknown"


def test_retired_v1_flags_and_aliases_removed():
    """v2.0.0 removes --adaptive, --idle-stop-seconds, and legacy --mode ssh."""
    import subprocess, sys
    p_orch = subprocess.run(
        [sys.executable, "-m", "winre.orchestrator", "--help"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert p_orch.returncode == 0
    assert "--adaptive" not in p_orch.stdout
    assert "--idle-stop-seconds" not in p_orch.stdout
    assert "ssh" not in p_orch.stdout.split("--mode")[-1][:40]

    p_pipe = subprocess.run(
        [sys.executable, "-m", "winre.pipeline", "--help"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert p_pipe.returncode == 0
    assert "--adaptive" not in p_pipe.stdout
    assert "--idle-stop-seconds" not in p_pipe.stdout


def test_review_report_does_not_split_on_control_char_in_section_name(tmp_path: Path, monkeypatch):
    """Confuser PE section names may embed ASCII control chars like \\x1d.

    str.splitlines() splits on \\x1d and turns one Markdown line into phantom
    missing/unreferenced claim-review entries; re.split on CR/LF preserves it.
    """
    import hashlib
    import json
    from winre import report_quality

    sha = "a" * 64
    run_id = "run-1"
    rep_dir = tmp_path / "report"
    rep_dir.mkdir(parents=True)
    quick_dir = tmp_path / "quick"
    quick_dir.mkdir(parents=True)
    (quick_dir / "quick.json").write_text(
        json.dumps({"evidence": {"pe": {"sections": [{"name": "O\x19\x1du22a\x7f", "entropy": 7.99}]}}}),
        encoding="utf-8",
    )
    raw_claim = "- Sections: `O\x19\x1du22a\x7f` (entropy 7.99)"
    line = raw_claim + " [E001]"
    report_bytes = (line + "\n").encode("utf-8")
    (rep_dir / "REPORT-TECHNICAL-v3.md").write_bytes(report_bytes)
    (tmp_path / "META.json").write_text(
        json.dumps({"sha256": sha, "run_id": run_id}),
        encoding="utf-8",
    )
    (rep_dir / "evidence-locators.json").write_text(
        json.dumps({
            "sha256": sha,
            "run_id": run_id,
            "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
            "claims": [{"text": raw_claim, "locators": ["E001"]}],
            "locators": {"E001": {"reference": "quick/quick.json#$.evidence.pe.sections[0]"}},
        }),
        encoding="utf-8",
    )

    from winre import llm_client
    monkeypatch.setattr(llm_client, "API_KEY", "")
    monkeypatch.setattr(llm_client, "BASE_URL", "https://example.invalid")

    res = report_quality.review_report(tmp_path, enabled=True)
    by_status = res.get("by_status") or {}
    assert "missing-visible-report-claim" not in by_status, res
    assert "unreferenced-report-claim" not in by_status, res


def test_build_report_keeps_xor_candidate_sibling_fields(tmp_path: Path):
    """Regression: _narrow_reference must not strip mode/key/offset from a compact row."""
    import json
    from winre import reporting

    sha = "b" * 64
    run_id = "run-xor"
    (tmp_path / "intake").mkdir(parents=True)
    (tmp_path / "quick").mkdir(parents=True)
    (tmp_path / "deep").mkdir(parents=True)
    (tmp_path / "report").mkdir(parents=True)
    (tmp_path / "META.json").write_text(
        json.dumps({"sha256": sha, "run_id": run_id, "mode": "agentic", "pack_mode": "agentic"}),
        encoding="utf-8",
    )
    (tmp_path / "intake" / "intake.json").write_text(
        json.dumps({"sha256": sha, "file": "s.exe", "size": 100, "format": "pe", "run_id": run_id}),
        encoding="utf-8",
    )
    (tmp_path / "quick" / "quick.json").write_text(
        json.dumps({
            "run_id": run_id,
            "evidence": {
                "xor_string_search": {
                    "ok": True,
                    "candidates": [
                        {"offset": 77, "mode": "xor", "key": 1, "string": "Uihr!qsnfs`l!b`oonu"}
                    ],
                }
            },
        }),
        encoding="utf-8",
    )
    (tmp_path / "deep" / "deep.json").write_text(
        json.dumps({"run_id": run_id, "agent": {"source": "llm", "verdict": {"verdict": "suspicious"}}}),
        encoding="utf-8",
    )
    (tmp_path / "composite.json").write_text(
        json.dumps({"level": "suspicious", "confidence": "medium", "basis": [], "sources": {}}),
        encoding="utf-8",
    )
    reporting.build_report_v3(tmp_path, review_claims=False)
    loc = json.loads((tmp_path / "report" / "evidence-locators.json").read_text(encoding="utf-8"))
    refs = [v.get("reference", "") for v in (loc.get("locators") or {}).values()]
    assert any(r.endswith("xor_string_search.candidates[0]") for r in refs), refs
    assert not any(r.endswith("xor_string_search.candidates[0].string") for r in refs), refs
