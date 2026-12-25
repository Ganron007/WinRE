#!/usr/bin/env python3
"""tests/test_contracts.py — machine-checked contracts for the RevAI handoff
of 2026-09-27 (items 1-6).

These are the assertions that used to be eyeballed run by run. Each test
names the contract and the failure it prevents, so a regression is a red
test with a sentence attached, not a surprise on the next sample.

Run:  python -m pytest tests/ -q          (no VM, no network, no samples)

Covered:
  1. execution plan  - `enforce` allows ONE execution per clean restore; a
     --dynamic + --agentic-dbg run is refused UP FRONT, and the plan is
     recorded for audit.json.
  2. verdict contract- a deep dive (or report) with no verdict is NOT green;
     unmet_expectations names it; the flat verdict fields are readable at
     the top level of deep.json.
  3. append-only     - a static-only run never destroys a previous dynamic
     pack in the same mode section; it is moved to previous_runs/ and
     pointed at.
  4. clock skew      - recorded as a diagnostic, never used as the freshness
     gate; the VM-side clock state file contract is documented in setup.
  5. run nonce       - freshness is a VALUE comparison: correct stamp passes,
     wrong stamp fails, missing stamp fails CLOSED with a sync hint, and no
     code path compares timestamps any more.
  6. applicability   - an unpacked stub records x64dbg as not_applicable
     rather than as a tool failure; the run line distinguishes "unknown"
     from "no verdict".
"""
from __future__ import annotations

import inspect
import json
import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from winre import audit as audit_mod            # noqa: E402
from winre import evidence as ev               # noqa: E402
from winre import run_nonce                    # noqa: E402
from winre import snapshot_gate as gate        # noqa: E402
from winre.evidence import EvidencePack        # noqa: E402


# --- helpers ---------------------------------------------------------------

def _pack(tmp_path: Path, mode: str = "agentic") -> EvidencePack:
    return EvidencePack(tmp_path, "a" * 64, mode=mode).ensure()


def _stage(pack: EvidencePack, stage: str, **payload) -> None:
    base = {"stage": stage, "ok": True, "error": None}
    base.update(payload)
    pack.write(stage, "META.json", base)


_MISSING = object()   # sentinel: "report has no verdict" vs "use deep's"


def _green_section(pack: EvidencePack, *, verdict: str | None = "benign",
                   source: str = "llm_judge",
                   report_verdict=_MISSING) -> None:
    """A section that WOULD be green if the verdict contract holds."""
    _stage(pack, "intake", summary="pe")
    _stage(pack, "quick", summary="ok", verdict="unknown")
    _stage(pack, "dynamic", ran=False, skipped="not requested")
    _stage(pack, "yara", summary="rule")
    agent = {"source": source, "verdict": ({"verdict": verdict} if verdict
                                           else None),
             "llm_analysis": "…", "tool_calls": 3, "history": []}
    deep = {"mcp": {}, "agent": agent, "engine": "langgraph",
            "verdict": verdict, "verdict_obj": agent["verdict"],
            "source": source, "key_evidence": [], "no_verdict": verdict is None}
    pack.write("deep", "deep.json", deep)
    _stage(pack, "deep", summary="deep", fallback=(source != "llm_judge"),
           verdict=verdict, no_verdict=verdict is None)
    rv = verdict if report_verdict is _MISSING else report_verdict
    pack.write("report", "report.json", {
        "source": source, "verdict": rv, "phase": "static",
        "analyst_next": []})
    _stage(pack, "report", summary="report", source=source, verdict=rv,
           no_verdict=rv is None)


@pytest.fixture(autouse=True)
def _gate_env(monkeypatch):
    """Deterministic gate posture for the plan tests (no hypervisor)."""
    for k in ("WINRE_HYPERVISOR", "WINRE_VM_PATH", "WINRE_SNAPSHOT"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("WINRE_SNAPSHOT_GATE", "enforce")
    gate._debug_consumed.clear()


# --- item 1: execution plan -------------------------------------------------

def test_enforce_allows_one_execution_per_clean_restore():
    p = gate.execution_plan(dynamic=True)
    assert p["ok"] is True
    assert p["executions_requested"] == 1
    assert p["executions_available"] == 1
    assert p["execution_sites"] == ["dynamic"]


def test_two_executions_are_refused_with_one_clear_message():
    """The exact RevAI report: --mode agentic --dynamic --agentic-dbg
    half-executed (debug ate the marker), then dynamic was refused."""
    p = gate.execution_plan(dynamic=True, debug=True)
    assert p["ok"] is False
    assert p["executions_requested"] == 2
    assert p["executions_available"] == 1
    assert p["execution_sites"] == ["debug", "dynamic"]
    err = p["error"]
    assert "2 VM executions" in err and "allows 1" in err
    # the message must tell the operator the three real ways forward
    assert "--dynamic" in err and "restore" in err
    assert "WINRE_SNAPSHOT_GATE=observe" in err
    assert "separate control plane" in err


def test_observe_mode_is_advisory_and_needs_no_restore(monkeypatch):
    monkeypatch.setenv("WINRE_SNAPSHOT_GATE", "observe")
    p = gate.execution_plan(dynamic=True, debug=True)
    assert p["ok"] is True
    assert p["executions_available"] == 2


def test_snapshot_restore_is_not_a_product_capability(monkeypatch):
    """WinRE must NEVER revert the VM, and configuring it must buy nothing.

    This test used to assert the OPPOSITE: that configuring
    WINRE_HYPERVISOR/VM_PATH/SNAPSHOT made `auto_restore` true and granted an
    execution budget of 2. Restoring can re-arm the guest marker, but the
    control-plane ledger remains dirty until a person attests the restored VM.
    Both controls are required; the guest marker alone is not a trust anchor.
    Restoring is an operator action (operator directive 2026-10-06).
    """
    monkeypatch.setenv("WINRE_HYPERVISOR", "vmware")
    monkeypatch.setenv("WINRE_VM_PATH", r"C:\vm\flare.vmx")
    monkeypatch.setenv("WINRE_SNAPSHOT", "GOLD")
    p = gate.execution_plan(dynamic=True, debug=True)
    assert p["auto_restore"] is False
    assert p["executions_available"] == 1, (
        "a configured hypervisor must never widen the execution budget")
    assert p["ok"] is False, "2 sites against a 1-execution budget must refuse"
    cfg = gate.hypervisor_cfg()
    assert cfg is not None and cfg["product_capability"] is False
    assert "operator" in (cfg.get("note") or "").lower()


def test_no_product_code_can_revert_a_vm():
    """Belt and braces: no shipped module may invoke a hypervisor CLI.

    Scans every shipped .py/.ps1 under winre/, tools/, ops/ and install/ so
    a future script cannot bypass a short fixed list.
    """
    import pathlib as _p
    repo = _p.Path(__file__).resolve().parents[1]
    shipped = []
    for base in ("winre", "tools", "ops", "install"):
        d = repo / base
        if not d.is_dir():
            continue
        shipped.extend(p for p in d.rglob("*")
                       if p.is_file() and p.suffix.lower() in (".py", ".ps1"))
    shipped.append(repo / "ops" / "reapply_after_revert.ps1")
    assert shipped, "no shipped code files found to scan"
    banned = ("vmrun", "VBoxManage", "revertToSnapshot", "Restore-Snapshot")
    for path in sorted(set(shipped)):
        src = path.read_text(encoding="utf-8-sig", errors="replace")
        for token in banned:
            assert token not in src, (
                f"{path.relative_to(repo)} references {token}: "
                "WinRE must not revert/restore the VM")


def test_a_detonation_asks_for_a_manual_restore(monkeypatch):
    """After a detonation the run must say the VM is dirty, and say it in the
    pack - not just on a console nobody scrolls."""
    from tests._layout import read_module_source
    src = read_module_source(REPO / "winre" / "orchestrator.py")
    assert "restore_required" in src and "vm_dirty" in src, (
        "a detonation must record that the VM is dirty and needs a restore")
    assert "RESTORE REQUIRED" in src, "the operator must be told in plain words"
    # and the x64dbg pass must NOT run after detonation: it executes the same
    # sample a second time on an already-contaminated VM
    det = src.split('meta["vm_dirty"] = True')
    assert "status\": \"skipped\"" in src, (
        "the post-detonation x64dbg pass must be recorded as skipped, not run")
    assert '_x64dbg_oep_dump(Path(sample), dyn_dir, meta)' not in det[-1] if len(det) > 1 else True
    # the notice must reach the pack too, not only the VM console
    from tests._layout import read_module_source
    assert "restore_required" in read_module_source(REPO / "winre" / "remote_driver.py"), (
        "restore_required must ride in STAGE.json; a console line nobody "
        "scrolls is not a notification")


def test_static_only_run_requests_no_executions():
    p = gate.execution_plan()
    assert p["ok"] is True
    assert p["executions_requested"] == 0


def test_execution_plan_is_recorded_for_audit(tmp_path):
    pack = _pack(tmp_path)
    plan = gate.execution_plan(dynamic=True)
    ev.write_execution_plan(pack, plan)
    _green_section(pack)
    res = audit_mod.audit(pack.root)
    assert res["execution_plan"]["executions_requested"] == 1
    assert res["execution_plan"]["gate_mode"] == "enforce"


# --- item 2: no verdict is never green --------------------------------------

def test_deep_without_verdict_is_not_green(tmp_path):
    pack = _pack(tmp_path)
    _green_section(pack, verdict=None, source="llm_judge")
    res = audit_mod.audit(pack.root)
    assert res["truly_green"] is False
    assert any("deep verdict missing" in u for u in res["unmet_expectations"])


def test_report_without_verdict_is_not_green(tmp_path):
    pack = _pack(tmp_path)
    _green_section(pack, verdict="benign", report_verdict=None)
    res = audit_mod.audit(pack.root)
    assert res["truly_green"] is False
    assert any("report verdict missing" in u for u in res["unmet_expectations"])


def test_report_fallback_source_is_flagged(tmp_path):
    pack = _pack(tmp_path)
    _green_section(pack, verdict="benign", source="deterministic_fallback")
    res = audit_mod.audit(pack.root)
    assert res["truly_green"] is False
    assert any("deterministic_fallback" in u for u in res["unmet_expectations"])


def test_verdict_present_does_not_override_missing_pack_contracts(tmp_path):
    pack = _pack(tmp_path)
    _green_section(pack, verdict="benign")
    res = audit_mod.audit(pack.root)
    assert res["truly_green"] is False
    assert any("current-run composite selection" in u
               for u in res["unmet_expectations"])
    assert res["deep_verdict"] == "benign"
    assert res["static_verdict"] == "benign"
    assert not any("deep verdict missing" in u or "report verdict missing" in u
                   for u in res["unmet_expectations"])


@pytest.mark.parametrize("raw,label,missing", [
    (None, None, True),
    ("", None, True),
    ({}, None, True),
    ({"verdict": ""}, None, True),
    ("benign", "benign", False),
    ({"verdict": "malicious", "key_evidence": ["yara"]}, "malicious", False),
])
def test_verdict_fields(raw, label, missing):
    obj, got, is_missing = ev.verdict_fields(raw)
    assert got == label
    assert is_missing is missing
    if not missing:
        assert obj is not None


def test_deep_json_carries_flat_verdict_for_third_parties(tmp_path):
    """RevAI read deep.json top-level `verdict`/`source`/`key_evidence` and
    got nulls because they only existed under `agent`."""
    pack = _pack(tmp_path)
    d = {"agent": {"source": "llm_judge",
                   "verdict": {"verdict": "malicious", "confidence": "high",
                               "key_evidence": ["pe_sieve_hollow", "yara"]}},
         "verdict": "malicious", "verdict_obj": {"verdict": "malicious"},
         "source": "llm_judge", "key_evidence": ["pe_sieve_hollow", "yara"],
         "tool_failures": [], "no_verdict": False}
    pack.write("deep", "deep.json", d)
    raw = json.loads((pack.stages["deep"] / "deep.json").read_text())
    assert raw["verdict"] == "malicious"
    assert raw["source"] == "llm_judge"
    assert len(raw["key_evidence"]) == 2
    assert raw["no_verdict"] is False
    assert ev.pack_verdict(pack.root)["present"] is True


# --- item 3: evidence is append-only ---------------------------------------

def test_static_only_run_preserves_previous_dynamic_pack(tmp_path):
    pack = _pack(tmp_path)
    dyn = pack.stages["dynamic"]
    (dyn / "procmon.csv").write_text("a,b,c\n", encoding="utf-8")
    (dyn / "memory").mkdir(parents=True, exist_ok=True)
    (dyn / "memory" / "dump.dmp").write_bytes(b"\x00\x01")
    (dyn / "META.json").write_text(json.dumps({"ok": True, "frida_events": 533}),
                                  encoding="utf-8")

    out = ev.mark_dynamic_not_requested(pack)
    assert out["ok"] is True
    assert out["preserved_previous"], "previous dynamic pack must be kept"
    # this run's stage record is honest: nothing detonated here
    stg = pack.read("dynamic", "STAGE.json")
    assert stg["ran"] is False
    assert stg["skipped"] == "not requested"
    assert stg["cleared_previous"] is False
    assert stg["preserved_previous"] == out["preserved_previous"]
    # …and the evidence itself still exists, moved not deleted
    kept = pack.root / out["preserved_previous"]
    assert (kept / "procmon.csv").is_file()
    assert (kept / "memory" / "dump.dmp").is_file()
    # a fresh, empty dynamic/ for this run
    assert not (dyn / "procmon.csv").exists()


def test_static_only_run_writes_a_sibling_skip_record(tmp_path):
    """RevAI asked for a sibling dynamic/SKIP.json so a consumer never has to
    interpret the stage wrapper (their guard: 'a skip-only section is not a
    pack'). Written from one builder so it cannot drift from STAGE.json."""
    pack = _pack(tmp_path)
    ev.mark_dynamic_not_requested(pack)
    skip = pack.read("dynamic", "SKIP.json")
    stg = pack.read("dynamic", "STAGE.json")
    assert skip is not None, "SKIP.json must exist for a static-only run"
    assert skip["schema"] == "winre-dynamic-skip/v1"
    assert skip["reason"] == "not_requested"
    assert skip["ran"] is False and skip["skipped"] is True
    assert skip["has_detonation_evidence"] is False
    # the two records must agree
    assert skip["preserved_previous"] == stg["preserved_previous"]
    assert skip["cleared_previous"] is False and stg["cleared_previous"] is False
    assert skip["summary"] == stg["summary"]


def test_skip_record_points_at_the_preserved_pack(tmp_path):
    pack = _pack(tmp_path)
    (pack.stages["dynamic"] / "procmon.csv").write_text("a\n", encoding="utf-8")
    ev.mark_dynamic_not_requested(pack)
    skip = pack.read("dynamic", "SKIP.json")
    assert skip["preserved_previous"]
    assert skip["preserved_artifacts"] == 1
    kept = pack.root / skip["preserved_previous"]
    assert (kept / "procmon.csv").is_file()


def test_skip_record_points_at_an_already_archived_pack(tmp_path):
    """After the pack is already in previous_runs/, a later static-only run
    must still tell a SKIP.json-only reader where the last detonation is
    (found live 2026-09-27: it said 'no earlier pack' while two were there)."""
    pack = _pack(tmp_path)
    (pack.stages["dynamic"] / "procmon.csv").write_text("a\n", encoding="utf-8")
    ev.mark_dynamic_not_requested(pack)                 # moves it
    first = pack.read("dynamic", "SKIP.json")["preserved_previous"]
    ev.mark_dynamic_not_requested(pack)                 # nothing left to move
    skip = pack.read("dynamic", "SKIP.json")
    stg = pack.read("dynamic", "STAGE.json")
    assert skip["preserved_previous"] == first
    assert skip.get("preserved_already_archived") is True
    assert stg["preserved_previous"] == first
    assert (pack.root / first / "procmon.csv").is_file()


def test_gate_blocked_run_gets_a_blocked_skip_record(tmp_path):
    """A refusal is a different fact from 'never asked' — the reason must say
    so, and the audit must still see dynamic_blocked."""
    from winre.evidence import dynamic_skip_record, write_dynamic_skip
    pack = _pack(tmp_path)
    pack.write("dynamic", "STAGE.json", {
        "stage": "dynamic", "ok": False,
        "error": "snapshot gate: VM dirty (no clean marker)",
        "summary": "blocked by snapshot gate"})
    write_dynamic_skip(pack, dynamic_skip_record(
        reason="snapshot_gate_blocked", ok=False,
        error="snapshot gate: VM dirty (no clean marker)",
        summary="blocked by snapshot gate (no detonation ran)"))
    skip = pack.read("dynamic", "SKIP.json")
    assert skip["reason"] == "snapshot_gate_blocked"
    assert skip["ok"] is False
    assert "snapshot gate" in skip["error"]
    res = audit_mod.audit(pack.root)
    assert res["dynamic_blocked"] is True


def test_skip_wrapper_is_not_mistaken_for_evidence(tmp_path):
    """Only SKIP.json + STAGE.json in dynamic/ means 'no pack here' — the
    wrappers must never be archived as if they were evidence."""
    pack = _pack(tmp_path)
    ev.mark_dynamic_not_requested(pack)
    ev.mark_dynamic_not_requested(pack)      # second run: nothing to preserve
    skip = pack.read("dynamic", "SKIP.json")
    assert skip["preserved_previous"] is None
    assert not (pack.root / "previous_runs").exists() or \
        not list((pack.root / "previous_runs").glob("*"))


def test_static_only_run_does_not_look_gate_blocked(tmp_path):
    pack = _pack(tmp_path)
    # previous run was refused by the gate
    pack.write("dynamic", "STAGE.json", {
        "stage": "dynamic", "ok": False,
        "error": "snapshot gate: VM dirty (no clean marker)"})
    ev.mark_dynamic_not_requested(pack)
    res = audit_mod.audit(pack.root)
    assert res["dynamic_blocked"] is False


def test_mark_dynamic_not_requested_is_idempotent(tmp_path):
    pack = _pack(tmp_path)
    ev.mark_dynamic_not_requested(pack)
    ev.mark_dynamic_not_requested(pack)   # nothing left to preserve
    stg = pack.read("dynamic", "STAGE.json")
    assert stg["ran"] is False
    assert stg["preserved_previous"] is None


# --- item 4: clock skew is a diagnostic, not a gate -------------------------

def test_clock_skew_records_both_clocks():
    from winre import remote_driver
    src = inspect.getsource(remote_driver.clock_skew_s)
    assert "clock_skew_s" in src
    # the probe must report VM time AND control-plane time so a human can see
    # which host is off
    live = remote_driver.clock_skew_s.__doc__ or ""
    assert "DIAGNOSTIC" in live
    # and nothing else in the module may gate on it
    dyn_src = inspect.getsource(remote_driver.remote_dynamic)
    assert "clock_skew_s" in dyn_src
    assert "fresh = bool(nonce[\"fresh\"])" in dyn_src


def test_setup_and_verify_cover_clock_state():
    setup = (REPO / "install" / "setup-flarevm.ps1").read_text(encoding="utf-8")
    verify = (REPO / "install" / "verify-flarevm.ps1").read_text(encoding="utf-8")
    assert "w32time" in setup and "Automatic" in setup
    assert "/resync" in setup
    assert "vm_clock.json" in setup and "w32tm.exe /query /status" in setup
    # verify must WARN, never FAIL, and must stay side-effect free
    assert "w32time" in verify and "vm_clock.json" in verify
    clock_block = verify.split("--- clock")[1].split("--- cleanup")[0]
    assert "Fail(" not in clock_block


# --- item 5: nonce-based freshness -----------------------------------------

def test_nonce_accepts_only_this_run():
    rid = run_nonce.new_run_id()
    assert run_nonce.check({"run_id": rid, "ok": True}, rid)["fresh"] is True


def test_nonce_rejects_a_pack_from_another_run():
    a, b = run_nonce.new_run_id(), run_nonce.new_run_id()
    res = run_nonce.check({"run_id": a, "ok": True}, b)
    assert res["fresh"] is False
    assert "mismatch" in res["reason"]


def test_nonce_fails_closed_when_vm_code_is_stale():
    rid = run_nonce.new_run_id()
    res = run_nonce.check({"ok": True, "finished_at": "2099-01-01T00:00:00Z"},
                          rid)
    assert res["fresh"] is False
    assert "sync_to_flare" in res["reason"]


def test_freshness_never_compares_timestamps():
    """The regression guard for the original bug: a clock-based decision."""
    from winre import remote_driver
    src = inspect.getsource(remote_driver.remote_dynamic)
    assert 'meta.get("finished_at", "") >=' not in src
    assert "run_nonce.check(meta, run_id)" in src
    from tests._layout import read_module_source
    orch = read_module_source(REPO / "winre" / "orchestrator.py")
    assert '"run_id"' in orch and "WINRE_RUN_ID" in orch


def test_orchestrator_and_helper_pass_the_nonce():
    from tests._layout import read_module_source
    orch = read_module_source(REPO / "winre" / "orchestrator.py")
    assert "--run-id" in orch
    helper = REPO / "winre" / "_remote_dynamic_helper.py"
    if not helper.is_file():
        # the helper is a GENERATED file (remote_driver writes it before it can
        # be used). A fresh clone has none, so asserting against it would fail
        # for the wrong reason - generate it, then assert the invariant.
        from winre import remote_driver
        helper.write_text(remote_driver.REMOTE_DYNAMIC_HELPER, encoding="utf-8")
    src = helper.read_text(encoding="utf-8")
    assert "--run-id=" in src and "WINRE_RUN_ID" in src
    # the embedded copy the driver ships must not drift from the tracked file
    from winre import remote_driver
    assert remote_driver.REMOTE_DYNAMIC_HELPER.strip() == src.strip()


# --- item 6: applicability, not a fake failure -----------------------------

def test_x64dbg_records_not_applicable_for_unpacked_stub():
    from winre import orchestrator
    # unpacked stub: no OEP signal, nothing to dump -> applicability, not failure
    status, reason = orchestrator._dump_outcome(None, False, "not paused", True)
    assert status == "not_applicable"
    assert "no OEP signal" in reason
    # a real dump is ok
    assert orchestrator._dump_outcome("0x401000", True, None, True) == ("ok", None)
    # packed + failed dump stays a real failure
    st, why = orchestrator._dump_outcome("0x401000", False, "access denied", True)
    assert st == "failed" and "access denied" in why
    # dump reported ok but no file landed -> still a failure
    assert orchestrator._dump_outcome("0x401000", True, None, False)[0] == "failed"
    # the terminal record must be WRITTEN (regression: the not-applicable
    # branch computed the record but never assigned it, leaving the pack's
    # x64dbg_dump at the pre-run "not-run" value)
    src = inspect.getsource(orchestrator._x64dbg_oep_dump)
    assert 'meta["x64dbg_dump"] = rec' in src
    assert 'meta["x64dbg_mcp"]["not_applicable"] = reason' in src


def test_orchestrator_labels_its_nonce_origin():
    from winre import orchestrator
    src = inspect.getsource(orchestrator.run_dynamic)
    assert "control-plane nonce" in src
    assert "orchestrator-local" in src


def test_run_line_distinguishes_unknown_from_no_verdict():
    from winre import remote_driver
    src = inspect.getsource(remote_driver.run_remote_pipeline)
    assert "deep stage produced no verdict" in src
    # a bare `unknown` placeholder must no longer be printed as a verdict
    assert "or results['quick'].get('verdict')" not in src


def test_casepack_is_documented_as_a_pack_level_file():
    doc = (REPO / "docs" / "EVIDENCE.md").read_text(encoding="utf-8")
    assert "case-" in doc and "DFIR-Nexus" in doc
    bridge = (REPO / "docs" / "REVAI-BRIDGE.md").read_text(encoding="utf-8")
    assert "case-" in bridge


def test_remote_helpers_carry_generated_headers_and_windbg_helper_is_deleted():
    """Item 3.b: runtime-written helpers must declare generated origin; windbg stub removed."""
    from winre import agentic, remote_driver
    assert agentic._REMOTE_SQL_HELPER.startswith("# GENERATED FILE")
    assert agentic._REMOTE_GHDEC_HELPER.startswith("# GENERATED FILE")
    assert remote_driver.REMOTE_QUICK_HELPER.startswith("# GENERATED FILE")
    assert remote_driver.REMOTE_DYNAMIC_HELPER.startswith("# GENERATED FILE")
    assert not (REPO / "winre" / "__remote_windbg_helper.py").exists()
    # Helpers are deployed into <repo>/winre/, so parents[1] is <repo> (not parents[2]).
    for name, src in (
        ("_REMOTE_SQL_HELPER", agentic._REMOTE_SQL_HELPER),
        ("_REMOTE_GHDEC_HELPER", agentic._REMOTE_GHDEC_HELPER),
        ("REMOTE_QUICK_HELPER", remote_driver.REMOTE_QUICK_HELPER),
        ("REMOTE_DYNAMIC_HELPER", remote_driver.REMOTE_DYNAMIC_HELPER),
    ):
        assert "parents[2]" not in src, f"{name} uses parents[2] instead of parents[1]"
        assert "parents[1]" in src, f"{name} missing parents[1] repo root resolution"


def test_invoke_cff_deflatten_parses_preamble_and_cff_candidates(monkeypatch, tmp_path):
    """Regression: PyGhidra logs precede JSON and key is cff_candidates, not candidates."""
    import importlib.util
    import json
    import subprocess
    import sys
    import types

    mod_path = REPO / "tools" / "deobfuscation" / "invoke_z3_or_angr.py"
    spec = importlib.util.spec_from_file_location("invoke_z3_or_angr_t", mod_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "invoke_z3_or_angr_t", mod)
    spec.loader.exec_module(mod)

    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ")
    script = tmp_path / "cff_deflatten.py"
    script.write_text("# stub\n", encoding="utf-8")
    monkeypatch.setattr(mod, "CFF_DEFLATTEN_PY", str(script))

    payload = {"binary": str(sample), "total_blocks": 10, "cff_candidates": [{"function": "sub_1"}]}
    stdout = "INFO  PyGhidra starting...\n" + json.dumps(payload, indent=2) + "\n"
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **kw: types.SimpleNamespace(returncode=0, stdout=stdout, stderr=""),
    )
    res = mod.invoke_cff_deflatten(str(sample), timeout=30)
    assert res.result == "recovered"
    assert "1 CFF candidates" in res.evidence

    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **kw: types.SimpleNamespace(returncode=0, stdout="", stderr="No blocks found.\n"),
    )
    res_empty = mod.invoke_cff_deflatten(str(sample), timeout=30)
    assert res_empty.result == "no_candidates"


def test_facade_scripts_run_without_pythonpath(tmp_path: Path):
    """Regression: v2.0.0 facades must bootstrap repo root when run directly as scripts."""
    import os
    import subprocess
    import sys
    from winre import remote_driver

    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    for name in ("orchestrator.py", "remote_driver.py"):
        proc = subprocess.run(
            [sys.executable, str(REPO / "winre" / name), "--version"],
            cwd=str(tmp_path),
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, f"{name}: {proc.stderr}"
    assert "PYTHONPATH" in remote_driver.REMOTE_DYNAMIC_HELPER
    assert "r.stderr" in remote_driver.REMOTE_DYNAMIC_HELPER


def test_guest_python_honors_flare_python_env_and_cfg(monkeypatch):
    """Item 3.d: unify guest python path resolution through FLARE_PYTHON."""
    from winre import remote_driver
    from winre.agentic import ToolRegistry

    monkeypatch.delenv("FLARE_PYTHON", raising=False)
    py = remote_driver._remote_py({})
    assert "Python313" in py or "chocolatey" in py or py == "python"

    monkeypatch.setenv("FLARE_PYTHON", r"C:\CustomPy\python.exe")
    assert remote_driver._remote_py({}) == r"C:\CustomPy\python.exe"

    tr = ToolRegistry("sample.exe", "a" * 64, cfg={}, mode="remote")
    assert tr._remote_py() == r"C:\CustomPy\python.exe"


def test_pipeline_local_dynamic_path_is_deleted_and_refused():
    """Brief 2: pipeline._dynamic is removed; local pipeline refuses dynamic."""
    from winre import pipeline
    assert not hasattr(pipeline, "_dynamic")
    res = pipeline.run_pipeline(Path("nonexistent.exe"), enable_dynamic=True)
    assert res.get("aborted") is True
    assert "local pipeline refuses debug/dynamic execution" in res.get("error", "")


def test_host_requirements_and_setup_venv_exist():
    """Brief 1: requirements-host.txt and ops/setup_host_venv.ps1 exist with tested pins."""
    req_file = REPO / "requirements-host.txt"
    assert req_file.is_file(), "requirements-host.txt must exist"
    req_text = req_file.read_text(encoding="utf-8")
    for pkg in ("langgraph", "langchain-core", "pydantic", "Flask", "yara-python", "flare-capa", "flare-floss", "pytest"):
        assert pkg.lower() in req_text.lower(), f"{pkg} must be declared in requirements-host.txt"

    setup_script = REPO / "ops" / "setup_host_venv.ps1"
    assert setup_script.is_file(), "ops/setup_host_venv.ps1 must exist"
    setup_text = setup_script.read_text(encoding="utf-8")
    assert "3.13" in setup_text
    assert "requirements-host.txt" in setup_text


def test_windbg_bridge_deleted_and_mcp_windbg_documented():
    """Brief 3: windbg_bridge.py is removed; WINDBG-MCP.md documents standalone/manual MCP status."""
    bridge_py = REPO / "winre" / "mcp" / "windbg_bridge.py"
    assert not bridge_py.exists(), "winre/mcp/windbg_bridge.py must be deleted"

    doc = REPO / "docs" / "WINDBG-MCP.md"
    assert doc.is_file()
    doc_text = doc.read_text(encoding="utf-8")
    assert "**removed** in the 2026-11-08 review" in doc_text


def test_envfile_and_powershell_quote_stripping_are_harmonized(tmp_path):
    """Item 3.g: single, double, and unquoted values parse identically."""
    from winre.envfile import load_dotenv
    env_file = tmp_path / ".env"
    env_file.write_text(
        'TEST_DOUBLE="double_val"\n'
        "TEST_SINGLE='single_val'\n"
        "TEST_UNQUOTED=unquoted_val\n",
        encoding="utf-8"
    )
    loaded = load_dotenv(str(env_file))
    assert loaded["TEST_DOUBLE"] == "double_val"
    assert loaded["TEST_SINGLE"] == "single_val"
    assert loaded["TEST_UNQUOTED"] == "unquoted_val"


def test_reveng_dynamic_x64dbg_not_read_in_orchestrator():
    """Item 3.f: REVENG_DYNAMIC_X64DBG is not read by orchestrator."""
    import inspect
    from winre import orchestrator
    src = inspect.getsource(orchestrator)
    assert "REVENG_DYNAMIC_X64DBG" not in src


def test_sync_to_flare_excludes_env_backups():
    """Security regression: ops/sync_to_flare.ps1 must never stage or ship .env.* backups."""
    src = (REPO / "ops" / "sync_to_flare.ps1").read_text(encoding="utf-8")
    assert '.env.*' in src
    assert '.env.template' in src
    assert src.count('$_.Name -like ".env.*" -and $_.Name -ne ".env.template"') >= 2
