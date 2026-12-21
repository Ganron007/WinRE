"""Regression tests for WinRE v1.0.0 RE-5, S08-DBG, E7, and audited P1 closures."""
from __future__ import annotations

import inspect
import json
from pathlib import Path

from winre import agentic, debug_loops, manifest, remote_driver, static_deep, summarize_dynamic, vm_gate


def test_re5_default_max_steps_and_full_context_cap():
    sig = inspect.signature(agentic.run_langgraph_deep_dive)
    assert sig.parameters["max_steps"].default == 28
    src = inspect.getsource(agentic.run_langgraph_deep_dive)
    assert "min(240_000, remaining)" in src


def test_s08_dbg_ep_break_emits_early_exit_telemetry_and_tls_fallback(monkeypatch):
    class _FakeXC:
        def __init__(self):
            self.calls = []

        def load_binary(self, sample):
            return {"ok": True, "result": {"content": [{"text": "ok"}]}}

        def run(self):
            return {"ok": True}

        def call(self, name, args=None):
            self.calls.append((name, args))
            if name == "ListTlsCallbacks":
                return {"ok": True, "result": {"content": "0x401100"}}
            if name == "SetBPX":
                return {"ok": True}
            return {"ok": False}

    monkeypatch.setattr(debug_loops.time, "sleep", lambda _s: None)
    monkeypatch.setattr(debug_loops, "_wait_for_module", lambda *_a, **_kw: True)
    monkeypatch.setattr(debug_loops, "_set_entry_bp", lambda *_a, **_kw: {"registered": False})
    monkeypatch.setattr(debug_loops, "_debugger_diagnostics", lambda *_a, **_kw: {})

    xc = _FakeXC()
    res = debug_loops.ep_break(r"C:\samples\early.exe", xc=xc)
    assert res["ok"] is False
    telem = res["early_exit_telemetry"]
    assert telem["ep_bp_registered"] is False
    assert telem["tls_fallback_attempted"] is True
    assert "0x401100" in telem["tls_callbacks"]
    assert telem["fallback_bp_registered"] is True


def test_e7_summarize_frida_explicit_truncation_metadata_and_late_write(tmp_path):
    trace = tmp_path / "frida_trace.jsonl"
    lines = []
    for i in range(205):
        inv = f"r-{i}"
        lines.append(json.dumps({
            "type": "call",
            "api": "CreateFileW",
            "invocation_id": inv,
            "pid": 1234,
            "decoded": {"path": f"C:\\read\\f{i}.txt", "reads": True, "writes": False},
        }))
        lines.append(json.dumps({
            "type": "ret",
            "invocation_id": inv,
            "success": True,
            "write_succeeded": False,
            "effect": "read",
        }))
    # Late successful write past event #200
    lines.append(json.dumps({
        "type": "call",
        "api": "CreateFileW",
        "invocation_id": "w-late",
        "pid": 1234,
        "decoded": {"path": "C:\\drop\\payload.exe", "writes": True, "write_intent": True},
    }))
    lines.append(json.dumps({
        "type": "ret",
        "invocation_id": "w-late",
        "success": True,
        "write_succeeded": True,
        "bytes_written": 4096,
        "effect": "write",
    }))
    trace.write_text("\n".join(lines) + "\n", encoding="utf-8")

    s = summarize_dynamic.summarize_frida(trace)
    assert s["truncated"] is True
    assert s["total_paths"] == 206
    assert s["total_file_events"] == 206
    assert s["dropped_events_count"] == 6
    assert s["file_events_truncated"] is True
    assert s["decoded_paths_truncated"] is True
    assert any(e["path"] == "C:\\drop\\payload.exe" and e["write_succeeded"] for e in s["file_events"])


def test_a6_a7_a8_endpoint_and_failed_write_contracts(tmp_path):
    trace = tmp_path / "net.jsonl"
    trace.write_text("\n".join([
        json.dumps({
            "type": "call",
            "api": "sendto",
            "invocation_id": "n-1",
            "pid": 99,
            "decoded": {"sockaddr1": "198.51.100.7:443"},
        }),
        json.dumps({
            "type": "call",
            "api": "CreateFileW",
            "invocation_id": "f-fail",
            "pid": 99,
            "decoded": {"path": "C:\\tmp\\nope.exe", "writes": True, "write_intent": True},
        }),
        json.dumps({
            "type": "ret",
            "invocation_id": "f-fail",
            "success": False,
            "write_succeeded": False,
            "effect": "failed_open",
        }),
    ]) + "\n", encoding="utf-8")
    s = summarize_dynamic.summarize_frida(trace)
    assert "198.51.100.7:443" in s["sockaddrs"]
    assert s["network_endpoint_count"] == 1
    assert s["file_effects"]["C:\\tmp\\nope.exe"]["successful_writes"] == 0
    assert s["file_effects"]["C:\\tmp\\nope.exe"]["failed_calls"] == 1

    frida_src = Path("tools/frida_api_trace.py").read_text(encoding="utf-8")
    assert "sendto: [4]" in frida_src
    assert "family === 23" in frida_src  # AF_INET6


def test_b7_b8_d6_e5_g7_h2_closures_verified():
    # B7: judgment role failure fails closed instead of silently publishing planner draft
    ag_src = inspect.getsource(agentic.run_langgraph_deep_dive)
    assert "judgment_pass_error" in ag_src
    assert "llm_roles[\"judgment_pass_error\"] = judgment_pass_error" in ag_src

    # B8: remote format check returns unverifiable cleanly when local sample absent
    fmt = static_deep._detect_local_format(None, mode="remote")
    assert fmt["status"] == "unverifiable"

    # D6: vm_gate enforces clean marker + control-plane ledger
    vg_src = inspect.getsource(vm_gate.dirty_blocker)
    assert "marker and last in (\"restored\", \"verified_clean\")" in vg_src

    # E5: manifest uses _coverage_v2 and _derived_refs
    mf_src = inspect.getsource(manifest.build_manifest)
    assert "_coverage_v2" in mf_src and "_derived_refs" in mf_src

    # G7: remote_driver aborts on staging failure / identity mismatch
    rd_src = inspect.getsource(remote_driver.run_remote_pipeline)
    assert "_remote_staging_abort" in rd_src
    assert "stage_remote_sample" in rd_src

    # H2: require_dynamic=enable_dynamic passed to audit in both drivers
    pipe_src = Path("winre/pipeline.py").read_text(encoding="utf-8")
    assert "audit_mod.audit(pack.root, require_dynamic=enable_dynamic)" in pipe_src
    assert "audit_mod.audit(pack.root, require_dynamic=enable_dynamic)" in rd_src


def test_stage3_mode_a_fixes_ghidra_dec_r2_af_and_angr_env():
    # Bug #1: decimal SQL addresses convert cleanly to hex + Java fallback
    java_src = Path("tools/ghidra_scripts/DecompileFunc.java").read_text(encoding="utf-8")
    assert 'want.matches("[0-9]+")' in java_src
    assert "Long.parseLong(want, 10)" in java_src
    sd_src = Path("winre/static_deep.py").read_text(encoding="utf-8")
    assert "if addr_s.isdigit():" in sd_src and "hex(int(addr_s))" in sd_src
    fst_src = Path("tools/flare_static_tools.py").read_text(encoding="utf-8")
    assert "int(_address_key(actual), 16) == int(function_addr, 10)" in fst_src

    # Bug #2: r2_decompile analyzes the target function before pdf
    assert 'f"af @ {addr}; pdf @ {addr}"' in fst_src

    # Bug #4: angr_analyze uses _ghidra_install_candidates, sets GHIDRA_INSTALL_DIR,
    # validates JAVA_HOME jvm.dll, and propagates error ok=False; cff_deflatten honors JAVA_HOME
    assert "for g in _ghidra_install_candidates()" in fst_src
    assert '_os.environ["GHIDRA_INSTALL_DIR"] = str(gh)' in fst_src
    assert 'not (isinstance(r, dict) and r.get("result") in ("error", "failed"))' in fst_src
    cff_src = Path("tools/deobfuscation/cff_deflatten.py").read_text(encoding="utf-8")
    assert "_launcher.java_home = Path(_jh)" in cff_src


def test_stage3_manifest_pe_sieve_prefix_attribution():
    mf_src = Path("winre/manifest.py").read_text(encoding="utf-8")
    assert '"memory/pe_sieve_report.json": ("pe_sieve"' in mf_src
    assert mf_src.index('"memory/pe_sieve_report.json"') < mf_src.index('"memory/":')


def test_sync_to_flare_excludes_github_workflows():
    sync_src = Path("ops/sync_to_flare.ps1").read_text(encoding="utf-8")
    assert '".github"' in sync_src
