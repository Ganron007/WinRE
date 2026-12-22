"""Regression tests covering P1-P6 design-vs-code-vs-deployment fixes."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from winre import audit as audit_mod
from winre import casepack, corpus_registry, findings, yara_gen
from winre import pipeline as pipeline_mod
from winre import remote_driver
from winre import windbg_post
from winre.evidence import EvidencePack, QUICK_STATIC_TOOLS, malcat_has_evidence
from winre.ui import app as ui_app

REPO = Path(__file__).resolve().parents[1]
SHA = "a" * 64
RUN_ID = "b" * 32


# ---------------------------------------------------------------------------
# P1: Malcat census schema + remote/local quick tool parity
# ---------------------------------------------------------------------------

def test_malcat_has_evidence_recognizes_nested_file_sha256_and_rejects_errors():
    assert malcat_has_evidence({
        "file": {"sha256": SHA, "size": 1024},
        "anomalies": [],
        "yara_hits": [],
        "strings": [],
    }) is True
    assert malcat_has_evidence({"sha256": SHA}) is True
    assert malcat_has_evidence({"file": {"sha256": SHA}, "error": "down"}) is False
    assert malcat_has_evidence({"file": {"sha256": SHA}, "skipped": "no key"}) is False
    assert malcat_has_evidence({}) is False
    assert malcat_has_evidence(None) is False


def test_remote_and_local_quick_extract_exact_same_static_tools():
    assert set(QUICK_STATIC_TOOLS) == {
        "capa", "floss", "diec", "yarascan", "strings",
        "pe_import_signals", "api_hash_resolver", "threat_intel",
        "xor_string_search",
    }
    for tool_key in QUICK_STATIC_TOOLS:
        assert f'"{tool_key}"' in remote_driver.REMOTE_QUICK_HELPER, tool_key
    from tests._layout import read_module_source
    rd_src = read_module_source(remote_driver.__file__)
    pl_src = Path(pipeline_mod.__file__).read_text(encoding="utf-8")
    assert "malcat_has_evidence(" in rd_src
    assert "malcat_has_evidence(" in pl_src


# ---------------------------------------------------------------------------
# P2: --dll-entry wiring + sandbox realism diagnostic gate
# ---------------------------------------------------------------------------

def test_remote_dynamic_forwards_sanitized_dll_entry_arg(tmp_path, monkeypatch):
    pack = EvidencePack(tmp_path / "logs", SHA, mode="dynamic").ensure()
    captured: dict = {}

    from winre import snapshot_gate
    monkeypatch.setattr(
        snapshot_gate, "preflight",
        lambda *_a, **_kw: {"allowed": True, "gate": {"mode": "observe"}})
    monkeypatch.setattr(
        remote_driver, "_verified_remote_sample",
        lambda *_a, **_kw: r"C:\samples\test.dll")
    monkeypatch.setattr(remote_driver, "scp_to", lambda *_a, **_kw: None)
    monkeypatch.setattr(remote_driver, "scp_from", lambda *_a, **_kw: None)
    monkeypatch.setattr(remote_driver, "remote_file_inventory", lambda *_a, **_kw: {})

    def fake_ssh_ps(_cfg, script, timeout=60):
        captured["script"] = script
        return subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=f"run_id={RUN_ID}\nRC=0\n", stderr="")

    monkeypatch.setattr(remote_driver, "ssh_ps", fake_ssh_ps)
    monkeypatch.setattr(
        remote_driver, "ssh_run",
        lambda *_a, **_kw: subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr=""))

    remote_driver.remote_dynamic(
        "test.dll", SHA, pack,
        {"host": "192.0.2.1", "user": "FLARE-VM", "key": "k", "remote_pipeline": r"C:\WinRE"},
        max_seconds=30, enable_pesieve=False, run_id=RUN_ID,
        dll_entry="DllRegisterServer; calc.exe")

    assert "--dll-entry=DllRegisterServercalc.exe" in captured["script"]
    assert "; calc.exe" not in captured["script"]


def test_verify_flarevm_runs_sandbox_realism_telemetry():
    ps1 = (REPO / "install" / "verify-flarevm.ps1").read_text(encoding="utf-8")
    assert "winre.sandbox_realism check" in ps1
    assert "realism_score" in ps1
    assert "passes" in ps1 and "total" in ps1


# ---------------------------------------------------------------------------
# P3: Off-box ntdll integrity verification + findings consumption
# ---------------------------------------------------------------------------

def test_ntdll_integrity_off_vm_intact_tampered_and_findings_consumption(tmp_path, monkeypatch):
    root = tmp_path / SHA / "dynamic"
    dyn = root / "dynamic"
    mem = dyn / "memory"
    mem.mkdir(parents=True)
    dump = mem / "sample_full.dmp"
    dump.write_bytes(b"MDMP" + b"\x00" * 64)
    (dyn / "META.job.json").write_text(json.dumps({
        "sample_pid": 4321, "detonation_ran": True,
    }), encoding="utf-8")
    (dyn / "post_mortem.json").write_text(json.dumps({
        "ntdll_integrity": {"status": "deferred_to_control_plane", "checked": False},
    }), encoding="utf-8")

    monkeypatch.setattr(windbg_post, "local_cdb", lambda: Path(r"C:\cdb.exe"))
    monkeypatch.setattr(
        windbg_post, "_run_cdb_commands",
        lambda *_a, **_kw: {
            "ok": True,
            "stdout": (
                "===WINRE_NTDLL_0===\n"
                "Comparison image: 0 errors\n"
                "===WINRE_NTDLL_1===\n"
                "ImageSize: 001f0000\n"
            ),
            "stderr": "",
        })
    res_intact = windbg_post.ntdll_integrity_off_vm(dyn)
    assert res_intact["status"] == "intact"
    assert res_intact["tampered"] is False
    assert (dyn / "ntdll_integrity.json").is_file()

    out_intact = findings.build("dynamic", root, sha=SHA)
    assert out_intact["findings"]["ntdll_integrity"]["status"] == "intact"
    assert not any("no off-box comparison is available yet" in l
                   for l in out_intact["limitations"])

    # Tampered case raises an explicit limitation
    monkeypatch.setattr(
        windbg_post, "_run_cdb_commands",
        lambda *_a, **_kw: {
            "ok": True,
            "stdout": (
                "===WINRE_NTDLL_0===\n"
                "14 errors : ntdll!NtProtectVirtualMemory (00007ff...)\n"
                "===WINRE_NTDLL_1===\n"
            ),
            "stderr": "",
        })
    res_tampered = windbg_post.ntdll_integrity_off_vm(dyn)
    assert res_tampered["status"] == "tampered"
    assert res_tampered["tampered"] is True
    assert res_tampered["mismatch_count"] == 14

    out_tampered = findings.build("dynamic", root, sha=SHA)
    assert any("mismatch" in l.lower() for l in out_tampered["limitations"])


# ---------------------------------------------------------------------------
# P4: UI manual stages & /run CLI-flag parity
# ---------------------------------------------------------------------------

def test_ui_manual_stages_and_run_forward_cli_parameters(tmp_path, monkeypatch):
    ui_app._run_state["running"] = False
    monkeypatch.setattr(ui_app, "LOGS_DIR", tmp_path)
    pack = EvidencePack(tmp_path, SHA, mode="dbg").ensure()
    (pack.root / "META.json").write_text(json.dumps({
        "sha256": SHA, "mode": "dbg", "pack_mode": "dbg", "run_id": RUN_ID,
    }), encoding="utf-8")
    pack.write("intake", "intake.json", {"sha256": SHA, "file": r"C:\tmp\s.dll"})
    pack.write("intake", "REMOTE-STAGING.json", {
        "remote_path": r"C:\samples\winre\staged.dll",
    })

    calls: list[tuple[str, dict]] = []
    monkeypatch.setattr(
        ui_app.remote_driver, "remote_quick",
        lambda name, p, cfg, **kw: calls.append(("quick", kw)) or {"ok": True})
    monkeypatch.setattr(
        ui_app.remote_driver, "remote_deep",
        lambda name, p, cfg, dry, **kw: calls.append(("deep", kw)) or {"ok": True})
    monkeypatch.setattr(
        ui_app.remote_driver, "remote_dynamic",
        lambda name, sha, p, cfg, max_s, pes, **kw: calls.append(("dynamic", kw)) or {"ok": True})

    # Make synchronous background execution in POST /stages/<sha>/<stage> deterministic
    class ImmediateThread:
        def __init__(self, target=None, daemon=None):
            self._t = target

        def start(self):
            self._t()

    import threading
    monkeypatch.setattr(threading, "Thread", ImmediateThread)
    from winre import snapshot_gate
    monkeypatch.setattr(snapshot_gate, "mode", lambda: "observe")
    monkeypatch.setattr(snapshot_gate, "gate_status", lambda *a, **kw: {
        "mode": "observe", "marker": True, "ledger_clean": True, "blocked": False,
    })

    client = ui_app.create_app().test_client()

    r_q = client.post(f"/stages/{SHA}/quick", json={"mode": "dbg"})
    assert r_q.status_code == 200
    assert calls[-1] == ("quick", {"remote_sample": r"C:\samples\winre\staged.dll"})

    r_d = client.post(f"/stages/{SHA}/deep", json={"mode": "dbg"})
    assert r_d.status_code == 200
    assert calls[-1][0] == "deep"
    assert calls[-1][1]["dynamic"] is True
    assert calls[-1][1]["mode"] == "agentic"
    assert calls[-1][1]["remote_sample"] == r"C:\samples\winre\staged.dll"

    r_dyn = client.post(f"/stages/{SHA}/dynamic", json={
        "mode": "dbg", "confirm_snapshot": True,
        "stop_on": "api:WinExec", "stop_on_settle": 15,
        "dll_entry": "ServiceMain", "adaptive": True,
        "idle_stop_seconds": 12, "skip_rebuild": True,
    })
    assert r_dyn.status_code == 200
    assert calls[-1][0] == "dynamic"
    assert calls[-1][1]["stop_on"] == "api:WinExec"
    assert calls[-1][1]["stop_on_settle"] == 15
    assert calls[-1][1]["dll_entry"] == "ServiceMain"
    assert calls[-1][1]["run_id"] == RUN_ID
    assert calls[-1][1]["remote_sample"] == r"C:\samples\winre\staged.dll"

    r_y = client.post(f"/stages/{SHA}/yara", json={"mode": "dbg"})
    assert r_y.status_code == 200
    assert (pack.stages["yara"] / "META.json").is_file()

    # /run forwards advanced fields cleanly
    seen_thread_kw: dict = {}
    monkeypatch.setattr(
        ui_app, "_run_pipeline_in_thread",
        lambda *a, **kw: seen_thread_kw.update(kw) or ui_app._run_state.update({"running": False}))
    sample = tmp_path / "payload.dll"
    sample.write_bytes(b"MZ")
    r_run = client.post("/run", data={
        "sample": str(sample),
        "mode": "agentic",
        "dynamic": "on",
        "stop_on": "network,file",
        "stop_on_settle": "25",
        "dll_entry": "#1",
        "require_external_capture": "on",
        "publish": "on",
    })
    assert r_run.status_code == 303
    assert seen_thread_kw["stop_on"] == "network,file"
    assert seen_thread_kw["stop_on_settle"] == 25
    assert seen_thread_kw["dll_entry"] == "#1"
    assert seen_thread_kw["require_external_capture"] is True
    assert seen_thread_kw["publish"] is True


# ---------------------------------------------------------------------------
# P5: Sigma filtering + behavior, audit composition conflict, casepack, corpus
# ---------------------------------------------------------------------------

def test_sigma_filters_background_hosts_and_emits_behavior(tmp_path):
    pack = EvidencePack(tmp_path, SHA, mode="dynamic").ensure()
    pack.write("quick", "quick.json", {"evidence": {"pe": {"exports": []}}})
    pack.write("dynamic", "network_intel.json", {
        "captures": [{
            "dns_queries": [
                "time.windows.com",
                "msftconnecttest.com",
                "1.1.168.192.in-addr.arpa",
                "c2-callback.evil-test.example",
            ],
            "http_requests": ["c2-callback.evil-test.example\tGET\t/beacon"],
        }],
    })
    pack.write("dynamic", "procmon_summary.json", {
        "process_creates": [
            ["Procmon64.exe", 2],
            ["cmd.exe /c whoami", 1],
        ],
        "dropped_files_appdata": [r"C:\Users\Public\dropper.bin"],
    })

    rep = yara_gen.generate_rules(pack.root, pack.stages["yara"])
    yml = Path(rep["sigma"]).read_text(encoding="utf-8")
    assert "c2-callback.evil-test.example" in yml
    assert "time.windows.com" not in yml
    assert "in-addr.arpa" not in yml
    assert "selection_proc:" in yml
    assert "cmd.exe /c whoami" in yml
    assert "Procmon64.exe" not in yml
    assert "selection_file:" in yml
    assert r"dropper.bin" in yml
    assert rep["sigma_status"] == "populated"


def test_audit_mirrors_composition_downgrade_into_dynamic_conflict(tmp_path):
    pack = EvidencePack(tmp_path, SHA, mode="dynamic").ensure()
    (pack.root / "META.json").write_text(json.dumps({
        "sha256": SHA, "mode": "dynamic", "pack_mode": "dynamic",
        "run_id": RUN_ID,
    }), encoding="utf-8")
    (pack.root / "execution_plan.json").write_text(json.dumps({
        "run_id": RUN_ID, "execution_sites": ["static"],
    }), encoding="utf-8")
    (pack.root / "composite.json").write_text(json.dumps({
        "run_id": RUN_ID,
        "level": "suspicious",
        "selection": {"dynamic": {"selected": True, "reason": "current run candidate"}},
        "conflicts": [{"kind": "downgrade", "from": "agentic", "to": "dynamic",
                       "levels": ["malicious", "benign"]}],
    }), encoding="utf-8")

    res = audit_mod.audit(pack.root)
    assert res["dynamic_conflict"] is True
    assert res["composition_conflicts"][0]["kind"] == "downgrade"


def test_casepack_supports_finalized_agentic_and_dbg_packs(tmp_path, monkeypatch):
    monkeypatch.setattr(casepack, "find_7z", lambda: None)
    pack = EvidencePack(tmp_path / "logs", SHA, mode="agentic").ensure()
    (pack.root / "META.json").write_text(json.dumps({
        "sha256": SHA, "mode": "agentic", "pack_mode": "agentic",
        "run_id": RUN_ID, "status": "completed",
    }), encoding="utf-8")
    (pack.root / "audit.json").write_text(json.dumps({"run_id": RUN_ID}), encoding="utf-8")
    pack.write("intake", "intake.json", {"sha256": SHA, "file": "s.exe"})

    res = casepack.build_case(pack.root, SHA, mode="agentic")
    assert res["ok"] is True
    assert res["run_id"] == RUN_ID
    assert Path(res["path"]).is_file()


def test_record_pipeline_run_auto_inventories_and_logs_reruns(tmp_path):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 128)
    logs_dir = tmp_path / "logs"
    from winre.evidence import sha256_file
    sha = sha256_file(sample)

    r1 = corpus_registry.record_pipeline_run(
        sample, sha=sha, mode="static", run_id=RUN_ID,
        outcome="completed", logs_dir=logs_dir)
    assert r1["ok"] is True
    assert Path(r1["registry"]) == logs_dir / "corpus-registry.json"

    r2 = corpus_registry.record_pipeline_run(
        sample, sha=sha, mode="static", run_id="c" * 32,
        outcome="completed", logs_dir=logs_dir)
    assert r2["ok"] is True
    assert r2["run"]["repeat_reason"] == "automated_pipeline_rerun"
