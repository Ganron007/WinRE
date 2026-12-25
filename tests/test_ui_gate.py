"""UI manual gates, real HITL attestation and export hygiene (P1-6/P1-10)."""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

from winre.ui import app as ui_app

SHA = "a" * 64


def _client(tmp_path, monkeypatch):
    ui_app._run_state["running"] = False
    monkeypatch.setattr(ui_app, "LOGS_DIR", tmp_path)
    monkeypatch.setattr(ui_app.remote_driver, "run_remote_pipeline",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("no pipeline in gate tests")))
    from winre import snapshot_gate
    monkeypatch.setattr(snapshot_gate, "mode", lambda: "enforce")
    return ui_app.create_app().test_client()


def test_manual_stage_and_tool_are_blocked_when_gate_dirty(tmp_path,
                                                           monkeypatch):
    client = _client(tmp_path, monkeypatch)
    (tmp_path / SHA / "agentic").mkdir(parents=True)
    from winre import snapshot_gate
    monkeypatch.setattr(snapshot_gate, "gate_status", lambda *a, **k: {
        "mode": "enforce", "marker": False, "ledger_clean": False,
        "blocked": True, "reason": "dirty (detonated previously)",
        "vm_state": {"last_action": "detonated"}})
    r_stage = client.post(f"/stages/{SHA}/quick",
                          json={"mode": "agentic"})
    assert r_stage.status_code == 412
    body = r_stage.get_json()
    assert body["blocked"] is True
    assert "VM snapshot gate blocked" in body["error"]
    assert not ui_app._run_state["running"]

    r_tool = client.post(f"/stages/{SHA}/tool",
                         json={"mode": "agentic", "tool": "capa"})
    assert r_tool.status_code == 412
    assert r_tool.get_json()["blocked"] is True
    assert not ui_app._run_state["running"]


def test_hitl_snapshot_writes_real_ledger_attestation_only_on_success(
        tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    pack = tmp_path / SHA
    pack.mkdir(parents=True)
    from winre import snapshot_gate
    seen = []
    monkeypatch.setattr(snapshot_gate, "attest",
                        lambda action, sha="", **k: (
                            seen.append((action, sha)) or {
                                "ok": True,
                                "state": {"last_action": action, "sha": sha}}))
    r = client.post("/api/hitl/snapshot",
                    json={"sha": SHA, "action": "verified_clean"})
    assert r.status_code == 200
    assert seen == [("verified_clean", SHA)]
    snap = json.loads((pack / "snapshot.json").read_text(encoding="utf-8"))
    assert snap["verified_clean"] is True and snap["gate_attested"] is True

    # Failed attestation must not leave a pack-local file claiming verified.
    sha2 = "b" * 64
    (tmp_path / sha2).mkdir()
    monkeypatch.setattr(snapshot_gate, "attest",
                        lambda *a, **k: {"ok": False,
                                         "error": "marker probe refused"})
    r2 = client.post("/api/hitl/snapshot",
                     json={"sha": sha2, "action": "verified_clean"})
    assert r2.status_code == 409
    assert not (tmp_path / sha2 / "snapshot.json").exists()


def test_export_excludes_previous_runs_with_an_explicit_record(
        tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    pack = tmp_path / SHA
    (pack / "agentic" / "quick").mkdir(parents=True)
    (pack / "agentic" / "quick" / "quick.json").write_text(
        '{"ok": true}', encoding="utf-8")
    old = pack / "previous_runs" / "dynamic_old" / "memory"
    old.mkdir(parents=True)
    (old / "sample_early.dmp").write_bytes(b"MDMP" + b"\x00" * 64)

    r = client.get(f"/packs/{SHA}/export")
    assert r.status_code == 200
    z = zipfile.ZipFile(io.BytesIO(r.get_data()))
    names = set(z.namelist())
    assert "agentic/quick/quick.json" in names
    assert not any("previous_runs" in n for n in names)
    assert "EXPORT-NOT-EMBEDDED.txt" in names
    note = z.read("EXPORT-NOT-EMBEDDED.txt").decode("utf-8")
    assert "previous_runs" in note and "sample_early.dmp" in note
    skipped = int(r.headers.get("X-WinRE-Export-Skipped", "0"))
    embedded = int(r.headers.get("X-WinRE-Export-Embedded", "0"))
    assert skipped >= 1
    assert embedded == len(names) - 1
