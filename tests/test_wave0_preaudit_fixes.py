"""Wave 0 pre-audit regression tests for WinRE."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from winre import manifest as M
from winre import post_mortem
from winre.orch import helpers


def test_acquire_lock_refuses_to_steal_live_pid_older_than_2h(tmp_path, monkeypatch):
    lock = tmp_path / "run.lock"
    lock.write_text(f"2026-12-29T00:00:00Z\n{os.getpid()}\n", encoding="utf-8")
    old = time.time() - 10_000
    os.utime(lock, (old, old))
    monkeypatch.setattr(helpers, "LOCK_PATH", lock)
    monkeypatch.setattr(helpers, "_pid_alive", lambda pid: True)

    assert helpers._acquire_lock(force=False) is False
    assert lock.exists()

    # Force still allows explicit operator takeover.
    assert helpers._acquire_lock(force=True) is True
    helpers._release_lock()


def test_acquire_lock_reclaims_confirmed_dead_pid(tmp_path, monkeypatch):
    lock = tmp_path / "run.lock"
    lock.write_text("2026-12-29T00:00:00Z\n424242\n", encoding="utf-8")
    monkeypatch.setattr(helpers, "LOCK_PATH", lock)
    monkeypatch.setattr(helpers, "_pid_alive", lambda pid: False)

    assert helpers._acquire_lock(force=False) is True
    helpers._release_lock()


def test_manifest_classifies_wave0_dynamic_artifacts():
    expected = {
        "memory_triage.json": ("memory", M.DERIVED, "derived_analysis"),
        "ntdll_integrity.json": ("windbg", M.DERIVED, "derived_analysis"),
        "pesieve_resume_go": ("pe_sieve", M.IN_GUEST, "run_metadata"),
        "summarize_dynamic.stderr.txt": ("job", M.IN_GUEST, "collector_log"),
        "summarize_dynamic.stdout.txt": ("job", M.IN_GUEST, "collector_log"),
    }
    for rel, want in expected.items():
        got = M.classify(rel)
        assert got == want, f"{rel}: got {got}, want {want}"


def test_post_mortem_defaults_integrity_deferred_and_preserves_job_snapshot(
    tmp_path: Path, monkeypatch
):
    dyn = tmp_path / "dynamic"
    dyn.mkdir()
    job_snap = dyn / "process_snapshot.json"
    job_snap.write_text('[{"pid": 1}]', encoding="utf-8")

    monkeypatch.setattr(post_mortem, "memory_harvest", lambda _d, _p: {"ok": True, "dumps": []})
    out = post_mortem.run_all(dyn, sample_pid=1234)
    assert out["ntdll_integrity"]["status"] == "deferred_to_control_plane"
    assert (dyn / "process_snapshot_post_mortem.json").is_file()
    assert json.loads(job_snap.read_text(encoding="utf-8")) == [{"pid": 1}]
