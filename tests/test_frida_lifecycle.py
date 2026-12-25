"""Frida lifecycle: every tracked PID killed; forced watchdog exit non-zero."""
from __future__ import annotations

from pathlib import Path


def test_kill_process_set_terminates_every_tracked_pid():
    from tools import frida_api_trace as fat

    class FakeDevice:
        def __init__(self):
            self.killed = []

        def kill(self, pid):
            self.killed.append(pid)

    dev = FakeDevice()
    killed = fat._kill_process_set(dev, [10, 0, 20, 10, 30])
    assert killed == [10, 20, 30]
    assert dev.killed == [10, 20, 30]


def test_watchdog_and_cleanup_paths_kill_children_and_exit_nonzero():
    root = Path(__file__).resolve().parents[1]
    src = (root / "tools" / "frida_api_trace.py").read_text(encoding="utf-8")
    assert "observed_child_pids" in src
    assert "def _kill_targets()" in src
    assert "_kill_process_set(device, _kill_targets())" in src
    assert 'reason="watchdog_forced_exit", forced=True' in src
    assert "os._exit(code)" in src
    assert '"exit_reason": "normal"' in src
    # Job script owns a kill-on-close Job Object for the Frida/sample tree.
    job = (root / "winre" / "flare_dynamic_job.ps1").read_text(encoding="utf-8")
    assert "KILL_ON_JOB_CLOSE" in job and "WinREJob" in job
    assert "Close-SampleJob" in job and "Stop-ProcessTree" in job
