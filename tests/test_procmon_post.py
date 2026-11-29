from __future__ import annotations

import json
from pathlib import Path

from winre.procmon_post import build_procmon_report


def test_procmon_enrichment_preserves_summary_status_contract(tmp_path: Path):
    (tmp_path / "procmon.csv").write_text(
        "Time of Day,Process Name,PID,Operation,Path,Result,Detail\n"
        '19:00:00,sample.exe,4242,WriteFile,'
        'C:\\Users\\Public\\payload.bin,SUCCESS,bytes=64\n',
        encoding="utf-8",
    )

    report = build_procmon_report(tmp_path)

    assert report["status"] == "ok"
    assert report["ok"] is True
    stored = json.loads((tmp_path / "procmon_summary.json").read_text(
        encoding="utf-8"))
    assert stored["status"] == "ok"
    assert stored["rows_scanned"] == 1


def test_procmon_enrichment_distinguishes_missing_and_empty_inputs(tmp_path: Path):
    missing = build_procmon_report(tmp_path)
    assert missing["status"] == "missing"
    assert missing["ok"] is False

    (tmp_path / "procmon.csv").write_text(
        "Time of Day,Process Name,PID,Operation,Path,Result,Detail\n",
        encoding="utf-8",
    )
    empty = build_procmon_report(tmp_path)
    assert empty["status"] == "error"
    assert empty["ok"] is False


def test_procmon_post_isolates_sample_pid_tree_and_filters_harness_spoof(tmp_path: Path):
    (tmp_path / "META.json").write_text(
        json.dumps({"sample_pid": 5804}), encoding="utf-8"
    )
    (tmp_path / "procmon.csv").write_text(
        "Time of Day,Process Name,PID,Operation,Path,Result,Detail\n"
        '19:00:00,rundll32.exe,5804,Process Create,C:\\Windows\\SysWOW64\\rundll32.exe,SUCCESS,PID: 5900, Command line: cmd.exe /c echo hi\n'
        '19:00:01,cmd.exe,5900,CreateFile,C:\\Users\\Flare-VM\\AppData\\Roaming\\drop.exe,SUCCESS,\n'
        '19:00:02,svchost.exe,999,WriteFile,C:\\Users\\Flare-VM\\AppData\\Local\\Temp\\os_noise.dat,SUCCESS,\n'
        '19:00:03,powershell.exe,6092,Process Create,C:\\WinRE\\run.ps1,SUCCESS,powershell.exe -File C:\\WinRE\\local-runs\\run\\run.ps1\n'
        '19:00:04,cmd.exe,5900,Process Create,C:\\Users\\Flare-VM\\AppData\\drop.exe,SUCCESS,powershell -enc ZWNobyBoaQ==\n',
        encoding="utf-8",
    )

    report = build_procmon_report(tmp_path)

    assert report["sample_pids"] == ["5804", "5900"]
    assert report["sample_persistence"]["drop_file"]["count"] == 1
    assert report["persistence"]["drop_file"]["count"] == 2
    assert report["sample_process_spawns"] == 2
    cmds = [s["cmdline_head"] for s in report["spoofing_suspects"]]
    assert not any("local-runs" in c for c in cmds)
    assert any("-enc" in c for c in cmds)
