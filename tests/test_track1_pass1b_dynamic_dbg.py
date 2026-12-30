"""Regression tests for WinRE Track 1 Remediation — Pass 1B (dbg, dynamic,
Procmon, Frida, hollows_hunter, WinDbg, memory_classifier, PCAP, findings,
revai_leads/v2, sandbox_realism, and static-to-dynamic synergy)."""
from __future__ import annotations

import csv
import json
import sys
import types
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from winre import (  # noqa: E402
    correlation,
    debug_monitor,
    enrich_pcap_tshark,
    findings,
    manifest,
    memory_classifier,
    procmon_approvelists,
    procmon_post,
    sandbox_realism,
    summarize_dynamic,
    windbg_post,
)
from winre.debug import unpack as dbg_unpack  # noqa: E402
from winre.orch import _shared as orch_shared  # noqa: E402
from winre.orch import runners as orch_runners  # noqa: E402


# ── 1. x64dbg_unpack host-side static triage & real compare ──────────────────

def test_host_compare_pulled_artifact_runs_local_pe_triage_without_guest(tmp_path, monkeypatch):
    orig = tmp_path / "packed.exe"
    dump = tmp_path / "unpacked.exe"
    orig.write_bytes(b"MZ" + b"\x00" * 128)
    dump.write_bytes(b"MZ" + b"\x00" * 128)

    # Disable local Malcat MCP so test verifies pure-Python host triage directly.
    import winre.mcp as mcp_mod
    class _DownMalcat:
        def __init__(self, **kw):
            pass
        def is_up(self):
            return False
    monkeypatch.setattr(mcp_mod, "MalcatClient", _DownMalcat)

    def _fake_triage(p):
        if p == orig:
            return {"ok": True, "size_bytes": 186880, "import_count": 5,
                    "imports": ["LoadLibraryA", "GetProcAddress"],
                    "strong_signals": [], "max_section_entropy": 7.87,
                    "strings_sample": [], "persistence_markers": []}
        return {"ok": True, "size_bytes": 135166, "import_count": 48,
                "imports": ["LoadLibraryA", "GetProcAddress", "CreateServiceW", "RegSetValueExW"],
                "strong_signals": ["CreateService", "RegSetValue"],
                "max_section_entropy": 6.12,
                "strings_sample": ["Winlogon\\Notify\\test"],
                "persistence_markers": [r"\\Winlogon\\Notify\\test", r"\\CurrentControlSet\\Services\\SvcX"]}

    monkeypatch.setattr(dbg_unpack, "_local_pe_static_triage", _fake_triage)
    monkeypatch.setattr(dbg_unpack, "_dump_parse_check",
                        lambda p: {"checked": True, "parses": True, "imports": 48, "machine": "0x14c"})

    res = dbg_unpack.host_compare_pulled_artifact(orig, dump)
    assert res["guest_malcat_called"] is False
    assert res["host_pe_triage_ran"] is True
    assert res["vacuous_compare"] is False
    assert res["comparison_inconclusive"] is False
    assert res["import_count_delta"] == 43
    assert res["entropy_delta"] == -1.75
    assert "CreateServiceW" in res["new_imports"]
    assert res["unpacked_verdict"] == "malicious"


# ── 2. hollows_hunter banner stripping (capture PS1 + manifest fallback) ─────

def test_hollows_hunter_banner_strip_in_ps1_and_manifest(tmp_path):
    ps1 = (REPO / "winre" / "flare_dynamic_job.ps1").read_text(encoding="utf-8")
    assert "$hhRaw.IndexOf('{')" in ps1
    assert "$hhRaw.LastIndexOf('}')" in ps1

    dyn = tmp_path / "dynamic"
    mem = dyn / "memory"
    mem.mkdir(parents=True)
    banner_json = (
        "HollowsHunter v.0.4.1.1 (x64)\n"
        "Built on: Sep 13 2025\n\n"
        "using: PE-sieve v.0.4.1.1\n\n"
        '{"scanned_count": 1, "failed_count": 0, "suspicious_count": 1}\n'
    )
    (mem / "hollows_hunter_report.invalid.txt").write_text(banner_json, encoding="utf-8")
    st = manifest._terminal(
        "hollows_hunter", dyn,
        {"hollows_hunter_requested": True, "hollows_hunter_ran": True, "hollows_hunter_report_valid": False},
        {"hollows_hunter_requested": True, "hollows_hunter_ran": True, "hollows_hunter_report_valid": False},
        None,
    )
    assert st["status"] == "completed"


# ── 3. findings & revai_leads_v2 preserve Frida reg persistence + all writes ─

def test_findings_and_revai_leads_preserve_reg_persistence_and_all_writes(tmp_path):
    mode_root = tmp_path / ("a" * 64) / "dynamic"
    dyn = mode_root / "dynamic"
    dyn.mkdir(parents=True)
    (dyn / "META.job.json").write_text(json.dumps({
        "sample_pid": 1234, "detonation_ran": True,
    }), encoding="utf-8")
    (dyn / "STAGE.json").write_text(json.dumps({
        "ran": True, "detonation_ran": True, "run_id": "test-pass1b",
    }), encoding="utf-8")
    frida_sum = {
        "status": "ok",
        "calls": 10,
        "top_apis": [["RegSetValueExW", 26], ["CreateFileW", 8]],
        "decoded_paths": [
            r"C:\Windows\system32\dropA.exe",
            r"C:\Windows\system32\dropB.cpl",
            r"C:\Windows\system32\dropC.dll",
            r"C:\Windows\system32\dropD.dll",
        ],
        "decoded_strings": [
            r"C:\Windows\system32\dropA.exe",
            r"C:\Windows\system32\dropB.cpl",
            r"C:\Windows\system32\dropC.dll",
            r"C:\Windows\system32\dropD.dll",
        ],
        "decoded_strings_count": 4,
        "file_effects": {
            r"C:\Windows\system32\dropA.exe": {"event_count": 2, "successful_writes": 1, "write_attempts": 1, "apis": ["CreateFileW"]},
            r"C:\Windows\system32\dropB.cpl": {"event_count": 2, "successful_writes": 1, "write_attempts": 1, "apis": ["CreateFileW"]},
            r"C:\Windows\system32\dropC.dll": {"event_count": 2, "successful_writes": 0, "write_attempts": 1, "apis": ["CreateFileW"]},
            r"C:\Windows\system32\dropD.dll": {"event_count": 2, "successful_writes": 0, "write_attempts": 1, "apis": ["CreateFileW"]},
            r"SYSTEM\CurrentControlSet\Services\SvcPersist": {"event_count": 5, "successful_writes": 0, "write_attempts": 2, "apis": ["RegSetValueExW"]},
        },
        "file_events": [],
        "hook_coverage": {"status": "reported", "installed": 10, "apis_fired": 2},
    }
    (dyn / "frida_summary.json").write_text(json.dumps(frida_sum), encoding="utf-8")

    # 1) findings.json MUST raise above unknown/low and record reg-persistence!
    fd = findings.dynamic_findings(mode_root, sha="a" * 64)
    assert fd["verdict"]["level"] in ("suspicious", "malicious")
    assert any("reg-persistence:" in b for b in fd["verdict"]["basis"])

    # 2) revai_leads_v2 MUST keep ALL 4 file writes + registry_persistence + matching decoded_strings_count!
    corr = correlation.build(mode_root, run_id="test-pass1b")
    leads = corr["revai_leads"]
    assert leads["frida_decoded_strings_count"] == len(leads["frida_decoded_strings"])
    for fname in ("dropA.exe", "dropB.cpl", "dropC.dll", "dropD.dll"):
        assert any(fname in p for p in leads["dropped_files"]), f"missing {fname} in dropped_files"
        assert any(fname in p for p in leads["attributed_writes"]), f"missing {fname} in attributed_writes"
    assert any("SvcPersist" in r for r in leads["registry_persistence"])


# ── 4. memory_classifier strict isolation + shellcode triage scoring ─────────

def test_memory_classifier_blocks_sibling_dbg_leak_and_scores_shellcode(tmp_path):
    sha_dir = tmp_path / ("c" * 64)
    dbg_dump_dir = sha_dir / "dbg" / "deep" / "x64dbg"
    dbg_dump_dir.mkdir(parents=True)
    leaked = dbg_dump_dir / "x64_sample_pesieve_unpacked.exe"
    leaked.write_bytes(b"MZ" + b"\x00" * 512)

    dyn_mode = sha_dir / "dynamic"
    mem_dir = dyn_mode / "dynamic" / "memory" / "process_999"
    mem_dir.mkdir(parents=True)
    sc_high = mem_dir / "400000.shc"
    sc_high.write_bytes(b"MZ" + b"\x00" * 16 + b"PE\x00\x00http://evil.invalid/c2 CreateServiceW")
    sc_low = mem_dir / "500000.shc"
    sc_low.write_bytes(b"\x90" * 64)

    manifest_out = memory_classifier.discover_artifacts(dyn_mode, dyn_mode / "dynamic")
    unpacked_paths = [str(r.get("path") or "") for r in manifest_out["unpacked_pe_dumps"]]
    assert not any("x64_sample_pesieve_unpacked.exe" in p for p in unpacked_paths), (
        f"Cross-mode leak detected: {unpacked_paths}"
    )
    by_name = {Path(str(r.get("path"))).name: r for r in manifest_out["shellcode_blobs"]}
    assert by_name["400000.shc"]["tier"] == "high_signal"
    assert by_name["500000.shc"]["tier"] == "low_signal_rwx"


# ── 5. procmon_post & approvelists noise + rundll32 spoofing fix ─────────────

def test_procmon_approvelists_and_spoofing_fix(tmp_path):
    assert procmon_approvelists.is_file_noise(r"C:\ProgramData\VMware\VMware Tools\tools.conf")
    assert procmon_approvelists.is_file_noise(r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue")
    assert procmon_approvelists.is_reg_noise(r"HKLM\System\CurrentControlSet\Services\ClipSVC\Parameters\ProcessBiosKey")
    assert procmon_approvelists.is_reg_noise(r"HKLM\System\CurrentControlSet\Services\SharedAccess\Epoch\Epoch")
    assert procmon_approvelists.is_dll_noise(r"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\WindowsBackup.dll")
    assert procmon_approvelists.is_dll_noise(r"C:\Program Files (x86)\Microsoft\EdgeUpdate\1.3.331.7\msedgeupdate.dll")

    dyn = tmp_path / "dynamic"
    dyn.mkdir()
    (dyn / "META.json").write_text(json.dumps({"sample_pid": 500}), encoding="utf-8")
    csv_path = dyn / "procmon.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail"])
        w.writerow(["12:00:00", "svchost.exe", "4632", "Process Create",
                    r"C:\Windows\system32\rundll32.exe", "SUCCESS",
                    "PID: 9112, Command line: rundll32.exe AppXDeploymentExtensions.OneCore.dll,ShellRefresh"])
        w.writerow(["12:00:01", "sample.exe", "500", "RegSetValue",
                    r"HKLM\System\CurrentControlSet\Services\CustomSvc\ImagePath", "SUCCESS", ""])
        w.writerow(["12:00:02", "vmtoolsd.exe", "900", "WriteFile",
                    r"C:\ProgramData\VMware\VMware Tools\tools.conf", "SUCCESS", ""])

    rep = procmon_post.build_procmon_report(dyn)
    assert rep["ok"] is True
    assert rep["spoofing_suspects"] == []
    assert "service" in rep["persistence"]
    assert "drop_file" not in rep["persistence"]
    assert "vm_wide_background" in rep


# ── 6. Frida default -Apis & static augmentation ─────────────────────────────

def test_default_apis_and_static_augmentation():
    ps1 = (REPO / "winre" / "flare_dynamic_job.ps1").read_text(encoding="utf-8")
    for api in ("CreateServiceW", "StartServiceW", "RegCreateKeyExW", "NtCreateFile", "CreateProcessW"):
        assert api in ps1
        assert api in orch_shared.DEFAULT_APIS

    augmented = orch_runners.augment_apis_from_static(
        "CreateFileW,WriteFile",
        {"pe": {"imports": [{"dll": "winhttp.dll", "functions": ["WinHttpSendRequest", "BCryptDecrypt"]}]}},
    )
    assert "WinHttpSendRequest" in augmented
    assert "BCryptDecrypt" in augmented


# ── 7. x64dbg_write_bp_trace MCP text module parser ──────────────────────────

def test_parse_module_list_response_handles_mcp_text_table():
    lm = {
        "ok": True,
        "result": {
            "content": [{
                "type": "text",
                "text": (
                    "Base | Size | Name\n"
                    "0x00400000 | 0x00020000 | sample.exe\n"
                    "0x77000000 | 0x001a0000 | ntdll.dll\n"
                ),
            }]
        },
    }
    mods = dbg_unpack._parse_module_list_response(lm)
    assert len(mods) == 2
    assert mods[0] == {"base": 0x400000, "size": 0x20000, "name": "sample.exe"}


# ── 8. debug_monitor ETW stop-name resolution, service child & noise filter ──

def test_debug_monitor_resolves_truncated_stop_and_attributes_service_child(tmp_path):
    xml = tmp_path / "etw.xml"
    xml.write_text(
        '<Events>\n'
        '  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        '    <System><Provider Name="Microsoft-Windows-Kernel-Process"/><EventID>1</EventID><TimeCreated SystemTime="2026-12-30T00:00:01Z"/></System>\n'
        '    <EventData><Data Name="ProcessID">100</Data><Data Name="ParentProcessID">1</Data><Data Name="ImageName">\\Device\\HarddiskVolume3\\Windows\\System32\\services.exe</Data></EventData>\n'
        '  </Event>\n'
        '  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        '    <System><Provider Name="Microsoft-Windows-Kernel-Process"/><EventID>1</EventID><TimeCreated SystemTime="2026-12-30T00:00:02Z"/></System>\n'
        '    <EventData><Data Name="ProcessID">200</Data><Data Name="ParentProcessID">10</Data><Data Name="ImageName">\\Device\\HarddiskVolume3\\samples\\x64_sample_packed.exe</Data></EventData>\n'
        '  </Event>\n'
        '  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        '    <System><Provider Name="Microsoft-Windows-Kernel-Process"/><EventID>1</EventID><TimeCreated SystemTime="2026-12-30T00:00:03Z"/></System>\n'
        '    <EventData><Data Name="ProcessID">300</Data><Data Name="ParentProcessID">100</Data><Data Name="ImageName">\\Device\\HarddiskVolume3\\Windows\\SysWOW64\\droppedsvc.exe</Data></EventData>\n'
        '  </Event>\n'
        '  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        '    <System><Provider Name="Microsoft-Windows-Kernel-Process"/><EventID>1</EventID><TimeCreated SystemTime="2026-12-30T00:00:03Z"/></System>\n'
        '    <EventData><Data Name="ProcessID">400</Data><Data Name="ParentProcessID">100</Data><Data Name="ImageName">\\Device\\HarddiskVolume3\\Windows\\System32\\TiWorker.exe</Data></EventData>\n'
        '  </Event>\n'
        '  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        '    <System><Provider Name="Microsoft-Windows-Kernel-Process"/><EventID>2</EventID><TimeCreated SystemTime="2026-12-30T00:00:05Z"/></System>\n'
        '    <EventData><Data Name="ProcessID">200</Data><Data Name="ParentProcessID">10</Data><Data Name="ImageName">x64_sample_pac</Data></EventData>\n'
        '  </Event>\n'
        '</Events>\n',
        encoding="utf-8",
    )
    events, summary = debug_monitor._parse_events(xml, target_image="x64_sample_packed.exe")
    assert summary["target_observed"] is True
    assert 300 in summary["related_process_ids"]
    assert 300 in summary["service_child_process_ids"]
    assert 400 not in summary["related_process_ids"]
    assert not any("TiWorker" in img for img in summary["unique_images"])
    stop_ev = [e for e in events if e["event"] == "process_stop"][0]
    assert stop_ev["image_name"].endswith("x64_sample_packed.exe")


# ── 9. windbg_post anchored lm parser + non-crash highlights ─────────────────

def test_windbg_post_parses_real_ntdll_start_and_live_highlights():
    lmvm = (
        "start             end                 module name\n"
        "00007ffd`89430000 00007ffd`89628000   ntdll      (export symbols)\n"
        "    ImageSize:        001F8000\n"
        "    Timestamp:        7EC9C15D\n"
        "    CheckSum:         001F437F\n"
    )
    parsed = windbg_post._parse_chkimg_ntdll("unable to verify", lmvm)
    assert parsed["module"]["start"] == "00007ffd`89430000"
    assert parsed["module"]["end"] == "00007ffd`89628000"
    assert parsed["module"]["start"] != "e"

    hl = windbg_post._highlights(
        "",
        {
            "lm": lmvm + "00000000`00400000 00000000`00420000   sample     (deferred)\n",
            "k": "Child-SP RetAddr\n00 00000000`0012ff00 00007ffd`89431234 ntdll!NtWaitForSingleObject+0x14\n",
            "vertarget": "Windows 10 Version 19045 MP (6 procs) Free x64\nProcess Uptime: 0 days 0:01:26.000\n",
        },
    )
    assert hl["loaded_module_count"] == 2
    assert "sample" in hl["non_os_modules"]
    assert hl["target_os"].startswith("Windows 10")
    assert hl["top_stack_frames"]


# ── 10. PCAP OS-noise filtering ──────────────────────────────────────────────

def test_pcap_os_noise_filtering():
    for noisy in (
        "ctldl.windowsupdate.com",
        "mobile.events.data.microsoft.com",
        "msedge.api.cdp.microsoft.com",
        "255.77.168.192.in-addr.arpa",
        "2.0.0.0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.f.f.ip6.arpa",
    ):
        assert enrich_pcap_tshark._is_os_noise_host(noisy) is True
        assert correlation._is_os_pcap_noise(noisy) is True
    assert enrich_pcap_tshark._is_os_noise_host("evil-c2.example.biz") is False


# ── 11. Benign calibration & sandbox_realism preserving VMTools ──────────────

def test_clean_signed_binary_calibrates_benign_and_short_exit_observed(tmp_path):
    mode_root = tmp_path / ("d" * 64) / "dynamic"
    dyn = mode_root / "dynamic"
    quick = mode_root / "quick"
    dyn.mkdir(parents=True)
    quick.mkdir(parents=True)
    (quick / "quick.json").write_text(json.dumps({
        "evidence": {
            "pe": {"signed": True, "signer": "CN=Microsoft Windows, O=Microsoft Corporation"},
            "threat_intel": {"signed": True, "signer": "CN=Microsoft Windows"},
        }
    }), encoding="utf-8")
    (dyn / "META.job.json").write_text(json.dumps({
        "detonation_ran": False,
        "error": "ProcessNotFoundError: unable to find process with pid 7560",
    }), encoding="utf-8")
    fd = findings.dynamic_findings(mode_root, sha="d" * 64)
    assert fd["run_observed"] is True
    assert fd["verdict"]["level"] == "benign"
    assert not any("never spawned" in l for l in fd["limitations"])


def test_sandbox_realism_preserves_vmtools_as_informational(monkeypatch):
    monkeypatch.setattr(sandbox_realism, "_cpu_ram", lambda: {"cpu_logical": 6, "cpu_physical": 6, "ram_gb": 16.0})
    monkeypatch.setattr(sandbox_realism, "_process_count", lambda: 120)
    monkeypatch.setattr(sandbox_realism, "_boot_age_days", lambda: 2.5)
    monkeypatch.setattr(sandbox_realism, "_display_resolution", lambda: "{X=0,Y=0,Width=1920,Height=1080}")
    monkeypatch.setattr(sandbox_realism, "_reg_query", lambda k: {"a": "1", "b": "2"})
    monkeypatch.setattr(sandbox_realism, "_vmware_artifacts", lambda: ["VMware Tools", "service:VMTools"])
    res = sandbox_realism.check()
    assert res["checks"]["vmware_artifacts"]["vmtools_required_for_lab"] is True
    assert res["checks"]["vmware_artifacts"]["pass"] is True
    assert res["actionable_gaps"] == []
