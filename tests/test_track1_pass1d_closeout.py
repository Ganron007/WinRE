"""Regression tests for WinRE Track 1 Closeout — Pass 1D."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "tools") not in sys.path:
    sys.path.insert(0, str(REPO / "tools"))


def test_ida_decompile_uses_live_schema_and_close_matches_isolated_stem(monkeypatch, tmp_path):
    import ida_sql_client as isc

    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ")
    seen_sql: list[str] = []

    def fake_ida_query(self, _sample, sql, max_rows=200):
        seen_sql.append(sql)
        return {
            "ok": True,
            "columns": ["name", "addr", "line_num", "line"],
            "rows": [
                {"name": "main.isSandbox", "addr": 4198400, "line_num": 0, "line": "int main_isSandbox(void)"},
                {"name": "main.isSandbox", "addr": 4198400, "line_num": 1, "line": "{ return 0; }"},
            ],
            "row_count": 2,
        }

    monkeypatch.setattr(isc.IdaSqlClient, "ida_query", fake_ida_query)
    client = isc.IdaSqlClient()
    res = client.ida_decompile(str(sample), "main.isSandbox", max_rows=50)
    assert res["ok"] is True
    assert "JOIN funcs f ON f.addr = p.func_addr" in seen_sql[0]
    assert "f.name = 'main.isSandbox'" in seen_sql[0]
    assert "p.line" in seen_sql[0]
    assert "func_name" not in seen_sql[0]
    assert "p.code" not in seen_sql[0]
    assert " code " not in seen_sql[0]
    assert "int main_isSandbox(void)\n{ return 0; }" == res["decompiled"]

    # close() must match isolated `<sha16>_<stem>` key as well as raw stem.
    killed: list[int] = []
    monkeypatch.setattr(isc, "kill_process_tree", lambda pid: killed.append(pid))
    proc = MagicMock()
    proc.pid = 4242
    client._servers["9bc93d85f7bee1d7_A3b_go_pe.exe"] = {"proc": proc, "base_url": "http://127.0.0.1:19300"}
    client.close("A3b_go_pe")
    assert killed == [4242]
    assert not client._servers


def test_registry_ida_decompile_uses_live_schema(monkeypatch):
    from winre.tools_agent import registry as reg_mod

    reg = object.__new__(reg_mod.ToolRegistry)
    captured: list[str] = []

    def fake_q(sql):
        captured.append(sql)
        return {
            "ok": True,
            "rows": [{"name": "sub_401000", "addr": 4198400, "line_num": 0, "line": "void sub_401000() {}"}],
        }

    reg.ida_query = fake_q
    res = reg.ida_decompile("0x401000", max_rows=20)
    assert res["ok"] is True
    assert "JOIN funcs f ON f.addr = p.func_addr" in captured[0]
    assert "p.func_addr = 4198400" in captured[0]
    assert "func_name" not in captured[0]
    assert res["decompiled"] == "void sub_401000() {}"


def test_malcat_script_decompile_passes_analysis_id():
    from winre.mcp.malcat_client import MalcatClient

    mc = MalcatClient()
    calls: list[tuple[str, dict]] = []
    mc._resolve_aid = lambda _p: (7, None)
    mc.call = lambda tool, params: (calls.append((tool, params)) or {"ok": True})
    res = mc.script_decompile("C:/tmp/doc.doc")
    assert res["ok"] is True
    assert calls == [("script_decompile", {"analysis_id": 7})]


def test_speakeasy_extracts_processes_apis_when_runs_apis_empty():
    import flare_static_tools as fst

    report = {
        "runs": [{"start_address": "0x4010fc", "api_call_count": 580, "apis": []}],
        "processes": [{
            "apis": [
                {"api_name": "kernel32.CreateFileW", "args": ["C:\\a.dll"], "ret_val": "0x4"},
                {"api_name": "advapi32.CreateServiceW", "args": ["Lcss"], "ret_val": "0x8"},
            ],
        }],
    }
    summary = fst._extract_speakeasy_summary(report, fallback_base=0x400000)
    assert summary["api_call_count"] == 580
    assert len(summary["api_calls"]) == 2
    assert summary["api_calls"][0]["api_name"] == "kernel32.CreateFileW"


def test_ghidra_decompile_cached_and_fallback(monkeypatch, tmp_path):
    import flare_static_tools as fst

    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    gh_home = tmp_path / "ghidra"
    (gh_home / "support").mkdir(parents=True)
    (gh_home / "support" / "analyzeHeadless.bat").write_text("@echo off\n")
    monkeypatch.setattr(fst, "_ghidra_install_candidates", lambda: [gh_home])

    cache = tmp_path / "cache"
    import hashlib
    sha16 = hashlib.sha256(sample.read_bytes()).hexdigest()[:16]
    pdir = cache / sha16
    pdir.mkdir(parents=True)
    (pdir / f"{sha16}.gpr").write_text("")
    (pdir / ".winre_program_ok").write_text("ok")
    monkeypatch.setenv("WINRE_GHIDRA_CACHE", str(cache))

    cmds: list[list[str]] = []

    def fake_run_bounded(cmd, timeout, env=None):
        cmds.append(cmd)
        if "-process" in cmd:
            return SimpleNamespace(returncode=0, stdout='INFO no output', stderr="", timed_out=False)
        return SimpleNamespace(
            returncode=0,
            stdout='INFO\n{"function": "entry", "address": "0x401000", "decompiled": "void entry(void) {}"}\n',
            stderr="",
            timed_out=False,
        )

    monkeypatch.setattr(fst, "run_bounded", fake_run_bounded)
    res = fst.ghidra_decompile(str(sample), "entry", timeout=30)
    assert res["ok"] is True
    assert "void entry(void)" in res["decompiled"]
    assert any("-process" in c for c in cmds)
    assert any("-import" in c for c in cmds)


def test_xor_string_search_rejects_gibberish():
    import flare_static_tools as fst
    import tempfile

    with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as fh:
        # Synthetic pseudo-random high-byte table mimicking clean ELF .rodata/.text
        data = bytes((i * 73 + 19) & 0xFF for i in range(4096))
        fh.write(data)
        p = Path(fh.name)
    try:
        res = fst.xor_string_search(str(p), max_results=30, timeout=15)
        assert res["ok"] is True
        assert res["total"] <= 2
    finally:
        p.unlink(missing_ok=True)


def test_olevba_peepdf_decrypt_gate_hygiene(monkeypatch, tmp_path):
    import flare_static_tools as fst
    import kb_gap_tools as kgt

    # olevba strips decalage.info banner URL
    doc = tmp_path / "a.doc"
    doc.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64)
    monkeypatch.setattr(
        fst, "_run",
        lambda cmd, t, env=None: (
            0,
            "olevba 0.60 - http://decalage.info/python/oletools\n"
            "FILEPASS\nhttps://evil.example/payload\n",
            "",
        ),
    )
    ov = fst.olevba_analyze(str(doc))
    assert all("decalage.info" not in u for u in ov["iocs"])
    assert "https://evil.example/payload" in ov["iocs"]

    # peepdf filters RDF/XMP schema URLs while preserving phishing URLs
    pdf = tmp_path / "a.pdf"
    pdf.write_bytes(
        b"%PDF-1.4\n"
        b"1 0 obj << /URI (http://www.w3.org/1999/02/22-rdf-syntax-ns#) >> endobj\n"
        b"2 0 obj << /URI (http://ns.adobe.com/pdf/1.3/) >> endobj\n"
        b"3 0 obj << /URI (https://phish.example.test/login) >> endobj\n"
    )
    pp = fst.peepdf_analyze(str(pdf))
    assert "https://phish.example.test/login" in pp["urls"]
    assert all("w3.org" not in u and "ns.adobe.com" not in u for u in pp["urls"])

    # decrypt_gate emits taxonomy="upx" for UPX-packed PEs
    pe_bytes = bytearray(b"MZ" + b"\x00" * 0x400)
    pe = tmp_path / "upx.exe"
    pe.write_bytes(bytes(pe_bytes))
    fake_pe = MagicMock()
    fake_pe.DIRECTORY_ENTRY_IMPORT = []
    sec = MagicMock()
    sec.Name = b"UPX1\x00\x00\x00\x00"
    sec.Misc_VirtualSize = 4096
    sec.get_entropy.return_value = 7.8
    sec.Characteristics = 0x20000000
    fake_pe.sections = [sec]
    fake_pe.OPTIONAL_HEADER.SizeOfImage = 16384
    monkeypatch.setitem(sys.modules, "pefile", SimpleNamespace(
        PE=lambda *_a, **_k: fake_pe,
        DIRECTORY_ENTRY={"IMAGE_DIRECTORY_ENTRY_IMPORT": 1},
    ))
    dg = kgt.decrypt_gate(str(pe), diec_result={"detects": ["Packer: UPX(1.24)[NRV,brute]"]})
    assert dg["gate_decision"] == "gate"
    assert dg["taxonomy"] == "upx"


def test_sink_sites_falls_back_to_pefile_iat(monkeypatch, tmp_path):
    import kb_gap_tools as kgt

    pe_path = tmp_path / "borland.exe"
    pe_path.write_bytes(b"MZ" + b"\x00" * 128)
    fake_r2 = tmp_path / "radare2.exe"
    fake_r2.write_text("")
    monkeypatch.setattr(kgt, "R2", str(fake_r2))
    monkeypatch.setattr(kgt, "_run", lambda cmd, t: (0, "[]===FUNCS===[]", ""))

    imp = SimpleNamespace(name=b"CreateServiceW", address=0x40F100)
    entry = SimpleNamespace(dll=b"ADVAPI32.dll", imports=[imp])
    fake_pe = MagicMock()
    fake_pe.OPTIONAL_HEADER.DATA_DIRECTORY = [SimpleNamespace(VirtualAddress=0)] * 15
    fake_pe.DIRECTORY_ENTRY_IMPORT = [entry]
    monkeypatch.setitem(sys.modules, "pefile", SimpleNamespace(
        PE=lambda *_a, **_k: fake_pe,
        DIRECTORY_ENTRY={"IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR": 14, "IMAGE_DIRECTORY_ENTRY_IMPORT": 1},
    ))
    res = kgt.sink_sites(str(pe_path))
    assert res["ok"] is True
    assert "CreateServiceW" in res["sink_api_hits"]


def test_hollows_hunter_bom_free_ps1_and_manifest_complete(tmp_path):
    ps1 = (REPO / "winre" / "flare_dynamic_job.ps1").read_text(encoding="utf-8")
    assert "UTF8Encoding]::new($false)" in ps1

    from winre import manifest as man
    stage = tmp_path / "dynamic"
    mem = stage / "memory"
    mem.mkdir(parents=True)
    # BOM-prefixed valid JSON with scanned_count=0, failed_count=0
    (mem / "hollows_hunter_report.json").write_bytes(
        b'\xef\xbb\xbf{"scanned_count": 0, "failed_count": 0, "suspicious_count": 0}'
    )
    term = man._terminal(
        "hollows_hunter", stage, {},
        {"hollows_hunter_requested": True, "hollows_hunter_ran": True, "hollows_hunter_report_valid": False},
        None,
    )
    assert term["status"] == "completed"


def test_procmon_wer_temp_and_harness_spoofing_excluded(tmp_path):
    from winre.procmon_approvelists import is_file_noise
    from winre.procmon_post import build_procmon_report

    assert is_file_noise(r"C:\ProgramData\Microsoft\Windows\WER\Temp\abc.dmp", "WriteFile") is True

    dyn = tmp_path / "dynamic"
    dyn.mkdir()
    csv_text = (
        "Time of Day,Process Name,PID,Operation,Path,Result,Detail\n"
        '10:00:00,python.exe,6264,Process Create,C:\\Python313\\python.exe,SUCCESS,"PID: 6708, Command line: ""C:\\Users\\Flare-VM\\AppData\\Local\\Temp\\frida-17.32.3-abc\\idund.exe"" --background"\n'
        '10:00:01,python.exe,6264,Process Create,C:\\Python313\\python.exe,SUCCESS,"PID: 5384, Command line: ""C:\\Users\\Flare-VM\\AppData\\Local\\Temp\\frida-17.32.3-abc\\frida-helper-x86_64.exe"" MANAGER"\n'
        '10:00:02,powershell.exe,7528,Process Create,C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe,SUCCESS,"PID: 2820, Command line: ""C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe"" @C:\\Users\\Flare-VM\\AppData\\Local\\Temp\\x.cmdline"\n'
    )
    (dyn / "procmon.csv").write_text(csv_text, encoding="utf-8")
    res = build_procmon_report(dyn)
    assert res["spoofing_suspects"] == []


def test_correlation_preserves_shellcode_tier_and_normalizes_dos_paths(tmp_path):
    from winre import correlation as corr

    root = tmp_path / "dynamic"
    dyn = root / "dynamic"
    mem = dyn / "memory"
    mem.mkdir(parents=True)
    (root / "STAGE.json").write_text(json.dumps({"ok": True}))
    (dyn / "frida_summary.json").write_text(json.dumps({
        "status": "ok",
        "decoded_paths": [r"C:\Windows\system32\lcss.exe", r"\??\C:\Windows\system32\lcss.exe"],
        "decoded_strings": [r"C:\Windows\system32\lcss.exe", r"\??\C:\Windows\system32\lcss.exe"],
        "file_effects": {
            r"\??\C:\Windows\system32\lcss.exe": {"successful_writes": 1, "created_or_truncated": 1},
            r"C:\Windows\system32\lcss.exe": {"successful_writes": 1, "created_or_truncated": 1},
        },
        "file_events": [],
    }))
    (mem / "process_1").mkdir(parents=True)
    (mem / "process_1" / "4973000.shc").write_bytes(b"\x55\x8b\xec" + bytes(range(256)) * 16)
    rec = corr._revai_dump_record({
        "path": "dynamic/memory/process_1/4973000.shc",
        "sha256": "aa" * 32,
        "size_bytes": 4096,
        "tier": "high_signal",
        "triage_score": 4,
        "triage_reasons": ["pe_header_like"],
        "entropy": 6.2,
    })
    assert rec["tier"] == "high_signal"
    assert rec["triage_score"] == 4
    assert rec["entropy"] == 6.2
    fr_obj = json.loads((dyn / "frida_summary.json").read_text(encoding="utf-8"))
    leads = corr._build_revai_leads(root, dyn, fr_obj, [])
    assert leads["shellcode_blobs"][0]["tier"] in ("high_signal", "low_signal_rwx")
    assert leads["dropped_files"] == [r"C:\Windows\system32\lcss.exe"]
    assert leads["attributed_writes"] == [r"C:\Windows\system32\lcss.exe"]


def test_dbg_findings_propagates_host_compare_and_clean_dynamic_emits_benign(tmp_path):
    from winre.finding_parts.static_dbg import dbg_findings
    from winre.finding_parts.dynamic import dynamic_findings

    # dbg_A2 host-side compare -> suspicious
    dbg_root = tmp_path / "dbg_case"
    (dbg_root / "deep").mkdir(parents=True)
    (dbg_root / "deep" / "deep.json").write_text(json.dumps({
        "verdict": "unknown",
        "agent": {
            "unpack_prepass": {"ok": True, "oep": "0x4010fc", "dump_parse": {"parses": True, "imports": 6}},
            "dbg_ensure": {"ok": True},
        },
        "unpack_artifact": {
            "comparison": {
                "vacuous_compare": False,
                "unpacked_verdict": "suspicious",
                "import_count_delta": 110,
                "new_high_signal_imports": ["CreateService", "StartService"],
            },
        },
    }))
    df = dbg_findings(dbg_root, sha="a" * 64)
    assert df["verdict"]["level"] == "suspicious"
    assert "unpack-compare:suspicious" in df["verdict"]["basis"]

    # dyn_clean: benign deep verdict + medium confidence + 0 malicious indicators -> benign
    dyn_root = tmp_path / "dyn_case"
    (dyn_root / "dynamic").mkdir(parents=True)
    (dyn_root / "deep").mkdir(parents=True)
    (dyn_root / "deep" / "deep.json").write_text(json.dumps({"verdict": "benign", "confidence": "medium"}))
    (dyn_root / "dynamic" / "META.job.json").write_text(json.dumps({"ok": True, "frida_exit": 0, "sample_pid": 1340}))
    (dyn_root / "dynamic" / "frida_summary.json").write_text(json.dumps({"status": "ok", "calls": 3, "decoded_paths": [], "file_effects": {}}))
    cf = dynamic_findings(dyn_root, sha="b" * 64)
    assert cf["verdict"]["level"] == "benign"


def test_debug_monitor_infers_boot_time_services_exe_child(tmp_path):
    from winre import debug_monitor as dm

    xml = tmp_path / "etw.xml"
    xml.write_text(
        f'<Events>'
        f'<Event xmlns="{dm._NS}"><System><Provider Name="{dm._PROVIDER}"/><EventID>1</EventID><TimeCreated SystemTime="2026-12-30T10:38:07Z"/></System>'
        f'<EventData><Data Name="ProcessID">1296</Data><Data Name="ParentProcessID">2264</Data><Data Name="ImageName">C:\\samples\\target.exe</Data></EventData></Event>'
        f'<Event xmlns="{dm._NS}"><System><Provider Name="{dm._PROVIDER}"/><EventID>1</EventID><TimeCreated SystemTime="2026-12-30T10:38:10Z"/></System>'
        f'<EventData><Data Name="ProcessID">2000</Data><Data Name="ParentProcessID">796</Data><Data Name="ImageName">C:\\Windows\\System32\\svchost.exe</Data></EventData></Event>'
        f'<Event xmlns="{dm._NS}"><System><Provider Name="{dm._PROVIDER}"/><EventID>1</EventID><TimeCreated SystemTime="2026-12-30T10:38:56Z"/></System>'
        f'<EventData><Data Name="ProcessID">6356</Data><Data Name="ParentProcessID">796</Data><Data Name="ImageName">C:\\Windows\\SysWOW64\\lcss.exe</Data></EventData></Event>'
        f'</Events>',
        encoding="utf-8",
    )
    _events, summary = dm._parse_events(xml, target_image="target.exe")
    assert 6356 in summary["service_child_process_ids"]
    assert 6356 in summary["related_process_ids"]


def test_pcap_noise_filter_and_hook_coverage_and_frida_wow64():
    from winre.enrich_pcap_tshark import _is_os_noise_host
    from winre.summarize_dynamic import _hook_coverage
    from collections import Counter

    for host in ("ecs.office.com", "officeclient.microsoft.com", "g.live.com", "crl3.digicert.com"):
        assert _is_os_noise_host(host) is True

    hc = _hook_coverage(
        [{"pid": 1, "requested": ["CreateFileW", "WriteFile"], "installed": ["CreateFileW", "WriteFile"]}],
        Counter({"CreateFileW": 2}), 2,
    )
    assert hc["hooked"] == 2

    frida_src = (REPO / "tools" / "frida_api_trace.py").read_text(encoding="utf-8")
    assert "ntallocatevirtualmemory" in frida_src and "ntcreateuserprocess" in frida_src
