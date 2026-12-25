"""Regression tests for the v2.0.0 Independent RE Quality Audit remediation (Track B)."""
from __future__ import annotations

import csv
import json
from pathlib import Path

from tools import flare_static_tools as fst
from winre import compose, correlation, summarize_dynamic, yara_gen
from winre.report import publish as report_publish


def test_b1_procmon_matches_vir_sample_by_pid_and_flags_mismatch(tmp_path):
    csv_path = tmp_path / "procmon.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Process Name", "PID", "Operation", "Path", "Detail"])
        w.writerow([
            "sample.vir", "4228", "RegSetValue",
            r"HKLM\SOFTWARE\Test\Key", "Type: REG_SZ, Data: abc",
        ])
        w.writerow([
            "sample.vir", "4228", "CreateFile",
            r"C:\Temp\rifaien2-abc.exe", "Desired Access: Write",
        ])
    (tmp_path / "frida_summary.json").write_text(
        json.dumps({"processes": [{"pid": 4228}]}), encoding="utf-8",
    )
    # Even when caller passes the wrong extension ("sample.exe"), PID match rescues rows.
    res = summarize_dynamic.summarize_procmon(csv_path, "sample.exe")
    assert res["status"] == "ok"
    assert res["filter_mismatch_suspected"] is False
    assert res["rows_sample"] == 2
    assert len(res["notable_registry"]) == 1
    assert len(res["notable_files"]) == 1

    # >1000 rows with 0 matched must NOT silently claim ok.
    big_csv = tmp_path / "big.csv"
    with big_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Process Name", "PID", "Operation", "Path", "Detail"])
        for i in range(1005):
            w.writerow(["other.exe", str(9000 + i), "ReadFile", r"C:\foo", ""])
    bad = summarize_dynamic.summarize_procmon(big_csv, "nomatch.vir")
    assert bad["filter_mismatch_suspected"] is True
    assert bad["status"] == "filter_mismatch"


def test_b2_correlation_harvests_pe_sieve_dumps_and_filters_arpa_noise(tmp_path):
    sha = "d" * 64
    root = tmp_path / sha / "dynamic"
    dyn = root / "dynamic"
    mem = dyn / "memory" / "process_3356"
    mem.mkdir(parents=True)
    (mem / "3500000.shc").write_bytes(b"\x90" * 64)
    (mem / "72630000.frida-agent.dll").write_bytes(b"MZ" * 64)
    (mem / "scan_report.json").write_text(json.dumps({
        "scanned": {"total": 33, "modified": {"total": 9, "patched": 2, "implanted_shc": 7}},
    }), encoding="utf-8")
    (mem / "dump_report.json").write_text(json.dumps({
        "dumps": [
            {"module": "3500000", "dump_file": "3500000.shc", "is_shellcode": 1},
            {"module": "72630000", "dump_file": "72630000.frida-agent.dll", "is_shellcode": 0},
        ],
    }), encoding="utf-8")
    (dyn / "META.json").write_text(json.dumps({"sha256": sha, "run_id": "r1"}), encoding="utf-8")

    fr = {
        "sockaddrs": ["192.0.2.123:80"],
        "network_endpoints": [{
            "api": "connect",
            "address": "192.0.2.123:80",
            "caller": {"address": "0x40ef08", "symbol": "sample.vir!curl_slist_free_all"},
        }],
        "top_apis": [["connect", 1]],
    }
    obs = [
        {"kind": "domain", "value": "1.77.168.192.in-addr.arpa"},
        {"kind": "domain", "value": "_remotepairing._tcp.local"},
        {"kind": "domain", "value": "ecs.office.com"},
        {"kind": "domain", "value": "wecan.hasthe.technology"},
    ]
    leads = correlation._build_revai_leads(root, dyn, fr, obs, run_id="r1")
    assert leads["pe_sieve_summary"]["modified"] == 9
    assert leads["pe_sieve_summary"]["implanted_shc"] == 7
    dump_paths = [d["path"] for d in leads["unpacked_dumps"]]
    shellcode_paths = [d["path"] for d in leads["shellcode_blobs"]]
    # v2: .shc is a raw shellcode blob, never an unpacked PE dump.
    assert all(not p.endswith("3500000.shc") for p in dump_paths)
    assert any(p.endswith("3500000.shc") for p in shellcode_paths)
    assert all("frida-agent" not in p for p in dump_paths + shellcode_paths)
    assert leads["unpacked_dumps"] == leads["unpacked_pe_dumps"]
    assert "wecan.hasthe.technology" in leads["c2_endpoints"]
    assert "192.0.2.123:80" in leads["c2_endpoints"]
    assert all(".in-addr.arpa" not in e and ".local" not in e for e in leads["c2_endpoints"])
    assert leads["network_callers"][0]["caller_address"] == "0x40ef08"


def test_b3_compose_does_not_downgrade_equal_weight_agentic_malicious():
    # Equal-weight static (suspicious) must NOT downgrade agentic (malicious).
    res = compose.compose({
        "static": {"verdict": {"level": "suspicious", "confidence": "medium", "basis": ["capa:packed"]}},
        "agentic": {"verdict": {"level": "malicious", "confidence": "high", "basis": ["c2:upload"]}},
        "dbg": {"verdict": {"level": "unknown", "confidence": "low", "basis": ["dbg:ep"]}},
        "dynamic": {"verdict": {"level": "unknown", "confidence": "low", "basis": ["gate:drop"]}},
    })
    assert res["level"] == "malicious"
    assert res["deciding_mode"] == "agentic"
    assert not any(c.get("kind") == "downgrade" for c in res.get("conflicts") or [])


def test_b4_xor_string_search_rejects_key1_plaintext_dos_stub(tmp_path):
    sample = tmp_path / "dos.bin"
    sample.write_bytes(b"\x00" * 16 + b"!This program cannot be run in DOS mode." + b"\x00" * 16)
    res = fst.xor_string_search(str(sample))
    assert res["ok"] is True
    assert all("Uihr" not in c["string"] for c in res["candidates"])


def test_b4_yara_gen_denylist_and_mime_cli_switch_filter():
    assert "GetProcAddress" not in yara_gen.SIGNAL_IMPORTS
    assert "LoadLibraryW" not in yara_gen.SIGNAL_IMPORTS
    assert "WriteFile" not in yara_gen.SIGNAL_IMPORTS
    assert yara_gen._is_crt_or_noise_string("application/octet-stream") is True
    assert yara_gen._is_crt_or_noise_string("text/plain") is True
    assert yara_gen._is_crt_or_noise_string("ftp@example.com") is True
    assert yara_gen._is_crt_or_noise_string("no_proxy") is True

    ctx = report_publish._behavior_context({
        "strings_tool": {
            "strings": [
                "------------------------%08x%08x",
                "------WebKitFormBoundary",
                "-silent",
            ]
        }
    })
    assert "-silent" in ctx["cli"]
    assert all("%08x" not in c and not c.startswith("---") for c in ctx["cli"])


def test_b4_yara_gen_ties_severity_to_verdict(tmp_path):
    for verdict_val, expected_sev in (
        ("malicious", "high"),
        ("suspicious", "low"),
        ("benign", "informational"),
    ):
        ev = tmp_path / verdict_val
        out = tmp_path / f"out_{verdict_val}"
        (ev / "quick").mkdir(parents=True)
        (ev / "META.json").write_text(
            json.dumps({"sha256": "e" * 64, "verdict": verdict_val}),
            encoding="utf-8",
        )
        (ev / "quick" / "quick.json").write_text(
            json.dumps({"evidence": {"strings": {"strings": ["rifaien2-%s.exe", "unique_marker_xyz"]}}}),
            encoding="utf-8",
        )
        rep = yara_gen.generate_rules(ev, out)
        assert rep["severity"] == expected_sev
        yar_txt = Path(rep["yara"]).read_text(encoding="utf-8")
        assert f'severity = "{expected_sev}"' in yar_txt


def test_b2_correlation_parses_root_pe_sieve_report_fallback(tmp_path):
    from winre import correlation

    root = tmp_path / ("d" * 64) / "dynamic"
    dyn = root / "dynamic"
    mem = dyn / "memory"
    mem.mkdir(parents=True)
    (dyn / "META.json").write_text(json.dumps({"sha256": "d" * 64, "run_id": "r-root"}), encoding="utf-8")
    (mem / "pe_sieve_report.json").write_text(json.dumps({
        "scan_report": {
            "pid": 2144,
            "scanned": {
                "total": 3,
                "modified": {"total": 0, "patched": 0, "implanted_shc": 0},
            },
        }
    }), encoding="utf-8")
    leads = correlation._build_revai_leads(root, dyn, {}, [], run_id="r-root")
    ps = leads["pe_sieve_summary"]
    assert ps["scan_reports_count"] == 1
    assert ps["scanned"] == 3
    assert ps["modified"] == 0
