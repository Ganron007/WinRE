"""Offline regression tests for WinRE v3.1.2 generalization fixes."""
from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path

from winre import memory_classifier as mc
from winre import yara_gen
from winre.finding_parts import dynamic as dyn_mod
from winre.mcp import x64dbg_manager as mgr

ROOT = Path(__file__).resolve().parents[1]


def _make_minimal_pe(payload: bytes = b"", *, is_dll: bool = True) -> bytes:
    """Build a minimal structurally valid PE32+ image for pefile + classifier tests."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    pe_sig = b"PE\x00\x00"
    chars = 0x2022 if is_dll else 0x0022
    fh = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, chars)
    oh = bytearray(0xF0)
    struct.pack_into("<H", oh, 0, 0x20B)  # PE32+
    struct.pack_into("<I", oh, 16, 0x1000)  # EntryPoint
    struct.pack_into("<Q", oh, 24, 0x180000000)  # ImageBase
    struct.pack_into("<I", oh, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", oh, 36, 0x200)  # FileAlignment
    struct.pack_into("<I", oh, 56, 0x2000)  # SizeOfImage
    struct.pack_into("<I", oh, 60, 0x200)  # SizeOfHeaders
    sec = bytearray(40)
    sec[0:5] = b".text"
    struct.pack_into("<IIIIIIHHI", sec, 8, 0x1000, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    hdr = bytearray(dos + pe_sig + fh + oh + sec)
    hdr.extend(b"\x00" * (0x200 - len(hdr)))
    raw = bytearray(0x200)
    raw[: min(len(payload), len(raw))] = payload[: len(raw)]
    return bytes(hdr + raw)


def test_frida_and_symbolizer_dlls_excluded_keep_clean_binary_benign(tmp_path):
    root = tmp_path / "pack"
    dyn = root / "dynamic"
    mem = dyn / "memory" / "process_5176"
    mem.mkdir(parents=True)
    deep = root / "deep"
    deep.mkdir(parents=True)
    quick = root / "quick"
    quick.mkdir(parents=True)

    # Three anonymous hex-VA PEs mirroring real Frida + Gum symbolizer injection.
    (mem / "c80000.dll").write_bytes(
        _make_minimal_pe(b"libfrida-agent-raw.pdb\x00frida:rpc\x00gum-js-loop\x00")
    )
    (mem / "103000000.dll").write_bytes(_make_minimal_pe(b"dbghelp.pdb\x00"))
    (mem / "180000000.dll").write_bytes(
        _make_minimal_pe(b"dktools\\debuggers\\symsrv\\pdbreader.cpp\x00")
    )
    (mem / "scan_report.json").write_text(
        json.dumps(
            {
                "pid": 5176,
                "scanned": {
                    "total": 34,
                    "modified": {
                        "total": 11,
                        "patched": 6,
                        "iat_hooked": 0,
                        "implanted_pe": 3,
                        "implanted_shc": 2,
                    },
                },
                "scans": [
                    {"workingset_scan": {"module": "c80000", "has_pe": 1}},
                    {"workingset_scan": {"module": "103000000", "has_pe": 1}},
                    {"workingset_scan": {"module": "180000000", "has_pe": 1}},
                ],
            }
        ),
        encoding="utf-8",
    )
    (mem / "dump_report.json").write_text(
        json.dumps(
            {
                "pid": 5176,
                "output_dir": "process_5176",
                "dumps": [
                    {"module": "c80000", "dump_file": "c80000.dll", "is_shellcode": 0},
                    {"module": "103000000", "dump_file": "103000000.dll", "is_shellcode": 0},
                    {"module": "180000000", "dump_file": "180000000.dll", "is_shellcode": 0},
                ],
            }
        ),
        encoding="utf-8",
    )
    (dyn / "META.job.json").write_text(
        json.dumps({"detonation_ran": True, "sample_pid": 5176}), encoding="utf-8"
    )
    (dyn / "STAGE.json").write_text(
        json.dumps({"ok": True, "detonation_ran": True, "sample_pid": 5176}), encoding="utf-8"
    )
    (dyn / "frida_summary.json").write_text("{}", encoding="utf-8")
    (deep / "deep.json").write_text(
        json.dumps({"verdict": "benign", "confidence": "high"}), encoding="utf-8"
    )
    (quick / "quick.json").write_text(
        json.dumps({"evidence": {"pe": {"signed": True}, "vt": {"found": False}}}),
        encoding="utf-8",
    )

    # Also cover >PE_AUTO_EXPORT_CEILING_BYTES (e.g. 33 MB 64-bit frida-agent)
    manifest = mc.discover_artifacts(root, dyn, size_cap=512)
    pss = manifest["pe_sieve_summary"]
    assert pss["frida_present"] is True
    assert pss["raw_implanted_pe"] == 3
    assert pss["effective_implanted_pe"] == 0
    assert pss["frida_excluded_pe_count"] == 3
    assert manifest["unpacked_pe_dumps"] == []

    mc.write_memory_manifest(dyn, manifest)
    res = dyn_mod.dynamic_findings(root, sha="a" * 64)
    psf = res["findings"]["memory"]["pe_sieve_findings"]
    assert psf["raw_implanted_pe"] == 3
    assert psf["effective_implanted_pe"] == 0
    assert psf["implanted_pe"] == 0
    assert res["verdict"]["level"] == "benign"
    assert not any("pe-sieve:implanted_pe" in b for b in res["verdict"]["basis"])


def test_real_unpacked_malware_with_friday_string_remains_malicious(tmp_path):
    root = tmp_path / "pack"
    dyn = root / "dynamic"
    mem = dyn / "memory" / "process_4784"
    mem.mkdir(parents=True)
    # Must NOT be excluded despite containing "Friday" (case-insensitive "frida").
    (mem / "400000.sample.exe").write_bytes(
        _make_minimal_pe(b"Friday schedule\x00curl_easy_perform\x00", is_dll=False)
    )
    (mem / "1490000.dll").write_bytes(
        _make_minimal_pe(b"libfrida-agent-raw.pdb\x00frida:rpc\x00gum-js-loop\x00")
    )
    (mem / "scan_report.json").write_text(
        json.dumps(
            {
                "pid": 4784,
                "scanned": {
                    "total": 20,
                    "modified": {"total": 2, "implanted_pe": 2, "implanted_shc": 0},
                },
                "scans": [
                    {"workingset_scan": {"module": "400000", "has_pe": 1}},
                    {"workingset_scan": {"module": "1490000", "has_pe": 1}},
                ],
            }
        ),
        encoding="utf-8",
    )
    (mem / "dump_report.json").write_text(
        json.dumps(
            {
                "pid": 4784,
                "output_dir": "process_4784",
                "dumps": [
                    {"module": "400000", "dump_file": "400000.sample.exe", "is_shellcode": 0},
                    {"module": "1490000", "dump_file": "1490000.dll", "is_shellcode": 0},
                ],
            }
        ),
        encoding="utf-8",
    )
    (dyn / "META.job.json").write_text(
        json.dumps({"detonation_ran": True, "sample_pid": 4784}), encoding="utf-8"
    )
    (dyn / "STAGE.json").write_text(
        json.dumps({"ok": True, "detonation_ran": True, "sample_pid": 4784}), encoding="utf-8"
    )
    (dyn / "frida_summary.json").write_text("{}", encoding="utf-8")

    manifest = mc.discover_artifacts(root, dyn)
    assert len(manifest["unpacked_pe_dumps"]) == 1
    assert manifest["unpacked_pe_dumps"][0]["path"].endswith("400000.sample.exe")
    assert manifest["pe_sieve_summary"]["raw_implanted_pe"] == 2
    assert manifest["pe_sieve_summary"]["effective_implanted_pe"] == 1
    mc.write_memory_manifest(dyn, manifest)
    res = dyn_mod.dynamic_findings(root, sha="b" * 64)
    assert res["verdict"]["level"] == "malicious"
    assert "pe-sieve:implanted_pe=1" in res["verdict"]["basis"]


def test_enrich_pcap_tshark_runs_as_module_and_direct_script():
    p_mod = subprocess.run(
        [sys.executable, "-m", "winre.enrich_pcap_tshark", "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_mod.returncode == 0, p_mod.stderr
    p_scr = subprocess.run(
        [sys.executable, str(ROOT / "winre" / "enrich_pcap_tshark.py"), "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_scr.returncode == 0, p_scr.stderr


def test_benign_yara_emits_informational_stub_without_prologues(tmp_path):
    ev = tmp_path / "pack"
    (ev / "quick").mkdir(parents=True)
    (ev / "META.json").write_text(json.dumps({"verdict": "benign"}), encoding="utf-8")
    (ev / "quick" / "quick.json").write_text(
        json.dumps(
            {
                "evidence": {
                    "strings": {"strings": ["@SUVWAVH", "@USVWATAUAVAWH"]},
                    "pe": {"imports": [{"dll": "advapi32.dll", "name": "RegSetValueExW"}]},
                }
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "yara"
    rep = yara_gen.generate_rules(ev, out)
    body = Path(rep["yara"]).read_text(encoding="utf-8")
    assert rep["severity"] == "informational"
    assert rep["quality"] == "stub"
    assert 'quality = "stub"' in body
    assert 'severity = "informational"' in body
    assert "condition:\n        false" in body
    assert "@SUVWAVH" not in body
    assert "RegSetValueExW" not in body


def test_x64dbg_launcher_falls_back_to_service_account_when_headless(monkeypatch):
    seen: dict[str, str] = {}

    class _Result:
        returncode = 0
        stdout = "WINRE_DBG_INTERACTIVE=0\n"
        stderr = ""

    def fake_ssh_run(cfg, ps, timeout=60):
        seen["ps"] = ps
        return _Result()

    monkeypatch.setattr(mgr.remote_driver, "ssh_run", fake_ssh_run)
    assert mgr._launch_on_vm({"host": "192.0.2.10"}, arch=32) is True
    ps = seen["ps"]
    assert "Get-Process explorer" in ps
    assert "-LogonType Interactive" in ps
    assert "-LogonType ServiceAccount" in ps
    assert "Stop-ScheduledTask" in ps
    assert ps.index("Stop-ScheduledTask") < ps.index("Start-ScheduledTask")
    assert "x32dbg.exe" in ps


def test_x64dbg_client_sends_bearer_token_and_manager_seeds_mcp_config(monkeypatch):
    from winre.mcp.x64dbg_client import X64DbgClient

    X64DbgClient.set_token("192.0.2.10", "tok-test-12345678")
    try:
        cli = X64DbgClient(base="http://192.0.2.10:9094", host="192.0.2.10")
        hdrs = cli._headers()
        assert hdrs["Authorization"] == "Bearer tok-test-12345678"
    finally:
        X64DbgClient.set_token("192.0.2.10", "")

    seen: dict[str, str] = {}

    class _R:
        returncode = 0
        stdout = "WINRE_XDBG_TOK=deadbeef12345678\n"
        stderr = ""

    monkeypatch.setattr(mgr.remote_driver, "ssh_ps", lambda cfg, ps, timeout=30: seen.setdefault("ps", ps) and _R())
    mgr._ensure_mcp_config_vm({"host": "192.0.2.11"}, 64)
    assert "0.0.0.0" in seen["ps"]
    assert "mcp_config.json" in seen["ps"]
    assert X64DbgClient._token_cache.get("192.0.2.11") == "deadbeef12345678"
    X64DbgClient.set_token("192.0.2.11", "")
    X64DbgClient.set_token("http://192.0.2.11:9094", "")
