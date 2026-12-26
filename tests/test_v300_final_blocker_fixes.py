"""Focused unit tests for WinRE v3.0.0 final audit blocker fixes."""
from __future__ import annotations

import json
from pathlib import Path

from tools import flare_static_tools as fst
from winre import noise, reporting, summarize_dynamic, yara_gen


def test_xor_string_search_rejects_plaintext_null_and_garbage(tmp_path: Path):
    # Craft a PE-like buffer containing:
    # 1. Plaintext 'advapi32.dll' (must NOT be emitted under key=0x11 as 'dvapi32.dll')
    # 2. Null-padded ASCII 'edata\0\0\0' (must NOT be emitted under key=0x20 as 'EDATA   ')
    # 3. Real XOR-0x42 URL (MUST be detected!)
    prefix = b"MZ" + b"\x00" * 0x420
    plaintext_dll = b"advapi32.dll" + b"\x00" * 16
    section_hdr = b"edata\x00\x00\x00rsrc\x00\x00\x00\x00" + b"\x00" * 16
    real_url = b"http://evil-c2.example/beacon.php"
    xor_url = bytes(b ^ 0x42 for b in real_url)
    # Random high-entropy instruction-like noise
    noise_blob = bytes([0xA1, 0x04, 0x77, 0x10, 0x55, 0x08, 0xF3, 0x99, 0x2A, 0x13, 0x8E, 0x41] * 4)

    sample = tmp_path / "sample.exe"
    sample.write_bytes(prefix + plaintext_dll + section_hdr + b"\x00" * 32 + xor_url + b"\x00" * 32 + noise_blob)
    res = fst.xor_string_search(str(sample), max_results=30, timeout=30)
    assert res["ok"] is True
    strings = [c["string"] for c in res["candidates"]]
    assert not any("dvapi32" in s.lower() for s in strings)
    assert not any("EDATA" in s for s in strings)
    assert any("http://evil-c2.example/beacon.php" in s for s in strings)
    # Also reject all 70b5 live XOR pseudo-word/shifted collisions
    for bad in (
        "DPOA.A.OwwsK",
        "ZOHHAAAA_TNlAAAA_HISAAAAUTf",
        "Fba\\zr\\ZEyAy",
        "Ii-iki-AkqfY",
        "PuQsgb4efrj2",
        "-S/SteiHebgb",
        "TqUwcf0abvn6",
        "RgdaUycoNcdad",
        "CpEiNiuv/T5Ll",
    ):
        assert not any(bad in s for s in strings)
    # Direct unit test of the live 70b5 garbage bytes in an unshifted overlay
    bad_blob = (
        b"MZ" + b"\x00" * 0x420
        + b'ugpax"#?u}}\x11' + b"\x00" * 16
        + b"\x03\x17\x08\x06i\x06i\x08004\x0c" + b"\x00" * 16
        + b"\x16\x03\x04\x04\r\r\r\r\x13\x18\x02 \r\r\r\r\x13\x04\x05\x1f" + b"\x00" * 16
        + b"\x1512\x0f)!\x0f\t\x16*\x12*" + b"\x00" * 16
        + b"1\x140\x12\x06\x03U\x04\x07\x13\x0bSeongnam" + b"\x00" * 16
    )
    sample2 = tmp_path / "sample70b5_noise.exe"
    sample2.write_bytes(bad_blob)
    res2 = fst.xor_string_search(str(sample2), max_results=30, timeout=30)
    assert res2["candidates"] == [], f"Unexpected xor noise: {res2['candidates']}"


def test_noise_denylist_excludes_flarevm_and_os_harness_paths():
    bad_paths = [
        r"C:\ProgramData\VMware\VMware Tools\tools.conf",
        r"C:\ProgramData\VMware\VMware Tools\tools-global.conf",
        r"C:\Users\Flare-VM\AppData\Local\frida\self-identity.plist",
        r"C:\Users\Flare-VM\AppData\Roaming\Python\Python313\site-packages",
        r"C:\Users\Flare-VM\AppData\Local\Microsoft\OneDrive\setup\logs\Install.log",
        r"C:\Users\Flare-VM\AppData\Local\Microsoft\Windows\WebCache\V01.log",
        r"C:\Users\Flare-VM\AppData\Local\Microsoft",
        r"C:\Users\Flare-VM\AppData\Roaming\Microsoft\Protect\S-1-5-21-1\Preferred",
        r"C:\ProgramData\Microsoft\Network\Downloader\edb.log",
        r"C:\Users\Flare-VM\AppData\Local\Temp\dd_BackgroundDownload_20261226035136.log",
        r"C:\Users\Flare-VM\AppData\Local\Temp\j1n4ru4r.co5\axkb3suh.json",
        r"C:\Users\Flare-VM\AppData\Local\IconCache.db",
        r"C:\Windows\System32\config\systemprofile\AppData\Local\Microsoft\Windows\WebCache\V01.chk",
        r"C:\Users\Flare-VM\AppData\Local\Temp\BITFD29.tmp",
        r"C:\Users\Flare-VM\AppData\Local\Temp\wct98F9.tmp",
        r"C:\Users\Flare-VM\AppData\Local",
        r"C:\Users\Flare-VM\AppData\Local\Temp",
        r"C:\Windows\Prefetch\NOTEPAD.EXE-1234.pf",
    ]
    for p in bad_paths:
        assert noise.is_os_or_frida_path(p) is True, f"Should be excluded: {p}"
    assert noise.is_os_or_frida_path(r"C:\Users\Flare-VM\AppData\Roaming\evil_dropper.exe") is False


def test_sigma_hash_only_when_only_harness_noise_remains():
    sha = "a" * 64
    dynamic = {
        "network_intel": {"captures": []},
        "procmon_summary": {
            "dropped_files_appdata": [
                r"C:\ProgramData\VMware\VMware Tools\tools.conf",
                r"C:\Users\Flare-VM\AppData\Local\frida\self-identity.plist",
                r"C:\Users\Flare-VM\AppData\Local\Microsoft\OneDrive\setup\logs\Install.log",
            ],
            "process_creates": [],
        },
        "frida_summary": {"decoded_paths": [r"C:\Users\Flare-VM\AppData\Local\IconCache.db"]},
    }
    sigma = yara_gen._sigma_body("CADRE_test", dynamic, sha=sha)
    assert "VMware Tools" not in sigma
    assert "self-identity.plist" not in sigma
    assert "OneDrive" not in sigma
    assert "IconCache.db" not in sigma
    assert f"SHA256={sha}" in sigma


def test_winre_yara_rejects_opcodes_garbled_curl_and_upx_garbage():
    garbage = [
        "VSQRPh 0",
        "QQj jg.F",
        "Conto-Type:Rpart/",
        "MwCookie:",
        "GGw} }B`",
        "UJhcZHwpW",
        "1!G1$+$ 0*F)",
        "4M\\`dhlps",
        "6P8h?CHu",
        "0!LFH8vhE",
        "MItMjh93&",
        "J2\\0?.Z8",
        "MFj7yaO\\ND(P",
        "8j0HV?Ihy",
        "G1r7VA0e",
        "EuCPO3Lf",
    ]
    for g in garbage:
        assert yara_gen._is_crt_or_noise_string(g) is True, f"Should reject: {g!r}"
    assert yara_gen._is_crt_or_noise_string("rifaien2-h5HxgWHwe7o6o5Hn.exe") is False
    assert yara_gen._is_crt_or_noise_string("http://wecan.hasthe.technology/upload") is False

    # Bare interpreter names must not enter Sigma process_cmds
    sigma_bare = yara_gen._sigma_body(
        "CADRE_bare",
        {"network_intel": {"captures": []}, "procmon_summary": {"process_creates": ["python.exe", "cmd.exe"]}, "frida_summary": {}},
        sha="c" * 64,
    )
    assert "python.exe" not in sigma_bare
    assert f"SHA256={'c' * 64}" in sigma_bare


def test_domains_guess_filters_short_garbage_and_preserves_real_domain(tmp_path: Path):
    net_dir = tmp_path / "network_raw"
    net_dir.mkdir()
    (net_dir / "fakenet.log").write_text(
        "1.j 8.u a0h8.v b.n f.ow h.t2pj i.8 j.r loxx.se s.exe-gy v1.0 "
        "wecan.hasthe.techno wecan.hasthe.technology",
        encoding="utf-8",
    )
    out = summarize_dynamic.summarize_network(net_dir)
    assert out["domains_guess"] == ["wecan.hasthe.technology"]


def test_capa_t1027_005_remapped_and_pe_import_counts_rendered(tmp_path: Path):
    remapped = fst._remap_benign_capa_attack(
        "contain obfuscated stackstrings",
        ["Defense Evasion:Obfuscated Files or Information::Indicator Removal from Tools [T1027.005]"],
    )
    assert "T1027.005" not in remapped[0]
    assert "[T1027]" in remapped[0]

    # Build a minimal pack and confirm report builder cites scalar import counts
    # and remaps T1027.005 even if quick.json carried the raw tag.
    pack = tmp_path / "pack"
    (pack / "quick").mkdir(parents=True)
    (pack / "intake").mkdir(parents=True)
    (pack / "report").mkdir(parents=True)
    (pack / "intake" / "intake.json").write_text(
        json.dumps({"sha256": "b" * 64, "format": "pe", "size": 200704}),
        encoding="utf-8",
    )
    (pack / "quick" / "quick.json").write_text(
        json.dumps({
            "evidence": {
                "pe": {
                    "ok": True,
                    "machine": "0x8664",
                    "entrypoint": 0x1000,
                    "compile_ts": 1234,
                    "signed": False,
                    "sections": [{"name": ".text", "entropy": 6.1}],
                    "imports": [
                        {"dll": "KERNEL32.dll", "functions": ["GetProcAddress", "CreateFileW"]},
                        {"dll": "USER32.dll", "functions": ["MessageBoxW"]},
                    ],
                    "import_dll_count": 2,
                    "import_function_count": 3,
                },
                "capa": {
                    "ok": True,
                    "capabilities": [
                        {
                            "name": "contain obfuscated stackstrings",
                            "attack": ["Defense Evasion:Obfuscated Files or Information::Indicator Removal from Tools [T1027.005]"],
                            "count": 1,
                        }
                    ],
                },
            }
        }),
        encoding="utf-8",
    )
    res = reporting.build_report_v3(pack, review_claims=False)
    assert res["ok"] is True
    md = (pack / "report" / "REPORT-TECHNICAL-v3.md").read_text(encoding="utf-8")
    assert "- Imports: 2 DLLs, 3 functions" in md
    assert "T1027.005" not in md
    assert "[T1027]" in md
    assert "import_dll_count" in md
    assert "import_function_count" in md
