"""v3.0.0 final audit blocker regression suite (WinRE).

Covers:
- Blocker 2: verified-clean Microsoft/VT-0 notepad.exe stays `benign` in both
  `static` and `dynamic` composite.json; 70b5 post-cert overlay PE +
  `dynamic/deep=malicious` stays `malicious` even if Frida attach fails.
- Blocker 3: `xor_string_search` rejects `key=32` null-padded PE sections and
  low-quality mixed-case gibberish (`key=5/7/8`).
- Blocker 4: `memory_classifier` routes 0-byte `.dmp` and unparseable `.exe`
  into `excluded_artifacts` (NEVER `shellcode_blobs`).
- Blocker 5: `yara_gen` bans `C:\\samples\\`, `[[UNIQUE]]`, UPX garbage;
  `summarize_network` `domains_guess` drops truncated `wecan.hasthe.techno`.
"""
from __future__ import annotations

import json
import struct
from pathlib import Path

from tools import flare_static_tools as fst
from winre import compose, findings, memory_classifier as mc, summarize_dynamic as sd, yara_gen as yg


def test_notepad_stays_benign_in_static_and_dynamic_composite(tmp_path):
    sha = "d" * 64
    stat_root = tmp_path / sha / "static"
    (stat_root / "quick").mkdir(parents=True)
    (stat_root / "deep").mkdir(parents=True)
    (stat_root / "quick" / "quick.json").write_text(json.dumps({
        "evidence": {
            "pe": {"signer": "CN=Microsoft Windows, O=Microsoft Corporation"},
            "vt": {"found": True, "malicious": 0, "undetected": 69, "detection_ratio": "0/69"},
            "capa": {"capabilities": [
                {"name": "open clipboard", "attack": ["Collection:T1115"]},
                {"name": "get disk size", "attack": ["Discovery:T1082"]},
                {"name": "check OS version", "attack": ["Discovery:T1082"]},
                {"name": "contain obfuscated stackstrings", "attack": ["Defense Evasion:T1027.005"]},
            ]},
            "yarascan": {"hits": [{"id": "CADRE_v2_nspack_abc", "reliability": 80}]},
            "malcat": {"anomalies": [{"name": "DelayImports", "level": 4}]},
        }
    }), encoding="utf-8")
    (stat_root / "deep" / "deep.json").write_text(json.dumps({
        "verdict": "benign", "confidence": "high",
    }), encoding="utf-8")
    st_f = findings.static_findings(stat_root, sha=sha)
    assert st_f["verdict"]["level"] == "benign"
    # T1027.005 suppressed on verified-clean OS binary.
    assert not any("T1027.005" in a for c in st_f["findings"]["capa"] for a in c["attack"])

    dyn_root = tmp_path / sha / "dynamic"
    (dyn_root / "dynamic").mkdir(parents=True)
    (dyn_root / "quick").mkdir(parents=True)
    (dyn_root / "deep").mkdir(parents=True)
    (dyn_root / "quick" / "quick.json").write_text((stat_root / "quick" / "quick.json").read_text(), encoding="utf-8")
    (dyn_root / "deep" / "deep.json").write_text(json.dumps({
        "verdict": "benign", "confidence": "high",
    }), encoding="utf-8")
    (dyn_root / "dynamic" / "META.job.json").write_text(json.dumps({
        "sample_pid": 5868, "detonation_ran": True,
    }), encoding="utf-8")
    (dyn_root / "dynamic" / "STAGE.json").write_text(json.dumps({
        "ok": True, "sample_pid": 5868, "detonation_ran": True,
    }), encoding="utf-8")
    dy_f = findings.dynamic_findings(dyn_root, sha=sha)
    assert dy_f["verdict"]["level"] == "benign"
    comp = compose.compose({"static": st_f, "dynamic": dy_f})
    assert comp["level"] == "benign"


def test_70b5_post_cert_overlay_and_deep_malicious_preserved(tmp_path):
    sha = "7" * 64
    dyn_root = tmp_path / sha / "dynamic"
    (dyn_root / "dynamic").mkdir(parents=True)
    (dyn_root / "quick").mkdir(parents=True)
    (dyn_root / "deep").mkdir(parents=True)
    (dyn_root / "quick" / "quick.json").write_text(json.dumps({
        "evidence": {
            "pe": {
                "signed": True,
                "post_cert_overlay_pe": {
                    "detected": True, "offset": 0x1DE214,
                    "overlay_bytes": 69337, "xor_key_hex": "c5", "encoded": True,
                },
            }
        }
    }), encoding="utf-8")
    (dyn_root / "deep" / "deep.json").write_text(json.dumps({
        "verdict": "malicious", "confidence": "high",
    }), encoding="utf-8")
    # Simulate Frida spawn failure (no sample_pid).
    (dyn_root / "dynamic" / "STAGE.json").write_text(json.dumps({
        "ok": False, "error": "ProcessNotRespondingError: pid 2656",
    }), encoding="utf-8")

    st_f = findings.static_findings(dyn_root, sha=sha)
    assert st_f["verdict"]["level"] == "malicious"
    dy_f = findings.dynamic_findings(dyn_root, sha=sha)
    assert dy_f["verdict"]["level"] == "malicious"
    assert dy_f["ok"] is True
    comp = compose.compose({"static": st_f, "dynamic": dy_f})
    assert comp["level"] == "malicious"

    # static_deep._rules_verdict also escalates post-cert overlay PE.
    from winre import static_deep
    rv = static_deep._rules_verdict({
        "pe_parse": {
            "post_cert_overlay_pe": {
                "detected": True, "offset": 0x1DE214,
                "overlay_bytes": 69337, "xor_key_hex": "c5",
            }
        },
        "threat_intel": {"known_tool": True, "signer": "NAVER Corp."},
    })
    assert rv["verdict"] == "malicious"
    assert "post-cert-overlay-pe" in rv["rules_fired"]


def test_xor_string_search_rejects_key32_and_gibberish(tmp_path):
    buf = bytearray(0x800)
    # Null-padded PE section table names at offset 0x200 & 0x500 (XOR 0x20 flips case + spaces).
    buf[0x200:0x210] = b"edata\x00\x00\x00rsrc\x00\x00\x00\x00"
    buf[0x500:0x510] = b"data\x00\x00\x00\x00didat\x00\x00\x00"
    # Gibberish encoded with key=5 / key=7.
    for off, key, txt in ((0x540, 5, b"zzc.Zzg_"), (0x560, 7, b"xxa,Xxe]"), (0x580, 8, b"wwn#WwjR")):
        buf[off:off + len(txt)] = bytes(b ^ key for b in txt)
    # Genuine XOR-0x42 null-terminated URL after 0x400 must STILL be recovered.
    real = b"http://evil-beacon.example.org/gate.php\x00"
    buf[0x5FF] = 0x42
    buf[0x600:0x600 + len(real)] = bytes(b ^ 0x42 for b in real)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(bytes(buf))
    res = fst.xor_string_search(str(sample), max_results=30, timeout=15)
    assert res["ok"] is True
    strings = [c["string"] for c in res["candidates"]]
    assert not any("EDATA" in s or "RSRC" in s or "DIDAT" in s for s in strings)
    assert not any(c["key"] == 32 for c in res["candidates"])
    assert not any(g in strings for g in ("zzc.Zzg_", "xxa,Xxe]", "wwn#WwjR"))
    assert any("evil-beacon.example.org" in s for s in strings)


def test_memory_classifier_excludes_empty_dmp_and_unparseable_exe(tmp_path):
    empty_dmp = tmp_path / "sample.exe.dmp"
    empty_dmp.write_bytes(b"")
    rec_empty = mc.classify_artifact(empty_dmp, producer="procdump")
    assert rec_empty["artifact_class"] == mc.EXCLUDED_FRIDA_OR_OS
    assert rec_empty["excluded_reason"] == "empty_file"
    assert rec_empty["is_shellcode"] is False

    bad_dmp = tmp_path / "corrupt.dmp"
    bad_dmp.write_bytes(b"NOT_MDMP_PADDING_BYTES_1234567890")
    rec_bad = mc.classify_artifact(bad_dmp, producer="procdump")
    assert rec_bad["artifact_class"] == mc.EXCLUDED_FRIDA_OR_OS
    assert rec_bad["excluded_reason"] == "invalid_or_empty_minidump"
    assert rec_bad["is_shellcode"] is False

    bad_exe = tmp_path / "x64_sample_2a02b50282ab_unpacked.exe"
    bad_exe.write_bytes(b"MZ" + struct.pack("<I", 0) * 64)
    rec_exe = mc.classify_artifact(bad_exe, producer="x64dbg")
    assert rec_exe["artifact_class"] == mc.EXCLUDED_FRIDA_OR_OS
    assert rec_exe["excluded_reason"] == "unparseable_pe_needs_rebuild"
    assert rec_exe["is_shellcode"] is False

    shc = tmp_path / "100000.shc"
    shc.write_bytes(b"\x55\x8b\xec" * 32)
    rec_shc = mc.classify_artifact(shc, producer="pe-sieve")
    assert rec_shc["artifact_class"] == mc.SHELLCODE_BLOB
    assert rec_shc["is_shellcode"] is True


def test_yara_gen_and_domains_guess_filters(tmp_path):
    bad_samples = [
        r"C:\samples\winre\2a02\sample.vir",
        r"C:\WinRE\tmp\run.exe",
        "[[UNIQUE]]",
        "c3=aFL8L",
        '!C"#$%&\'',
        "()*+,-./C",
        "afxwin1.inl",
        "notepad.cpp",
        "ftp://%s:%s@%s",
    ]
    for s in bad_samples:
        assert yg._is_crt_or_noise_string(s) is True, f"should reject: {s!r}"

    # Truncated URL/domain dropped when full form is present.
    got = yg._strings_from_evidence(
        {"strings": {"strings": [
            "http://wecan.hasthe.techno",
            "http://wecan.hasthe.technology/upload",
            "unique_malware_marker_abc987",
        ]}},
        None,
    )
    assert "http://wecan.hasthe.technology/upload" in got
    assert "http://wecan.hasthe.techno" not in got

    net_dir = tmp_path / "network_raw"
    net_dir.mkdir()
    (net_dir / "fakenet.log").write_text(
        "GET wecan.hasthe.techno\n"
        "Host: wecan.hasthe.technology\n"
        "schemas.microsoft.com\n"
        "afxwin1.inl\n",
        encoding="utf-8",
    )
    net = sd.summarize_network(net_dir)
    assert "wecan.hasthe.technology" in net["domains_guess"]
    assert "wecan.hasthe.techno" not in net["domains_guess"]
    assert "schemas.microsoft.com" not in net["domains_guess"]
    assert "afxwin1.inl" not in net["domains_guess"]
