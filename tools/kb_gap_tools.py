#!/usr/bin/env python3
"""kb_gap_tools.py — supplemental static-analysis gap tools.

Pure-python (pefile where possible), all tolerant of absence, all bounded.
Implements the recorded static gaps:

  crypto_constants   - magic constants + AES S-box scan (findcrypt equivalent;
                       AMAT Track 4: crypto recognition by constants+shape)
  mitigations        - PE hardening/mitigation catalog (revai_tools_sec port)
  sink_sites         - dangerous-API call sites in functions, r2-assisted
                       (revai_tools_sinks/audit port, bounded)
  rtf_predecode      - RTF container decode BEFORE olevba (AMAT Tracks 9-12)
  string_decode_emulate - event-driven light emulation of decrypt/decoder calls
                       (AMAT Track 6 / FLARE encStrings); yields config-level
                       candidates = the config-extractor deliverable seed
  rolling_xor        - multi-byte + date-seeded XOR keys, known-plaintext
                       guided (Maldev 77, Z2A Qakbot date-seeded XOR)
  script_decode      - script-stage deobfuscation: base64/deflate layers,
                       FromCharCode chains, -enc payloads, embedded PE/shellcode
                       (Script-Based Malware Analysis; MOS AMSI angles)
  ioc_extract        - wallet addresses + defanged URLs/domains/IPs/emails
                       (revai_tools_iocs port; hashes are IOCs)
  goresym_analyze    - Go binary symbol recovery wrapper (goresym on VM)
  api_hash_resolver  - (imported from flare_static_tools; kept here for CLI)

CLI: python kb_gap_tools.py <tool> <sample> [--json]
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path

try:
    from winre.process_util import run_bounded
except ImportError:  # direct script execution from tools/
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from winre.process_util import run_bounded  # type: ignore

PY = sys.executable or r"C:\Python313\python.exe"
R2 = r"C:\Tools\radare2\radare2.exe"


def _run(cmd: list[str], timeout: int) -> tuple[int, str, str]:
    try:
        p = run_bounded(cmd, timeout)
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", f"timeout after {timeout}s"
    except FileNotFoundError:
        return -1, "", f"not found: {cmd[0]}"
    except Exception as e:
        return -1, "", f"run failed: {e}"


def _skipped(tool: str, detail: str = "") -> dict:
    return {"ok": False, "skipped": f"{tool}: {detail or 'not available'}"}


def _exe_sections_bytes(sample: str, cap: int = 64 * 1024 * 1024) -> tuple[bytes, list]:
    """Concatenated executable-section raw bytes + section info (pefile)."""
    import pefile
    pe = pefile.PE(sample, fast_load=True)
    secs = []
    blob = b""
    for s in pe.sections:
        info = {"name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
                "va": s.VirtualAddress, "size": s.Misc_VirtualSize,
                "entropy": round(s.get_entropy(), 2),
                "exec": bool(s.Characteristics & 0x20000000)}
        secs.append(info)
        if info["exec"] and len(blob) < cap:
            blob += (s.get_data() or b"")
    pe.close()
    return blob, secs


def _scan_u32(hay: bytes, needle: int) -> int:
    """Count occurrences of a little-endian u32 constant in bytes."""
    n = struct.pack("<I", needle & 0xFFFFFFFF)
    return hay.count(n)


# ── crypto_constants (findcrypt-class, constants+shape) ─────────────────────

_CRYPTO_MAGICS: dict[int, str] = {
    0x9E3779B9: "TEA/XTEA/RC5-Q32 delta",
    0x61C88647: "TEA/XORSHIFT-family (delta-2)",
    0xB7E15163: "RC5 P32 / Blowfish P-array seed",
    0x67452301: "MD5/SHA1 init A",
    0xEFCDAB89: "MD5/SHA1 init B",
    0x98BADCFE: "MD5/SHA1 init C",
    0x10325476: "MD5 init D",
    0xC3D2E1F0: "SHA1 init E",
    0x428A2F98: "SHA256 K[0]",
    0x71374491: "SHA256 K[1]",
    0x5A827999: "SHA1 K0 (0x5A827999)",
    0x6ED9EBA1: "SHA1 K1",
    0x8F1BBCDC: "SHA1 K2",
    0xCA62C1D6: "SHA1 K3",
    0xEDB88320: "CRC32 polynomial (reflected)",
    0x04C11DB7: "CRC32 polynomial (normal)",
    0x01000193: "FNV prime (32)",
    0x811C9DC5: "FNV offset basis",
    0xCC9E2D51: "Murmur3 c1",
    0x1B873593: "Murmur3 c2",
    0x5BD1E995: "Murmur2 m",
    0x9747B28C: "Murmur2 seed (SDBM-ish family)",
    0x6A09E667: "SHA512/SHA256 init (big-endian A)",
    0xBB67AE85: "SHA512 init B",
    0x3C6EF372: "SHA512 init C",
    0xA54FF53A: "SHA512 init D",
    0x510E527F: "SHA512 init E",
    0x9B05688C: "SHA512 init F",
    0x1F83D9AB: "SHA512 init G",
    0x5BE0CD19: "SHA512 init H",
    0x6A09E667F3BCC909 >> 0: "SHA256 init A (LE)",
    0x2F693070: "custom AES/MD5 mix (OALabs patterns)",
}

_AES_SBOX = bytes([
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
])


def crypto_constants(sample: str, timeout: int = 300) -> dict:
    """FindCrypt-class scan: crypto magic constants + AES S-box presence."""
    t0 = time.time()
    try:
        if Path(sample).read_bytes()[:2] != b"MZ":
            return {"ok": False, "status": "not_applicable",
                    "reason_code": "input_not_pe",
                    "skipped": "not_applicable: not a PE file",
                    "tool": "crypto_constants", "hits": [],
                    "crypto_identified": []}
    except OSError as e:
        return {"ok": False, "error": f"crypto_constants: {e}",
                "tool": "crypto_constants"}
    try:
        blob, secs = _exe_sections_bytes(sample)
    except Exception as e:
        return {"ok": False, "error": f"crypto_constants: {e}",
                "tool": "crypto_constants"}
    hits = []
    for const, label in _CRYPTO_MAGICS.items():
        n = _scan_u32(blob, const)
        if n:
            hits.append({"constant": hex(const), "algo": label,
                         "occurrences": n})
    sbox = _AES_SBOX
    if sbox in blob or bytes(reversed(_AES_SBOX[:64])) in blob:
        hits.append({"constant": "aes-sbox", "algo": "AES S-box table",
                     "occurrences": 1})
    hits.sort(key=lambda h: -h["occurrences"])
    return {
        "ok": True, "tool": "crypto_constants",
        "duration_s": round(time.time() - t0, 2),
        "sections": secs,
        "hits": hits[:25],
        "crypto_identified": sorted({h["algo"] for h in hits}),
        "hint": ("Crypto constants found in executable sections: "
                 "config/keys may be recoverable." if hits else
                 "No crypto magic constants found (may still use homebrew "
                 "XOR/SUB/ADD crypto — see xor_string_search)."),
    }


# ── mitigations (revai_tools_sec port) ──────────────────────────────────────

def mitigations(sample: str, timeout: int = 120) -> dict:
    """PE mitigation/hardening catalog (sec-equivalent, deterministic)."""
    t0 = time.time()
    try:
        if Path(sample).read_bytes()[:2] != b"MZ":
            return {"ok": False, "status": "not_applicable",
                    "reason_code": "input_not_pe",
                    "skipped": "not_applicable: not a PE file",
                    "tool": "mitigations"}
    except OSError as e:
        return {"ok": False, "error": f"mitigations: {e}",
                "tool": "mitigations"}
    try:
        import pefile
        pe = pefile.PE(sample, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                         pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"]])
        dc = pe.OPTIONAL_HEADER.DllCharacteristics
        flags = {
            "ASLR": bool(dc & 0x40),
            "DEP/NX": bool(dc & 0x100),
            "force-integrity": bool(dc & 0x80),
            "guard-CF": bool(dc & 0x4000),
            "high-entropy-va": bool(dc & 0x20),
            "appcontainer": bool(dc & 0x1000),
            "no-isolation": bool(dc & 0x200),
            "no-seh": bool(dc & 0x400),
        }
        major_os = pe.OPTIONAL_HEADER.MajorOperatingSystemVersion
        min_stack = pe.OPTIONAL_HEADER.SizeOfStackCommit
        load_cfg = getattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG", None)
        sec_cookie = bool(load_cfg and getattr(getattr(load_cfg, "struct", None), "SecurityCookie", 0))
        has_gs = sec_cookie or any(
            "__security_cookie" in str(getattr(fn2, "name", b""))
            for fn in (getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or [])
            for fn2 in (getattr(fn, "imports", []) or [])
        )
        flags["GS"] = has_gs
        pe.close()
        return {
            "ok": True, "tool": "mitigations",
            "duration_s": round(time.time() - t0, 2),
            "dll_characteristics": hex(dc),
            "flags": flags,
            "has_gs": has_gs,
            "os_major": major_os,
            "stack_commit": min_stack,
            "hint": ("Mitigation catalog — low ASLR/DEP coverage is common in "
                     "packed/legacy malware and is a (weak) evasion-pipeline "
                     "signal, not a verdict driver."),
        }
    except Exception as e:
        return {"ok": False, "error": f"mitigations: {e}",
                "tool": "mitigations"}


# ── RTF pre-decode (before olevba) ──────────────────────────────────────────

_RTF_CTL = re.compile(rb"\\([a-z]+)(-?\d+)? ?", re.I)


def rtf_predecode(sample: str, timeout: int = 120) -> dict:
    """RTF container decode: control words, hex escapes, \\bin blocks, OLE2.

    RTF is the container — decode it BEFORE olevba/peepdf. When embedded
    OLE2 objects are found, the caller runs olevba against the extracted blob.
    """
    t0 = time.time()
    try:
        data = Path(sample).read_bytes()[:8 * 1024 * 1024]
    except OSError as e:
        return {"ok": False, "error": f"rtf_predecode: {e}"}
    if not data.lstrip().startswith(b"{\\rtf"):
        return {"ok": True, "tool": "rtf_predecode", "is_rtf": False,
                "note": "not an RTF container"}

    hex_blocks = re.findall(rb"\\'([0-9a-fA-F]{2})", data)
    unicode_esc = re.findall(rb"\\u(-?\d+)", data)
    bin_blocks = re.findall(rb"\\bin(\d+)", data)
    decoded_hex = bytes(int(h, 16) for h in hex_blocks[:2000])
    # \objdata\bin<len> ... — extract the OLE2 blob if present
    ole_blobs: list[bytes] = []
    for m in re.finditer(rb"\\objdata\\bin(-?\d+)\s*", data):
        try:
            n = int(m.group(1))
        except ValueError:
            continue
        blob = data[m.end():m.end() + max(n, 0)]
        if blob[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
            ole_blobs.append(blob)
    return {
        "ok": True, "tool": "rtf_predecode", "is_rtf": True,
        "duration_s": round(time.time() - t0, 2),
        "hex_escape_count": len(hex_blocks),
        "unicode_escape_count": len(unicode_esc),
        "bin_block_count": len(bin_blocks),
        "embedded_ole2": bool(ole_blobs),
        "ole2_blob_count": len(ole_blobs),
        "decoded_hex_sample": decoded_hex[:256].hex(),
        "embedded_ole2_paths": [],
        "hint": ("RTF decoded: run olevba on embedded OLE2 when present; "
                 "hex/unicode escapes often hide C2/mutex strings." if ole_blobs
                 else "RTF decoded; no embedded OLE2 objects."),
    }


# ── string_decode_emulate (light emulation of decrypt calls) ────────────────

def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    ok = sum(1 for c in b if 32 <= c < 127 or c in (9, 10, 13))
    return ok / len(b)


def _decode_with(blob: bytes, key: bytes, mode: str) -> bytes:
    if mode == "xor":
        return bytes((b ^ key[i % len(key)]) for i, b in enumerate(blob))
    if mode == "add":
        return bytes((b + key[i % len(key)]) & 0xFF for i, b in enumerate(blob))
    if mode == "sub":
        return bytes((b - key[i % len(key)]) & 0xFF for i, b in enumerate(blob))
    if mode == "rol":
        return bytes(((b << (key[i % len(key)] & 7)) |
                      (b >> (8 - (key[i % len(key)] & 7)))) & 0xFF
                     for i, b in enumerate(blob))
    return blob


def _find_strings(dec: bytes, min_len: int = 5) -> list[str]:
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, dec):
        s = m.group(0).decode("ascii", "ignore")
        if s not in out:
            out.append(s)
    return out


def _candidate_keys(data: bytes, sample: str | None = None,
                    timeout: int = 120) -> list[tuple[str, bytes]]:
    """Candidate decoder keys: nibble bytes, multi-byte, date-seeded."""
    keys: list[tuple[str, bytes]] = []
    for k in range(1, 256):
        keys.append(("xor", bytes([k])))
        keys.append(("add", bytes([k])))
        keys.append(("sub", bytes([k])))
    for k in range(0, 256, 1):
        keys.append(("rol", bytes([k])))
    # multi-byte (16-bit keys, common for URL encoders)
    for k in (0x1234, 0x4321, 0xABCD, 0xCDAB, 0x5A5A, 0x69, 0x55AA):
        keys.append(("xor", struct.pack("<H", k)))
    # date-seeded (yyyyMMdd / yyMMdd around compile time / current)
    seeds = set()
    try:
        import pefile
        pe = pefile.PE(sample, fast_load=True)
        ts = pe.FILE_HEADER.TimeDateStamp
        import datetime
        seeds.add(datetime.datetime.utcfromtimestamp(ts).strftime("%Y%m%d"))
        seeds.add(datetime.datetime.utcfromtimestamp(ts).strftime("%y%m%d"))
        pe.close()
    except Exception:
        pass
    now = time.gmtime()
    seeds.add(time.strftime("%Y%m%d", now))
    seeds.add(time.strftime("%y%m%d", now))
    for s in seeds:
        keys.append(("xor", s.encode()))
        keys.append(("add", s.encode()))
    return keys


def string_decode_emulate(sample: str, timeout: int = 300) -> dict:
    """Event-driven light emulation: locate likely-encoded config blobs and
    decode with candidate keys (xor/add/sub/rol, 1-2 byte + date-seeded).

    AMAT Track 6 / FLARE encStrings: find address tables that reference
    data inside high-entropy sections, decode those blobs, recover plaintext
    config. This is the bounded, deterministic approximation: entropy-guided
    blob selection + key search + known-plaintext scoring.
    """
    t0 = time.time()
    deadline = time.monotonic() + max(0.05, float(timeout or 0))
    try:
        data = Path(sample).read_bytes()
    except OSError as e:
        return {"ok": False, "error": f"string_decode_emulate: {e}"}
    if data[:2] != b"MZ":
        return {"ok": False, "status": "not_applicable",
                "reason_code": "input_not_pe",
                "skipped": "not_applicable: not a PE file",
                "tool": "string_decode_emulate", "decoded": []}
    try:
        blob, secs = _exe_sections_bytes(sample, cap=32 * 1024 * 1024)
    except Exception as e:
        return {"ok": False, "error": f"string_decode_emulate: {e}"}

    high_ent = [s for s in secs if s["entropy"] >= 6.5]
    # fall back to whole-file scanning when no exec sections
    if not high_ent:
        high_ent = [{"name": "whole", "entropy": 7.0, "exec": True}]
    # chunk the exec blob at 512-byte windows, keep high-entropy windows
    candidates: list[bytes] = []
    step, win = 256, 1024
    idx = 0
    while idx + win <= len(blob) and len(candidates) < 24:
        chunk = blob[idx:idx + win]
        import math
        if chunk:
            counts = [0] * 256
            for b in chunk:
                counts[b] += 1
            ent = -sum((c / len(chunk)) * math.log2(c / len(chunk))
                       for c in counts if c)
            if ent >= 6.8:
                candidates.append(chunk)
        idx += step
    if not candidates:
        return {"ok": True, "tool": "string_decode_emulate",
                "decoded": [], "note": "no high-entropy windows found"}

    decoded: list[dict] = []
    timed_out = False
    for blob_n in candidates:
        best: dict | None = None
        candidate_keys = _candidate_keys(blob_n, sample)
        for idx, (mode, key) in enumerate(candidate_keys):
            if (idx & 0x1F) == 0 and time.monotonic() >= deadline:
                timed_out = True
                break
            dec = _decode_with(blob_n, key, mode)
            ratio = _printable_ratio(dec)
            strs = _find_strings(dec, min_len=6)
            if ratio >= 0.55 and len(strs) >= 2 and len(decoded) < 40:
                score = ratio * 10 + min(len(strs), 10)
                cand = {"mode": mode, "key": key.hex(),
                        "ratio": round(ratio, 2), "strings": strs[:10],
                        "score": round(score, 1)}
                if best is None or score > best["score"]:
                    best = cand
        if best:
            decoded.append(best)
        if timed_out:
            break
    if timed_out:
        return {"ok": False, "status": "budget_exhausted",
                "reason_code": "tool_timeout", "timed_out": True,
                "tool": "string_decode_emulate",
                "error": f"timeout after {timeout}s",
                "decoded": decoded[:10], "decoded_blobs": len(decoded)}
    decoded.sort(key=lambda d: -d["score"])
    return {
        "ok": True, "tool": "string_decode_emulate",
        "duration_s": round(time.time() - t0, 2),
        "sections_scanned": len(secs),
        "candidate_blobs": len(candidates),
        "decoded_blobs": len(decoded),
        "decoded": decoded[:10],
        "hint": ("Encoded config candidates recovered. Treat as CONFIG "
                 "EXTRACTOR seed: verify against dynamic behavior before "
                 "trusting." if decoded else
                 "No high-confidence encoded config recovered; sample may "
                 "decrypt at runtime only."),
    }


# ── rolling_xor (multi-byte + date-seeded, known-plaintext guided) ─────────

_PE_MAGIC = b"MZ"


def rolling_xor(sample: str, timeout: int = 300) -> dict:
    """Rolling/date-seeded XOR search (Maldev 77, Z2A Qakbot).

    Multi-byte keys via known-plaintext guidance: a nested PE (MZ header)
    or repeated 'This program cannot be run in DOS mode' inside a payload
    fixes the key prefix; date-seeded keys from compile time are tried.
    """
    t0 = time.time()
    deadline = time.monotonic() + max(0.05, float(timeout or 0))
    try:
        data = Path(sample).read_bytes()
    except OSError as e:
        return {"ok": False, "error": f"rolling_xor: {e}"}
    found: list[dict] = []
    timed_out = False
    # 1) PE-in-PE: for each position, derive key bytes that would map the
    #    bytes to 'MZ\x90\x00' plaintext, then VALIDATE byte 4 (0x03 = COFF
    #    Machine field little-endian start) and that further decrypted bytes
    #    look like a PE header (printable-ish + zero runs).
    for pos in range(64, min(len(data) - 8, 8 * 1024 * 1024)):
        if (pos & 0xFFFF) == 0 and time.monotonic() >= deadline:
            timed_out = True
            break
        k1 = data[pos] ^ 0x4D  # 'M'
        k2 = data[pos + 1] ^ 0x5A  # 'Z'
        # accept single-byte keys (k1==k2) or 2-byte keys; validate 0x90 and 0x00
        if (k1 == k2 and data[pos + 2] ^ k1 in (0x90, 0x00, 0x50, 0x20)
                and data[pos + 3] ^ k1 == 0x00) or \
           (k1 != k2 and data[pos + 2] ^ k1 in (0x90, 0x00)
                and data[pos + 3] ^ k2 == 0x00):
            # bonus check: bytes 4-5 of a PE header are 0x03 0x00 (COFF)
            k = k1 if k1 == k2 else None
            if k is None:
                k = (k1, k2)
            try:
                b4 = data[pos + 4] ^ (k if isinstance(k, int) else k[0])
                b5 = data[pos + 5] ^ (k if isinstance(k, int) else k[1])
            except IndexError:
                continue
            if b4 == 0x03 and b5 == 0x00:
                found.append({
                    "kind": "pe-in-pe", "offset": pos,
                    "key": (bytes([k]) if isinstance(k, int)
                            else bytes(k)).hex(),
                    "note": "PE-in-PE: derived key maps header bytes to "
                            "MZ\\x90\\x00 + COFF 0x03 0x00"})
                break
    # 2) date-seeded: XOR payload with compile-date keys, look for PE or URLs
    keys: list[tuple[str, bytes]] = []
    import datetime
    now = datetime.datetime.utcnow()
    compile_ts = None
    try:
        import pefile
        pe = pefile.PE(sample, fast_load=True)
        compile_ts = int(pe.FILE_HEADER.TimeDateStamp)
        pe.close()
    except Exception:
        compile_ts = None
    dates: list[tuple[str, str]] = []
    if compile_ts and compile_ts > 0:
        try:
            dt = datetime.datetime.utcfromtimestamp(compile_ts)
            dates.append(("compile", dt.strftime("%Y%m%d")))
            dates.append(("compile-short", dt.strftime("%y%m%d")))
        except (OverflowError, OSError, ValueError):
            pass
    dates.append(("current", now.strftime("%Y%m%d")))
    dates.append(("current-short", now.strftime("%y%m%d")))
    for prefix, seed in dict.fromkeys(dates):
        keys.append((f"xor-{prefix}-{seed}", seed.encode()))
    for blob_n in (data[-max(4, len(data) // 4):], data[:max(4, len(data) // 4)]):
        if time.monotonic() >= deadline:
            timed_out = True
            break
        for name, key in keys:
            if time.monotonic() >= deadline:
                timed_out = True
                break
            dec = bytes(b ^ key[i % len(key)] for i, b in enumerate(blob_n))
            if _PE_MAGIC in dec[:512] or b"http" in dec[:4096]:
                found.append({"kind": "date-seeded", "key_name": name,
                              "key": key.hex(),
                              "plaintext_head": dec[:128].hex()})
        if timed_out:
            break
    if timed_out:
        return {
            "ok": False, "tool": "rolling_xor",
            "status": "budget_exhausted", "reason_code": "tool_timeout",
            "timed_out": True, "error": f"timeout after {timeout}s",
            "duration_s": round(time.time() - t0, 2),
            "results": found[:8],
        }
    return {
        "ok": True, "tool": "rolling_xor",
        "duration_s": round(time.time() - t0, 2),
        "results": found[:8],
        "hint": ("Rolling/date-seeded XOR key candidates found." if found else
                 "No known-plaintext-guided rolling-XOR key recovered."),
    }


# ── script_decode (script-stage deobfuscation) ──────────────────────────────

_B64_RE = re.compile(rb"[A-Za-z0-9+/=]{60,}")


def _try_b64_deflate(s: bytes) -> bytes | None:
    try:
        raw = base64.b64decode(s.strip(), validate=False)
        return zlib.decompress(raw)
    except Exception:
        return None


def _fromcharcode_decode(s: bytes) -> str | None:
    m = re.search(rb"fromCharCode\s*\(\s*([0-9,\s]+)\s*\)", s, re.I)
    if not m:
        return None
    try:
        nums = [int(x) for x in m.group(1).split(b",") if x.strip()]
        return "".join(chr(n) for n in nums if 0 < n < 0x110000)
    except ValueError:
        return None


def script_decode(sample: str, timeout: int = 180) -> dict:
    """Script-stage deobfuscation: base64/deflate layers, FromCharCode,
    -enc encoded PS, embedded PE/shellcode inside scripts."""
    t0 = time.time()
    try:
        data = Path(sample).read_bytes()[:16 * 1024 * 1024]
    except OSError as e:
        return {"ok": False, "error": f"script_decode: {e}"}
    layers: list[dict] = []
    cur = data
    for _ in range(4):
        nxt = None
        kind = None
        # base64 (possibly deflated)
        for m in _B64_RE.finditer(cur):
            dec = _try_b64_deflate(m.group(0))
            if dec and len(dec) > 16:
                nxt, kind = dec, "base64+deflate"
                break
        if nxt is None:
            # FromCharCode chains
            s = _fromcharcode_decode(cur)
            if s and len(s) > 16:
                nxt, kind = s.encode("utf-8", "ignore"), "fromcharcode"
        if nxt is None or nxt == cur:
            break
        layers.append({"layer": len(layers) + 1, "kind": kind,
                       "size": len(nxt)})
        cur = nxt

    embedded = {
        "pe": bool(_PE_MAGIC in cur[:4096]) or _PE_MAGIC in cur[-64:],
        "shellcode": bool(re.search(rb"\xfc[\x48\xe8][\x8b\x89]\x0c", cur)),
        "urls": [u.decode("ascii", "ignore") for u in
                 re.findall(rb"https?://[^\s\"']{8,120}", cur)[:5]],
    }
    return {
        "ok": True, "tool": "script_decode",
        "duration_s": round(time.time() - t0, 2),
        "is_script_like": bool(layers) or embedded["pe"] or embedded["shellcode"],
        "layers": layers,
        "embedded": embedded,
        "hint": ("Script-stage payload decoded (base64/deflate/fromcharcode "
                 "layers); embedded PE/shellcode flagged for sandboxing." if
                 (layers or embedded["pe"] or embedded["shellcode"]) else
                 "No script-stage encoding detected."),
    }


# ── ioc_extract (revai_tools_iocs port: wallets + defanged) ─────────────────

_WALLET_RE = {
    "btc": re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b"),
    "eth": re.compile(r"\b0x[a-fA-F0-9]{40}\b"),
    "xmr": re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b"),
    "ltc": re.compile(r"\b[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}\b"),
}
_URL_RE = re.compile(r"(?:https?|hxxps?)://[^\s\"'<>()\[\]]{6,240}", re.I)
_DOMAIN = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|info|biz|ru|cn|top|xyz|cc|io|onion|co\.za|pw|me|tk|su|site|online|club|link)"
    r"(?![A-Za-z0-9_.-])",
    re.I,
)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL = re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b", re.I)

_IOC_BENIGN_DOMAINS = frozenset({
    "ns.adobe.com", "adobe.com", "www.w3.org", "w3.org",
    "purl.org", "gnu.org", "www.gnu.org", "xiph.org", "wiki.xiph.org",
    "translationproject.org", "openssl.org", "crates.io", "index.crates.io",
    "github.com", "gitlab.com", "stackoverflow.com", "python.org",
    "rust-lang.org", "golang.org", "go.dev", "ietf.org", "rfc-editor.org",
    "schemas.microsoft.com", "www.microsoft.com", "microsoft.com",
    "crl.microsoft.com", "ocsp.digicert.com", "digicert.com",
    "sectigo.com", "verisign.com", "globalsign.com", "letsencrypt.org",
    "example.com", "example.net", "example.org", "system.io",
})
_IOC_BENIGN_SUFFIXES = (
    ".adobe.com", ".w3.org", ".purl.org", ".gnu.org", ".xiph.org",
    ".translationproject.org", ".crates.io", ".openssl.org",
    ".microsoft.com", ".windowsupdate.com", ".digicert.com",
    ".sectigo.com", ".verisign.com", ".globalsign.com", ".letsencrypt.org",
    ".lencr.org", ".in-addr.arpa", ".ip6.arpa", ".local", ".lan",
)
# Code/identifier multi-extension garbage observed in Go/Rust/.NET binaries
_IOC_GARBAGE_DOMAIN_RE = re.compile(
    r"(?:^inf-inf\.|\.bat\.cmd\.com$|\.exe\.dll$|^eq\.io$|^fmt\.|^os\.|^net\.|^io\.)",
    re.I,
)
_IOC_SKIP_EMAIL_DOMAINS = frozenset({"openssl.org", "example.com", "example.org", "gnu.org", "w3.org"})


def _is_benign_or_garbage_domain(domain: str) -> bool:
    d = domain.strip().lower().rstrip(".")
    if not d or len(d) < 4:
        return True
    if d in _IOC_BENIGN_DOMAINS or d.endswith(_IOC_BENIGN_SUFFIXES):
        return True
    if _IOC_GARBAGE_DOMAIN_RE.search(d):
        return True
    # Reject bare 2-label code tokens ending in .io like "eq.io", "my.io"
    labels = d.split(".")
    if len(labels) == 2 and labels[1] == "io" and len(labels[0]) <= 3:
        return True
    # Reject trailing double/triple file-extension chains like foo.bat.cmd.com
    ext_labels = {"bat", "cmd", "com", "exe", "dll", "sys", "drv", "vbs", "js", "ps1"}
    if len(labels) >= 3 and sum(1 for lbl in labels[-3:] if lbl in ext_labels) >= 2:
        return True
    return False


def _is_valid_public_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return False
    if not all(0 <= n <= 255 for n in nums):
        return False
    a, b, c, d = nums
    if a in (0, 10, 127) or a >= 224:
        return False
    if a == 169 and b == 254:
        return False
    if a == 192 and b == 168:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    # Reject obvious version tuples like 16.6.0.0, 4.0.0.0, 1.0.0.0, 10.0.0.0
    if c == 0 and d == 0:
        return False
    if a <= 20 and b <= 30 and c == 0:
        return False
    return True


def _refang(text: str) -> str:
    return text.replace("[.]", ".").replace("(.)", ".").replace("hxxps://", "https://").replace("hxxp://", "http://")


def ioc_extract(sample: str, timeout: int = 180) -> dict:
    """IOC extraction: wallets + live & defanged URLs + filtered domains/IPs/emails
    across both UTF-8/ASCII and UTF-16LE embedded strings."""
    t0 = time.time()
    try:
        data = Path(sample).read_bytes()[:32 * 1024 * 1024]
    except OSError as e:
        return {"ok": False, "error": f"ioc_extract: {e}"}
    ascii_text = data.decode("utf-8", "replace")
    # Also scan UTF-16LE printable runs (common in Windows PE strings)
    u16_chunks = [m.decode("utf-16le", "ignore")
                  for m in re.findall(rb"(?:[\x20-\x7e]\x00){6,240}", data)]
    text = _refang(ascii_text + ("\n" + "\n".join(u16_chunks) if u16_chunks else ""))
    out: dict = {"wallets": {}, "urls": [], "domains": [], "ips": [],
                 "emails": []}
    for kind, rx in _WALLET_RE.items():
        hits = list(dict.fromkeys(rx.findall(text)))
        if hits:
            out["wallets"][kind] = hits[:20]
    urls: list[str] = []
    for u in dict.fromkeys(_URL_RE.findall(text)):
        clean = u.rstrip(".,;)>]")
        if clean.lower().startswith("hxxp"):
            clean = "http" + clean[4:]
        # Skip pure OSS/schema documentation URLs
        m_host = re.match(r"https?://([^/:?#]+)", clean, re.I)
        if m_host and _is_benign_or_garbage_domain(m_host.group(1)):
            continue
        if clean not in urls:
            urls.append(clean)
    out["urls"] = urls[:40]
    domains: list[str] = []
    for dom in dict.fromkeys(_DOMAIN.findall(text)):
        dl = dom.lower()
        if not _is_benign_or_garbage_domain(dl):
            domains.append(dl)
    out["domains"] = domains[:40]
    ips = [ip for ip in dict.fromkeys(_IPV4.findall(text))
           if _is_valid_public_ip(ip)]
    out["ips"] = ips[:40]
    emails = []
    for em in dict.fromkeys(_EMAIL.findall(text)):
        dom = em.lower().split("@")[-1]
        if dom in _IOC_SKIP_EMAIL_DOMAINS or _is_benign_or_garbage_domain(dom):
            continue
        if re.fullmatch(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,10}", em, re.I):
            emails.append(em)
    out["emails"] = emails[:20]
    out["total"] = sum(len(v) if isinstance(v, list) else sum(len(x) for x in v.values())
                       for v in out.values() if v)
    return {"ok": True, "tool": "ioc_extract",
            "duration_s": round(time.time() - t0, 2), **out}


# ── goresym_analyze ─────────────────────────────────────────────────────────

def _is_go(data: bytes) -> bool:
    return (b"Go build ID" in data[:2 * 1024 * 1024]
            or b"go1." in data[:2 * 1024 * 1024]
            or b"runtime.main" in data[:8 * 1024 * 1024])


def goresym_analyze(sample: str, timeout: int = 300) -> dict:
    """Go binary symbol recovery (GoReSym.exe -t -d -p <sample>).
    Format-gated: only runs when Go markers are present."""
    t0 = time.time()
    try:
        data = Path(sample).read_bytes()[:8 * 1024 * 1024]
    except OSError as e:
        return {"ok": False, "error": f"goresym_analyze: {e}"}
    if not _is_go(data):
        return {"ok": True, "status": "not_applicable",
                "reason_code": "input_not_go",
                "tool": "goresym_analyze", "is_go": False,
                "note": "not a Go binary"}
    exe = None
    for cand in (r"C:\Tools\GoReSym\GoReSym.exe",
                 r"C:\Tools\goresym\goresym.exe",
                 r"C:\Tools\goresym\goresym_amd64.exe"):
        if Path(cand).is_file():
            exe = cand
            break
    if not exe:
        return _skipped("goresym_analyze", "goresym not installed")
    # GoReSym CLI: <exe> -t -d -p <sample> (writes JSON to stdout)
    rc, out, err = _run([exe, "-t", "-d", "-p", sample], timeout)
    if rc != 0:
        return {"ok": False, "error": (err or out)[-250:],
                "tool": "goresym_analyze"}
    raw = (out or "").strip()
    start = raw.find("{")
    if start < 0:
        return {"ok": False, "error": "goresym produced no JSON output",
                "tool": "goresym_analyze"}
    try:
        d = json.loads(raw[start:])
    except json.JSONDecodeError as e:
        return {"ok": False, "error": f"goresym JSON parse failed: {e}",
                "tool": "goresym_analyze"}
    user_funcs_raw = d.get("UserFunctions") or d.get("functions") or []
    std_funcs_raw = d.get("StdFunctions") or []
    bi = d.get("BuildInfo") if isinstance(d, dict) else None
    if not isinstance(bi, dict):
        bi = d.get("buildInfo") if isinstance(d, dict) else {}
    if not isinstance(bi, dict):
        bi = {}
    user_funcs = []
    user_func_details = []
    for f in user_funcs_raw[:60]:
        if isinstance(f, dict):
            fn = f.get("FullName") or f.get("FunctionName") or f.get("Name") or ""
            st = f.get("Start")
            st_hex = hex(int(st)) if isinstance(st, int) else (str(st) if st else None)
            if fn:
                user_funcs.append(fn)
                user_func_details.append({"name": fn, "start": st_hex})
    return {
        "ok": True,
        "tool": "goresym_analyze",
        "is_go": True,
        "duration_s": round(time.time() - t0, 2),
        "go_version": d.get("Version") or bi.get("GoVersion") or bi.get("GoVer"),
        "build_info": {
            "path": bi.get("Path"),
            "go_version": d.get("Version") or bi.get("GoVersion"),
            "settings": (bi.get("Settings") or [])[:15],
        },
        "user_functions": user_funcs,
        "user_function_details": user_func_details,
        "function_count": len(user_funcs_raw) if isinstance(user_funcs_raw, list) else 0,
        "std_function_count": len(std_funcs_raw) if isinstance(std_funcs_raw, list) else 0,
        "hint": "Go symbols recovered — function names & Start addresses are capability/breakpoint evidence.",
    }


# ── sink_sites (revai_tools_sinks/audit port, r2-assisted) ─────────────────

_SINK_APIS = (
    "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx",
    "NtUnmapViewOfSection", "SetThreadContext", "QueueUserAPC",
    "CreateProcessW", "CreateProcessA", "WinExec", "ShellExecuteA",
    "ShellExecuteW", "URLDownloadToFileA", "URLDownloadToFileW",
    "CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW",
    "RegSetValueExA", "RegSetValueExW", "CryptEncrypt", "CryptDecrypt",
    "InternetOpenA", "InternetOpenW", "WSAStartup", "send", "recv",
    "DeleteFileA", "DeleteFileW", "MoveFileA", "MoveFileW",
)


def sink_sites(sample: str, timeout: int = 300) -> dict:
    """Dangerous-API call sites in named functions via a single batched r2
    session (eliminates 40x r2.exe spawns and matches thunked / DLL-prefixed
    Borland/MSVC imports like `sym.imp.ADVAPI32.DLL_CreateServiceW`)."""
    t0 = time.time()
    r2 = Path(R2)
    if not r2.is_file():
        return _skipped("sink_sites", "radare2 not installed")
    try:
        import pefile
        _pe = pefile.PE(sample, fast_load=True)
        _pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY[
                "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]])
        _managed = bool(_pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress)
        _pe.close()
    except Exception:
        _managed = False
    if _managed:
        return {"ok": True, "tool": "sink_sites", "functions_scanned": 0,
                "sites": [],
                "skipped": "managed/.NET assembly (native call-site disasm not applicable)"}
    # Single r2 invocation: analyze once, list imports + functions, and emit
    # xrefs (axtj) to every matching sink import!
    api_pat = "|".join(re.escape(a) for a in _SINK_APIS)
    sink_rx = re.compile(rf"(?:^|[._:\s!])({api_pat})(?:\b|$)", re.IGNORECASE)
    rc, out, err = _run(
        [str(r2), "-2", "-q", "-c", "aa;iij;echo ===FUNCS===;aflj", sample],
        min(timeout, 180),
    )
    if rc != 0:
        return {"ok": False, "error": (err or out)[-250:], "tool": "sink_sites"}
    imp_part, _, func_part = (out or "").partition("===FUNCS===")
    try:
        imports = json.loads(imp_part.strip()) if imp_part.strip() else []
    except json.JSONDecodeError:
        imports = []
    try:
        funcs = json.loads(func_part.strip()) if func_part.strip() else []
    except json.JSONDecodeError:
        funcs = []
    if not isinstance(imports, list):
        imports = []
    if not isinstance(funcs, list):
        funcs = []
    func_ranges = []
    for f in funcs:
        if isinstance(f, dict) and f.get("offset") is not None:
            start = int(f["offset"])
            sz = int(f.get("size") or 0)
            func_ranges.append((start, start + max(sz, 1), f.get("name") or f"f_{start:x}"))
    func_ranges.sort()
    sink_imps: list[tuple[str, int]] = []
    for imp in imports:
        if not isinstance(imp, dict):
            continue
        iname = str(imp.get("name") or "")
        plt = imp.get("plt")
        if plt is None:
            continue
        m = sink_rx.search(iname)
        if m:
            sink_imps.append((m.group(1), int(plt)))
    sites: list[dict] = []
    if sink_imps:
        # Batch ALL axtj queries in ONE single r2 subprocess (no 40x spawns!)
        batch_cmds = ["aa"]
        for api, plt in sink_imps[:40]:
            batch_cmds.append(f"echo ===API:{api}:{plt}===;axtj @ {plt}")
        rc2, out2, _ = _run(
            [str(r2), "-2", "-q", "-c", ";".join(batch_cmds), sample],
            min(timeout, 120),
        )
        if rc2 == 0 and out2:
            cur_api = ""
            for chunk in out2.split("===API:"):
                if not chunk.strip():
                    continue
                hdr, _, body = chunk.partition("===")
                parts = hdr.split(":")
                cur_api = parts[0].strip() if parts else ""
                if not cur_api:
                    continue
                try:
                    xrefs = json.loads(body.strip()) if body.strip() else []
                except json.JSONDecodeError:
                    xrefs = []
                for xr in (xrefs if isinstance(xrefs, list) else []):
                    frm = xr.get("from")
                    if frm is None:
                        continue
                    frm_i = int(frm)
                    caller = xr.get("fcn_name")
                    if not caller:
                        for s_a, e_a, nm in func_ranges:
                            if s_a <= frm_i < e_a:
                                caller = nm
                                break
                    sites.append({
                        "function": caller or f"sub_{frm_i:x}",
                        "address": hex(frm_i),
                        "api": cur_api,
                    })
    top_count = min(len(funcs), 40)
    # Also resolve high-signal PE IAT imports directly via pefile so Borland/MSVC
    # PEs where r2 `aa` only discovers a handful of functions never drop real
    # sink APIs like CreateServiceW / StartServiceW / RegSetValueExW.
    try:
        import pefile
        _pe_imp = pefile.PE(sample, fast_load=True)
        _pe_imp.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        for _entry in (getattr(_pe_imp, "DIRECTORY_ENTRY_IMPORT", None) or []):
            _dll = _entry.dll.decode("ascii", "replace")
            for _imp in (_entry.imports or []):
                if not _imp.name:
                    continue
                _nm = _imp.name.decode("ascii", "replace")
                _m = sink_rx.search(_nm)
                if _m:
                    sites.append({
                        "function": f"IAT:{_dll}!{_nm}",
                        "address": hex(int(_imp.address or 0)),
                        "api": _m.group(1),
                    })
        _pe_imp.close()
    except Exception:
        pass
    # dedupe + cap
    seen: set = set()
    uniq = []
    for s in sites:
        k = (s["function"], s["api"])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(s)
        if len(uniq) >= 60:
            break
    return {
        "ok": True, "tool": "sink_sites",
        "duration_s": round(time.time() - t0, 2),
        "functions_scanned": top_count,
        "sites": uniq,
        "sink_api_hits": sorted({s["api"] for s in uniq}),
        "hint": ("Dangerous-API call sites with provenance (caller function / IAT). "
                 "Feed to report section 'sinks'." if uniq else
                 "No sink calls found in scanned functions."),
    }


# ── decrypt_gate (AMAT Track 7: is the sample analysis-ready?) ─────────────

def decrypt_gate(sample: str, timeout: int = 300,
                 diec_result: dict | None = None) -> dict:
    """Analysis-readiness gate: import-stripped + sparse strings + packer
    taxonomy (compression vs encryption vs virtualization).

    Emits capability-safe status="completed" (or "not_applicable" on non-PE)
    and decouples the gate verdict into gate_decision="gate"|"clear" so
    capabilities.STATUSES never collides with gate decisions.
    """
    t0 = time.time()
    try:
        head = Path(sample).read_bytes()[:2]
    except OSError as e:
        return {"ok": False, "error": f"decrypt_gate: {e}",
                "tool": "decrypt_gate"}
    if head != b"MZ":
        return {
            "ok": False,
            "status": "not_applicable",
            "reason_code": "input_not_pe",
            "gate_decision": "not_applicable",
            "tool": "decrypt_gate",
            "duration_s": round(time.time() - t0, 2),
            "taxonomy": "none",
            "skipped": "not_applicable: non-PE file",
        }
    try:
        import pefile
        pe = pefile.PE(sample, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        imp_count = sum(len(getattr(entry, "imports", []) or [])
                        for entry in (getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []))
        imp_dlls = [entry.dll.decode("ascii", "replace")
                    for entry in (getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or [])]
        secs = []
        for s in pe.sections:
            secs.append({"name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
                         "size": s.Misc_VirtualSize,
                         "entropy": round(s.get_entropy(), 2),
                         "exec": bool(s.Characteristics & 0x20000000)})
        size = pe.OPTIONAL_HEADER.SizeOfImage
        pe.close()
    except Exception as e:
        return {"ok": False, "error": f"decrypt_gate: {e}",
                "tool": "decrypt_gate"}

    high_ent = [s for s in secs if s["entropy"] >= 7.0]
    try:
        data = Path(sample).read_bytes()
    except OSError:
        data = b""
    printable = sum(1 for c in data[:16 * 1024 * 1024] if 32 <= c < 127)
    str_ratio = printable / max(len(data[:16 * 1024 * 1024]), 1)
    sparse_strings = str_ratio < 0.35 and size > 8192

    # Reuse caller-supplied diec_result when present to avoid redundant diec.exe run
    taxonomy = "none"
    labels = ""
    try:
        d = diec_result
        if not isinstance(d, dict):
            from flare_static_tools import diec as _diec
            d = _diec(sample, timeout=min(timeout, 120))
        labels = " ".join(str(x).lower() for x in (d.get("detects") or []))
        sec_names = " ".join(s["name"].lower() for s in secs)
        if any(k in labels for k in ("vmprotect", "themida", "vmp", "virtualiz")):
            taxonomy = "virtualization"
        elif "upx" in labels or "upx0" in sec_names or "upx1" in sec_names:
            taxonomy = "upx"
        elif any(k in labels for k in ("packer", "packed", "aspack",
                                       "mpress", "molebox", "enigma")):
            taxonomy = "compression"
        elif any(k in labels for k in ("encrypt", "cryptor", "crypter",
                                       "protector", "obfus")):
            taxonomy = "encryption"
    except Exception:
        labels = ""

    gated = (imp_count <= 2 and sparse_strings) or (high_ent and sparse_strings)
    decision = "gate" if gated else "clear"
    return {
        "ok": True, "tool": "decrypt_gate",
        "duration_s": round(time.time() - t0, 2),
        "status": "completed",
        "reason_code": f"decrypt_gate_{decision}",
        "gate_decision": decision,
        "taxonomy": taxonomy,
        "import_count": imp_count,
        "import_dlls": imp_dlls[:8],
        "string_ratio": round(str_ratio, 3),
        "sparse_strings": sparse_strings,
        "high_entropy_sections": [s["name"] for s in high_ent],
        "packer_labels": labels.split()[:10],
        "hint": ("GATED: imports/strings/code encrypted or packed — capa and "
                 "string evidence unreliable; unpack/decrypt before deep "
                 "static conclusions (AMAT Track 7)." if gated else
                 "CLEAR: static evidence is trustworthy."),
    }


# ── dispatch ────────────────────────────────────────────────────────────────

TOOL_FUNCS = {
    "crypto_constants": crypto_constants,
    "mitigations": mitigations,
    "rtf_predecode": rtf_predecode,
    "string_decode_emulate": string_decode_emulate,
    "rolling_xor": rolling_xor,
    "script_decode": script_decode,
    "ioc_extract": ioc_extract,
    "goresym_analyze": goresym_analyze,
    "sink_sites": sink_sites,
    "decrypt_gate": decrypt_gate,
}


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Supplemental static-analysis tools")
    ap.add_argument("tool", choices=list(TOOL_FUNCS.keys()))
    ap.add_argument("sample")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    res = TOOL_FUNCS[a.tool](a.sample)
    print(json.dumps(res, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
