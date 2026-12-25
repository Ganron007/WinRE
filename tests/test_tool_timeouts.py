"""Pure-Python tool deadlines and rolling_xor compile-time seeds (P1-7)."""
from __future__ import annotations

import struct
import time as _time
from pathlib import Path

from tools import flare_static_tools as fst
from tools import kb_gap_tools as kb


def _pe_with_section(tmp_path: Path, timestamp: int = 1704067200,
                     raw: bytes | None = None) -> Path:
    size = 0x200 + max(len(raw or b""), 0x1000)
    b = bytearray(size)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", b, 0x84, 0x14C, 1, timestamp, 0, 0, 0xE0,
                     0x0102)
    struct.pack_into("<H", b, 0x84 + 20, 0x10B)
    sec = 0x84 + 20 + 0xE0
    b[sec:sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<I", b, sec + 8, 0x1000)   # VirtualSize
    struct.pack_into("<I", b, sec + 16, 0x1000)  # SizeOfRawData
    struct.pack_into("<I", b, sec + 20, 0x200)   # PointerToRawData
    struct.pack_into("<I", b, sec + 36, 0x60000020)  # RX code
    if raw:
        b[0x200:0x200 + len(raw)] = raw
    p = tmp_path / "sample.exe"
    p.write_bytes(b)
    return p


class _Clock:
    def __init__(self, values):
        self.values = list(values)
        self.last = 0.0

    def __call__(self):
        if self.values:
            self.last = self.values.pop(0)
        return self.last


def test_xor_string_search_honors_timeout_and_reports_budget_exhausted(
        tmp_path, monkeypatch):
    sample = tmp_path / "big.bin"
    sample.write_bytes(b"A" * 65536)
    monkeypatch.setattr(_time, "monotonic", _Clock([0.0, 999.0]))
    res = fst.xor_string_search(str(sample), timeout=5)
    assert res["ok"] is False
    assert res["status"] == "budget_exhausted"
    assert res["timed_out"] is True
    assert res["reason_code"] == "tool_timeout"


def test_api_hash_resolver_honors_timeout(tmp_path, monkeypatch):
    sample = _pe_with_section(tmp_path, raw=b"\x00" * 0x1000)
    monkeypatch.setattr(_time, "monotonic", _Clock([0.0, 999.0]))
    res = fst.api_hash_resolver(str(sample), timeout=5)
    assert res["ok"] is False
    assert res["status"] == "budget_exhausted"
    assert res["timed_out"] is True


def test_rolling_xor_uses_compile_timestamp_date_key(tmp_path):
    ts = 1704067200  # 2024-01-01 UTC
    key = b"20240101"
    plain = b"http://c2.invalid/beacon-config-marker"
    blob = bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))
    sample = _pe_with_section(tmp_path, timestamp=ts)
    data = bytearray(sample.read_bytes())
    # Put the encrypted config at the start of the last-quarter blob.
    off = len(data) - len(data) // 4
    data[off:off + len(blob)] = blob
    sample.write_bytes(bytes(data))
    res = kb.rolling_xor(str(sample), timeout=10)
    assert res["ok"] is True
    names = [r.get("key_name") for r in res.get("results") or []]
    assert any("compile-20240101" in str(n) for n in names), res


def test_string_decode_emulate_honors_timeout(tmp_path, monkeypatch):
    import hashlib
    raw = b"".join(hashlib.sha256(str(i).encode()).digest()
                   for i in range(128))[:4096]
    sample = _pe_with_section(tmp_path, raw=raw)
    monkeypatch.setattr(_time, "monotonic", _Clock([0.0, 999.0]))
    res = kb.string_decode_emulate(str(sample), timeout=5)
    assert res["ok"] is False
    assert res["status"] == "budget_exhausted"
