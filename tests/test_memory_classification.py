"""Four-bucket memory artifact classification (P0-1 / P1-2 / P1-10)."""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from winre import memory_classifier as mc


def _pe_bytes(marker: int = 1) -> bytes:
    b = bytearray(0x400)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", b, 0x84, 0x14C, 1, marker, 0, 0, 0xE0, 0x0102)
    struct.pack_into("<H", b, 0x84 + 24, 0x10B)
    b[0x84 + 24 + 0xE0:0x84 + 24 + 0xE0 + 8] = b".text\x00\x00\x00"
    return bytes(b)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_strict_buckets_mdmp_mz_shc_os_frida_original_duplicate(tmp_path):
    sha = "a" * 64
    root = tmp_path / sha / "dynamic"
    dyn = root / "dynamic"
    mem = dyn / "memory"
    proc = mem / "process_1"
    proc.mkdir(parents=True)

    # Bucket 1: MDMP magic wins over filename; MZ + valid PE is Bucket 4.
    (mem / "sample_early.dmp").write_bytes(b"MDMP" + b"\x00" * 64)
    (proc / "700000.packed.dmp").write_bytes(_pe_bytes(7))
    # Bucket 2: raw .shc + heap-region .exe.
    (proc / "3500000.shc").write_bytes(b"\x90" * 64)
    heap = root / "deep" / "x64dbg"
    heap.mkdir(parents=True)
    (heap / "heap_unpacked.exe").write_bytes(_pe_bytes(9))
    # Bucket 3: OS module, Frida temp symsrv, original-sample copy.
    original = _pe_bytes(3)
    (proc / "72630000.ws2_32.dll").write_bytes(_pe_bytes(4))
    frida_dir = proc / "frida-abc"
    frida_dir.mkdir()
    (frida_dir / "symsrv.dll").write_bytes(_pe_bytes(5))
    (proc / "original_copy.exe").write_bytes(original)
    # Same valid PE twice (pe-sieve + hollows_hunter) -> one kept, one dup.
    dup = _pe_bytes(11)
    (proc / "implanted_payload.exe").write_bytes(dup)
    hh = mem / "hollows_hunter" / "process_1"
    hh.mkdir(parents=True)
    (hh / "implanted_payload.exe").write_bytes(dup)

    (dyn / "META.json").write_text(json.dumps({
        "sha256": _sha(original), "run_id": "r1"}), encoding="utf-8")
    (dyn / "META.job.json").write_text(json.dumps({
        "sample_pid": 1, "run_id": "r1"}), encoding="utf-8")
    (proc / "dump_report.json").write_text(json.dumps({
        "dump_report": {
            "pid": 1,
            "output_dir": "process_1",
            "dumps": [
                {"module": "700000", "dump_file": "700000.packed.dmp",
                 "module_file": "packed.dmp", "is_shellcode": 0},
                {"module": "3500000", "dump_file": "3500000.shc",
                 "is_shellcode": 1},
            ],
        }
    }), encoding="utf-8")
    deep = {"unpack_artifact": {
        "dump_path": "deep/x64dbg/heap_unpacked.exe", "dump_kind": "heap"}}
    man = mc.discover_artifacts(root, dyn, deep=deep)

    unpacked = {Path(r["path"]).name: r for r in man["unpacked_pe_dumps"]}
    shellcode = {Path(r["path"]).name: r for r in man["shellcode_blobs"]}
    minidumps = {Path(r["path"]).name: r for r in man["memory_minidumps"]}
    excluded = {Path(r["path"]).name: r for r in man["excluded_artifacts"]}

    assert "sample_early.dmp" in minidumps
    assert minidumps["sample_early.dmp"]["artifact_class"] == mc.MEMORY_MINIDUMP
    assert "700000.packed.dmp" in unpacked
    assert unpacked["700000.packed.dmp"]["is_pe"] is True
    assert "3500000.shc" in shellcode
    assert "heap_unpacked.exe" in shellcode
    assert "heap_unpacked.exe" not in unpacked
    assert "72630000.ws2_32.dll" in excluded
    assert "symsrv.dll" in excluded
    assert "original_copy.exe" in excluded
    assert excluded["original_copy.exe"]["excluded_reason"] == "original_sample_copy"
    assert "implanted_payload.exe" in unpacked
    # Duplicate hollows_hunter copy collapsed once and points at the kept one.
    dup_recs = [r for r in man["excluded_artifacts"]
                if Path(r["path"]).name == "implanted_payload.exe"]
    assert len(dup_recs) == 1
    assert dup_recs[0]["dup_of"]
    assert len([r for r in man["unpacked_pe_dumps"]
                if Path(r["path"]).name == "implanted_payload.exe"]) == 1


def test_deep_unpack_artifact_exported_and_manifest_roundtrip(tmp_path):
    sha = "b" * 64
    root = tmp_path / sha / "dbg"
    dyn = root / "dynamic"
    (dyn / "memory").mkdir(parents=True)
    (root / "deep" / "x64dbg").mkdir(parents=True)
    pe = _pe_bytes(21)
    (root / "deep" / "x64dbg" / "x64_sample_u_pesieve_unpacked.exe").write_bytes(pe)
    deep = {"unpack_artifact": {
        "path": "deep/x64dbg/x64_sample_u_pesieve_unpacked.exe",
        "dump_kind": "module",
        "dump_parse": {"parses": True, "imports": 3},
        "oep": "0x401000",
        "dump_source": "pesieve_imp",
    }}
    (root / "deep" / "deep.json").write_text(json.dumps(deep), encoding="utf-8")
    (dyn / "META.json").write_text(json.dumps({"sha256": sha, "run_id": "r2"}),
                                   encoding="utf-8")
    man = mc.discover_artifacts(root, dyn, deep=deep)
    names = [Path(r["path"]).name for r in man["unpacked_pe_dumps"]]
    assert names == ["x64_sample_u_pesieve_unpacked.exe"]
    assert man["unpacked_pe_dumps"][0]["source_class"] == "pesieve_imp"
    assert man["counts"]["unpacked_pe_dumps"] == 1

    target = mc.write_memory_manifest(dyn, man)
    loaded = mc.load_memory_manifest(dyn)
    assert target.name == "memory-manifest.json"
    assert loaded and loaded["schema"] == mc.SCHEMA
    assert loaded["counts"] == man["counts"]


def test_wpm_crypt_dump_files_classify_and_registry_persists(tmp_path,
                                                             monkeypatch):
    # x64dbg WPM/crypt persisted buffers route through the same classifier.
    from winre.agentic import ToolRegistry

    buf = tmp_path / "buffers"
    buf.mkdir()
    pe_path = buf / "wpm-hit1-1024b.bin"
    pe_path.write_bytes(_pe_bytes(31))
    raw_path = buf / "crypt-hit1-64b.bin"
    raw_path.write_bytes(b"not-a-pe-config-data" * 4)
    hits = [{"hit": 1, "dumped": str(pe_path)},
            {"hit": 1, "dumped": str(raw_path)}]
    reg = ToolRegistry("sample.exe", "c" * 64, cfg={"host": "flare"})
    out = reg._classify_dbg_hits(hits, source_tool="x64dbg_wpm_dump")
    recs = {Path(r["path"]).name: r for r in out["artifacts"]}
    assert recs["wpm-hit1-1024b.bin"]["artifact_class"] == mc.UNPACKED_PE
    assert recs["crypt-hit1-64b.bin"]["artifact_class"] == mc.SHELLCODE_BLOB
    assert hits[0]["artifact_class"] == mc.UNPACKED_PE
    assert hits[0]["is_pe"] is True
    assert hits[1]["is_pe"] is False
    # Registry supplies dump_dir to both primitives so buffers persist.
    import inspect
    from winre import debug_loops
    src = inspect.getsource(debug_loops.wpm_dump)
    assert "dump_dir" in src and "wpm-hit" in src
    reg_src = inspect.getsource(ToolRegistry.x64dbg_wpm_dump)
    assert "dump_dir=str(buf_dir)" in reg_src
    crypt_src = inspect.getsource(ToolRegistry.x64dbg_crypt_dump)
    assert "dump_dir=str(buf_dir)" in crypt_src


def test_post_mortem_snapshot_does_not_clobber_job_snapshot(tmp_path):
    from winre import post_mortem
    dyn = tmp_path / "dynamic"
    dyn.mkdir()
    (dyn / "process_snapshot.json").write_text('{"job": true}',
                                              encoding="utf-8")
    res = post_mortem.process_snapshot(dyn)
    assert res["ok"] is True
    assert (dyn / "process_snapshot.json").read_text(
        encoding="utf-8") == '{"job": true}'
    assert (dyn / "process_snapshot_post_mortem.json").is_file()


def test_unpack_comparison_runs_on_host_not_guest_malcat(tmp_path,
                                                         monkeypatch):
    from winre.debug import unpack

    src = Path(unpack.__file__).read_text(encoding="utf-8")
    assert "malcat_remote_call" not in src

    orig = tmp_path / "orig.exe"
    dump = tmp_path / "dump.exe"
    orig.write_bytes(_pe_bytes(41))
    dump.write_bytes(_pe_bytes(42))

    class FakeMalcat:
        def __init__(self, *a, **k):
            pass

        def is_up(self):
            return True

        def analyse_file(self, path):
            return {"ok": True, "result": {
                "verdict": {"verdict": "malicious"},
                "anomalies": [{"name": "injected"}],
            }}

    monkeypatch.setattr("winre.mcp.MalcatClient", FakeMalcat)
    cmp = unpack.host_compare_pulled_artifact(orig, dump)
    assert cmp["performed_on"] == "control_plane_host"
    assert cmp["guest_malcat_called"] is False
    assert cmp["host_malcat_called"] is True
    assert cmp["original_verdict"] == "malicious"
    assert cmp["unpacked_verdict"] == "malicious"


def test_discover_artifacts_reads_original_sha_from_intake_json(tmp_path):
    """When META.json lacks sha256, original sample copies are still excluded via intake/intake.json."""
    pack = tmp_path / "pack"
    mem = pack / "dynamic" / "memory"
    intake = pack / "intake"
    mem.mkdir(parents=True)
    intake.mkdir(parents=True)
    orig = _pe_bytes(51)
    unpacked = _pe_bytes(52)
    orig_sha = _sha(orig)
    (intake / "intake.json").write_text(
        json.dumps({"sha256": orig_sha}), encoding="utf-8")
    (mem / "orig_copy.exe").write_bytes(orig)
    (mem / "unpacked_real.exe").write_bytes(unpacked)
    manifest = mc.discover_artifacts(pack)
    pe_names = [Path(x["path"]).name for x in manifest["unpacked_pe_dumps"]]
    excl = {Path(x["path"]).name: x["excluded_reason"]
            for x in manifest["excluded_artifacts"]}
    assert pe_names == ["unpacked_real.exe"]
    assert excl.get("orig_copy.exe") == "original_sample_copy"


def test_hex_prefixed_os_dll_with_va_module_field_is_excluded(tmp_path):
    """pe-sieve writes dumps as <va>.<dll> with module=<va>; OS DLLs must still be excluded."""
    pack = tmp_path / ("b" * 64) / "dynamic"
    mem = pack / "dynamic" / "memory" / "process_4004"
    mem.mkdir(parents=True)
    for fn in ("75b40000.ws2_32.dll", "77c80000.ntdll.dll", "76be0000.KERNELBASE.dll"):
        (mem / fn).write_bytes(_pe_bytes(60))
    (mem / "400000.implant.exe").write_bytes(_pe_bytes(61))
    (mem / "dump_report.json").write_text(json.dumps({
        "dump_report": {
            "dumps": [
                {"dump_file": "75b40000.ws2_32.dll", "module": "75b40000"},
                {"dump_file": "77c80000.ntdll.dll", "module": "77c80000"},
                {"dump_file": "76be0000.KERNELBASE.dll", "module": "76be0000"},
                {"dump_file": "400000.implant.exe", "module": "400000"},
            ]
        }
    }), encoding="utf-8")
    manifest = mc.discover_artifacts(pack)
    pe_names = [Path(x["path"]).name for x in manifest["unpacked_pe_dumps"]]
    excl = {Path(x["path"]).name: x["excluded_reason"]
            for x in manifest["excluded_artifacts"]}
    assert pe_names == ["400000.implant.exe"]
    for fn in ("75b40000.ws2_32.dll", "77c80000.ntdll.dll", "76be0000.KERNELBASE.dll"):
        assert excl.get(fn) == "os_or_frida_module"
