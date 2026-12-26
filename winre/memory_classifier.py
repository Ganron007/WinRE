#!/usr/bin/env python3
"""Magic-first, four-bucket classification of WinRE memory artifacts.

Buckets (``artifact_class``):
  * ``memory_minidump``               — full-process minidumps (MDMP magic);
                                        WinDbg/cdb only, never Ghidra PE input.
  * ``shellcode_blob``                — .shc / non-PE .bin / heap raw regions;
                                        YARA/strings/r2/scdbg only.
  * ``excluded_frida_or_os_module``   — Windows OS/Frida modules, original
                                        sample copies, and SHA-256 duplicates.
  * ``unpacked_pe``                   — genuine unpacked/implanted PE candidates
                                        (subject to OS/Frida/original/dup/size
                                        exclusion before auto-export).
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Iterable

from .noise import is_os_module_name, is_os_or_frida_path

SCHEMA = "winre-memory-artifacts/v2"
MEMORY_MANIFEST_SCHEMA = SCHEMA
PE_AUTO_EXPORT_CEILING_BYTES = 25 * 1024 * 1024  # 25 MB default

MEMORY_MINIDUMP = "memory_minidump"
SHELLCODE_BLOB = "shellcode_blob"
EXCLUDED_FRIDA_OR_OS = "excluded_frida_or_os_module"
UNPACKED_PE = "unpacked_pe"
DIAGNOSTIC_REPORT = "diagnostic_report"
UNKNOWN = "unknown"

_REPORT_SUFFIXES = (".json", ".txt", ".log", ".md", ".csv", ".xml", ".html")
_CANDIDATE_SUFFIXES = (".dmp", ".shc", ".bin", ".exe", ".dll", ".sys", ".scr",
                       ".ocx", ".cpl", ".dat")
_REPORT_BASENAMES = {
    "pe_sieve_report.json", "pe_sieve.early.json", "pe_sieve.late.json",
    "pe_sieve.retry.json", "pe_sieve.stdout.txt", "pe_sieve.stderr.txt",
    "pe_sieve_late.stdout.txt", "pe_sieve_late.stderr.txt",
    "scan_report.json", "dump_report.json", "memory-manifest.json",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _magic(path: Path) -> bytes:
    try:
        with Path(path).open("rb") as fh:
            return fh.read(16)
    except OSError:
        return b""


def _looks_mz(magic: bytes) -> bool:
    return magic[:2] == b"MZ"


def inspect_pe(path: Path) -> dict:
    """Parse PE structure (pefile when present; header fallback otherwise)."""
    p = Path(path)
    try:
        import pefile  # type: ignore
    except Exception:
        pefile = None  # type: ignore
    if pefile is not None:
        try:
            pe = pefile.PE(str(p), fast_load=True)
            try:
                pe.parse_data_directories(directories=[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            except Exception:
                pass
            imports = len(getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or [])
            sections = len(getattr(pe, "sections", []) or [])
            machine = pe.FILE_HEADER.Machine
            is_pe = bool(machine in (0x014C, 0x8664, 0xAA64, 0x01C4)
                         and sections > 0)
            result = {
                "is_pe": is_pe,
                "pe_valid": is_pe,
                "imports_count": imports,
                "machine": hex(machine),
                "sections": sections,
                "pe_parser": "pefile",
            }
            try:
                pe.close()
            except Exception:
                pass
            if is_pe:
                return result
            result["pe_error"] = "invalid machine or zero sections"
            return result
        except Exception as exc:
            return {
                "is_pe": False, "pe_valid": False, "imports_count": None,
                "machine": None, "sections": 0, "pe_parser": "pefile",
                "pe_error": f"{type(exc).__name__}: {str(exc)[:200]}",
            }
    # No pefile: minimal structural header check.
    try:
        data = p.read_bytes()[:4096]
        if len(data) < 0x40 or data[:2] != b"MZ":
            return {"is_pe": False, "pe_valid": False, "imports_count": None,
                    "machine": None, "sections": 0, "pe_parser": "header",
                    "pe_error": "no MZ header"}
        pe_off = int.from_bytes(data[0x3C:0x40], "little")
        if pe_off <= 0 or pe_off + 24 > len(data):
            return {"is_pe": False, "pe_valid": False, "imports_count": None,
                    "machine": None, "sections": 0, "pe_parser": "header",
                    "pe_error": "e_lfanew out of range"}
        if data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return {"is_pe": False, "pe_valid": False, "imports_count": None,
                    "machine": None, "sections": 0, "pe_parser": "header",
                    "pe_error": "missing PE signature"}
        machine = int.from_bytes(data[pe_off + 4:pe_off + 6], "little")
        sections = int.from_bytes(data[pe_off + 6:pe_off + 8], "little")
        valid = machine in (0x014C, 0x8664, 0xAA64, 0x01C4) and sections > 0
        return {"is_pe": valid, "pe_valid": valid, "imports_count": None,
                "machine": hex(machine), "sections": sections,
                "pe_parser": "header",
                "pe_error": None if valid else "invalid machine or zero sections"}
    except Exception as exc:
        return {"is_pe": False, "pe_valid": False, "imports_count": None,
                "machine": None, "sections": 0, "pe_parser": "header",
                "pe_error": f"{type(exc).__name__}: {str(exc)[:200]}"}


def _safe_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def classify_artifact(
    path: str | os.PathLike[str],
    *,
    display_path: str | None = None,
    producer: str = "unknown",
    source_tool: str | None = None,
    source_class: str | None = None,
    dump_kind: str | None = None,
    is_shellcode: Any = None,
    module: str | None = None,
    module_file: str | None = None,
    original_sample_sha256: str | None = None,
    size_cap: int = PE_AUTO_EXPORT_CEILING_BYTES,
    sha256: str | None = None,
    explicit_pe_claim: bool = False,
    dup_of: str | None = None,
    va: str | None = None,
    pid: int | None = None,
    module_base: str | None = None,
) -> dict:
    """Classify one artifact path into the four buckets (plus diagnostics)."""
    p = Path(path)
    exists = p.is_file()
    try:
        size = p.stat().st_size if exists else 0
    except OSError:
        size = 0
    magic = _magic(p) if exists else b""
    ext = p.suffix.lower()
    digest = sha256
    if digest is None and exists:
        try:
            digest = sha256_file(p)
        except OSError:
            digest = ""
    digest = str(digest or "").lower()
    original = str(original_sample_sha256 or "").lower().strip() or None
    disp = display_path if display_path is not None else str(path)
    mod_name = str(module_file or module or "").strip()
    shellcode_flag = is_shellcode is True or is_shellcode == 1 or (
        isinstance(is_shellcode, str) and is_shellcode.strip().lower() in
        ("1", "true", "yes"))
    is_minidump = magic[:4] == b"MDMP"

    rec: dict[str, Any] = {
        "path": disp,
        "producer": producer,
        "source_tool": source_tool or producer,
        "source_class": source_class,
        "artifact_class": UNKNOWN,
        "excluded_reason": None,
        "exportable": False,
        "extension": ext,
        "magic": (magic[:4].decode("ascii", "replace")
                  if magic[:4] else ""),
        "size_bytes": size,
        "sha256": digest,
        "is_pe": None,
        "pe_valid": None,
        "imports_count": None,
        "machine": None,
        "sections": None,
        "pe_parser": None,
        "pe_error": None,
        "dump_kind": dump_kind,
        "module": module,
        "module_file": module_file,
        "module_base": module_base,
        "is_shellcode": bool(shellcode_flag or ext == ".shc"
                             or dump_kind == "heap"),
        "va": str(va) if va is not None else None,
        "pid": _safe_int(pid),
        "dup_of": dup_of,
        "matches_original_sample_sha256": bool(
            original and digest and digest == original),
    }

    def _exclude(reason: str, *, klass: str = EXCLUDED_FRIDA_OR_OS) -> dict:
        rec["artifact_class"] = klass
        rec["excluded_reason"] = reason
        rec["exportable"] = False
        rec["is_shellcode"] = False
        return rec

    # Size gate FIRST: empty/tiny files (e.g. 0-byte procdump .dmp stubs) are
    # NEVER shellcode blobs or PE dumps.
    if exists and size < 16:
        rec["is_pe"] = False
        rec["pe_valid"] = False
        return _exclude("empty_file")

    # Invalid or empty .dmp files (non-MDMP, non-MZ) must never fall through
    # to shellcode_blobs. Valid MZ PEs saved with a .dmp suffix continue to the
    # Bucket 4 PE check below.
    if ext == ".dmp" and not is_minidump and not _looks_mz(magic):
        rec["is_pe"] = False
        rec["pe_valid"] = False
        return _exclude("invalid_or_empty_minidump")

    # Bucket 2 forced markers: heap region (even named .exe), .shc, or
    # pe-sieve's is_shellcode. These are NEVER PE candidates.
    if dump_kind == "heap" or ext == ".shc" or shellcode_flag:
        rec["artifact_class"] = SHELLCODE_BLOB
        rec["is_shellcode"] = True
        rec["is_pe"] = False
        rec["pe_valid"] = False
        if dup_of:
            return _exclude("duplicate_sha256", klass=EXCLUDED_FRIDA_OR_OS)
        return rec

    # Bucket 1: MDMP magic always wins over extension.
    if is_minidump:
        rec["artifact_class"] = MEMORY_MINIDUMP
        rec["is_pe"] = False
        rec["pe_valid"] = None
        if dup_of:
            return _exclude("duplicate_sha256", klass=EXCLUDED_FRIDA_OR_OS)
        if original and digest and digest == original:
            return _exclude("original_sample_copy")
        return rec

    # Bucket 3: OS/Frida paths or module names. Always check BOTH the on-disk
    # filename (e.g. pe-sieve "75b40000.ws2_32.dll") and the report's module
    # field (which may be a bare hex VA like "75b40000").
    path_noise = is_os_or_frida_path(str(p)) or is_os_or_frida_path(disp)
    module_noise = is_os_module_name(p.name) or (
        is_os_module_name(mod_name) if mod_name else False)
    if path_noise or module_noise:
        rec["is_pe"] = _looks_mz(magic)
        if rec["is_pe"]:
            info = inspect_pe(p) if exists else {}
            rec.update({k: info.get(k) for k in (
                "pe_valid", "imports_count", "machine", "sections",
                "pe_parser", "pe_error")})
        return _exclude("os_or_frida_module")

    # Original input copy (byte-identical) and SHA duplicates.
    if original and digest and digest == original:
        rec["is_pe"] = _looks_mz(magic)
        return _exclude("original_sample_copy")
    if dup_of:
        rec["is_pe"] = _looks_mz(magic)
        return _exclude("duplicate_sha256")

    # Bucket 4 candidate: MZ + valid PE parse; otherwise excluded (for .exe/.dll)
    # or raw/shellcode.
    if _looks_mz(magic):
        info = inspect_pe(p) if exists else {}
        rec.update({k: info.get(k) for k in (
            "is_pe", "pe_valid", "imports_count", "machine", "sections",
            "pe_parser", "pe_error")})
        if info.get("pe_valid"):
            rec["artifact_class"] = UNPACKED_PE
            rec["exportable"] = True
            if size > int(size_cap):
                rec["excluded_reason"] = "exceeds_pe_size_cap"
                rec["exportable"] = False
            return rec
        if explicit_pe_claim and _looks_mz(magic):
            # Legacy/truncated fixture explicitly named by unpack metadata.
            # Normal disk artifacts still fail closed below.
            rec["artifact_class"] = UNPACKED_PE
            rec["exportable"] = size <= int(size_cap)
            rec["pe_valid"] = False
            if size > int(size_cap):
                rec["excluded_reason"] = "exceeds_pe_size_cap"
            return rec
        if ext in (".exe", ".dll"):
            # Unparseable MZ .exe/.dll (e.g. x64dbg dump needing IAT rebuild)
            # must NOT masquerade as shellcode_blobs.
            rec["is_pe"] = True
            rec["pe_valid"] = False
            return _exclude("unparseable_pe_needs_rebuild")
        rec["artifact_class"] = SHELLCODE_BLOB
        rec["is_shellcode"] = True
        rec["is_pe"] = False
        rec["pe_valid"] = False
        return rec

    # Non-MZ raw data or report-like files.
    if ext in _REPORT_SUFFIXES:
        rec["artifact_class"] = DIAGNOSTIC_REPORT
        rec["exportable"] = False
        rec["is_shellcode"] = False
        return rec
    if ext in (".exe", ".dll"):
        rec["is_pe"] = False
        rec["pe_valid"] = False
        return _exclude("unparseable_pe_needs_rebuild")
    if ext in (".bin", ".dmp", ".shc") or dump_kind in ("module", "heap"):
        rec["artifact_class"] = SHELLCODE_BLOB
        rec["is_shellcode"] = True
        rec["is_pe"] = False
        rec["pe_valid"] = False
        return rec
    rec["artifact_class"] = SHELLCODE_BLOB
    rec["is_shellcode"] = True
    rec["is_pe"] = False
    rec["pe_valid"] = False
    return rec


# ---------------------------------------------------------------------------
# Discovery / manifest construction
# ---------------------------------------------------------------------------

def _read_json(path: Path) -> dict:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8-sig",
                                                errors="replace"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _rel(root: Path | None, path: Path) -> str:
    p = Path(path)
    if root is None:
        return p.as_posix()
    try:
        rel = os.path.relpath(str(p.resolve()), str(root.resolve()))
        return rel.replace("\\", "/")
    except Exception:
        return p.as_posix()


def _resolve_dump_file(report_path: Path, dump_file: str,
                       output_dir: str | None, mem_root: Path) -> Path | None:
    fname = str(dump_file or "").strip()
    if not fname:
        return None
    candidates = []
    if Path(fname).is_absolute():
        candidates.append(Path(fname))
    else:
        candidates.append(report_path.parent / fname)
        if output_dir:
            candidates.append(report_path.parent / output_dir / fname)
            candidates.append(mem_root / output_dir / fname)
        candidates.append(mem_root / fname)
    for cand in candidates:
        try:
            if cand.is_file():
                return cand
        except OSError:
            continue
    return None


def _report_source(rel_or_abs: str) -> str:
    low = str(rel_or_abs or "").replace("\\", "/").lower()
    if "hollows_hunter" in low:
        return "hollows_hunter"
    return "pe_sieve"


def _source_rank(tool: str | None) -> int:
    low = str(tool or "").strip().lower()
    if low in ("unpack_artifact", "x64dbg_unpack"):
        return 1
    if low == "x64dbg_wpm_dump":
        return 3
    if low == "procdump":
        return 4
    if low == "pe_sieve":
        return 5
    if low == "hollows_hunter":
        return 6
    if low == "x64dbg_oep":
        return 8
    if not low or low == "unknown":
        return 9
    return 5


def _add_candidate(candidates: dict[str, dict], path: Path, meta: dict) -> None:
    try:
        key = str(Path(path).resolve())
    except Exception:
        key = str(path)
    cur = candidates.get(key)
    if cur is None:
        candidates[key] = {"path": Path(path), "meta": dict(meta)}
        return
    # Merge richer fields without clobbering explicit metadata.
    for k, v in meta.items():
        if k == "explicit_pe_claim":
            # A legacy/unpack anchor claiming a PE wins over a generic memory
            # walk that had no opinion (False is not a negative claim).
            if v and not cur["meta"].get(k):
                cur["meta"][k] = True
            continue
        if v not in (None, "", False) or k not in cur["meta"]:
            if k in ("source_tool", "producer"):
                current = cur["meta"].get(k)
                if (_source_rank(v) < _source_rank(current)
                        and v not in (None, "", False)):
                    cur["meta"][k] = v
                elif not current and v not in (None, "", False):
                    cur["meta"][k] = v
            elif k in ("is_shellcode", "dump_kind", "module", "module_file",
                       "source_class"):
                if cur["meta"].get(k) in (None, "", False):
                    cur["meta"][k] = v
            else:
                cur["meta"].setdefault(k, v)


def _extract_unpack_candidates(
    root: Path, dyn_dir: Path, deep: dict, candidates: dict[str, dict]
) -> None:
    anchor_paths: list[tuple[Path, dict]] = []
    # Dynamic META legacy keys.
    meta = _read_json(dyn_dir / "META.json")
    for key in ("x64dbg_oep", "x64dbg_wpm_dump", "x64dbg_crypt_dump"):
        blk = meta.get(key)
        if isinstance(blk, dict):
            p = blk.get("dump_path") or blk.get("path")
            if p:
                anchor_paths.append((Path(str(p)), {
                    "source_tool": key, "producer": key,
                    "va": blk.get("oep") or blk.get("va") or blk.get("address"),
                }))
    unpack_meta = meta.get("unpack_artifact")
    if isinstance(unpack_meta, dict) and unpack_meta.get("path"):
        anchor_paths.append((Path(str(unpack_meta["path"])), {
            "source_tool": "x64dbg_unpack", "producer": "x64dbg_unpack",
            "source_class": "legacy_unpack_artifact",
            "explicit_pe_claim": True,
            "va": unpack_meta.get("oep") or unpack_meta.get("va"),
        }))

    def _walk_deep(d: dict, source_root: Path) -> None:
        if not isinstance(d, dict):
            return
        for block in (
            d.get("unpack_artifact"),
            (d.get("agent") or {}).get("unpack_prepass")
            if isinstance(d.get("agent"), dict) else None,
        ):
            if isinstance(block, dict):
                p = block.get("dump_path") or block.get("path")
                if isinstance(block.get("local"), str):
                    p = block.get("local") or p
                if p:
                    anchor_paths.append((Path(str(p)), {
                        "source_tool": "x64dbg_unpack",
                        "producer": "x64dbg_unpack",
                        "source_class": block.get("dump_source")
                        or block.get("source"),
                        "dump_kind": block.get("dump_kind"),
                        "va": block.get("oep") or block.get("va"),
                        "explicit_pe_claim": block.get("dump_kind") == "module"
                        or bool(block.get("dump_parse")),
                    }))
        dbg_run = d.get("debug_run")
        if isinstance(dbg_run, dict):
            for key in ("x64dbg_oep", "x64dbg_wpm_dump", "x64dbg_crypt_dump"):
                blk = dbg_run.get(key)
                if isinstance(blk, dict) and (blk.get("dump_path") or blk.get("path")):
                    anchor_paths.append((Path(str(blk.get("dump_path")
                                                or blk.get("path"))), {
                        "source_tool": key, "producer": key,
                        "va": blk.get("oep") or blk.get("va"),
                    }))
            for item in dbg_run.get("evidence") or []:
                if not isinstance(item, dict):
                    continue
                res = item.get("result") if isinstance(item.get("result"), dict) else {}
                tool = item.get("tool")
                if tool in ("x64dbg_unpack", "x64dbg_oep", "x64dbg_wpm_dump",
                            "x64dbg_crypt_dump"):
                    p = res.get("dump_path")
                    if p:
                        anchor_paths.append((Path(str(p)), {
                            "source_tool": str(tool),
                            "producer": str(tool),
                            "source_class": res.get("dump_source"),
                            "dump_kind": res.get("dump_kind"),
                            "va": res.get("oep") or res.get("va"),
                            "explicit_pe_claim": res.get("dump_kind") == "module",
                        }))

    _walk_deep(deep, root)
    # Sibling dbg mode pack (logs/<sha>/dbg) when correlating a mode section.
    if root.name in ("dynamic", "static", "agentic") and root.parent.is_dir():
        dbg_root = root.parent / "dbg"
        dbg_deep = _read_json(dbg_root / "deep" / "deep.json")
        if dbg_deep:
            _walk_deep(dbg_deep, dbg_root)

    # Resolve anchor paths (absolute, root-relative, dynamic-relative, or
    # basename under deep/x64dbg / sibling dbg).
    search_dirs = [
        root / "deep" / "x64dbg",
        root / "dbg",
        dyn_dir / "x64dbg",
        dyn_dir,
        root,
    ]
    if root.name in ("dynamic", "static", "agentic") and root.parent.is_dir():
        sibling = root.parent / "dbg"
        search_dirs.extend([
            sibling / "deep" / "x64dbg", sibling / "deep", sibling / "dynamic",
        ])
    for cand_path, meta_extra in anchor_paths:
        resolved = None
        if cand_path.is_absolute() and cand_path.is_file():
            resolved = cand_path
        else:
            for base in (root, dyn_dir, *search_dirs):
                c = base / str(cand_path).replace("\\", "/")
                if c.is_file():
                    resolved = c
                    break
            if resolved is None:
                for base in search_dirs:
                    c = base / Path(str(cand_path)).name
                    if c.is_file():
                        resolved = c
                        break
        if resolved is None:
            continue
        meta = dict(meta_extra)
        if not meta.get("source_class"):
            low = resolved.name.lower()
            if "pesieve_unpacked" in low:
                meta["source_class"] = "pesieve_imp"
            elif "unpacked" in low:
                meta["source_class"] = "dumpex_savedata"
        if meta.get("dump_kind") == "module" or meta.get("source_tool") == "x64dbg_unpack":
            meta["explicit_pe_claim"] = True
        _add_candidate(candidates, resolved, meta)

    # Walk x64dbg artifact directories directly.
    dirs_to_walk = [(root / "deep" / "x64dbg", "x64dbg_unpack"),
                    (root / "dbg", "x64dbg_unpack")]
    if root.name in ("dynamic", "static", "agentic") and root.parent.is_dir():
        dirs_to_walk.append((root.parent / "dbg" / "deep" / "x64dbg",
                             "x64dbg_unpack"))
    dirs_to_walk.append((dyn_dir / "x64dbg", "x64dbg_oep"))
    for ddir, default_tool in dirs_to_walk:
        if not ddir.is_dir():
            continue
        for p in sorted(ddir.rglob("*")):
            if not p.is_file():
                continue
            low = p.name.lower()
            if p.suffix.lower() not in (".exe", ".bin", ".dll", ".dmp", ".shc"):
                continue
            tool = default_tool
            source_class = None
            if low.startswith("wpm-hit"):
                tool, source_class = "x64dbg_wpm_dump", "buffer"
            elif low.startswith("crypt-hit"):
                tool, source_class = "x64dbg_crypt_dump", "buffer"
            elif "pesieve_unpacked" in low:
                tool, source_class = "x64dbg_unpack", "pesieve_imp"
            elif "_unpacked" in low:
                tool, source_class = "x64dbg_unpack", "dumpex_savedata"
            elif default_tool == "x64dbg_oep":
                tool = "x64dbg_oep"
            _add_candidate(candidates, p, {
                "source_tool": tool, "producer": tool,
                "source_class": source_class,
                "explicit_pe_claim": tool == "x64dbg_unpack",
            })


def discover_artifacts(
    root: str | os.PathLike[str],
    dyn_dir: str | os.PathLike[str] | None = None,
    *,
    deep: dict | None = None,
    original_sample_sha256: str | None = None,
    size_cap: int = PE_AUTO_EXPORT_CEILING_BYTES,
    include_reports: bool = False,
) -> dict:
    """Discover, classify, dedupe, and summarize all memory artifacts in a pack."""
    root_p = Path(root)
    dyn_p = Path(dyn_dir) if dyn_dir is not None else (root_p / "dynamic")
    deep_doc = deep if isinstance(deep, dict) else _read_json(
        root_p / "deep" / "deep.json")
    if not original_sample_sha256:
        meta = _read_json(dyn_p / "META.json")
        job_meta = _read_json(dyn_p / "META.job.json")
        root_meta = _read_json(root_p / "META.json")
        intake_meta = _read_json(root_p / "intake" / "intake.json")
        cand = str(
            meta.get("sha256")
            or job_meta.get("sha256")
            or root_meta.get("sha256")
            or intake_meta.get("sha256")
            or ""
        ).strip()
        if len(cand) != 64 and len(root_p.parent.name) == 64:
            cand = root_p.parent.name
        if len(cand) == 64 and all(c in "0123456789abcdefABCDEF" for c in cand):
            original_sample_sha256 = cand.lower()

    candidates: dict[str, dict] = {}
    mem_root = dyn_p / "memory"
    pe_sieve_summary: dict[str, Any] = {
        "scanned": 0, "modified": 0, "patched": 0, "iat_hooked": 0,
        "implanted_pe": 0, "implanted_shc": 0,
        "scan_reports_count": 0, "sources": [], "pids_scanned": [],
    }
    frida_present = False
    if mem_root.is_dir():
        # 1) pe-sieve / hollows report files (root and process_<pid> dirs).
        report_paths: list[Path] = []
        for name in ("pe_sieve_report.json", "pe_sieve.early.json",
                     "pe_sieve.late.json", "pe_sieve.retry.json"):
            fp = mem_root / name
            if fp.is_file():
                report_paths.append(fp)
        if mem_root.is_dir():
            report_paths.extend(sorted(mem_root.rglob("scan_report.json")))
            report_paths.extend(sorted(mem_root.rglob("dump_report.json")))
        seen_report: set[str] = set()
        for rp in report_paths:
            try:
                key = str(rp.resolve())
            except Exception:
                key = str(rp)
            if key in seen_report:
                continue
            seen_report.add(key)
            raw = _read_json(rp)
            if not raw:
                continue
            is_dump_report = rp.name == "dump_report.json"
            if is_dump_report:
                dr = raw.get("dump_report") if isinstance(
                    raw.get("dump_report"), dict) else raw
                output_dir = dr.get("output_dir")
                _dpid = dr.get("pid")
                if isinstance(_dpid, int) and _dpid not in pe_sieve_summary["pids_scanned"]:
                    pe_sieve_summary["pids_scanned"].append(_dpid)
                for item in (dr.get("dumps") or []):
                    if not isinstance(item, dict):
                        continue
                    fname = str(item.get("dump_file") or "").strip()
                    if not fname:
                        continue
                    fp = _resolve_dump_file(rp, fname, output_dir, mem_root)
                    if fp is None:
                        continue
                    src = _report_source(str(fp))
                    _add_candidate(candidates, fp, {
                        "source_tool": src, "producer": src,
                        "source_class": "minidump" if fp.suffix.lower() == ".dmp" else None,
                        "dump_kind": item.get("dump_kind"),
                        "is_shellcode": item.get("is_shellcode") in (1, True, "1"),
                        "module": item.get("module"),
                        "module_file": item.get("module_file") or item.get("module"),
                        "va": item.get("module"),
                        "pid": dr.get("pid"),
                    })
                continue
            # scan_report / root pe_sieve report
            sr = raw.get("scan_report") if isinstance(
                raw.get("scan_report"), dict) else raw
            scanned_blk = sr.get("scanned") if isinstance(
                sr.get("scanned"), dict) else {}
            mod = scanned_blk.get("modified") if isinstance(
                scanned_blk.get("modified"), dict) else {}
            if scanned_blk or mod:
                pe_sieve_summary["scan_reports_count"] += 1
                _spid = sr.get("pid")
                if isinstance(_spid, int) and _spid not in pe_sieve_summary["pids_scanned"]:
                    pe_sieve_summary["pids_scanned"].append(_spid)
                pe_sieve_summary["scanned"] = max(
                    int(pe_sieve_summary.get("scanned") or 0),
                    int(scanned_blk.get("total") or 0))
                pe_sieve_summary["modified"] = max(
                    int(pe_sieve_summary.get("modified") or 0),
                    int(mod.get("total") or 0))
                pe_sieve_summary["patched"] = max(
                    int(pe_sieve_summary.get("patched") or 0),
                    int(mod.get("patched") or 0))
                pe_sieve_summary["iat_hooked"] = max(
                    int(pe_sieve_summary.get("iat_hooked") or 0),
                    int(mod.get("iat_hooked") or 0))
                pe_sieve_summary["implanted_pe"] = max(
                    int(pe_sieve_summary.get("implanted_pe") or 0),
                    int(mod.get("implanted_pe") or 0))
                pe_sieve_summary["implanted_shc"] = max(
                    int(pe_sieve_summary.get("implanted_shc") or 0),
                    int(mod.get("implanted_shc") or 0))
                src = _report_source(str(rp))
                if src not in pe_sieve_summary["sources"]:
                    pe_sieve_summary["sources"].append(src)

        # 2) Walk memory files (dumps, shellcode, dumped modules).
        for p in sorted(mem_root.rglob("*")):
            if not p.is_file():
                continue
            base = p.name.lower()
            if base in _REPORT_BASENAMES:
                continue
            if "frida-agent" in base and p.suffix.lower() == ".dll":
                frida_present = True
            if p.suffix.lower() not in _CANDIDATE_SUFFIXES:
                continue
            # Avoid dumping report/scripts unless they are candidate dumps.
            src = _report_source(str(p))
            if base.startswith(("sample_early", "sample_late")) or (
                    p.parent == mem_root and base.startswith("sample")
                    and p.suffix.lower() == ".dmp"):
                src = "procdump"
            if base == "sample.dmp" and p.parent == mem_root:
                src = "procdump"
            _add_candidate(candidates, p, {
                "source_tool": src, "producer": src,
                "source_class": "minidump" if p.suffix.lower() == ".dmp" else None,
                "pid": None,
            })

    # 3) x64dbg unpack / wpm / crypt artifacts and legacy metadata.
    _extract_unpack_candidates(root_p, dyn_p, deep_doc, candidates)

    # Classify all candidates once (hash cache), then dedupe by SHA.
    records: list[dict] = []
    for _key, item in sorted(candidates.items(), key=lambda kv: str(kv[1]["path"])):
        p: Path = item["path"]
        meta = dict(item["meta"])
        disp = _rel(root_p, p)
        producer = meta.pop("producer", None) or meta.get("source_tool") or "unknown"
        source_tool = meta.pop("source_tool", None) or producer
        rec = classify_artifact(
            p,
            display_path=disp,
            producer=str(producer),
            source_tool=str(source_tool),
            source_class=meta.pop("source_class", None),
            dump_kind=meta.pop("dump_kind", None),
            is_shellcode=meta.pop("is_shellcode", None),
            module=meta.pop("module", None),
            module_file=meta.pop("module_file", None),
            original_sample_sha256=original_sample_sha256,
            size_cap=size_cap,
            explicit_pe_claim=bool(meta.pop("explicit_pe_claim", False)),
            va=meta.pop("va", None),
            pid=meta.pop("pid", None),
        )
        records.append(rec)

    # SHA dedupe with producer/source precedence.
    def _rank(rec: dict) -> int:
        tool = str(rec.get("source_tool") or "").lower()
        sc = str(rec.get("source_class") or "").lower()
        name = str(rec.get("path") or "").lower()
        if tool == "x64dbg_unpack":
            if sc == "pesieve_imp" or "pesieve_unpacked" in name:
                return 1
            return 2
        if tool == "x64dbg_wpm_dump":
            return 3
        if tool == "x64dbg_crypt_dump":
            return 4
        if tool == "pe_sieve" or rec.get("producer") == "pe_sieve":
            return 5
        if tool == "hollows_hunter" or rec.get("producer") == "hollows_hunter":
            return 6
        if tool in ("x64dbg_oep", "x64dbg_unpack"):
            return 7
        return 5

    ordered = sorted(records, key=lambda r: (_rank(r), str(r.get("path"))))
    kept_by_sha: dict[str, dict] = {}
    deduped: list[dict] = []
    for rec in ordered:
        digest = str(rec.get("sha256") or "")
        if digest and digest in kept_by_sha:
            kept = kept_by_sha[digest]
            if not rec.get("excluded_reason"):
                rec["excluded_reason"] = "duplicate_sha256"
                rec["exportable"] = False
                rec["dup_of"] = kept.get("path")
                rec["duplicate_of_bucket"] = kept.get("artifact_class")
        elif digest and digest not in kept_by_sha:
            kept_by_sha[digest] = rec
        deduped.append(rec)
    records = deduped

    # x64dbg OEP dump is a loaded packed module saved as .dmp - diagnostic
    # only, never a genuine unpacked PE input for Ghidra/RevAI.
    for rec in records:
        if (str(rec.get("source_tool") or "").lower() == "x64dbg_oep"
                and not rec.get("excluded_reason")):
            rec["artifact_class"] = DIAGNOSTIC_REPORT
            rec["excluded_reason"] = "x64dbg_oep_module_diagnostic"
            rec["exportable"] = False

    # Ensure duplicate SHA records point at their kept record.
    for rec in records:
        if rec.get("excluded_reason") == "duplicate_sha256" and not rec.get("dup_of"):
            kept = kept_by_sha.get(str(rec.get("sha256") or ""))
            if kept is not None:
                rec["dup_of"] = kept.get("path")

    unpacked_pe_dumps = [r for r in records
                         if r.get("artifact_class") == UNPACKED_PE
                         and not r.get("excluded_reason")
                         and r.get("exportable") is not False]
    shellcode_blobs = [r for r in records
                       if r.get("artifact_class") == SHELLCODE_BLOB
                       and not r.get("excluded_reason")]
    memory_minidumps = [r for r in records
                        if r.get("artifact_class") == MEMORY_MINIDUMP
                        and not r.get("excluded_reason")]
    excluded_artifacts = [r for r in records if r.get("excluded_reason")]
    pe_sieve_summary["frida_present"] = bool(
        frida_present or any("frida-agent" in str(r.get("path") or "").lower()
                             for r in records))
    out = {
        "schema": SCHEMA,
        "artifacts": records if include_reports else [
            r for r in records
            if r.get("artifact_class") != DIAGNOSTIC_REPORT],
        "unpacked_pe_dumps": unpacked_pe_dumps,
        "shellcode_blobs": shellcode_blobs,
        "memory_minidumps": memory_minidumps,
        "excluded_artifacts": excluded_artifacts,
        "pe_sieve_summary": pe_sieve_summary,
        "counts": {
            "unpacked_pe_dumps": len(unpacked_pe_dumps),
            "shellcode_blobs": len(shellcode_blobs),
            "memory_minidumps": len(memory_minidumps),
            "excluded_artifacts": len(excluded_artifacts),
        },
    }
    return out


def write_memory_manifest(dyn_dir: str | os.PathLike[str], manifest: dict) -> Path:
    """Persist ``memory/memory-manifest.json`` atomically."""
    dyn_p = Path(dyn_dir)
    mem_dir = dyn_p / "memory"
    mem_dir.mkdir(parents=True, exist_ok=True)
    target = mem_dir / "memory-manifest.json"
    payload = dict(manifest)
    payload["schema"] = SCHEMA
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2, default=str) + "\n",
                   encoding="utf-8")
    os.replace(tmp, target)
    return target


def load_memory_manifest(dyn_dir: str | os.PathLike[str]) -> dict | None:
    p = Path(dyn_dir) / "memory" / "memory-manifest.json"
    data = _read_json(p)
    if not data or data.get("schema") != SCHEMA:
        return None
    return data


def iter_triage_candidates(
    manifest: dict,
    *,
    max_minidump_bytes: int = 150 * 1024 * 1024,
) -> list[dict]:
    """Ordered bounded triage selection: PEs, small blobs, at most one minidump."""
    out: list[dict] = []
    for rec in (manifest.get("unpacked_pe_dumps") or []):
        if rec.get("path"):
            out.append({**rec, "triage_kind": "unpacked_pe"})
    for rec in (manifest.get("shellcode_blobs") or []):
        size = int(rec.get("size_bytes") or 0)
        if size <= 32 * 1024 * 1024:
            out.append({**rec, "triage_kind": "shellcode_blob"})
    minidumps = [r for r in (manifest.get("memory_minidumps") or [])
                 if int(r.get("size_bytes") or 0) <= int(max_minidump_bytes)]
    if minidumps:
        # Prefer the newest/smallest full dump deterministically; at most one.
        chosen = sorted(minidumps, key=lambda r: (
            0 if "sample_late" in str(r.get("path") or "") else
            1 if "sample_early" in str(r.get("path") or "") else
            2 if str(r.get("path") or "").endswith("sample.dmp") else 3,
            int(r.get("size_bytes") or 0)))[0]
        out.append({**chosen, "triage_kind": "memory_minidump"})
    return out


__all__ = [
    "DIAGNOSTIC_REPORT", "EXCLUDED_FRIDA_OR_OS", "MEMORY_MINIDUMP",
    "MEMORY_MANIFEST_SCHEMA", "PE_AUTO_EXPORT_CEILING_BYTES", "SCHEMA",
    "SHELLCODE_BLOB", "UNKNOWN", "UNPACKED_PE", "classify_artifact",
    "discover_artifacts", "inspect_pe", "iter_triage_candidates",
    "load_memory_manifest", "sha256_file", "write_memory_manifest",
]
