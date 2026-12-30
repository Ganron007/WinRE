#!/usr/bin/env python3
"""windbg_post.py — WinDbg (mcp-windbg) dump analysis for dynamic packs.

Consumes only Bucket-1 MDMP minidumps (`memory/sample_late.dmp`,
`memory/sample_early.dmp`, `memory/sample.dmp`, or a pe-sieve `.dmp` with
MDMP magic; NEVER MZ PE-named-`.dmp` files or `.shc` blobs) and produces a
deterministic analysis block at `dynamic/windbg_analysis.json`:

  * `!analyze -v` triage text + parsed highlights (exception/bugcheck,
    faulting module, image/process name, failure bucket)
  * `.ecxr` + `k` (faulting context + call stack)
  * `lm` (loaded modules) and `vertarget` (target summary)

PASSIVE: this opens a pulled dump file; it never attaches to a live target.
Analysis runs only on the control plane. If host cdb is unavailable, that is
recorded as a limitation; this module never falls back to a guest debugger.

WHERE THIS RUNS
--------------
This analysis is PASSIVE - it opens a `.dmp` file and never attaches to a live
target - so there is no technical reason for it to run on the box that just
executed the sample. For a while it did anyway, because the only WinDbg it could
reach was mcp-windbg on `127.0.0.1:9097`, which is deliberately localhost-bound
so nothing off-box can drive the VM's debugger.

That left the one step of the post-detonation window with no reason to be there:
a sample that had just controlled the machine was analysed BY that machine.

There is one supported path: `cdb.exe` on the control plane, run directly
against the pulled `.dmp`. No VM dependency, no network hop, and no analysis
executes on the guest after detonation. `ops/provision_host.ps1` installs cdb.

Run on the analysis host:
    python -m winre.windbg_post <dynamic_dir> [--dump sample_full.dmp]
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

MAX_CMD_CHARS = 4000
COMMANDS = ("!analyze -v", ".ecxr", "k", "lm", "vertarget")


def _out_path(dyn_dir: Path) -> Path:
    return dyn_dir / "windbg_analysis.json"


def _write(dyn_dir: Path, payload: dict) -> dict:
    try:
        _out_path(dyn_dir).write_text(
            json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8")
    except OSError:
        pass
    return payload


def _is_mdmp(path: Path) -> bool:
    """True iff the file starts with the Windows minidump magic 'MDMP'."""
    try:
        with Path(path).open("rb") as fh:
            return fh.read(4) == b"MDMP"
    except OSError:
        return False


def find_dump(dyn_dir: Path, dump: str | None = None) -> Path | None:
    """Resolve a Bucket-1 MDMP minidump inside ``dynamic/memory/``.

    Only MDMP files are accepted (never MZ PE-named-``.dmp`` module dumps,
    .shc blobs, or reports). Order: sample_late.dmp -> sample_early.dmp ->
    sample.dmp -> newest remaining valid MDMP. Basename-only override keeps
    cdb inside the pack memory directory.
    """
    mem = Path(dyn_dir) / "memory"
    if dump:
        p = mem / Path(str(dump)).name
        return p if p.is_file() and _is_mdmp(p) else None
    if not mem.is_dir():
        return None
    for name in ("sample_late.dmp", "sample_early.dmp", "sample.dmp"):
        cand = mem / name
        if cand.is_file() and _is_mdmp(cand):
            return cand
    dumps = sorted(
        (p for p in mem.rglob("*.dmp") if p.is_file() and _is_mdmp(p)),
        key=lambda p: p.stat().st_mtime, reverse=True)
    return dumps[0] if dumps else None


def find_dumps(dyn_dir: Path, *, limit: int = 4) -> list[Path]:
    """All valid MDMP dumps in preference order (bounded by limit)."""
    mem = Path(dyn_dir) / "memory"
    if not mem.is_dir():
        return []
    out: list[Path] = []
    for name in ("sample_late.dmp", "sample_early.dmp", "sample.dmp"):
        cand = mem / name
        if cand.is_file() and _is_mdmp(cand) and cand not in out:
            out.append(cand)
    rest = sorted(
        (p for p in mem.rglob("*.dmp")
         if p.is_file() and _is_mdmp(p) and p not in out),
        key=lambda p: p.stat().st_mtime, reverse=True)
    for p in rest:
        if len(out) >= limit:
            break
        out.append(p)
    return out[:max(1, int(limit))]


def _sha256_file(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    try:
        with Path(path).open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def _dump_meta(path: Path) -> dict:
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    return {"dump": path.name, "dump_path": str(path),
            "dump_size": size, "dump_class": "memory_minidump",
            "dump_sha256": _sha256_file(path)}


_LM_ROW_RE = re.compile(
    r"^([0-9a-fA-F]{8,16}(?:`[0-9a-fA-F]{8})?)\s+"
    r"([0-9a-fA-F]{8,16}(?:`[0-9a-fA-F]{8})?)\s+"
    r"(\S+)",
    re.MULTILINE,
)

_STD_OS_LM_MODULES = frozenset({
    "ntdll", "kernel32", "kernelbase", "user32", "gdi32", "advapi32",
    "ws2_32", "wsock32", "ole32", "oleaut32", "shell32", "shlwapi",
    "crypt32", "rpcrt4", "ucrtbase", "msvcrt", "combase", "sechost",
    "bcrypt", "wininet", "winhttp", "urlmon", "psapi", "version",
    "wow64", "wow64cpu", "wow64win", "win32u", "imm32", "cfgmgr32",
    "msvcp140", "vcruntime140", "vcruntime140_1", "nsi", "mswsock",
})


def _parse_lm_modules(lm_text: str) -> list[dict]:
    mods: list[dict] = []
    for m in _LM_ROW_RE.finditer(lm_text or ""):
        mods.append({"start": m.group(1), "end": m.group(2), "name": m.group(3)})
    return mods


def _highlights(analyze_text: str, commands: dict[str, str] | None = None) -> dict:
    out: dict = {}
    for key, pat in (
            ("bugcheck_str", r"BUGCHECK_STR:\s*(\S+)"),
            ("exception_code", r"EXCEPTION_CODE(?:_STR)?:\s*(\S+)"),
            ("faulting_module", r"MODULE_NAME:\s*(\S+)"),
            ("image_name", r"IMAGE_NAME:\s*(\S+)"),
            ("process_name", r"PROCESS_NAME:\s*(\S+)"),
            ("failure_bucket", r"FAILURE_BUCKET_ID:\s*(\S+)")):
        m = re.search(pat, analyze_text or "")
        if m:
            out[key] = m.group(1)
    # Populate structured highlights on live/non-crash minidumps too!
    if isinstance(commands, dict):
        lm_mods = _parse_lm_modules(commands.get("lm") or "")
        if lm_mods:
            out["loaded_module_count"] = len(lm_mods)
            non_os = [m["name"] for m in lm_mods
                      if m["name"].lower().split("_")[0] not in _STD_OS_LM_MODULES]
            if non_os:
                out["non_os_modules"] = non_os[:12]
        k_txt = (commands.get("k") or "").splitlines()
        frames = [ln.strip() for ln in k_txt
                  if ln.strip() and not ln.strip().startswith(("#", "Child-", "quit:"))][:6]
        if frames:
            out["top_stack_frames"] = frames
        vt = commands.get("vertarget") or ""
        m_os = re.search(r"^(Windows [^\r\n]+)", vt, re.MULTILINE)
        if m_os:
            out["target_os"] = m_os.group(1).strip()[:120]
        m_up = re.search(r"Process Uptime:\s*([^\r\n]+)", vt)
        if m_up:
            out["process_uptime"] = m_up.group(1).strip()[:60]
    return out


# ---------------------------------------------------------- host-side cdb

_CDB_NAMES = ("cdb.exe", "cdb", "kd.exe")
# the debugging tools ship inside the Windows SDK; these are the usual places
_CDB_DIRS = (
    r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64",
    r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x86",
    r"C:\Program Files\Windows Kits\10\Debuggers\x64",
    r"C:\Program Files\Windows Kits\10\Debuggers\x86",
    r"C:\Debuggers\cdb.exe",
)


def local_cdb() -> "Path | None":
    """`cdb.exe` on THIS box, or None.

    Found by PATH first (choco/winget installs land there), then the Windows
    SDK's Debuggers directories. An env override wins so a host that keeps the
    debugging tools elsewhere needs no code change.
    """
    import os
    import shutil
    env = os.environ.get("WINRE_CDB")
    for cand in ([Path(env)] if env else []):
        if cand.is_file():
            return cand
    for name in _CDB_NAMES:
        hit = shutil.which(name)
        if hit:
            return Path(hit)
    for d in _CDB_DIRS:
        for name in _CDB_NAMES:
            p = Path(d) / name
            if p.is_file():
                return p
    return None


def _run_cdb_commands(exe: Path, target: Path, commands: tuple[str, ...],
                      timeout: int, marker_prefix: str = "WINRE_CMD") -> dict:
    """Run ``commands`` passively against a dump with local ``cdb.exe``."""
    import os
    import subprocess
    try:
        from .process_util import run_bounded
    except ImportError:
        from winre.process_util import run_bounded  # type: ignore
    parts = []
    for n, cmd in enumerate(commands):
        parts.append(f".echo ==={marker_prefix}_{n}===")
        parts.append(cmd)
    parts.append("q")   # without it cdb waits interactively and then fails
    joined = "; ".join(parts)
    # Symbol isolation: disable network/symbol-server resolution and keep any
    # local cache path nonexistent so cdb cannot hang downloading symbols.
    no_symbols = str(Path(target).resolve().parent / ".winre-no-symbols")
    argv = [str(exe), "-z", str(target.resolve()), "-G", "-n",
            "-y", no_symbols, "-c", joined]
    env = os.environ.copy()
    env["_NT_SYMBOL_PATH"] = ""
    env["_NT_SYMCACHE_PATH"] = ""
    try:
        r = run_bounded(argv, max(60, int(timeout)), env=env)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "cdb timed out on this dump",
                "timed_out": True}
    except OSError as e:
        return {"ok": False, "error": f"cdb could not run: {e}"}
    if getattr(r, "timed_out", False):
        return {"ok": False, "error": "cdb timed out on this dump",
                "timed_out": True}
    if r.returncode not in (0, 1):
        # cdb exits non-zero on a dump it cannot open; that is an honest
        # failure, not a crash
        return {"ok": False,
                "error": f"cdb exit {r.returncode}: "
                         f"{(r.stderr or '')[:200]}"}
    return {"ok": True, "stdout": r.stdout or "", "stderr": r.stderr or ""}


def _run_cdb(exe: Path, target: Path, timeout: int) -> dict:
    """Run COMMANDS against a dump with the LOCAL debugger.

    `-z <dump>` opens a dump passively; `-c "<cmds>"` runs the set and quits.
    `-G` skips the final breakpoint, `-n` suppresses extension banners.
    The dump path is made ABSOLUTE because cdb resolves relative paths
    against its own working directory.
    """
    return _run_cdb_commands(exe, target, COMMANDS, timeout,
                             marker_prefix="WINRE_CMD")


def _split_output(text: str, commands: tuple[str, ...] = COMMANDS,
                  marker_prefix: str = "WINRE_CMD") -> dict[str, str]:
    """Split one cdb transcript back into per-command blocks.

    `_run_cdb` wraps every command in an `.echo ===<prefix>_n===` marker, and
    those markers are the only reliable delimiter: cdb does not echo commands
    in `-c` mode, so splitting on the command text merges the blocks and
    The LAST occurrence of each marker is the real one. The first occurrence
    sits inside cdb's own `Reading initial command '...'` echo of the whole
    `-c` string, which contains every marker - so `find()` lands in that line
    and every block comes back a few dozen characters long.
    """
    out: dict[str, str] = {}
    marks: list[tuple[int, int]] = []
    for n, _cmd in enumerate(commands):
        i = text.rfind(f"==={marker_prefix}_{n}===")
        if i >= 0:
            marks.append((i, n))
    marks.sort()
    for k, (pos, n) in enumerate(marks):
        end = marks[k + 1][0] if k + 1 < len(marks) else len(text)
        body = text[pos:end]
        # drop the marker line itself
        body = body.split("\n", 1)[1] if "\n" in body else ""
        out[commands[n]] = body.strip("\r\n")[:MAX_CMD_CHARS]
    for cmd in commands:
        out.setdefault(cmd, "")
    return out


_NTDLL_COMMANDS = ("!chkimg -d -v ntdll", "lmvm ntdll")


def _parse_chkimg_ntdll(chk_out: str, lmvm_out: str) -> dict:
    """Classify passive `!chkimg -d ntdll` + `lmvm ntdll` output honestly."""
    mod_info: dict = {}
    # Anchored lm table row parser FIRST (fixes loose `start\s+([0-9a-fA-F`]+)`
    # matching the letter "e" from "start end" header prose!).
    lm_mods = _parse_lm_modules(lmvm_out or "")
    for row in lm_mods:
        if row["name"].lower().startswith("ntdll"):
            mod_info["start"] = row["start"]
            mod_info["end"] = row["end"]
            break
    if "start" not in mod_info:
        m_se = re.search(
            r"start\s+end\s+module\s+name\s*\r?\n\s*([0-9a-fA-F]{8,16}(?:`[0-9a-fA-F]{8})?)\s+([0-9a-fA-F]{8,16}(?:`[0-9a-fA-F]{8})?)",
            lmvm_out or "", re.IGNORECASE)
        if m_se:
            mod_info["start"] = m_se.group(1)
            mod_info["end"] = m_se.group(2)
    for key, pat in (
            ("image_size", r"ImageSize:\s*([0-9a-fA-F]+)"),
            ("timestamp", r"Timestamp:\s*([^\r\n]+)"),
            ("checksum", r"CheckSum:\s*([0-9a-fA-F]+)")):
        m = re.search(pat, lmvm_out or "")
        if m:
            mod_info[key] = m.group(1).strip()

    low = (chk_out or "").lower()
    if any(tok in low for tok in (
            "unable to verify", "can't validate", "cannot find",
            "couldn't resolve", "no export", "not loaded", "cannot read",
            "symbols for", "could not find image")):
        return {
            "ok": False, "status": "symbols_unavailable",
            "checked": True, "readable": True, "tampered": None,
            "module": mod_info or None,
            "note": ("off-box cdb opened the dump, but clean ntdll image/symbol "
                     "reference for !chkimg was unavailable offline"),
            "raw_excerpt": (chk_out or "")[:600],
        }
    m_err = re.search(r"(\d+)\s+errors?\b", chk_out or "", flags=re.IGNORECASE)
    if m_err:
        cnt = int(m_err.group(1))
        if cnt == 0:
            return {
                "ok": True, "status": "intact", "checked": True,
                "readable": True, "tampered": False, "mismatch_count": 0,
                "module": mod_info or None,
                "note": "off-box cdb !chkimg verified ntdll against clean image (0 errors)",
            }
        return {
            "ok": True, "status": "tampered", "checked": True,
            "readable": True, "tampered": True, "mismatch_count": cnt,
            "module": mod_info or None,
            "note": (f"off-box cdb !chkimg detected {cnt} ntdll byte/image "
                     f"mismatch(es) in dump (userland unhooking/tampering)"),
            "raw_excerpt": (chk_out or "")[:600],
        }
    return {
        "ok": False, "status": "symbols_unavailable",
        "checked": True, "readable": True, "tampered": None,
        "module": mod_info or None,
        "note": ("off-box cdb opened the dump, but !chkimg did not emit a "
                 "conclusive error count"),
        "raw_excerpt": (chk_out or "")[:600],
    }


def ntdll_integrity_off_vm(dyn_dir: Path, dump: str | None = None,
                           timeout: int = 120) -> dict:
    """Passive off-VM ntdll integrity verification against a pulled dump."""
    dyn_dir = Path(dyn_dir)
    out_path = dyn_dir / "ntdll_integrity.json"

    def _save(payload: dict) -> dict:
        try:
            out_path.write_text(
                json.dumps(payload, indent=2, default=str) + "\n",
                encoding="utf-8")
        except OSError:
            pass
        return payload

    target = find_dump(dyn_dir, dump)
    if not target:
        return _save({
            "ok": False, "status": "no_dump", "checked": False,
            "readable": False, "tampered": None,
            "note": "no dump captured under dynamic/memory for off-box ntdll verification",
        })

    ntdll_in_lm = None
    try:
        wb = json.loads((dyn_dir / "windbg_analysis.json").read_text(encoding="utf-8"))
        lm_txt = ((wb.get("commands") or {}).get("lm") or "")
        if lm_txt:
            ntdll_in_lm = "ntdll" in lm_txt.lower()
    except (OSError, json.JSONDecodeError):
        pass

    exe = local_cdb()
    if exe is None:
        return _save({
            "ok": False, "status": "cdb_unavailable", "checked": False,
            "readable": False, "tampered": None, "dump": target.name,
            "ntdll_in_lm": ntdll_in_lm,
            "note": "cdb.exe not found on analysis host for off-box ntdll verification",
        })

    r = _run_cdb_commands(exe, target, _NTDLL_COMMANDS, timeout,
                          marker_prefix="WINRE_NTDLL")
    if not r.get("ok"):
        return _save({
            "ok": False, "status": "cdb_error", "checked": False,
            "readable": False, "tampered": None, "dump": target.name,
            "error": r.get("error"),
            "note": f"off-box cdb ntdll check failed: {r.get('error')}",
        })
    cmds = _split_output(r["stdout"], commands=_NTDLL_COMMANDS,
                         marker_prefix="WINRE_NTDLL")
    parsed = _parse_chkimg_ntdll(cmds.get(_NTDLL_COMMANDS[0], ""),
                                 cmds.get(_NTDLL_COMMANDS[1], ""))
    parsed["dump"] = target.name
    parsed["cdb"] = str(exe)
    parsed["ntdll_in_lm"] = ntdll_in_lm
    return _save(parsed)


def _analyze_with_local_cdb(target: Path, timeout: int) -> dict:
    """The host-side analysis: no VM, no MCP, no network."""
    exe = local_cdb()
    if exe is None:
        return {"ok": False, "skipped": "no cdb.exe on this host "
                                        "(ops/provision_host.ps1 installs it)"}
    r = _run_cdb(exe, target, timeout)
    if not r.get("ok"):
        return {"ok": False, "dump": str(target),
                "error": r.get("error"),
                "timed_out": r.get("timed_out", False),
                "analyzer": "local cdb", "cdb": str(exe)}
    cmds = _split_output(r["stdout"])
    return {"ok": True, "dump": str(target), "analyzer": "local cdb",
            "cdb": str(exe), "commands": cmds,
            "highlights": _highlights(cmds.get("!analyze -v", ""), cmds),
            "note": ("Passive WinDbg dump analysis, run on the ANALYSIS HOST "
                     "against the pulled dump. Nothing executed on the VM after "
                     "the sample ran. Full memory-image workflows are DFIR-Nexus "
                     "territory.")}


def analyze_dump(dyn_dir: Path, dump: str | None = None,
                 timeout: int = 300) -> dict:
    """Analyze the pack's captured dump with WinDbg (passive).

    This is passive analysis of a file, so it belongs on the analysis host -
    not on the box that just ran the sample.
    """
    t0 = time.time()
    dyn_dir = Path(dyn_dir)
    available = [_dump_meta(p) for p in find_dumps(dyn_dir, limit=4)]
    target = find_dump(dyn_dir, dump)
    if not target:
        return _write(dyn_dir, {
            "ok": False, "dump": None,
            "skipped": "no dump under dynamic/memory", "elapsed_s": 0.0,
            "available_dumps": available})

    base = _dump_meta(target)
    import os
    max_dumps = max(1, int(os.environ.get("WINRE_WINDBG_MAX_DUMPS", "2")))
    # Deduplicate distinct dumps by SHA-256 and prioritize richest (late/crash)
    distinct_available: list[dict] = []
    seen_shas: set[str] = set()
    for row in available:
        rsha = str(row.get("dump_sha256") or "")
        if rsha and rsha in seen_shas:
            continue
        if rsha:
            seen_shas.add(rsha)
        distinct_available.append(row)
    selected_rows = distinct_available[:max_dumps] if not dump else [base]
    selected_names = {r["dump"] for r in selected_rows}
    meta_tail = {"dump": base["dump"],
                 "dump_size": base["dump_size"],
                 "dump_class": base["dump_class"],
                 "dump_sha256": base["dump_sha256"],
                 "available_dumps": available,
                 "per_dump": [{
                     "dump": row["dump"],
                     "size": row["dump_size"],
                     "sha256": row["dump_sha256"],
                     "selected": row["dump"] in selected_names,
                     "status": "selected" if row["dump"] in selected_names else "not_analyzed_budget",
                 } for row in available]}

    # --- preferred: a local debugger on the analysis host -------------------
    local = _analyze_with_local_cdb(target, timeout)
    local.update(meta_tail)
    if local.get("ok"):
        local["elapsed_s"] = round(time.time() - t0, 1)
        return _write(dyn_dir, local)
    if local.get("timed_out"):
        local["elapsed_s"] = round(time.time() - t0, 1)
        local["note"] = "cdb timed out on this dump (process tree killed)"
        return _write(dyn_dir, local)
    if local.get("skipped") is None:
        # cdb exists and ran but failed: report that honestly rather than
        # silently falling through to a VM we may not even reach
        local["elapsed_s"] = round(time.time() - t0, 1)
        return _write(dyn_dir, local)
    # No guest fallback: the process that ran the sample cannot be asked to
    # interpret its own dump. A missing host cdb is an explicit limitation.
    local["elapsed_s"] = round(time.time() - t0, 1)
    local["note"] = "guest MCP fallback disabled by the evidence trust boundary"
    return _write(dyn_dir, local)


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser(description="WinDbg dump analysis for a pack")
    ap.add_argument("dynamic_dir")
    ap.add_argument("--dump", default=None,
                    help="MDMP filename inside dynamic/memory/ (default: "
                         "sample_late.dmp -> sample_early.dmp -> sample.dmp "
                         "-> newest valid MDMP)")
    args = ap.parse_args()
    print(json.dumps(analyze_dump(Path(args.dynamic_dir), args.dump),
                     indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
