#!/usr/bin/env python3
"""flare_static_tools.py — RevAI-parity static evidence wrappers (Windows).

Each wrapper runs one static-analysis tool on the FlareVM and prints a
compact JSON result. All tolerate absence (tool not installed -> {"ok":
False, "skipped": ...}) so the free-tools path degrades gracefully.

Tools (all FREE):
  capa     - flare-capa + mandiant rules (C:\\Tools\\capa-rules)  [pip]
  floss    - FLARE obfuscated-string extractor                   [pip]
  lief     - PE parse: imports/sections/signatures/entry         [pip]
  diec     - Detect It Easy: packer/compiler ID (C:\\Tools\\die)  [binary]
  ilspy    - .NET assembly decompile (dotnet tool)               [dotnet tool]
  yarascan - yara-x (yr) scan against staged rules dir           [binary]
  strings  - ASCII/unicode strings (Sysinternals strings64)      [binary]
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

try:
    from winre.process_util import run_bounded
except ImportError:  # direct script execution from tools/
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from winre.process_util import run_bounded  # type: ignore

PY = sys.executable or r"C:\Python313\python.exe"
CAPA_RULES = r"C:\Tools\capa-rules"
YARA_RULES_DIR = r"C:\Tools\yara-rules"


def _first(*cands):
    """First existing file among candidates (PATH-independent)."""
    for c in cands:
        if not c:
            continue
        try:
            p = Path(c)
            if p.is_file():
                return p
        except OSError:
            continue
    return None


def _which(*names):
    for n in names:
        w = shutil.which(n)
        if w:
            return Path(w)
    return None


def _upx_exe():
    p = _first(os.environ.get("WINRE_UPX"), r"C:\Tools\upx\upx.exe")
    if p:
        return p
    p = _which("upx.exe")
    if p:
        return p
    d = Path(r"C:\Tools\upx")  # FlareVM 2026: versioned subdir (upx-5.x-win64)
    if d.is_dir():
        for c in sorted(d.glob(r"*\upx.exe")):
            if c.is_file():
                return c
    return None


# --- Malcat native capa engine (MCP) ---------------------------------------
# RevAI reaches the same engine through its own CADRE_CAPA_ENGINE dispatcher
# (auto|malcat|capa-rs|capa; default auto -> capa-rs, and "malcat" -> the
# Malcat engine). WinRE had no such dispatcher: it hardcoded the standalone
# capa.exe, which measured 774 s (cold) on a 2 MB Delphi PE on the FlareVM
# (2026-10-22) while Malcat's native engine returns the same capability set
# in ~2 s. The static pipeline calls capa TWICE (quick batch + deep-stage
# checklist), so that one tool dominated the run. Malcat first, standalone
# as the fallback: the free path still works with no Malcat licence.
MALCAT_MCP_BASE = os.environ.get("WINRE_MALCAT_MCP",
                                  "http://127.0.0.1:9009/mcp")


def _malcat_mcp_call(name: str, arguments: dict, timeout: int = 300):
    """One Malcat MCP tool call over stdlib HTTP. None on any transport error.

    This file stays dependency-free on purpose (it runs as a bare script on
    the guest), so it talks to the MCP endpoint directly instead of importing
    winre.mcp.
    """
    import urllib.error
    import urllib.request
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}}}
    req = urllib.request.Request(
        MALCAT_MCP_BASE, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = json.loads(r.read())
    except Exception:
        return None
    if not isinstance(raw, dict) or raw.get("error"):
        return None
    res = raw.get("result")
    if isinstance(res, dict) and res.get("isError"):
        return None
    return res


def _malcat_payload(res):
    """Malcat MCP returns structuredContent, or a JSON text content blob."""
    if not isinstance(res, dict):
        return res
    sc = res.get("structuredContent")
    if isinstance(sc, dict) and sc:
        return sc
    for part in (res.get("content") or []):
        if isinstance(part, dict) and part.get("type") == "text":
            try:
                return json.loads(part.get("text", ""))
            except Exception:
                continue
    return res


def _malcat_attack(attack) -> list:
    """Malcat 'Tactic::Technique [T1234]' -> the capa contract's 'Tactic:Technique'."""
    out = []
    for a in attack or []:
        s = str(a)
        if "::" in s:
            tactic, _, technique = s.partition("::")
        else:
            tactic, technique = "", s
        technique = re.sub(r"\s*\[[A-Za-z]*\d+\]\s*$", "", technique).strip()
        out.append(f"{tactic.strip()}:{technique}" if tactic.strip() else technique)
    return out


def _malcat_capa(sample: str, timeout: int = 300):
    """capa via Malcat's NATIVE capa engine (MCP). None when unavailable.

    Returns the same shape as the standalone engine so every consumer
    (capabilities census, findings, compose, audit, report) is unchanged.
    """
    res = _malcat_mcp_call("analyse_file", {"path": sample}, timeout=timeout)
    if not res:
        return None
    payload = _malcat_payload(res)
    if not isinstance(payload, dict):
        return None
    aid = payload.get("analysis_id")
    if aid is None:
        return None
    res2 = _malcat_mcp_call("capa_list", {"analysis_id": aid}, timeout=timeout)
    if not res2:
        return None
    matches = _malcat_payload(res2)
    # Malcat returns the match list as structuredContent["result"] (and the
    # same list as a JSON text blob); a bare list is accepted too.
    if isinstance(matches, dict) and isinstance(matches.get("result"), list):
        matches = matches["result"]
    if not isinstance(matches, list):
        return None
    caps = []
    # Remove deprecated mastrust field (typo in older wrapper; keep schema clean)
    for m in matches:
        if not isinstance(m, dict):
            continue
        cname = m.get("id") or m.get("name") or ""
        caps.append({
            "name": cname,
            "attack": _remap_benign_capa_attack(cname, _malcat_attack(m.get("attack"))),
            "count": int(m.get("num_matches") or 0),
            "namespace": m.get("namespace"),
            "mbc": m.get("mbc") or [],
        })
    return {"ok": True, "tool": "capa", "capabilities": caps,
            "total": len(caps), "engine": "malcat-capa"}


def _remap_benign_capa_attack(name: str, attack: list) -> list:
    """Remap capa's misleading T1027.005 on generic stackstrings to T1027."""
    if str(name or "").strip().lower() != "contain obfuscated stackstrings":
        return attack
    return [
        a.replace("T1027.005", "T1027") if isinstance(a, str) and "T1027.005" in a else a
        for a in (attack or [])
    ]
# and ships Ghidra under ProgramData) - resolve with fallbacks + PATH shims.
CAPA_EXE = _first(os.environ.get("WINRE_CAPA"), r"C:\Tools\capa\capa.exe") or _which("capa.exe")
DIEC_EXE = _first(os.environ.get("WINRE_DIEC"), r"C:\Tools\die\diec.exe") or _which("diec.exe")
ILSPY = (_first(os.environ.get("WINRE_ILSPY"),
                str(Path.home() / ".dotnet" / "tools" / "ilspycmd.exe"),
                r"C:\Tools\ilspycmd\ilspycmd.exe")
         or _which("ilspycmd.exe", "ilspycmd"))
YR_CANDS = [os.environ.get("WINRE_YARA_X"), r"C:\Tools\yr\yr.exe",
            r"C:\Tools\yara-x\yr.exe", shutil.which("yr.exe"),
            shutil.which("yara-x.exe")]
UPX_EXE = _upx_exe()
R2_EXE = _first(os.environ.get("WINRE_R2"), r"C:\Tools\radare2\radare2.exe") or _which("radare2.exe", "r2.exe")
STRINGS64 = _first(r"C:\Tools\sysinternals\strings64.exe") or _which("strings64.exe")


def _run(cmd: list[str], timeout: int, env: dict | None = None) -> tuple[int, str, str]:
    try:
        p = run_bounded(cmd, timeout, env=env)
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", f"timeout after {timeout}s"
    except FileNotFoundError as e:
        return -1, "", f"not found: {e}"
    except Exception as e:
        return -1, "", f"run failed: {e}"


def _skipped(tool: str, detail: str = "") -> dict:
    return {"ok": False, "status": "unavailable",
            "reason_code": "tool_unavailable",
            "skipped": f"{tool}: {detail or 'not available'}"}


def capa(sample: str, timeout: int = 900) -> dict:
    """capa - Malcat's native engine FIRST (fast), standalone exe as fallback.

    The standalone engine is the free path and stays authoritative when
    Malcat is absent; it is simply far slower (774 s cold on a 2 MB PE vs
    ~2 s for Malcat's engine on the FlareVM, 2026-10-22). RevAI selects the
    same engine family via CADRE_CAPA_ENGINE.
    """
    fast = _malcat_capa(sample)
    if fast is not None:
        return fast
    exe = CAPA_EXE
    rules = Path(CAPA_RULES)
    if not any(rules.rglob("*.yml")):
        return _skipped("capa-rules", "no rules under C:\\Tools\\capa-rules")
    if exe and exe.is_file():
        cmd = [str(exe), sample, "-r", CAPA_RULES, "--json", "-q"]
    else:
        import importlib.util
        if importlib.util.find_spec("capa") is None:
            return _skipped("capa", "no exe and no pip module")
        cmd = [PY, "-c",
               "import sys; sys.argv=['capa', sys.argv[1], '-r', sys.argv[2], "
               "'--json', '-q']; from capa.main import main; main()",
               sample, CAPA_RULES]
    rc, out, err = _run(cmd, timeout)
    if rc != 0:
        return {"ok": False, "error": (err or out)[-300:], "tool": "capa"}
    try:
        d = json.loads(out)
    except json.JSONDecodeError:
        return {"ok": False, "error": "capa non-JSON output", "tool": "capa"}
    rules_hits = []
    for rule_name, rule in (d.get("rules") or {}).items():
        meta = rule.get("meta") or {}
        if meta.get("lib"):
            continue  # skip library rules
        attacks = _remap_benign_capa_attack(
            rule_name,
            [f"{a.get('tactic')}:{a.get('technique')}"
             for a in (meta.get("attack") or [])],
        )
        rules_hits.append({"name": rule_name,
                           "attack": attacks,
                           "count": len(rule.get("matches") or {})})
    return {"ok": True, "tool": "capa",
            "capabilities": rules_hits, "total": len(rules_hits),
            "engine": "capa"}


def floss(sample: str, timeout: int = 900) -> dict:
    import importlib.util
    has_mod = importlib.util.find_spec("floss") is not None
    # Preference order matters: the pip/module CLI routes through the full
    # vivisect pipeline and measured ~523 s on a 1.7 MB tool binary
    # (2026-09-20), while FlareVM's standalone binary finishes in seconds on
    # the same file. Standalone FIRST; module CLIs are fallbacks only.
    standalone = Path(r"C:\Tools\FLOSS\floss.exe")
    exe = Path(PY).parent / "Scripts" / "floss.exe"
    roaming = (Path.home() / "AppData" / "Roaming" / "Python" / "Python313"
               / "Scripts" / "floss.exe")
    if standalone.is_file():
        cmd = [str(standalone), "--json", sample]
    elif has_mod and exe.is_file():
        cmd = [str(exe), "-j", sample]
    elif has_mod and roaming.is_file():
        cmd = [str(roaming), "-j", sample]
    elif has_mod:
        cmd = [PY, "-c",
               "import sys; sys.argv=['floss', sys.argv[1], '-j']; "
               "from floss.main import main; exit(main())", sample]
    else:
        return _skipped("floss", "no python module and no C:\\Tools\\FLOSS\\floss.exe")
    rc, out, err = _run(cmd, timeout)
    if rc != 0:
        # Retry with --only static when full vivisect/version-resource parse crashes
        # (e.g. upstream flare-floss vsParse:198 TypeError on signed/trojanized PEs).
        if standalone.is_file():
            rc2, out2, err2 = _run([str(standalone), "--only", "static", "--json", sample], timeout)
            if rc2 == 0 and out2:
                rc, out, err = rc2, out2, err2
        if rc != 0:
            # Pure-Python ASCII + UTF-16LE fallback so callers never lose string visibility.
            try:
                raw_b = Path(sample).read_bytes()[:8 * 1024 * 1024]
                import re as _re_floss
                ascii_hits = [m.decode("ascii", "ignore") for m in _re_floss.findall(rb"[\x20-\x7e]{6,200}", raw_b)]
                utf16_hits = [m.decode("utf-16le", "ignore") for m in _re_floss.findall(rb"(?:[\x20-\x7e]\x00){6,200}", raw_b)]
                merged_fb = list(dict.fromkeys(ascii_hits + utf16_hits))[:60]
                return {
                    "ok": True,
                    "tool": "floss",
                    "fallback": "static_only",
                    "floss_error": (err or out)[-240:],
                    "decoded_strings": [],
                    "static_fallback_strings": merged_fb,
                    "total_decoded": 0,
                }
            except OSError as fb_exc:
                return {"ok": False, "error": f"{(err or out)[-200:]} | fallback_err={fb_exc}", "tool": "floss"}
    # tolerate leading log lines: floss prints one JSON blob (take { .. })
    d = None
    try:
        d = json.loads(out)
    except json.JSONDecodeError:
        i, j = (out or "").find("{"), (out or "").rfind("}")
        if i >= 0 and j > i:
            try:
                d = json.loads(out[i:j + 1])
            except json.JSONDecodeError:
                d = None
    if not isinstance(d, dict):
        return {"ok": False, "error": "floss non-JSON output",
                "stdout_tail": (out or "")[-200:], "tool": "floss"}
    _st = d.get("strings") or {}
    # Filter Borland/MSVC CRT assertion noise so real strings survive the cap.
    def _is_crt_noise(s: str) -> bool:
        low = s.lower()
        return (low.startswith("assertion failed:") and "xx.cpp" in low) or \
            ("borland" in low and "assertion" in low)

    def _collect(bucket: str, limit: int = 60) -> list[str]:
        raw_list = []
        for feat in (_st.get(bucket) or []):
            s = feat.get("string", "") if isinstance(feat, dict) else str(feat)
            if 6 <= len(s) <= 200 and not _is_crt_noise(s):
                raw_list.append(s)
        return list(dict.fromkeys(raw_list))[:limit]

    decoded = _collect("decoded_strings", 60)
    stack = _collect("stack_strings", 40)
    tight = _collect("tight_strings", 40)
    all_decoded_total = len(_st.get("decoded_strings") or [])
    # Keep backward-compatible decoded_strings strictly for decoded+stack+tight
    # (never polluted by static-only fallback strings!).
    merged = list(dict.fromkeys(decoded + stack + tight))[:80]
    return {"ok": True, "tool": "floss",
            "decoded_strings": merged,
            "stack_strings": stack,
            "tight_strings": tight,
            "total_decoded": all_decoded_total,
            "total_stack": len(_st.get("stack_strings") or []),
            "total_tight": len(_st.get("tight_strings") or [])}


def lief_parse(sample: str, timeout: int = 300) -> dict:
    """PE parse via pefile (primary — pure-python, crash-proof).

    lief is avoided here: its C++ parse hard-crashes on some packed/corrupt
    PEs, taking the whole evidence call with it. lief stays installed for
    future programmatic use, but evidence comes from pefile.
    """
    import importlib.util
    if importlib.util.find_spec("pefile") is None:
        return _skipped("pefile")
    try:
        head = Path(sample).read_bytes()[:2]
    except OSError as e:
        return {"ok": False, "error": str(e)[:200], "tool": "pefile"}
    if head != b"MZ":
        return {"ok": False, "status": "not_applicable",
                "reason_code": "input_not_pe",
                "skipped": "not_applicable: not a PE file (missing MZ header)",
                "tool": "pefile"}
    try:
        import pefile
        pe = pefile.PE(sample, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                         pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                         pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
                         pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
                         pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]])
        imports = []
        total_import_funcs = 0
        ordinal_import_count = 0
        for imp in (getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or []):
            fns_all = []
            for e in (imp.imports or []):
                nm = getattr(e, "name", None)
                if nm:
                    fns_all.append(nm.decode("ascii", "replace"))
                elif getattr(e, "ordinal", None) is not None:
                    ordinal_import_count += 1
                    fns_all.append(f"ord_{int(e.ordinal)}")
                else:
                    fns_all.append("ord_unknown")
            total_import_funcs += len(fns_all)
            imports.append({"dll": imp.dll.decode("ascii", "replace"),
                            "functions": fns_all[:40],
                            "function_count": len(fns_all)})
        exports = []
        exp_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        if exp_dir and getattr(exp_dir, "symbols", None):
            for sym in exp_dir.symbols:
                snm = (sym.name.decode("ascii", "replace")
                       if getattr(sym, "name", None) else f"ord_{getattr(sym, 'ordinal', 0)}")
                exports.append({"name": snm, "ordinal": int(getattr(sym, "ordinal", 0) or 0),
                                "rva": hex(int(getattr(sym, "address", 0) or 0))})
        sections = [{"name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
                     "size": s.Misc_VirtualSize,
                     "raw_size": s.SizeOfRawData,
                     "entropy": round(s.get_entropy(), 2)} for s in pe.sections]
        has_sig = bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]].VirtualAddress)
        is_dotnet = bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]].VirtualAddress)
        # General overlay detection (works for signed AND unsigned PEs!)
        file_size = Path(sample).stat().st_size
        sec_end = max(
            (int(s.PointerToRawData or 0) + int(s.SizeOfRawData or 0)
             for s in pe.sections),
            default=0,
        )
        overlay_offset = sec_end if (sec_end > 0 and file_size > sec_end) else None
        overlay_bytes = (file_size - sec_end) if overlay_offset is not None else 0
        post_cert_overlay_pe = None
        if has_sig:
            try:
                sec_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
                cert_end = int(sec_dd.VirtualAddress or 0) + int(sec_dd.Size or 0)
                raw_data = Path(sample).read_bytes()
                scan_start = max(cert_end, sec_end)
                if scan_start > 0 and len(raw_data) - scan_start > 1024:
                    tail = raw_data[scan_start:]
                    needle = b"This program"
                    for pos in range(0, min(len(tail) - 128, 65536)):
                        k = tail[pos] ^ ord("M")
                        if (tail[pos + 1] ^ k) != ord("Z"):
                            continue
                        stub = bytes(b ^ k for b in tail[pos:pos + 128])
                        if needle in stub:
                            post_cert_overlay_pe = {
                                "detected": True,
                                "offset": scan_start + pos,
                                "overlay_bytes": len(tail) - pos,
                                "xor_key_hex": f"{k:02x}",
                                "encoded": k != 0,
                            }
                            break
            except Exception:
                post_cert_overlay_pe = None
        signer = ""
        if has_sig:
            try:
                ps = ("(Get-AuthenticodeSignature -LiteralPath "
                      f"'{sample}').SignerCertificate.Subject")
                r = _run(["powershell", "-NoProfile", "-Command", ps], 25)
                signer = (r[1] or "").strip()
            except Exception:
                signer = ""

        info = {}
        try:
            for fi in (getattr(pe, "FileInfo", None) or []):
                for entry in (fi if isinstance(fi, (list, tuple)) else [fi]):
                    if hasattr(entry, "StringTable"):
                        for st in entry.StringTable:
                            for k, v in (st.entries or {}).items():
                                dk = k.decode("utf-8", "replace") if isinstance(k, (bytes, bytearray)) else str(k)
                                dv = v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v)
                                if dv:
                                    info[dk] = dv
        except Exception:
            pass
        pe.close()
        return {"ok": True, "tool": "pefile",
                "machine": hex(pe.FILE_HEADER.Machine),
                "is_dotnet": is_dotnet,
                "signer": signer,
                "entrypoint": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
                "imports": imports,
                "import_dll_count": len(imports),
                "import_function_count": total_import_funcs,
                "ordinal_import_count": ordinal_import_count,
                "exports": exports[:40],
                "export_count": len(exports),
                "sections": sections,
                "signed": has_sig,
                "overlay_offset": overlay_offset,
                "overlay_bytes": overlay_bytes,
                "post_cert_overlay_pe": post_cert_overlay_pe,
                "version_info": info,
                "compile_ts": pe.FILE_HEADER.TimeDateStamp}
    except Exception as e:
        return {"ok": False, "error": str(e)[:200], "tool": "pefile"}


def _parse_diec_detects(payload: dict) -> tuple[list[str], list[dict]]:
    """Parse diec -j nested detects[].values[] schema cleanly.

    Returns (display_names, structured_values). Unknown: Unknown entries are
    filtered out so clean/unrecognized files produce detected=False.
    """
    names: list[str] = []
    items: list[dict] = []
    for block in (payload.get("detects") or []):
        if not isinstance(block, dict):
            continue
        values = block.get("values")
        if isinstance(values, list):
            for v in values:
                if not isinstance(v, dict):
                    continue
                vname = str(v.get("name") or "").strip()
                vtype = str(v.get("type") or "").strip()
                vver = str(v.get("version") or "").strip()
                vstr = str(v.get("string") or "").strip()
                if not vname and not vstr:
                    continue
                if vname.lower() == "unknown" and vtype.lower() == "unknown":
                    continue
                if vstr.lower() in ("unknown: unknown", "unknown"):
                    continue
                label = vstr or (f"{vtype}: {vname}" if vtype else vname)
                if vver and vver not in label:
                    label = f"{label}({vver})"
                if label not in names:
                    names.append(label)
                items.append({
                    "name": vname,
                    "type": vtype,
                    "version": vver,
                    "string": vstr or label,
                })
        elif block.get("name"):
            # Legacy flat shape fallback
            bname = str(block.get("name")).strip()
            if bname.lower() != "unknown":
                if bname not in names:
                    names.append(bname)
                items.append({"name": bname, "type": str(block.get("type") or ""),
                              "version": str(block.get("version") or ""),
                              "string": bname})
    return names, items


def diec(sample: str, timeout: int = 300) -> dict:
    exe = DIEC_EXE
    if not exe or not exe.is_file():
        return _skipped("diec", "diec.exe not found (C:\\Tools\\die or PATH)")
    rc, out, err = _run([str(exe), "-j", "--heuristicscan", sample], timeout)
    if rc != 0:
        return {"ok": False, "error": (err or out)[-200:], "tool": "diec"}
    # diec prints a stderr-style banner ("[!] Heuristic scan...") before the
    # JSON — start parsing at the first balanced object
    start = (out or "").find("{")
    if start < 0:
        return {"ok": False, "error": "diec non-JSON", "tool": "diec"}
    try:
        d = json.loads(out[start:])
        names, items = _parse_diec_detects(d)
        return {"ok": True, "tool": "diec",
                "detected": bool(names),
                "detects": names[:20],
                "values": items[:20]}
    except json.JSONDecodeError:
        return {"ok": False, "error": "diec non-JSON", "tool": "diec"}


def ilspy(sample: str, timeout: int = 600) -> dict:
    exe = Path(ILSPY) if ILSPY else None
    if not exe or not exe.is_file():
        return _skipped("ilspycmd", "ilspycmd not installed (dotnet tool or C:\\Tools\\ilspycmd)")
    # ilspycmd v11 (System.CommandLine) removed deprecated -lc flag.
    rc, out, err = _run([str(exe), sample], timeout)
    if rc != 0:
        return {"ok": False, "error": (err or out)[-200:], "tool": "ilspy"}
    text = out
    return {"ok": True, "tool": "ilspy", "decompiled_head": text[:4000],
            "length": len(text)}


# ── YARA hit specificity ─────────────────────────────────────────────────────
# Auto-generated rules (yara_gen_v2-style) often use conditions like
# `uint16(0) == 0x5A4D and 2 of them or pe.imphash() == ...` over generic
# strings (DOS stub, KERNEL32.DLL, ExitProcess, ...) — which fire on almost
# every Windows PE (benign notepad matched 4 malware-family rules). Only a
# FAMILY-DISTINCTIVE matched pattern may drive verdicts; generic matches stay
# as evidence but are non-decisive.
_YARA_GENERIC_LITERALS = {
    "this program cannot be run in dos mode",
    "!this program cannot be run in dos mode.",
    "mz", "pe", "rich", ".text", ".data", ".rdata", ".rsrc", ".reloc",
    "software\\microsoft", "microsoft corporation", "microsoft windows",
    "software", "software\\", "oftware", "oftware\\", "microsoft",
    "unknown exception", "bad allocation", "out of memory",
    "invalid parameter", "assertion failed", "abnormal program termination",
    # CRT / ATL boilerplate (family rules generated from MSVC apps pull these)
    "unable to initialize critical section",
    "catlbasemodule", "catlexception", "atlthrow", "atlbase", "atlcom",
    "atlwin", "pure virtual function call", "vector too long",
    "string too long", "ios_base::badbit set",
    "microsoft visual c++ runtime library", "runtime error!",
    "invalid parameter passed to c runtime function",
    "this application has requested the runtime to terminate it in an unusual way.",
    "terminate called after throwing an instance of",
    "corexitprocess", "corbindtoruntimeex", "corbindtoruntime",
    "corruntimehost", "clrexception",
    "isolationaware function called after isolationawarecleanup",
}
_YARA_GENERIC_PREFIXES = (
    "<?xml", "<assembly", "<dependency", "<dependentassembly", "<trustinfo",
    "<compatibility", "<requestedexecutionlevel", "<description",
    "version=", "type=", "manifestversion=",
    "software\\microsoft", "error : ", "error: ", "unable to ",
    "invalid parameter passed to ", "isolationaware ",
    # Windows component paths / registry hives (universal, not family-level)
    "\\internet explorer", "hardware\\", "system\\currentcontrolset",
    "software\\",
    # XML/manifest attribute assignments (every modern PE manifest has them)
    'name=\\"', 'id=\\"', 'classid=\\"', 'progid=\\"', 'path=\\"',
    'file=\\"', 'key=\\"',
)
# DLL checks are STEM-based: bare or wide forms ("advapi32", "ADVAPI32") must
# classify like "advapi32.dll" — matching only full names let them slip.
_YARA_GENERIC_DLL_STEMS = {
    "kernel32", "user32", "advapi32", "shell32", "ole32", "oleaut32",
    "ntdll", "msvcrt", "gdi32", "ws2_32", "wininet", "urlmon", "winhttp",
    "psapi", "shlwapi", "comctl32", "comdlg32", "version", "crypt32",
    "bcrypt", "sechost", "rpcrt4", "ucrtbase", "vcruntime140", "msvcp140",
    "imm32", "mpr", "netapi32", "wtsapi32", "dnsapi", "iphlpapi", "win32u",
}
# CamelCase WinAPI-shaped identifiers (verb + noun) are behavioral, not
# family-level evidence. Family markers (mutexes, config keys, tags) rarely
# look like API calls.
_YARA_API_SHAPE = re.compile(
    r"^(?:Nt|Zw|Rtl|WSA|Get|Set|Create|Open|Close|Read|Write|Load|Free|Alloc|"
    r"Virtual|Heap|File|Find|Enum|Reg|Query|Delete|Remove|Initialize|"
    r"Uninitialize|Is|Has|Can|Wait|Sleep|Exit|Terminate|Start|Stop|Send|Recv|"
    r"Receive|Connect|Socket|Execute|Shell|Register|Unregister|Crypt|BCrypt|"
    r"Adjust|Change|Move|Copy|Compare|Convert|Format|Message|Dialog|Show|"
    r"Update|Draw|Paint|Peek|Translate|Dispatch|End|Begin|Destroy|Replace|"
    r"Enable|Disable|Insert|Append|Cancel|Release|Reset|Select|Parse|Print|"
    r"Refresh|Validate|Verify|Call|Commit|Flush|Map|Unmap|Track|Expand|"
    r"Interlocked|Try|Acquire|Unlock|Exchange|Increment|Decrement|Signal|"
    r"Setup|Teardown|Resolve|Suspend|Resume|Restore|Save|Submit|Encode|"
    r"Decode|Duplicate|Attach|Detach|Notify|Kill|Pt|Reply|Post|Enqueue|"
    r"Dequeue|Def|Broadcast)[A-Za-z0-9_]{0,30}$")
_YARA_SECTION_RE = re.compile(r"^\.[a-z0-9_$]+$", re.IGNORECASE)
_YARA_HEX_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})")


def _is_generic_dll(low: str) -> bool:
    """Bare, suffixed, or path-prefixed DLL names — stem match.

    "advapi32", "ADVAPI32.dll", "System32\\advapi32.dll" all classify.
    """
    tail = low.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    for cand in (low, tail):
        stem = cand.removesuffix(".dll").removesuffix(".lib")
        if stem in _YARA_GENERIC_DLL_STEMS:
            return True
    return False


def _is_dotnet(sample: str) -> bool:
    """True for managed assemblies (COM descriptor data directory present)."""
    try:
        import pefile
        pe = pefile.PE(sample, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY[
                "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]])
        val = bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress)
        pe.close()
        return val
    except Exception:
        return False


def _generic_literal(text: str) -> bool:
    """True when a matched YARA pattern is non-distinctive (common noise).

    yara-x escapes matched bytes as literal \\xNN in JSON — unescape first so
    wide API names and header bytes classify correctly.
    """
    s = _YARA_HEX_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), text or "")
    s = s.replace("\\\\", "\\")  # yara-x escapes backslash once, JSON again
    s = s.replace("\x00", "").strip()
    if not s:
        return True
    low = s.lower()
    if low in _YARA_GENERIC_LITERALS or _is_generic_dll(low):
        return True
    if s.startswith("?"):
        return True  # MSVC C++ mangled symbol (?Fn@@YAXH@Z, ?AVCAtlException@@)
    if low.startswith(_YARA_GENERIC_PREFIXES):
        return True  # XML/manifest boilerplate present in every modern PE
    if low.startswith("mz") or low.startswith("pe") or _YARA_SECTION_RE.match(low):
        return True  # DOS/PE headers, section names (incl. .idata$5 style)
    if re.fullmatch(r"[A-Z]{8,}", s):
        return True  # all-caps opcode soup ("WATAUAVAWH")
    if s.startswith("_") and len(s) >= 8:
        return True  # CRT internals (_register_thread_local_exe_atexit_callback)
    base = low.strip("\\")
    if base in ("software", "oftware", "microsoft"):
        return True
    alnum_runs = re.findall(r"[A-Za-z0-9]{8,}", s)
    if any(ord(ch) < 9 or ord(ch) > 126 for ch in s):
        # raw binary/opcode pattern: specific only with a printable payload
        return not alnum_runs
    longest = max((len(r) for r in re.findall(r"[A-Za-z0-9]+", s)), default=0)
    if longest < 7 and len(s) < 24:
        return True  # symbol soup / compiler opcode bytes ("L$ SUVWH")
    if not re.search(r"[a-z]", s) and re.search(r"[\$^\]@]", s):
        return True  # uppercase opcode soup with symbols ("\\$ UVWAVAWH", "@WATAUAVAWH")
    if len(s) < 20 and re.search(r"[A-Z]{5,}", s) and re.search(r"[a-z]", s):
        return True  # opcode run + stray lowercase ("x ATAUAVH")
    if _YARA_API_SHAPE.match(s) and len(s) < 48:
        return True  # CamelCase WinAPI-shaped identifier
    if re.match(r"^v\d+\.\d+(\.\d+)?$", low):
        return True  # .NET framework version string (v4.0.30319)
    if low.startswith("#") and low[1:] in (
            "strings", "us", "blob", "~", "guid", "methods", "fields",
            "custom", "pdb", "ti"):
        return True  # .NET metadata stream names (#Strings, #US, #Blob...)
    if re.fullmatch(r"[hmsdmy]{1,4}([:/\-.][hmsdmy]{1,4})+", low):
        return True  # date/time format literals (hh:mm:ss, yyyy-mm-dd)
    return False


def _specific_match(matches: list[str]) -> bool:
    """At least one matched pattern is family-distinctive."""
    return any(not _generic_literal(m) for m in matches)



# Packer/compressor family rules (incl. auto-generated CADRE_v2_* packer
# rules) fire on any packed legitimate binary. They are evidence, never a
# decisive verdict signal.
_YARA_PACKER_HINTS = (
    "nspack", "upack", "aspack", "mpress", "fsg", "pecompact", "petite",
    "upx", "themida", "enigm", "vmprotect", "packman", "kkrunchy", "mew",
    "packed", "packer", "compressor", "np pack",
)


def _packer_rule(name: str) -> bool:
    low = str(name).lower()
    return any(h in low for h in _YARA_PACKER_HINTS)


def yarascan(sample: str, timeout: int = 600) -> dict:
    yr = None
    for cand in [c for c in YR_CANDS if c]:
        try:
            p = subprocess.run([str(cand), "--version"],
                               capture_output=True, text=True, timeout=15)
            yr = str(cand) if p.returncode == 0 else yr
            if yr:
                break
        except FileNotFoundError:
            continue
    if not yr:
        return _skipped("yara-x")
    rules_dir = Path(YARA_RULES_DIR)
    yar_files = sorted(f for f in (rules_dir.glob("*.yar") if rules_dir.is_dir() else [])
                       if not f.name.startswith("_bundle"))
    if not yar_files:
        return {"ok": False, "status": "unavailable",
                "reason_code": "curated_rules_missing",
                "tool": "yarascan", "hits": [],
                "skipped": "no rules staged in C:\\Tools\\yara-rules (operator adds curated sets)"}
    # Batch scan FIRST (1 yr.exe invocation instead of 60!). If a single bad
    # rule causes the batch to fail, fall back to per-file scanning so one bad
    # rule never kills the whole ruleset.
    hits: list[str] = []
    seen_rules: set[str] = set()
    high: list[str] = []
    generic: list[str] = []
    packer: list[str] = []
    auto_gen: list[str] = []
    detail: dict = {}
    bad = 0

    def _record_yara_out(out: str) -> None:
        parsed = None
        try:
            parsed = json.loads(out or "")
        except Exception:
            parsed = None
        if isinstance(parsed, dict) and isinstance(parsed.get("matches"), list):
            for m in parsed["matches"]:
                if not isinstance(m, dict):
                    continue
                rule = str(m.get("rule") or "").strip()
                if not rule or rule in seen_rules:
                    continue
                seen_rules.add(rule)
                hits.append(f"{rule} {sample}")
                matched = [str(s.get("match") or "")
                           for s in (m.get("strings") or [])
                           if isinstance(s, dict)]
                if matched:
                    detail[rule] = [t[:60] for t in matched[:4]]
                if _packer_rule(rule):
                    packer.append(rule)
                elif str(rule).startswith("CADRE_v2_"):
                    auto_gen.append(rule)
                elif not matched or _specific_match(matched):
                    high.append(rule)
                else:
                    generic.append(rule)
        else:
            for line in (out or "").splitlines():
                line = line.strip()
                if not line:
                    continue
                rname = line.split()[0]
                if rname in seen_rules:
                    continue
                seen_rules.add(rname)
                hits.append(line)
                generic.append(rname)

    rc_b, out_b, _err_b = _run(
        [yr, "scan", "-o", "json", "-s=120", *(str(rf) for rf in yar_files), sample],
        min(180, timeout),
    )
    if rc_b == 0:
        _record_yara_out(out_b)
    else:
        for rf in yar_files:
            rc, out, err = _run([yr, "scan", "-o", "json", "-s=120",
                                 str(rf), sample], min(120, timeout))
            if rc != 0:
                bad += 1
                continue
            _record_yara_out(out)
    return {"ok": True, "tool": "yarascan", "hits": hits[:100],
            "high_signal": high[:100], "generic": generic[:100],
            "packer_signal": packer[:100],
            "auto_generated": auto_gen[:100],
            "match_detail": detail,
            "total": len(hits), "rules_scanned": len(yar_files),
            "rules_failed": bad}


def _is_string_noise(s: str) -> bool:
    """Filter x64 function-prologue opcode soup and DOS-stub boilerplate."""
    low = s.lower()
    if "this program cannot be run in dos mode" in low:
        return True
    if re.fullmatch(r"[A-Z0-9$@\s_\\]{8,}", s) and re.search(r"(?:UVW|AVAW|ATAVA|SUVW|AWAV|WATAU)", s):
        return True
    if re.fullmatch(r"[A-Z]{8,}", s) and not any(v in s for v in "AEIOU"):
        return True
    return False


def strings(sample: str, timeout: int = 300) -> dict:
    exe = Path(STRINGS64) if STRINGS64 else None
    if not exe or not exe.is_file():
        return _skipped("strings64")
    rc, out, err = _run([str(exe), "-accepteula", "-nobanner", "-n", "8", sample],
                        timeout)
    lines = [l.strip() for l in (out or "").splitlines() if l.strip()]
    interesting = [l for l in lines if len(l) >= 8 and not _is_string_noise(l)][:80]
    return {"ok": True, "tool": "strings", "total": len(lines),
            "strings": interesting}


# ── Tier A: RevAI-method ports (Windows-native implementations) ────────────

_PE_IMPORT_SIGNALS = (
    ("VirtualAllocEx", "allocate_memory", ["T1055"]),
    ("WriteProcessMemory", "write_process_memory", ["T1055"]),
    ("CreateRemoteThread", "create_remote_thread", ["T1055"]),
    ("NtUnmapViewOfSection", "unmap_section_view", ["T1055"]),
    ("QueueUserAPC", "queue_apc", ["T1055"]),
    ("SetThreadContext", "set_thread_context", ["T1055"]),
    ("IsDebuggerPresent", "check_debugger", ["T1622"]),
    ("CheckRemoteDebuggerPresent", "check_remote_debugger", ["T1622"]),
    ("CryptEncrypt", "crypto_encrypt", ["T1573"]),
    ("BCryptEncrypt", "bcrypt_encrypt", ["T1573"]),
    ("InternetOpen", "http_client", ["T1071.001"]),
    ("WinHttpOpen", "winhttp_client", ["T1071.001"]),
    ("URLDownloadToFile", "download_file", ["T1105"]),
    ("CreateService", "create_service", ["T1543.003"]),
    ("RegSetValue", "set_registry_value", ["T1112"]),
    ("CreateProcess", "create_process", ["T1106"]),
    ("ShellExecute", "shell_execute", ["T1106"]),
    ("LoadLibrary", "load_library", ["T1129"]),
    ("GetProcAddress", "get_proc_address", ["T1129"]),
    ("VirtualProtect", "change_memory_protection", []),
    ("VirtualAlloc", "allocate_memory", []),
)


# Labels rare enough in benign software to justify suspicion ALONE. Generic
# Win32 plumbing (LoadLibrary, GetProcAddress, IsDebuggerPresent, CreateProcess,
# VirtualAlloc/VirtualProtect, RegSetValue, InternetOpen...) is evidence-only:
# notepad imports several of them (observed false-positive -> 'suspicious').
_STRONG_IMPORT_SIGNALS = {
    "create_remote_thread", "write_process_memory", "unmap_section_view",
    "queue_apc", "set_thread_context", "download_file", "create_service",
    "crypto_encrypt", "bcrypt_encrypt",
}


def pe_import_signals(sample: str, timeout: int = 300) -> dict:
    """PE import table high-signal API map (pefile). NOT capa — never label
    as capa. Verbatim port of RevAI v2_lib.pe_import_signals."""
    t0 = time.time()
    try:
        if Path(sample).read_bytes()[:2] != b"MZ":
            return {"ok": False, "status": "not_applicable",
                    "reason_code": "input_not_pe",
                    "skipped": "not_applicable: not a PE file",
                    "tool": "pe_import_signals", "engine": "pe_imports",
                    "signal_count": 0, "signals": [],
                    "strong_signals": [], "strong_count": 0}
    except OSError as e:
        return {"ok": False, "error": f"pe_import_signals failed: {e}",
                "engine": "pe_imports", "signal_count": 0, "signals": [],
                "strong_signals": [], "strong_count": 0}
    imports_seen: list[str] = []
    try:
        import pefile
        pe = pefile.PE(sample, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            for imp in getattr(entry, "imports", []) or []:
                name = (imp.name.decode("utf-8", "ignore") if imp.name else "") or ""
                if name:
                    imports_seen.append(name)
        pe.close()
    except Exception as e:
        return {"ok": False, "error": f"pe_import_signals failed: {e}",
                "engine": "pe_imports", "signal_count": 0, "signals": [],
                "strong_signals": [], "strong_count": 0}
    lower_keys = [n.lower() for n in imports_seen]
    signals: list[dict] = []
    seen_labels: set[str] = set()
    for api, label, tactics in _PE_IMPORT_SIGNALS:
        if any(api.lower() in k for k in lower_keys):
            if label in seen_labels:
                continue
            seen_labels.add(label)
            signals.append({"label": label, "api_match": api, "attack": tactics,
                            "strong": label in _STRONG_IMPORT_SIGNALS})
    strong = [s for s in signals if s.get("strong")]
    return {"ok": True, "tool": "pe_import_signals", "engine": "pe_imports",
            "duration_s": round(time.time() - t0, 2),
            "import_count": len(imports_seen), "signal_count": len(signals),
            "signals": signals,
            "strong_signals": strong, "strong_count": len(strong),
            "hint": "PE import high-signal map (pefile). Not capa."}


# ── Threat intel / known-tool triage (triage-stage, offline) ────────────────
# Security tools (Sysinternals, forensic suites, RE tooling) legitimately use
# process-injection, debug and clipboard APIs. Identifying them as known tools
# early prevents "security tool mistaken for malware" verdicts.
# Malcat's kesakode (online reputation, when the MCP server has a key) is
# merged by the quick helper; this function is fully offline.

_PUBLISHER_MARKERS = (
    "microsoft", "sysinternals", "google", "mozilla", "apple", "adobe",
    "oracle", "vmware", "zimtech", "eric zimmerman", "sans", "sleuthkit",
    "belkasoft", "x-ways", "magnet forensics", "axiom", "cellebrite",
    "accessdata", "exterro", "guidance software", "open source developer",
    "radare", "hex-rays", "vector 35", "binary ninja",
)
_SECURITY_TOOL_MARKERS = (
    "sysinternals", "process explorer", "process monitor", "procmon",
    "procexp", "autoruns", "tcpview", "portmon", "vmmap", "rammap",
    "sigcheck", "strings64", "sysmon", "process hacker", "systeminformer",
    "procmon64", "procdump", "dumpit", "winpmem", "pe-sieve",
    "hollows_hunter", "volatility", "sleuthkit", "autopsy", "ftk imager",
    "kape", "evtxecmd", "recmd", "mftecmd", "amcacheparser", "srumecmd",
    "bstrings", "jlcmd", "lecmd", "exiftool", "wireshark", "tshark",
    "networkminer", "fiddler", "fakenet", "nmap", "hashcat",
    "john the ripper", "ida pro", "ida64", "ghidra", "radare2", "x64dbg",
    "windbg", "dnspy", "de4dot", "pestudio", "pe-bear", "die ",
    "detect it easy", "binwalk", "capa", "floss", "yara", "cyberchef",
    "forensic", "incident response", "malware analysis", "threat hunting",
    "dfir", "soc ", "siem",
)


def kesakode_offline(sample: str, timeout: int = 600) -> dict:
    """Offline Kesakode family lookup (Malcat headless).

    OEM-license feature; on FULL/PRO the tool returns an honest skip (the DB
    is bundled but not queryable headless). Never online, never keyed."""
    tool = Path(__file__).with_name("malcat_kesakode.py")
    if not tool.is_file():
        return _skipped("kesakode_offline", "malcat_kesakode.py missing")
    rc, out, err = _run([PY, str(tool), sample, "--json"], timeout)
    try:
        d = json.loads(out)
        if isinstance(d, dict):
            return d
    except json.JSONDecodeError:
        pass
    return {"ok": False, "tool": "kesakode_offline",
            "error": (err or out)[-300:] or "no JSON from malcat_kesakode.py"}


_KNOWN_TOOL_FILENAMES = frozenset({
    "procmon.exe", "procmon64.exe", "procexp.exe", "procexp64.exe",
    "autoruns.exe", "autorunsc.exe", "tcpview.exe", "portmon.exe",
    "vmmap.exe", "rammap.exe", "sigcheck.exe", "sigcheck64.exe",
    "strings.exe", "strings64.exe", "sysmon.exe", "sysmon64.exe",
    "processhacker.exe", "systeminformer.exe", "procdump.exe", "procdump64.exe",
    "dumpit.exe", "winpmem.exe", "pe-sieve.exe", "hollows_hunter.exe",
    "wireshark.exe", "tshark.exe", "networkminer.exe", "fiddler.exe",
    "fakenet.exe", "nmap.exe", "hashcat.exe", "ida.exe", "ida64.exe",
    "x64dbg.exe", "x32dbg.exe", "windbg.exe", "dnspy.exe", "de4dot.exe",
    "pestudio.exe", "pe-bear.exe", "die.exe", "diec.exe", "capa.exe",
    "floss.exe", "yara.exe", "yr.exe", "exiftool.exe", "kape.exe",
    "evtxecmd.exe", "recmd.exe", "mftecmd.exe", "amcacheparser.exe",
    "srumecmd.exe", "bstrings.exe", "jlcmd.exe", "lecmd.exe",
})

# Strict multi-word or unambiguous product banners only (NEVER short substrings
# like "nmap", "capa", "dfir", "die ", "soc " which match UnmapViewOfFile,
# FindFirstFileExW, and "capabilities").
_STRICT_TOOL_BANNERS = (
    "sysinternals", "process explorer", "process monitor", "process hacker",
    "system informer", "detect it easy", "john the ripper", "magnet forensics",
    "ftk imager", "hollows_hunter", "pe-sieve", "ida professional",
    "binary ninja", "wireshark", "networkminer", "amcacheparser",
    "incident response", "malware analysis", "threat hunting",
)


def _extract_pdb_path(pe) -> str:
    """Extract CodeView PDB path from IMAGE_DIRECTORY_ENTRY_DEBUG if present."""
    try:
        for dbg in (getattr(pe, "DIRECTORY_ENTRY_DEBUG", None) or []):
            ent = getattr(dbg, "entry", None)
            if ent is not None and hasattr(ent, "PdbFileName"):
                raw = ent.PdbFileName or b""
                if isinstance(raw, (bytes, bytearray)):
                    return raw.rstrip(b"\x00").decode("utf-8", "replace")
                return str(raw)
    except Exception:
        pass
    return ""


def _match_word_bounded(marker: str, text: str) -> bool:
    return bool(re.search(rf"(?<![a-z0-9_]){re.escape(marker.strip())}(?![a-z0-9_])", text))


def threat_intel(sample: str, timeout: int = 120) -> dict:
    """Known-tool / publisher identification for triage (offline).

    Matches ONLY structured identity evidence: Authenticode signer/publisher,
    PE VersionInfo fields, PDB path / exact executable filename, or strict
    word-bounded product banners inside structured metadata. Never scans raw
    binary bytes for short substrings (which matched UnmapViewOfFile /
    FindFirstFileExW / "capabilities" and poisoned verdicts!).
    """
    from pathlib import Path as _P
    t0 = time.time()
    out: dict = {"ok": True, "tool": "threat_intel", "known_tool": False,
                 "vendor": None, "publisher_markers": [],
                 "tool_markers": [], "signer": "", "signed": False,
                 "is_dotnet": False, "kesakode": None, "reasons": [],
                 "version_info": {}, "pdb_path": ""}
    vi_fields: dict[str, str] = {}
    pdb_path = ""
    is_pe = False
    try:
        is_pe = _P(sample).read_bytes()[:2] == b"MZ"
    except OSError:
        pass
    if is_pe:
        try:
            import pefile
            pe = pefile.PE(sample, fast_load=True)
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
                             pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
                             pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
                             pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]])
            out["signed"] = bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]].VirtualAddress)
            out["is_dotnet"] = bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]].VirtualAddress)
            for fi in (getattr(pe, "FileInfo", None) or []):
                for entry in (fi if isinstance(fi, (list, tuple)) else [fi]):
                    if hasattr(entry, "StringTable"):
                        for st in entry.StringTable:
                            for k, v in (st.entries or {}).items():
                                dk = k.decode("utf-8", "replace") if isinstance(k, (bytes, bytearray)) else str(k)
                                dv = v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v)
                                if dv:
                                    vi_fields[dk] = dv
            pdb_path = _extract_pdb_path(pe)
            pe.close()
        except Exception as e:
            out["pe_error"] = str(e)[:120]
    else:
        out["non_pe"] = True

    out["version_info"] = vi_fields
    out["version_info_keys_found"] = bool(vi_fields)
    out["pdb_path"] = pdb_path

    if out["signed"]:
        try:
            ps = ("(Get-AuthenticodeSignature -LiteralPath "
                  f"'{sample}').SignerCertificate.Subject")
            r = _run(["powershell", "-NoProfile", "-Command", ps], 30)
            out["signer"] = (r[1] or "").strip()
        except Exception:
            pass

    identity_keys = ("ProductName", "CompanyName", "OriginalFilename",
                     "InternalName", "FileDescription")
    vi_identity_text = " ".join(vi_fields.get(k, "") for k in identity_keys).lower()
    orig_fname = vi_fields.get("OriginalFilename", "").strip().lower()
    sample_fname = _P(sample).name.lower()
    pdb_low = pdb_path.lower()
    signer_low = (out["signer"] or "").lower()

    meta_hay = " ".join(p for p in (vi_identity_text, pdb_low, signer_low) if p)
    out["publisher_markers"] = sorted(
        {m for m in _PUBLISHER_MARKERS if _match_word_bounded(m, signer_low + " " + vi_identity_text)}
    )[:6]
    tool_hits = {m for m in _STRICT_TOOL_BANNERS if _match_word_bounded(m, meta_hay)}
    if sample_fname in _KNOWN_TOOL_FILENAMES:
        tool_hits.add(sample_fname)
    if orig_fname and orig_fname in _KNOWN_TOOL_FILENAMES:
        tool_hits.add(orig_fname)
    # Also allow exact tool stem in VersionInfo ProductName / InternalName / PDB basename
    pdb_base = _P(pdb_path.replace("\\", "/")).name.lower() if pdb_path else ""
    if pdb_base:
        for tfn in _KNOWN_TOOL_FILENAMES:
            stem = tfn.removesuffix(".exe")
            if pdb_base == f"{stem}.pdb":
                tool_hits.add(tfn)
    out["tool_markers"] = sorted(tool_hits)[:8]

    if out["signer"]:
        out["vendor"] = out["signer"].split("CN=")[-1].split(",")[0][:60]
    # known tool ONLY when: signed by a known publisher OR structured tool identity match
    if any(_match_word_bounded(m, signer_low) for m in _PUBLISHER_MARKERS):
        out["known_tool"] = True
        out["reasons"].append(f"signed by known vendor: {out['vendor']}")
    elif out["tool_markers"]:
        out["known_tool"] = True
        out["reasons"].append("structured security-tool identity: " +
                              ", ".join(out["tool_markers"][:4]))
    out["duration_s"] = round(time.time() - t0, 2)
    return out



# ── API-hash resolver detection (AMAT Track 8 Miniduke / MalTrak Emotet) ────
# Runtime import resolvers hash API names (murmur2/3, djb2, sdbm, fnv) and
# call GetProcAddress/LdrGetProcedureAddress with the constant — a classic
# evasion/anti-import-table technique. Detection = find 4-byte constants in
# executable sections that equal a known-algorithm hash of a common API name.
# Matched names are evidence AND config/IOC value (they reveal which APIs the
# loader resolves at runtime, which static imports cannot).

_API_HASH_DICT: dict[str, tuple[str, ...]] = {
    "kernel32.dll": ("VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualFree",
                     "WriteProcessMemory", "ReadProcessMemory", "CreateRemoteThread",
                     "OpenProcess", "GetProcAddress", "LoadLibraryA", "LoadLibraryW",
                     "CreateProcessA", "CreateProcessW", "GetModuleHandleA",
                     "GetModuleHandleW", "GetModuleFileNameA", "GetModuleFileNameW",
                     "Sleep", "GetTickCount", "GetTickCount64", "GetCurrentProcess",
                     "GetCurrentProcessId", "GetCurrentThreadId", "GetSystemInfo",
                     "GlobalMemoryStatusEx", "GetComputerNameA", "GetComputerNameW",
                     "GetUserNameA", "GetUserNameW", "GetTempPathA", "GetTempPathW",
                     "GetCommandLineA", "GetCommandLineW", "GetEnvironmentVariableA",
                     "GetEnvironmentVariableW", "SetEnvironmentVariableA", "CreateMutexA",
                     "CreateMutexW", "CreateThread", "ExitProcess", "TerminateProcess",
                     "CloseHandle", "DeleteFileA", "DeleteFileW", "CopyFileA",
                     "CopyFileW", "MoveFileA", "MoveFileW", "CreateDirectoryA",
                     "CreateDirectoryW", "RemoveDirectoryA", "RemoveDirectoryW",
                     "FindFirstFileA", "FindFirstFileW", "FindNextFileA",
                     "FindNextFileW", "GetFileAttributesA", "GetFileAttributesW",
                     "SetFileAttributesA", "SetFileAttributesW", "GetFileSize",
                     "GetFileSizeEx", "SetFilePointer", "ReadFile", "WriteFile",
                     "GetSystemDirectoryA", "GetSystemDirectoryW", "GetWindowsDirectoryA",
                     "GetWindowsDirectoryW", "IsDebuggerPresent", "OutputDebugStringA",
                     "OutputDebugStringW", "DebugBreak", "GetThreadContext",
                     "SetThreadContext", "QueueUserAPC", "CreateProcessInternalW",
                     "GetStartupInfoA", "GetStartupInfoW", "GetTimeZoneInformation",
                     "SystemTimeToFileTime", "GetSystemTimeAsFileTime"),
    "ntdll.dll": ("LdrLoadDll", "LdrGetProcedureAddress", "LdrUnloadDll",
                  "NtCreateProcess", "NtCreateProcessEx", "NtCreateThread",
                  "NtCreateThreadEx", "NtOpenProcess", "NtOpenProcessToken",
                  "NtQueryInformationProcess", "NtQuerySystemInformation",
                  "NtQueryVirtualMemory", "NtProtectVirtualMemory",
                  "NtAllocateVirtualMemory", "NtWriteVirtualMemory",
                  "NtReadVirtualMemory", "NtResumeThread", "NtSuspendThread",
                  "NtDelayExecution", "RtlDecompressBuffer", "RtlDecompressFragment",
                  "RtlEqualUnicodeString", "RtlInitUnicodeString",
                  "RtlCreateUserThread", "RtlGetVersion", "RtlUserThreadStart"),
    "user32.dll": ("MessageBoxA", "MessageBoxW", "FindWindowA", "FindWindowW",
                   "GetWindowTextA", "GetWindowTextW", "SetWindowsHookExA",
                   "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState",
                   "SendInput", "SetCursorPos", "GetCursorPos", "BlockInput",
                   "ShowWindow", "SetWindowPos", "EnumWindows", "GetForegroundWindow",
                   "RegisterHotKey", "GetDC", "ReleaseDC", "LoadCursorA", "LoadCursorW"),
    "advapi32.dll": ("RegOpenKeyExA", "RegOpenKeyExW", "RegCreateKeyExA",
                     "RegCreateKeyExW", "RegSetValueExA", "RegSetValueExW",
                     "RegDeleteValueA", "RegDeleteValueW", "RegQueryValueExA",
                     "RegQueryValueExW", "RegDeleteKeyA", "RegDeleteKeyW",
                     "OpenSCManagerA", "OpenSCManagerW", "CreateServiceA",
                     "CreateServiceW", "StartServiceA", "StartServiceW",
                     "OpenProcessToken", "AdjustTokenPrivileges", "LookupPrivilegeValueA",
                     "LookupPrivilegeValueW", "CryptAcquireContextA",
                     "CryptAcquireContextW", "CryptReleaseContext", "RegEnumKeyExA",
                     "RegEnumKeyExW", "OpenProcess", "DuplicateTokenEx",
                     "GetTokenInformation"),
    "ws2_32.dll": ("WSAStartup", "WSACleanup", "socket", "closesocket", "connect",
                   "bind", "listen", "accept", "recv", "send", "recvfrom",
                   "sendto", "gethostbyname", "gethostbyaddr", "inet_addr",
                   "htons", "ntohs", "select", "WSAIoctl", "ioctlsocket",
                   "getaddrinfo", "freeaddrinfo", "setsockopt", "getsockopt",
                   "GetAddrInfoW", "shutdown"),
    "wininet.dll": ("InternetOpenA", "InternetOpenW", "InternetConnectA",
                    "InternetConnectW", "InternetOpenUrlA", "InternetOpenUrlW",
                    "HttpOpenRequestA", "HttpOpenRequestW", "HttpSendRequestA",
                    "HttpSendRequestW", "InternetReadFile", "InternetWriteFile",
                    "InternetCloseHandle", "InternetSetOptionA", "InternetSetOptionW",
                    "InternetGetConnectedState", "URLDownloadToFileA",
                    "URLDownloadToFileW", "InternetSetStatusCallback"),
    "ole32.dll": ("CoInitialize", "CoInitializeEx", "CoUninitialize", "CoCreateInstance",
                  "CoCreateGuid", "StringFromGUID2", "CLSIDFromString", "OleInitialize",
                  "CoTaskMemAlloc", "CoTaskMemFree", "OleUninitialize"),
    "psapi.dll": ("EnumProcesses", "EnumProcessModules", "GetModuleBaseNameA",
                  "GetModuleBaseNameW", "GetModuleFileNameExA", "GetModuleFileNameExW",
                  "QueryFullProcessImageNameA", "QueryFullProcessImageNameW"),
    "crypt32.dll": ("CryptDecrypt", "CryptEncrypt", "CertOpenStore", "CertOpenSystemStoreA",
                    "CertOpenSystemStoreW", "CryptImportKey", "CryptExportKey",
                    "CryptGenKey", "CryptDeriveKey", "CryptAcquireCertificatePrivateKey"),
    "dnsapi.dll": ("DnsQuery_A", "DnsQuery_W", "DnsRecordListFree", "DnsQueryEx"),
    "mpr.dll": ("WNetAddConnection2A", "WNetAddConnection2W", "WNetOpenEnumA",
                "WNetOpenEnumW", "WNetEnumResourceA", "WNetEnumResourceW"),
}


def _hash_murmur2_32(data: bytes, seed: int = 0) -> int:
    m, r = 0x5BD1E995, 24
    h = (seed ^ len(data)) & 0xFFFFFFFF
    i = 0
    while len(data) - i >= 4:
        k = int.from_bytes(data[i:i + 4], "little")
        k = (k * m) & 0xFFFFFFFF
        k ^= k >> r
        k = (k * m) & 0xFFFFFFFF
        h = (h * m) & 0xFFFFFFFF
        h ^= k
        i += 4
    tail = data[i:]
    if tail:
        if len(tail) >= 3:
            h ^= tail[2] << 16
        if len(tail) >= 2:
            h ^= tail[1] << 8
        if tail:
            h ^= tail[0]
            h = (h * m) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * m) & 0xFFFFFFFF
    h ^= h >> 15
    return h & 0xFFFFFFFF


def _hash_murmur3_32(data: bytes, seed: int = 0) -> int:
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & 0xFFFFFFFF
    i = 0
    n = len(data)
    while i + 4 <= n:
        k = int.from_bytes(data[i:i + 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
        i += 4
    tail = data[i:]
    if tail:
        k = tail[0] & 0xFF
        if len(tail) >= 2:
            k |= (tail[1] & 0xFF) << 8
        if len(tail) >= 3:
            k |= (tail[2] & 0xFF) << 16
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= n
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h & 0xFFFFFFFF


def _hash_djb2(s: str) -> int:
    h = 5381
    for ch in s:
        h = (h * 33 + ord(ch)) & 0xFFFFFFFF
    return h


def _hash_djb2_xor(s: str) -> int:
    h = 5381
    for ch in s:
        h = (((h << 5) + h) ^ ord(ch)) & 0xFFFFFFFF
    return h


def _hash_sdbm(s: str) -> int:
    h = 0
    for ch in s:
        h = (ord(ch) + (h << 6) + (h << 16) - h) & 0xFFFFFFFF
    return h


def _hash_fnv1a32(s: str) -> int:
    h = 2166136261
    for ch in s:
        h ^= ord(ch)
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def _hash_fnv1_32(s: str) -> int:
    h = 2166136261
    for ch in s:
        h = (h * 16777619) & 0xFFFFFFFF
        h ^= ord(ch)
    return h


def _api_hash_index() -> dict[int, list[dict]]:
    """hash -> [{dll, func, algo, case}] for every (algo, case-variant)."""
    algos = {
        "murmur2": lambda s: _hash_murmur2_32(s.encode()),
        "murmur2_s97": lambda s: _hash_murmur2_32(s.encode(), 0x9747B28C),
        "murmur3": lambda s: _hash_murmur3_32(s.encode()),
        "djb2": _hash_djb2,
        "djb2_xor": _hash_djb2_xor,
        "sdbm": _hash_sdbm,
        "fnv1a32": _hash_fnv1a32,
        "fnv1_32": _hash_fnv1_32,
    }
    idx: dict[int, list[dict]] = {}
    for dll, fns in _API_HASH_DICT.items():
        for fn in fns:
            for case in ("exact", "lower"):
                s = fn if case == "exact" else fn.lower()
                for algo, fn_hash in algos.items():
                    h = fn_hash(s)
                    idx.setdefault(h, []).append(
                        {"dll": dll, "func": fn, "algo": algo, "case": case})
    return idx


def api_hash_resolver(sample: str, timeout: int = 300) -> dict:
    """Detect runtime API-hash import resolvers (AMAT Track 8 / MalTrak).

    Scans executable sections for 4-byte constants equal to a known-algorithm
    hash of a common Windows API name. High match counts => the binary resolves
    imports at runtime by hash (anti-import-table evasion). Matched names are
    evidence + IOC value (they reveal the resolved API surface).
    """
    t0 = time.time()
    deadline = time.monotonic() + max(0.05, float(timeout or 0))
    try:
        if Path(sample).read_bytes()[:2] != b"MZ":
            return {"ok": False, "status": "not_applicable",
                    "reason_code": "input_not_pe",
                    "skipped": "not_applicable: not a PE file",
                    "tool": "api_hash_resolver", "signal": False,
                    "match_count": 0, "functions": []}
    except OSError as e:
        return {"ok": False, "error": f"api_hash_resolver: {e}",
                "tool": "api_hash_resolver"}
    try:
        import pefile
        pe = pefile.PE(sample, fast_load=True)
        target = b""
        for s in pe.sections:
            if s.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                raw = (s.get_data() or b"")
                if len(target) < 32 * 1024 * 1024:
                    target += raw
        pe.close()
        if not target:
            return _skipped("api_hash_resolver", "no executable section")
    except Exception as e:
        return {"ok": False, "error": f"api_hash_resolver: {e}",
                "tool": "api_hash_resolver"}

    idx = _api_hash_index()
    matches: list[dict] = []
    seen: set[tuple] = set()
    limit = 96
    for i in range(len(target) - 3):
        if (i & 0x3FFF) == 0 and time.monotonic() >= deadline:
            return {
                "ok": False, "tool": "api_hash_resolver",
                "status": "budget_exhausted",
                "reason_code": "tool_timeout",
                "timed_out": True,
                "error": f"timeout after {timeout}s",
                "scan_bytes": i,
            }
        v = int.from_bytes(target[i:i + 4], "little")
        for cand in idx.get(v, ()):
            key = (cand["dll"], cand["func"], cand["algo"])
            if key in seen:
                continue
            seen.add(key)
            matches.append({"offset": i, "value": hex(v), **cand})
            if len(matches) >= limit:
                break
        if len(matches) >= limit:
            break
    if time.monotonic() >= deadline:
        return {
            "ok": False, "tool": "api_hash_resolver",
            "status": "budget_exhausted", "reason_code": "tool_timeout",
            "timed_out": True, "error": f"timeout after {timeout}s",
            "match_count": len(matches), "functions": [
                m["func"] for m in matches],
        }

    matches.sort(key=lambda m: (m["dll"], m["func"]))
    by_dll: dict[str, list[str]] = {}
    algos_found: set[str] = set()
    funcs: list[str] = []
    for m in matches:
        by_dll.setdefault(m["dll"], []).append(m["func"])
        algos_found.add(m["algo"])
        if m["func"] not in funcs:
            funcs.append(m["func"])

    signal = len(matches) >= 3
    return {
        "ok": True, "tool": "api_hash_resolver",
        "duration_s": round(time.time() - t0, 2),
        "signal": signal,
        "match_count": len(matches),
        "unique_functions": len(funcs),
        "algorithms": sorted(algos_found),
        "by_dll": by_dll,
        "functions": funcs[:60],
        "hint": ("Runtime API-hash import resolver present: imports resolved "
                 "by hash at runtime (anti-import-table evasion); matched "
                 "names reveal the API surface." if signal else
                 "No known-algorithm API-hash constants found in executable "
                 "sections."),
    }


def signature_match(func_name: str = "", imports: list | None = None,
                    strings: list | None = None, constants: list | None = None,
                    size: int = 0) -> dict:
    """Match a function against signature DBs (crypto/stdlib/winapi).
    Port of RevAI v2_lib.signature_match; DBs from tools/signatures."""
    from pathlib import Path as _P
    sig_dirs = [_P(__file__).resolve().parent / "signatures",
                _P(r"C:\WinRE\internal\signatures")]
    entries = []
    for d in sig_dirs:
        if not d.exists():
            continue
        for path in sorted(d.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
                for ent in data.get("signatures", []):
                    if isinstance(ent, dict):
                        ent_copy = dict(ent)
                        ent_copy["_src_db"] = path.name
                        entries.append(ent_copy)
            except Exception:
                continue
    if not entries:
        return {"matched": False, "error": "no signature DBs found"}
    imports_set = set(imports or [])
    strings_set = {s.lower() for s in (strings or [])}
    constants_set = set()
    for c in (constants or []):
        try:
            constants_set.add(int(c, 16) if isinstance(c, str) else int(c))
        except (ValueError, TypeError):
            continue
    threshold = 0.80
    best = None
    for entry in entries:
        src_db = entry.get("_src_db", "unknown")
        ind = entry.get("indicators", {})
        heur = entry.get("heuristics", {})
        min_size, max_size = ind.get("min_size"), ind.get("max_size")
        if min_size is not None and size and size < min_size:
            continue
        if max_size is not None and size and size > max_size:
            continue
        # Normalize score over indicator categories actually defined on this
        # entry so single-category entries (e.g. winapi.json 42/42 and most of
        # crypto.json) are not mathematically capped below threshold=0.80.
        defined_weight = 0.0
        achieved_weight = 0.0
        hits = []
        ext = ind.get("external_symbol_contains", [])
        if ext:
            defined_weight += 0.45
            if any(any(p.lower() in imp.lower() for p in ext)
                   for imp in imports_set):
                achieved_weight += 0.45
                hits.append("external_symbol")
        want_strings = {s.lower() for s in ind.get("string_refs", [])}
        if want_strings:
            defined_weight += 0.35
            if strings_set & want_strings:
                achieved_weight += 0.35
                hits.append("string_ref")
        want_hex = ind.get("constants_hex", [])
        if want_hex:
            defined_weight += 0.20
            for h in want_hex:
                try:
                    val = int(h, 16)
                    if val in constants_set:
                        achieved_weight += 0.20
                        hits.append(f"constant_{h}")
                        break
                except ValueError:
                    continue
        if not hits or defined_weight <= 0.0:
            continue
        score = (achieved_weight / defined_weight) * float(entry.get("score", 0.85))
        # Heuristic bonuses when available
        if heur.get("cyclomatic_max") is not None:
            score += 0.05
        if heur.get("call_out_max") is not None:
            score += 0.05
        h_str = {s.lower() for s in heur.get("string_hints", [])}
        if h_str and strings_set & h_str:
            score += 0.10
        score = min(score, float(entry.get("score", 0.85)))
        if score >= threshold and (best is None or score > best["score"]):
            import re as _re
            canonical = _re.sub(r"[^A-Za-z0-9_]", "_", entry["name"])
            best = {"matched": True, "name": canonical,
                    "score": round(score, 3), "matched_rules": hits,
                    "notes": ind.get("notes", ""), "source_db": src_db}
    return best or {"matched": False}


def xor_string_search(sample: str, max_results: int = 30,
                      timeout: int = 120) -> dict:
    """Find XOR/ROL/ADD/SHIFT encoded printable strings — pure-python
    brute force (same candidates contract as RevAI's xorsearch binary)."""
    import time as _time
    try:
        data = Path(sample).read_bytes()
    except OSError as e:
        return {"ok": False, "error": f"file not found: {e}", "candidates": []}
    if len(data) > 2 * 1024 * 1024:
        data = data[:2 * 1024 * 1024]  # bounded 2 MB scan window (avoids 36s+ stalls on Rust)
    candidates: list[dict] = []
    printable = set(range(0x20, 0x7F))
    is_pe_file = data[:2] == b"MZ"
    _indicator_re = re.compile(
        r"(?i)(?:https?://|hkey_|\\currentversion\\|\\windows\\|cmd\.exe|"
        r"powershell|\.dll\b|\.exe\b|MZ.{1,80}PE\x00\x00|this program|"
        r"createremotethread|virtualalloc|winexec|user-agent|mozilla/)"
    )
    _ipv4_re = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
    _clean_readable_re = re.compile(r"^[A-Za-z0-9_\\/:.\- ]+$")
    _alpha_tok_re = re.compile(r"[A-Za-z]{5,}")
    _rare_punct_chars = set('`"!#$%&\'()*+<=>?@[]^{|}~;')
    _vowels = set("aeiouAEIOU")
    deadline = _time.monotonic() + max(0.05, float(timeout or 0))
    timed_out = False

    def _has_valid_public_ipv4(text: str) -> bool:
        for m in _ipv4_re.finditer(text):
            # Reject matches embedded in longer dotted tuples like '4.3.2.1.02'
            if m.start() > 0 and text[m.start() - 1] == ".":
                continue
            if m.end() < len(text) and text[m.end()] == ".":
                continue
            raw_parts = [m.group(i) for i in range(1, 5)]
            if any(len(p) > 1 and p.startswith("0") for p in raw_parts):
                continue
            nums = [int(p) for p in raw_parts]
            if not all(0 <= n <= 255 for n in nums):
                continue
            if nums[0] in (0, 10, 127) or nums[0] >= 224:
                continue
            if nums[0] == 169 and nums[1] == 254:
                continue
            if nums[0] == 192 and nums[1] == 168:
                continue
            if nums[0] == 172 and 16 <= nums[1] <= 31:
                continue
            # Reject monotonic synthetic octet sequences (e.g. '4.3.2.1', '4.3.2.12',
            # '1.2.3.4' from XORed x64 'pop r12..r15; pop rbp' epilogues like key=111 on ELF).
            diffs = [nums[i + 1] - nums[i] for i in range(3)]
            if all(d == 1 for d in diffs) or all(d == -1 for d in diffs):
                continue
            if (diffs[0] == 1 and diffs[1] == 1) or (diffs[0] == -1 and diffs[1] == -1):
                # Reject e.g. '4.3.2.12' unless anchored with an explicit URL/port
                if not re.search(r"(?i)(?:https?://|:\d{1,5}\b)", text):
                    continue
            if nums == [nums[0]] * 4:
                continue
            return True
        return False

    def _has_indicator(text: str) -> bool:
        return bool(_indicator_re.search(text)) or _has_valid_public_ipv4(text)

    def _has_consistent_word(text: str) -> bool:
        toks = re.findall(r"[A-Za-z]{3,}", text)
        if not toks or not any(len(t) >= 5 for t in toks):
            return False
        for tok in toks:
            if tok.islower() or tok.isupper() or tok.istitle():
                continue
            return False
        return True

    def _is_quality_candidate(text: str, raw_slice: bytes, key: int, mode: str,
                              start_off: int) -> bool:
        if len(raw_slice) < 8:
            return False
        s_stripped = text.strip()
        if len(s_stripped) < 8 or len(set(s_stripped)) < 5:
            return False
        # Reject null-padded ASCII (e.g. 'edata\0\0\0' ^ 0x20 -> 'EDATA   ')
        # unconditionally. For printable raw slices: reject shifted plaintext
        # English/identifiers/indicators (e.g. 'advapi32.dll' ^ 0x11 ->
        # 'dvapi32.dll'), while allowing genuine XORed URLs/paths whose
        # ciphertext happens to contain symbol bytes in 0x20..0x7E.
        if raw_slice.count(0) / len(raw_slice) >= 0.25:
            return False
        raw_printable = sum(1 for rb in raw_slice if rb in printable)
        raw_is_clean_text = False
        if raw_printable / len(raw_slice) >= 0.60:
            raw_text = bytes(rb if rb in printable else 0x20 for rb in raw_slice).decode("ascii", "ignore")
            raw_clean = sum(1 for c in raw_text if c.isalnum() or c in " _./:-\\")
            if raw_clean / max(1, len(raw_text)) >= 0.75 or _has_indicator(raw_text):
                raw_is_clean_text = True
        if raw_is_clean_text:
            return False
        most_common = max(s_stripped.count(ch) for ch in set(s_stripped))
        if most_common / len(s_stripped) > 0.45:
            return False
        is_ind = _has_indicator(s_stripped)
        if not is_ind and raw_printable / len(raw_slice) >= 0.60:
            return False
        # Skip PE header / section-table offsets unless a concrete indicator matched.
        if is_pe_file and start_off < 0x400 and not is_ind:
            return False
        if is_ind:
            # Guard accidental `.dll`/`.exe` substring matches on rare-symbol soup
            # (e.g. random bytes decoding to '!@#$.dll') or printable compressed streams
            # (e.g. 'ugpax"#?u}}' ^ 0x11 -> 'dvapi32.dll'). Keep genuine XORed URLs/APIs
            # whose ciphertext happens to land in 0x20..0x7E (e.g. ASCII ^ 0x42).
            if sum(1 for c in s_stripped if c in _rare_punct_chars) > 1:
                return False
            _has_strong_ind = bool(
                re.search(r"(?i)(?:https?://|hkey_|\\currentversion\\|\\windows\\|powershell|createremotethread|virtualalloc|winexec|user-agent|mozilla/|this program)", s_stripped)
                or _has_valid_public_ipv4(s_stripped)
            )
            if not _has_strong_ind and raw_printable / len(raw_slice) >= 0.75:
                return False
            return True
        # Non-indicator fallback requires high-confidence readable English word
        # structure (eliminates gibberish like 'hkinkiihiiihlc' on clean /usr/bin/ls).
        if len(s_stripped) < 16:
            return False
        if re.search(r"(.)\1{2,}", s_stripped):
            return False
        if not _clean_readable_re.match(s_stripped):
            return False
        if any(c in _rare_punct_chars for c in s_stripped):
            return False
        # Require strictly letters/spaces/underscore/hyphen (no digits/dots mixed
        # into random shifted binary tables on clean ELF/PE binaries).
        if not re.fullmatch(r"[A-Za-z _-]+", s_stripped):
            return False
        letters_or_spaces = sum(1 for c in s_stripped if c.isalpha() or c == " ")
        if letters_or_spaces / len(s_stripped) < 0.90:
            return False
        alpha_chars = [c for c in s_stripped if c.isalpha()]
        if len(alpha_chars) < 14:
            return False
        # Require at least one space OR clear CamelCase/underscore token separation
        if " " not in s_stripped and "_" not in s_stripped and not re.search(r"[a-z][A-Z]", s_stripped):
            return False
        words = re.findall(r"[A-Za-z]+", s_stripped)
        if len(words) < 2 and not re.search(r"[a-z][A-Z]", s_stripped):
            return False
        # Reject single-char word soup (e.g. 'a b c D e F g')
        if not any(len(w) >= 5 for w in words):
            return False
        if words and (sum(1 for w in words if len(w) <= 2) / len(words)) > 0.45:
            return False
        # Require common English bigram presence in decoded prose
        vowel_ratio = sum(1 for c in alpha_chars if c in _vowels) / len(alpha_chars)
        if not (0.28 <= vowel_ratio <= 0.52):
            return False
        alpha_low = "".join(c.lower() for c in alpha_chars)
        if re.search(r"[bcdfghjklmnpqrstvwxyz]{4,}", alpha_low):
            return False
        if re.search(r"[aeiou]{4,}", alpha_low):
            return False
        _common_bigrams = (
            "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd",
            "ti", "es", "or", "te", "of", "ed", "is", "it", "al", "ar",
            "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le",
        )
        bigrams = [alpha_low[i:i + 2] for i in range(max(0, len(alpha_low) - 1))]
        if bigrams and (sum(1 for bg in bigrams if bg in _common_bigrams) / len(bigrams)) < 0.25:
            return False
        if len(re.findall(r"q(?!u)", alpha_low)) >= 1:
            return False
        grams = [alpha_low[i:i + 3] for i in range(max(0, len(alpha_low) - 2))]
        if grams and (len(set(grams)) / len(grams)) < 0.80:
            return False
        return _has_consistent_word(s_stripped)

    def _scan_keyed(key: int, mode: str):
        nonlocal timed_out
        hits = []
        cur = []
        start = 0
        for i, b in enumerate(data):
            if (i & 0x3FFF) == 0 and _time.monotonic() >= deadline:
                timed_out = True
                break
            if mode == "xor":
                d = b ^ key
            elif mode == "add":
                d = (b - key) & 0xFF
            elif mode == "sub":
                d = (b + key) & 0xFF
            elif mode == "rol5":
                d = ((b << 5) | (b >> 3)) & 0xFF
            else:
                d = b
            if d in printable and not (mode == "xor" and b == 0):
                if not cur:
                    start = i
                cur.append(d)
            else:
                if len(cur) >= 8:
                    raw_slice = data[start:start + len(cur)]
                    if mode == "xor" and 0x20 <= key < 0x7F:
                        ltrim = 0
                        while ltrim < len(raw_slice) and raw_slice[ltrim] == 0:
                            ltrim += 1
                        rtrim = len(raw_slice)
                        while rtrim > ltrim and raw_slice[rtrim - 1] == 0:
                            rtrim -= 1
                        raw_slice = raw_slice[ltrim:rtrim]
                        cur_trimmed = cur[ltrim:rtrim]
                    else:
                        cur_trimmed = cur
                    if len(cur_trimmed) >= 8:
                        s = bytes(cur_trimmed).decode("ascii")
                        if _is_quality_candidate(s, raw_slice, key, mode, start):
                            hits.append({"offset": start, "mode": mode,
                                         "key": key, "string": s[:120]})
                            if len(hits) >= max_results:
                                return hits
                cur = []
        if len(cur) >= 8 and len(hits) < max_results:
            raw_slice = data[start:start + len(cur)]
            s = bytes(cur).decode("ascii")
            if _is_quality_candidate(s, raw_slice, key, mode, start):
                hits.append({"offset": start, "mode": mode,
                             "key": key, "string": s[:120]})
        return hits

    for mode in ("xor", "add", "sub", "rol5"):
        keys = range(1, 256) if mode == "xor" else range(1, 64)
        for key in keys:
            if _time.monotonic() >= deadline:
                timed_out = True
                break
            for h in _scan_keyed(key, mode):
                candidates.append(h)
                if len(candidates) >= max_results:
                    break
            if timed_out or len(candidates) >= max_results:
                break
        if timed_out or len(candidates) >= max_results:
            break
    if timed_out:
        return {"ok": False, "status": "budget_exhausted",
                "reason_code": "tool_timeout", "timed_out": True,
                "tool": "xor_string_search",
                "error": f"timeout after {timeout}s",
                "candidates": candidates, "total": len(candidates)}
    return {"ok": True, "tool": "xor_string_search",
            "candidates": candidates, "total": len(candidates)}


def olevba_analyze(sample: str, timeout: int = 120) -> dict:
    """VBA / XLM macro and Office container analysis (oletools/olevba)."""
    try:
        magic = Path(sample).read_bytes()[:8]
    except OSError as e:
        return {"ok": False, "error": str(e)[:100]}
    is_ole2 = magic[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    is_zip = magic[:4] == b"PK\x03\x04"
    if not (is_ole2 or is_zip):
        return {"ok": True, "tool": "olevba", "is_office_doc": False, "macros": []}
    import importlib.util
    if importlib.util.find_spec("oletools") is None:
        return _skipped("olevba", "oletools not installed")
    exe = Path(PY).parent / "Scripts" / "olevba.exe"
    cmd = ([str(exe), "--decode", sample] if exe.is_file()
           else [PY, "-m", "oletools.olevba", "--decode", sample])
    rc, out, err = _run(cmd, timeout)
    combined = (out or "") + ("\n" + err if err else "")
    low_all = combined.lower()
    has_filepass = "filepass" in low_all or "encrypted" in low_all or "password" in low_all
    has_xlm_macro = "xlm_macro" in low_all or "excel 4.0" in low_all or "xlm macro" in low_all
    hidden_sheets: list[str] = []
    macros: list[str] = []
    summary_flags: list[str] = []
    iocs_found: list[str] = []
    kw_set = ("autoexec", "document_open", "auto_open", "shell",
              "createobject", "wscript", "powershell", "auto_",
              "exec", "formula", "urlmon", "urldownloadtofile",
              "call", "register", "char(", "run(")
    for line in combined.splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        if "boundsheet" in low and "hidden" in low:
            hidden_sheets.append(s[:200])
        elif s.startswith("|") and not s.startswith("|--"):
            parts = [p.strip() for p in s.strip("|").split("|")]
            if len(parts) >= 2 and parts[0].lower() in (
                    "autoexec", "suspicious", "ioc", "hex string",
                    "base64 string", "dridex string", "vba obfuscated"):
                summary_flags.append(f"{parts[0]}: {parts[1]}"[:180])
                if parts[0].lower() == "ioc":
                    iocs_found.append(parts[1][:180])
        if any(k in low for k in kw_set) and not s.startswith("+"):
            if len(macros) < 80:
                macros.append(s[:220])
    # Extract URLs from raw olevba output (excluding oletools' own banner URL)
    _ole_banner_urls = ("decalage.info/python/oletools", "github.com/decalage2/oletools")
    for u in re.findall(r"https?://[^\s\"'<>|]{6,200}", combined, re.I):
        if any(bu in u.lower() for bu in _ole_banner_urls):
            continue
        if u not in iocs_found:
            iocs_found.append(u[:200])
    iocs_found = [u for u in iocs_found if not any(bu in u.lower() for bu in _ole_banner_urls)]
    is_suspicious = bool(
        has_filepass or has_xlm_macro or hidden_sheets
        or summary_flags or macros or (rc != 0)
    )
    return {
        "ok": True,
        "tool": "olevba",
        "is_office_doc": True,
        "is_suspicious": is_suspicious,
        "has_filepass": has_filepass,
        "has_xlm_macro": has_xlm_macro,
        "hidden_sheets": hidden_sheets[:20],
        "summary_flags": summary_flags[:40],
        "iocs": iocs_found[:30],
        "macros": macros[:80],
        "macro_excerpt": (out or "")[:4000],
        "returncode": rc,
    }


_PDF_SCHEMA_HOSTS = (
    "www.w3.org", "w3.org", "purl.org", "ns.adobe.com", "schema.org",
    "schemas.openxmlformats.org", "schemas.microsoft.com",
)


def _is_pdf_schema_url(url: str) -> bool:
    low = str(url or "").lower()
    if "://" not in low:
        return False
    host = low.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
    return any(host == sh or host.endswith("." + sh) for sh in _PDF_SCHEMA_HOSTS)


def _scan_pdf_structure(raw: bytes) -> tuple[dict[str, int], list[str], list[str]]:
    """Pure-Python PDF structural counter + URI/JS extractor (pdfid equivalent)."""
    element_tokens = (
        "/Obj", "/Endobj", "/Stream", "/Endstream", "/Page",
        "/Encrypt", "/ObjStm", "/JS", "/JavaScript", "/AA",
        "/OpenAction", "/AcroForm", "/JBIG2Decode", "/RichMedia",
        "/Launch", "/EmbeddedFile", "/XFA", "/URI",
    )
    elements: dict[str, int] = {}
    # Count exact PDF name tokens (word-bounded so /Page doesn't match /Pages)
    elements["/Obj"] = len(re.findall(rb"\b\d+\s+\d+\s+obj\b", raw))
    elements["/Endobj"] = len(re.findall(rb"\bendobj\b", raw))
    elements["/Stream"] = len(re.findall(rb"\bstream(?:\r?\n)", raw))
    elements["/Endstream"] = len(re.findall(rb"\bendstream\b", raw))
    elements["/Page"] = len(re.findall(rb"/Type\s*/Page(?![sA-Za-z0-9])", raw))
    for tok in element_tokens[5:]:
        elements[tok] = len(re.findall(re.escape(tok.encode("ascii")) + rb"(?![A-Za-z0-9])", raw))
    urls = [
        u for u in (
            m.decode("ascii", "ignore").rstrip(".,;)>\x00]")
            for m in dict.fromkeys(re.findall(rb"https?://[^\s\"'<>()\[\]]{6,240}", raw, re.I))
        )
        if not _is_pdf_schema_url(u)
    ][:40]
    js_markers: list[str] = []
    for m in re.finditer(rb"/(?:JS|JavaScript)\s*(\([^)]{1,200}\)|<[^>]{1,200}>)", raw):
        js_markers.append(m.group(0).decode("latin-1", "replace")[:200])
        if len(js_markers) >= 10:
            break
    return elements, urls, js_markers


def peepdf_analyze(sample: str, timeout: int = 120) -> dict:
    """PDF analysis: pdfid (when installed) + pure-Python structural parser
    + pypdf action/annotation/attachment extraction. Never returns silent
    empty ok=True when pdfid.py is absent."""
    p = Path(sample)
    raw = p.read_bytes() if p.is_file() else b""
    if raw[:5] != b"%PDF-":
        return {"ok": True, "tool": "peepdf", "is_pdf": False}
    flags: list[str] = []
    elements: dict[str, int] = {}
    parser_used = "builtin_pdf_scanner"
    # 1. pdfid.py (DidierStevens, Py3) when present
    pdfid = Path(r"C:\Tools\peepdf\pdfid.py")
    if pdfid.is_file():
        rc, out, err = _run([PY, str(pdfid), sample], timeout)
        if rc == 0:
            parser_used = "pdfid+builtin"
            for line in (out or "").splitlines():
                s = line.strip()
                if s.startswith("/") and " " in s:
                    parts = s.split()
                    if len(parts) >= 2:
                        try:
                            elements[parts[0]] = int(parts[-1])
                        except ValueError:
                            pass
    # 2. Always augment with built-in structural scan (fills missing counts & URIs)
    builtin_elems, raw_urls, raw_js = _scan_pdf_structure(raw)
    for k, v in builtin_elems.items():
        if k not in elements or elements[k] == 0:
            elements[k] = v
    urls: list[str] = list(raw_urls)
    js_markers: list[str] = list(raw_js)
    embedded: list[str] = []
    # 3. pypdf — catalog /OpenAction /AA /Names + page annotations /URI /JS + attachments
    try:
        import importlib.util
        if importlib.util.find_spec("pypdf") is not None:
            from pypdf import PdfReader
            reader = PdfReader(sample)
            root = getattr(reader, "trailer", {}).get("/Root") if getattr(reader, "trailer", None) else None
            if root is not None:
                try:
                    root_obj = root.get_object()
                    for key, flag in (("/OpenAction", "OpenAction"), ("/AA", "AA"), ("/AcroForm", "AcroForm")):
                        if root_obj.get(key) is not None and flag not in flags:
                            flags.append(flag)
                            elements[key] = max(elements.get(key, 0), 1)
                except Exception:
                    pass
            for page in reader.pages[:20]:
                try:
                    for annot in (page.get("/Annots") or [])[:25]:
                        o = annot.get_object()
                        js = o.get("/JS")
                        if js:
                            js_markers.append(str(js)[:200])
                        act = o.get("/A")
                        if act is not None:
                            ao = act.get_object()
                            uri = ao.get("/URI")
                            if uri:
                                us = str(uri).strip()
                                if us and not _is_pdf_schema_url(us) and us not in urls:
                                    urls.append(us[:240])
                            if ao.get("/JS") and str(ao.get("/JS"))[:200] not in js_markers:
                                js_markers.append(str(ao.get("/JS"))[:200])
                except Exception:
                    continue
            try:
                for name in list((reader.attachments or {}).keys())[:10]:
                    embedded.append(str(name)[:120])
            except Exception:
                pass
    except Exception:
        pass
    for name, flag in (("/JS", "JavaScript"), ("/JavaScript", "JavaScript"),
                       ("/AA", "AA"), ("/OpenAction", "OpenAction"),
                       ("/Launch", "Launch"), ("/EmbeddedFile", "EmbeddedFile"),
                       ("/AcroForm", "AcroForm"), ("/RichMedia", "RichMedia"),
                       ("/ObjStm", "ObjStm"), ("/XFA", "XFA"), ("/URI", "URI")):
        if elements.get(name, 0) > 0 and flag not in flags:
            flags.append(flag)
    if urls and "URI" not in flags:
        flags.append("URI")
    return {
        "ok": True,
        "tool": "peepdf",
        "is_pdf": True,
        "parser": parser_used,
        "elements": elements,
        "flags": flags,
        "urls": list(dict.fromkeys(urls))[:40],
        "is_suspicious": bool(flags or js_markers or urls or embedded),
        "js_markers": list(dict.fromkeys(js_markers))[:10],
        "embedded": embedded[:10],
    }


def _extract_speakeasy_summary(report: dict, fallback_base=None) -> dict:
    """Normalize Speakeasy v1 (`entry_points`) AND v2/3+ (`runs`/`processes`)
    reports, recursively flattening nested `strings` dicts."""
    def _flatten_strings(obj, out: list[str], limit: int = 40) -> None:
        if len(out) >= limit:
            return
        if isinstance(obj, str):
            s = obj.strip()
            if s and s not in out:
                out.append(s[:200])
        elif isinstance(obj, dict):
            for v in obj.values():
                _flatten_strings(v, out, limit)
                if len(out) >= limit:
                    break
        elif isinstance(obj, list):
            for v in obj:
                _flatten_strings(v, out, limit)
                if len(out) >= limit:
                    break

    def _norm_api(item):
        if isinstance(item, dict):
            return {
                "api_name": item.get("api_name") or item.get("name") or item.get("api"),
                "args": (item.get("args") or [])[:4],
                "ret_val": item.get("ret_val"),
            }
        return str(item)

    api_calls: list = []
    key_events: list = []
    strings_out: list[str] = []
    errors_out: list = []
    total_api_count = 0
    entry_point = report.get("entry_point")
    module_base = report.get("module_base") or fallback_base
    entry_points_run = 0

    def _collect_api_items(obj) -> list:
        if isinstance(obj, list):
            return obj
        if isinstance(obj, dict):
            flat: list = []
            for k, v in obj.items():
                if isinstance(v, list):
                    for row in v:
                        if isinstance(row, dict):
                            flat.append({"api_name": row.get("api_name") or row.get("name") or k, **row})
                        else:
                            flat.append({"api_name": k, "detail": row})
                elif isinstance(v, dict):
                    flat.append({"api_name": v.get("api_name") or v.get("name") or k, **v})
            return flat
        return []

    # Speakeasy v2/3+ schema: top-level `runs` (and optional `entry_points`/`processes`)
    runs = [r for r in (report.get("runs") or []) if isinstance(r, dict)]
    entry_points = [e for e in (report.get("entry_points") or []) if isinstance(e, dict)]
    if not runs:
        runs = entry_points
    procs = [pr for pr in (report.get("processes") or []) if isinstance(pr, dict)]
    entry_points_run = len(runs)
    if runs:
        r0 = runs[0]
        entry_point = entry_point or r0.get("start_address") or r0.get("start_addr")
    for r in runs:
        events = r.get("events") if isinstance(r.get("events"), list) else []
        api_events = [
            ev for ev in events
            if isinstance(ev, dict) and str(ev.get("event") or "").lower() == "api"
        ]
        apis = (
            _collect_api_items(r.get("apis"))
            or _collect_api_items(r.get("api_calls"))
            or _collect_api_items(r.get("api_trace"))
            or _collect_api_items(r.get("calls"))
            or api_events
        )
        total_api_count += int(r.get("api_call_count") or len(apis) or 0)
        for a in apis:
            if len(api_calls) < 100:
                api_calls.append(_norm_api(a))
        for ek in ("network", "file_access", "registry", "registry_access",
                   "network_events", "process_events", "injection",
                   "dropped_files", "dynamic_code"):
            vals = r.get(ek)
            if isinstance(vals, list) and vals:
                for v in vals[:5]:
                    if len(key_events) < 30:
                        key_events.append({"kind": ek, "detail": v})
            elif isinstance(vals, dict) and any(vals.values()) and len(key_events) < 30:
                key_events.append({"kind": ek, "detail": vals})
        errs = r.get("errors") or []
        for er in errs[:5]:
            if len(errors_out) < 10:
                errors_out.append(er)
        _flatten_strings(r.get("strings"), strings_out, 40)

    # Also inspect `entry_points` if `runs` reported a count with no inline API items.
    if not api_calls and entry_points and runs is not entry_points:
        for ep in entry_points:
            ep_apis = (
                _collect_api_items(ep.get("apis"))
                or _collect_api_items(ep.get("api_calls"))
                or _collect_api_items(ep.get("api_trace"))
            )
            for a in ep_apis:
                if len(api_calls) < 100:
                    api_calls.append(_norm_api(a))

    # Speakeasy 3.x also places API traces on `processes[].apis[]` / `processes[].api_calls[]`
    for pr in procs:
        p_apis = (
            _collect_api_items(pr.get("apis"))
            or _collect_api_items(pr.get("api_calls"))
            or _collect_api_items(pr.get("api_trace"))
        )
        if not runs:
            total_api_count += int(pr.get("api_call_count") or len(p_apis) or 0)
        for a in p_apis:
            if len(api_calls) < 100:
                api_calls.append(_norm_api(a))
        _flatten_strings(pr.get("strings"), strings_out, 40)

    # Top-level legacy / supplemental fields
    for item in (_collect_api_items(report.get("api_calls"))
                 or _collect_api_items(report.get("apis"))
                 or _collect_api_items(report.get("api_trace"))):
        total_api_count += 1
        if len(api_calls) < 100:
            api_calls.append(_norm_api(item))
    for x in (report.get("key_events") or []):
        if isinstance(x, (str, dict)) and len(key_events) < 30:
            key_events.append(x)
    _flatten_strings(report.get("strings"), strings_out, 40)
    if total_api_count == 0:
        total_api_count = len(api_calls)

    return {
        "speakeasy_ok": True,
        "module_base": module_base,
        "entry_point": entry_point,
        "entry_points_run": entry_points_run,
        "runs_count": len(runs),
        "processes_count": len(procs),
        "api_call_count": total_api_count,
        "key_events": key_events[:30],
        "api_calls": api_calls[:100],
        "strings": strings_out[:40],
        "errors": errors_out[:10],
    }


def speakeasy_emulate(sample: str, timeout: int = 900) -> dict:
    """Windows-native PE emulation (Mandiant Speakeasy). Refuses non-PE
    without loading the emulator."""
    import importlib.util
    if importlib.util.find_spec("speakeasy") is None:
        return _skipped("speakeasy", "speakeasy-emulator not installed")
    try:
        head = Path(sample).read_bytes()[:2]
    except OSError as e:
        return {"ok": False, "error": str(e)[:100]}
    if head != b"MZ":
        return {"ok": False, "status": "not_applicable",
                "reason_code": "input_not_pe",
                "skipped": True,
                "reason": "not_applicable:only PE emulated"}
    if _is_dotnet(sample):
        return {"ok": False, "status": "not_applicable",
                "reason_code": "managed_dotnet_unsupported",
                "skipped": True,
                "reason": "native emulation does not apply to managed .NET"}
    script = (
        "import sys, json\n"
        "from pathlib import Path\n"
        "from speakeasy import Speakeasy\n"
        "p = Path(sys.argv[1])\n"
        "se = Speakeasy()\n"
        "module = se.load_module(str(p))\n"
        "se.run_module(module)\n"
        "report = None\n"
        "try:\n"
        "    raw_j = se.get_json_report()\n"
        "    report = json.loads(raw_j) if isinstance(raw_j, str) else raw_j\n"
        "except Exception:\n"
        "    report = None\n"
        "if not isinstance(report, dict):\n"
        "    report = se.get_report()\n"
        "if not isinstance(report, dict):\n"
        "    report = {'raw': str(report)[:4000]}\n"
        "print(json.dumps({'base': getattr(module, 'base', None), 'report': report}, default=str))\n"
    )
    _env = os.environ.copy()
    _env["PYTHONWARNINGS"] = _env.get("PYTHONWARNINGS", "ignore::DeprecationWarning")
    rc, out, err = _run([PY, "-c", script, sample], timeout, env=_env)
    if rc != 0:
        return {"ok": False, "error": (err or out)[-400:], "tool": "speakeasy"}
    blob = (out or "").strip()
    start = blob.find('{"base"')
    if start < 0:
        start = blob.rfind("{")
    end = blob.rfind("}")
    if start >= 0 and end > start:
        try:
            wrapped = json.loads(blob[start:end + 1])
            if isinstance(wrapped, dict) and isinstance(wrapped.get("report"), dict):
                summary = _extract_speakeasy_summary(wrapped["report"], wrapped.get("base"))
                return {"ok": True, "tool": "speakeasy", **summary}
            if isinstance(wrapped, dict):
                summary = _extract_speakeasy_summary(wrapped)
                return {"ok": True, "tool": "speakeasy", **summary}
        except json.JSONDecodeError:
            pass
    try:
        d = json.loads(blob.splitlines()[-1])
        return {"ok": True, "tool": "speakeasy", **_extract_speakeasy_summary(d)}
    except Exception as e:
        return {"ok": False, "error": f"parse: {e}: {(out or '')[:200]}",
                "tool": "speakeasy"}


def frida_static_probe(sample: str, timeout: int = 120) -> dict:
    """Frida availability + PE hook-candidate probe (no live injection)."""
    out: dict = {"frida_available": False}
    import importlib.util
    if importlib.util.find_spec("frida") is None:
        out["error"] = "frida not installed"
        return out
    out["frida_available"] = True
    try:
        import frida
        out["frida_version"] = frida.__version__
    except Exception:
        pass
    try:
        import pefile
        pe = pefile.PE(sample, fast_load=True)
        pe.parse_data_directories()
        hook_candidates = []
        for entry in (getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or [])[:12]:
            dll = entry.dll.decode(errors="replace")
            for imp in (entry.imports or [])[:5]:
                if imp.name:
                    hook_candidates.append(
                        f"{dll}!{imp.name.decode(errors='replace')}")
        out["hook_candidates"] = hook_candidates[:30]
    except Exception as e:
        out["pe_error"] = str(e)[:200]
    return {"ok": True, "tool": "frida_static_probe", **out}


def r2_decompile(sample: str, function_addrs: list | None = None,
                 timeout: int = 600) -> dict:
    """radare2 disassembly per function (asm — 2nd engine alongside Ghidra).
    Port of RevAI v2_lib.r2_decompile (pdf, not pseudo-C)."""
    exe = R2_EXE
    if not exe or not exe.is_file():
        return _skipped("r2", "radare2.exe not found (C:\\Tools\\radare2 or PATH)")
    if _is_dotnet(sample):
        return _skipped("r2_decompile",
                        "managed/.NET assembly (native disasm not applicable)")
    out: dict = {"r2_ok": False, "disassembly": {}, "engine": "pdf (disasm)"}
    size = Path(sample).stat().st_size if Path(sample).is_file() else 0
    out["size_bytes"] = size
    if size >= 30 * 1024 * 1024:
        return {**out, "ok": False, "status": "budget_exhausted",
                "reason_code": "sample_size_budget",
                "skipped": True,
                "reason": "r2 aaa discovery skipped for large sample"}
    if not function_addrs:
        rc, disc, err = _run([str(exe), "-q", "-c", "aa; afl~[0,3]", sample], 120)
        function_addrs = []
        for line in (disc or "").splitlines():
            parts = line.strip().split()
            if parts and parts[0].startswith("0x"):
                function_addrs.append(parts[0])
            if len(function_addrs) >= 5:
                break
        if not function_addrs:
            return {**out, "ok": True, "status": "completed",
                    "reason_code": "no_functions_discovered",
                    "disassembly": {},
                    "note": "no functions discoverable (stripped/unknown format)"}
    for addr in function_addrs[:5]:
        rc, pdf_out, err = _run([str(exe), "-q", "-c", f"af @ {addr}; pdf @ {addr}", sample],
                                timeout)
        if pdf_out:
            out["disassembly"][addr] = pdf_out[:4000]
    out["r2_ok"] = bool(out["disassembly"])
    return {**out, "ok": out["r2_ok"], "tool": "r2_decompile"}


def upx_unpack(sample: str, timeout: int = 120) -> dict:
    """Detect + unpack UPX-packed binaries into an isolated temp/output dir
    (never writes .unpacked beside the original sample file)."""
    import hashlib
    import tempfile
    exe = UPX_EXE
    if not exe or not exe.is_file():
        return _skipped("upx", "upx.exe not found (C:\\Tools\\upx or PATH)")
    rc, probe, err = _run([str(exe), "-t", sample], timeout)
    is_packed = rc == 0
    out = {"is_packed": is_packed, "probe": (probe or "")[:200]}
    if not is_packed:
        return {"ok": True, "tool": "upx_unpack", **out}
    iso_dir = Path(os.environ.get("WINRE_UNPACK_DIR")
                   or (Path(tempfile.gettempdir()) / "winre-upx-unpack"))
    iso_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(Path(sample).read_bytes()).hexdigest()[:16]
    unpacked = str(iso_dir / f"{digest}_{Path(sample).name}.unpacked")
    rc, uout, uerr = _run([str(exe), "-d", sample, "-o", unpacked], timeout)
    out["returncode"] = rc
    if rc == 0 and Path(unpacked).is_file() and Path(unpacked).stat().st_size > 0:
        out["unpacked_path"] = unpacked
        out["upx_ok"] = True
    return {"ok": out.get("upx_ok", False), "tool": "upx_unpack", **out}


def shellcode_extract(sample: str, timeout: int = 300) -> dict:
    """Extract high-entropy executable sections + scdbg emulation in an
    isolated temp dir (never writes beside the sample)."""
    import importlib.util
    import math
    import tempfile
    if importlib.util.find_spec("pefile") is None:
        return _skipped("pefile")
    try:
        if Path(sample).read_bytes()[:2] != b"MZ":
            return {"ok": False, "status": "not_applicable",
                    "reason_code": "input_not_pe",
                    "skipped": "not_applicable: not a PE file",
                    "tool": "shellcode_extract"}
    except OSError as e:
        return {"ok": False, "error": str(e)[:200], "tool": "shellcode_extract"}
    scdbg = Path(r"C:\Tools\scdbg\scdbg.exe")
    try:
        import pefile
        pe = pefile.PE(sample, fast_load=True)
        candidates = []
        for s in pe.sections:
            data = s.get_data()
            if len(data) < 16:
                continue
            counts: dict[int, int] = {}
            for b in data:
                counts[b] = counts.get(b, 0) + 1
            total = len(data)
            entropy = -sum((c / total) * math.log2(c / total)
                           for c in counts.values())
            if entropy >= 6.5 and (s.Characteristics & 0x20000000):
                candidates.append((s.Name.rstrip(b"\x00").decode("ascii", "replace"),
                                   entropy, data))
        pe.close()
        out_sections = []
        emulated = []
        with tempfile.TemporaryDirectory(prefix="winre-sc-") as td:
            tmp = Path(td) / "section.bin"
            for name, ent, data in candidates[:3]:
                out_sections.append({"section": name, "entropy": round(ent, 2),
                                     "size": len(data)})
                if scdbg.is_file() and len(data) <= 512 * 1024:
                    tmp.write_bytes(data)
                    rc, s_out, s_err = _run([str(scdbg), "-f", str(tmp), "-s", "-120"],
                                            timeout)
                    emulated.append({"section": name, "scdbg_head": (s_out or "")[:1500]})
        return {"ok": True, "tool": "shellcode_extract",
                "sections_analyzed": out_sections, "scdbg": emulated,
                "candidates_found": len(candidates)}
    except Exception as e:
        return {"ok": False, "error": str(e)[:200], "tool": "shellcode_extract"}


def dotnet_analyze(sample: str, timeout: int = 600) -> dict:
    """.NET assembly analysis: dnfile metadata + ilspycmd C# decompile.
    Checks bool(pe.net) accurately so native PEs are never misclassified."""
    import importlib.util
    if importlib.util.find_spec("dnfile") is None:
        return _skipped("dnfile")
    out: dict = {"is_dotnet": False}
    try:
        if Path(sample).read_bytes()[:2] != b"MZ":
            return {"ok": False, "status": "not_applicable",
                    "reason_code": "input_not_pe",
                    "is_dotnet": False, "tool": "dotnet_analyze"}
    except OSError as e:
        return {**out, "ok": False, "error": str(e)[:120], "tool": "dotnet_analyze"}
    try:
        import dnfile
        pe = dnfile.dnPE(sample)
    except Exception as e:
        return {**out, "ok": False, "error": f"dnfile open failed: {e}", "tool": "dotnet_analyze"}
    if not getattr(pe, "net", None):
        try:
            pe.close()
        except Exception:
            pass
        return {"ok": True, "status": "not_applicable",
                "reason_code": "input_not_dotnet",
                "tool": "dotnet_analyze", "is_dotnet": False}
    out["is_dotnet"] = True
    try:
        md = getattr(pe.net, "metadata", None)
        if md and getattr(md, "struct", None):
            ver = getattr(md.struct, "Version", None)
            if isinstance(ver, (bytes, bytearray)):
                out["runtime_version"] = ver.rstrip(b"\x00").decode("ascii", "replace")
            elif ver:
                out["runtime_version"] = str(ver)
        tables = getattr(pe.net, "mdtables", None)
        asm = getattr(tables, "Assembly", None) if tables else None
        if asm and getattr(asm, "rows", None):
            out["assembly_name"] = str(asm.rows[0].Name)
        mod = getattr(tables, "Module", None) if tables else None
        if mod and getattr(mod, "rows", None):
            out["module_name"] = str(mod.rows[0].Name)
        impl_map = getattr(tables, "ImplMap", None) if tables else None
        pinvokes: list[str] = []
        if impl_map and getattr(impl_map, "rows", None):
            for row in impl_map.rows[:40]:
                try:
                    mod_ref = row.ImportScope.row.Name if getattr(row, "ImportScope", None) and getattr(row.ImportScope, "row", None) else ""
                    fn_name = str(getattr(row, "ImportName", "") or "")
                    if fn_name:
                        pinvokes.append(f"{mod_ref}!{fn_name}" if mod_ref else fn_name)
                except Exception:
                    continue
        if pinvokes:
            out["pinvoke_methods"] = pinvokes
    except Exception:
        pass
    finally:
        try:
            pe.close()
        except Exception:
            pass
    ilspy = Path(ILSPY) if ILSPY else None
    if ilspy and ilspy.is_file():
        # v11 System.CommandLine: bare assembly decompiles C# to stdout
        rc, cs_out, err = _run([str(ilspy), sample], timeout)
        lines = (cs_out or "").splitlines()
        out["csharp_total_lines"] = len(lines)
        out["csharp_excerpt"] = "\n".join(lines[:120])
        out["csharp_head"] = "\n".join(lines[:80])[:3000]
        # Backward-compat aliases
        out["il_total_lines"] = len(lines)
        out["il_excerpt"] = "\n".join(lines[:120])
    return {"ok": True, "tool": "dotnet_analyze", **out}


def z3_solve(sample: str, timeout: int = 120, claim_text: str | None = None) -> dict:
    """MBA identity solving via the deobfuscation extension (RevAI port).
    Requires an explicit claim_text — never proves a hardcoded tautology."""
    if not claim_text or not str(claim_text).strip():
        return {"ok": False, "status": "not_applicable",
                "reason_code": "no_mba_claim",
                "tool": "z3_solve",
                "result": {"tool": "z3", "result": "no_claim",
                           "evidence": "no MBA expression / claim_text supplied"}}
    ext = Path(__file__).resolve().parents[1] / "tools" / "deobfuscation"
    if not (ext / "invoke_z3_or_angr.py").is_file():
        return _skipped("z3_solve", "deobfuscation extension missing")
    sys.path.insert(0, str(ext))
    try:
        import invoke_z3_or_angr as iza  # type: ignore
        iza.ENABLE_DEOBFUSCATION_PASS_DEFAULT = True
        r = iza.invoke_z3_or_angr("mba_identity", sample,
                                  timeout=timeout, claim_text=claim_text)
        ok = isinstance(r, dict) and r.get("result") in ("sat", "unsat", "verified")
        return {"ok": ok, "tool": "z3_solve", "result": r}
    except Exception as e:
        return {"ok": False, "error": str(e)[:250], "tool": "z3_solve"}


def pyc_analyze(sample: str, timeout: int = 120) -> dict:
    """CPython bytecode (.pyc) decompilation / disassembly via pycdc / pycdas."""
    p = Path(sample)
    if p.suffix.lower() != ".pyc":
        return {"ok": False, "status": "not_applicable",
                "reason_code": "input_not_pyc",
                "tool": "pyc_analyze", "is_pyc": False}
    pycdc = _first(os.environ.get("WINRE_PYCDC"),
                   r"C:\Tools\pycdc\pycdc.exe",
                   r"C:\Tools\decompyle++\pycdc.exe") or _which("pycdc.exe")
    pycdas = _first(os.environ.get("WINRE_PYCDAS"),
                    r"C:\Tools\pycdc\pycdas.exe",
                    r"C:\Tools\decompyle++\pycdas.exe") or _which("pycdas.exe")
    if not pycdc and not pycdas:
        return _skipped("pyc_analyze", "pycdc/pycdas not installed")
    out: dict = {"ok": False, "tool": "pyc_analyze", "is_pyc": True}
    if pycdc and pycdc.is_file():
        rc, stdout, stderr = _run([str(pycdc), sample], timeout)
        if rc == 0 and (stdout or "").strip():
            out["ok"] = True
            out["decompiled"] = stdout[:8000]
        else:
            out["pycdc_error"] = (stderr or stdout)[-200:]
    if pycdas and pycdas.is_file():
        rc, stdout, stderr = _run([str(pycdas), sample], timeout)
        if rc == 0 and (stdout or "").strip():
            out["ok"] = True
            out["disassembly"] = stdout[:8000]
    return out


def angr_analyze(sample: str, timeout: int = 300) -> dict:
    """CFF dispatcher analysis (angr via deobfuscation extension, RevAI port).
    Windows angr is functional but heavier — honest degradation applies.
    Env-overrides point the vendored extension at Windows paths (the
    extension itself is untouched platform code)."""
    import os as _os
    ext = Path(__file__).resolve().parents[1] / "tools" / "deobfuscation"
    if not (ext / "invoke_z3_or_angr.py").is_file():
        return _skipped("angr_analyze", "deobfuscation extension missing")
    _os.environ["CFF_DEFLATTEN_PY"] = str(
        Path(__file__).resolve().parent / "deobfuscation" / "cff_deflatten.py")
    _os.environ["ANGR_PYTHON"] = sys.executable
    gh = next((g for g in _ghidra_install_candidates()
               if (g / "support" / "analyzeHeadless.bat").is_file()), None)
    if gh:
        _os.environ["GHIDRA_INSTALL_DIR"] = str(gh)
        _os.environ["GHIDRA_ANALYZE_HEADLESS"] = str(gh / "support" / "analyzeHeadless.bat")
    _jh = _os.environ.get("JAVA_HOME")
    if not (_jh and (Path(_jh) / "bin" / "server" / "jvm.dll").is_file()):
        for _jbase in (Path(r"C:\Program Files\Eclipse Adoptium"),
                       Path(r"C:\Program Files\Java"),
                       Path(r"C:\Program Files\Microsoft")):
            if not _jbase.is_dir():
                continue
            _jvm = next(iter(sorted(_jbase.glob(r"*\bin\server\jvm.dll"), reverse=True)), None)
            if _jvm:
                _os.environ["JAVA_HOME"] = str(_jvm.parents[2])
                break
    sys.path.insert(0, str(ext))
    try:
        import invoke_z3_or_angr as iza  # type: ignore
        iza.ENABLE_DEOBFUSCATION_PASS_DEFAULT = True
        r = iza.invoke_z3_or_angr("cff_dispatcher", sample, timeout=timeout)
        ok = not (isinstance(r, dict) and r.get("result") in ("error", "failed"))
        return {"ok": ok, "tool": "angr_analyze", "result": r}
    except Exception as e:
        return {"ok": False, "error": str(e)[:250], "tool": "angr_analyze"}


def _ghidra_install_candidates() -> list[Path]:
    candidates: list[Path] = []
    for value in (os.environ.get("GHIDRA_INSTALL_DIR"),
                  os.environ.get("GHIDRA_HOME")):
        if value:
            candidates.append(Path(value))
    configured_headless = os.environ.get("GHIDRA_ANALYZE_HEADLESS")
    if configured_headless:
        headless = Path(configured_headless)
        if headless.name.lower() == "analyzeheadless.bat":
            candidates.append(headless.parent.parent)
    for base in (Path(r"C:\Tools"),
                 Path(r"C:\ProgramData\chocolatey\lib\ghidra\tools")):
        try:
            candidates.extend(sorted(base.glob("ghidra_*_PUBLIC"), reverse=True))
        except OSError:
            continue
    # Preserve order while avoiding repeated env/glob hits.
    out: list[Path] = []
    seen: set[str] = set()
    for path in candidates:
        key = str(path).casefold()
        if key not in seen:
            seen.add(key)
            out.append(path)
    return out


def _address_key(value: str) -> str:
    value = str(value or "").strip().lower()
    if value.startswith("fun_"):
        value = value[4:]
    if value.startswith("0x"):
        value = value[2:]
    return value.lstrip("0") or "0"


def ghidra_decompile(sample: str, function_addr: str = "",
                     timeout: int = 1800) -> dict:
    """Ghidra decompile — pyghidra fast-path when configured (needs
    GHIDRA_INSTALL_DIR), headless + post-script fallback otherwise.
    Same method as RevAI's RPC; pyghidra removes the headless cold-start."""
    function_addr = str(function_addr or "entry").strip()
    if (not function_addr or len(function_addr) > 80
            or any(ord(ch) < 32 for ch in function_addr)):
        return {"ok": False, "status": "failed",
                "reason_code": "invalid_function_selector",
                "error": "function selector must be a short address or name",
                "tool": "ghidra_decompile"}
    selector_is_address = bool(re.fullmatch(
        r"(?i)(?:0x|fun_)?[0-9a-f]+", function_addr))
    # Fast path: pyghidra flat API (much faster than headless per-call).
    # Never silently substitute entry when a caller requested another target.
    pyghidra_error = None
    try:
        gid = os.environ.get("GHIDRA_INSTALL_DIR", "")
        if gid:
            import pyghidra
            pyghidra.start()
            with pyghidra.open_program(sample) as flat:
                func = None
                if selector_is_address:
                    func = flat.get_function_at(flat.to_addr(function_addr))
                if func is None and function_addr.casefold() == "entry":
                    func = flat.get_function_containing(
                        flat.get_symbol("entry").get_address())
                if func is not None:
                    from ghidra.app.decompiler import DecompInterface
                    di = DecompInterface()
                    di.openProgram(flat.get_program())
                    res = di.decompileFunction(func, 60, None)
                    if (res and res.decompileCompleted()
                            and res.getDecompiledFunction()):
                        code = res.getDecompiledFunction().getC()
                        try:
                            resolved_addr = str(func.getEntryPoint())
                        except Exception:
                            resolved_addr = None
                        return {"ok": True, "tool": "ghidra_decompile",
                                "engine": "pyghidra",
                                "function": str(func.getName()),
                                "address": resolved_addr,
                                "requested": function_addr,
                                "decompiled": code[:12000],
                                "code": code[:12000]}
                if function_addr.casefold() != "entry":
                    pyghidra_error = "requested function was not resolved by pyghidra"
    except Exception as e:
        pyghidra_error = f"{type(e).__name__}: {str(e)[:220]}"
    import hashlib
    import tempfile
    candidates = _ghidra_install_candidates()
    ghidra = next((g for g in candidates
                   if (g / "support" / "analyzeHeadless.bat").is_file()), None)
    java = Path(__file__).resolve().parent / "ghidra_scripts" / "DecompileFunc.java"
    if not ghidra or not java.is_file():
        result = _skipped(
            "ghidra_decompile",
            "Ghidra analyzeHeadless or DecompileFunc.java unavailable")
        result.update(reason_code="ghidra_install_or_script_missing",
                      pyghidra_error=pyghidra_error,
                      searched=[str(p) for p in candidates],
                      script_exists=java.is_file())
        return result
    # Reuse cached ghidrasql project with -process -noanalysis -readOnly ONLY
    # when already analyzed AND not currently locked by a live ghidrasql server.
    cache_root = Path(os.environ.get("WINRE_GHIDRA_CACHE", r"C:\WinRE\cache\ghidra"))
    cached_proj_dir = None
    cached_proj_name = None
    try:
        sha16 = hashlib.sha256(Path(sample).read_bytes()).hexdigest()[:16]
        cand_dir = cache_root / sha16
        locked = any(cand_dir.glob("*.lock*")) if cand_dir.is_dir() else False
        if (not locked
                and (cand_dir / f"{sha16}.gpr").is_file()
                and (cand_dir / ".winre_program_ok").is_file()):
            cached_proj_dir = cand_dir
            cached_proj_name = sha16
    except OSError:
        pass
    tmp_proj = None
    p = None
    try:
        env = os.environ.copy()
        env["GHIDRA_DECOMP_FUNC"] = function_addr or "entry"
        if cached_proj_dir is not None:
            cmd = [str(ghidra / "support" / "analyzeHeadless.bat"),
                   str(cached_proj_dir), str(cached_proj_name),
                   "-process", Path(sample).name, "-noanalysis", "-readOnly",
                   "-scriptPath", str(java.parent),
                   "-postScript", "DecompileFunc.java", function_addr or "entry"]
            p = run_bounded(cmd, timeout, env=env)
            if getattr(p, "timed_out", False):
                return {"ok": False, "error": f"headless decompile timeout {timeout}s",
                        "status": "failed", "reason_code": "ghidra_timeout",
                        "pyghidra_error": pyghidra_error,
                        "ghidra_install": str(ghidra), "tool": "ghidra_decompile"}
            # Fall back to clean isolated temp import if cached project didn't emit JSON
            # (e.g. locked between probe and start, or renamed program inside project).
            if '{"function"' not in (p.stdout or "") and '"error":' not in (p.stdout or ""):
                cached_proj_dir = None
        if cached_proj_dir is None:
            tmp_proj = tempfile.mkdtemp(prefix="winre-gh-dec-")
            cmd = [str(ghidra / "support" / "analyzeHeadless.bat"), tmp_proj, "dec",
                   "-import", sample,
                   "-scriptPath", str(java.parent),
                   "-postScript", "DecompileFunc.java", function_addr or "entry",
                   "-deleteProject"]
            p = run_bounded(cmd, timeout, env=env)
            if getattr(p, "timed_out", False):
                return {"ok": False, "error": f"headless decompile timeout {timeout}s",
                        "status": "failed", "reason_code": "ghidra_timeout",
                        "pyghidra_error": pyghidra_error,
                        "ghidra_install": str(ghidra), "tool": "ghidra_decompile"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"headless decompile timeout {timeout}s",
                "status": "failed", "reason_code": "ghidra_timeout",
                "pyghidra_error": pyghidra_error,
                "ghidra_install": str(ghidra), "tool": "ghidra_decompile"}
    finally:
        if tmp_proj:
            shutil.rmtree(tmp_proj, ignore_errors=True)
    blob = (p.stdout or "")
    # DecompileFunc.java emits {"function": ...} — Ghidra INFO lines may
    # appear before AND after it. raw_decode parses the first complete
    # object and ignores trailing noise (json.loads would choke on it).
    start = blob.find('{"function"')
    if start < 0:
        start = blob.rfind("{")
    if start < 0:
        return {"ok": False, "status": "failed",
                "reason_code": "ghidra_no_json",
                "error": "no JSON from post-script",
                "returncode": p.returncode, "stderr": (p.stderr or "")[-500:],
                "tail": blob[-300:], "pyghidra_error": pyghidra_error,
                "tool": "ghidra_decompile"}
    try:
        d, _ = json.JSONDecoder().raw_decode(blob[start:])
        if p.returncode != 0:
            return {"ok": False, "status": "failed",
                    "reason_code": "ghidra_nonzero_exit",
                    "returncode": p.returncode,
                    "stderr": (p.stderr or "")[-500:], "result": d,
                    "pyghidra_error": pyghidra_error,
                    "tool": "ghidra_decompile"}
        decompiled = str(d.get("decompiled") or "")
        if d.get("error") or not decompiled or decompiled.strip() == "// decompile failed":
            return {"ok": False, "status": "failed",
                    "reason_code": "ghidra_target_or_decompile_failed",
                    "error": d.get("error") or "decompiler returned no usable code",
                    "result": d, "pyghidra_error": pyghidra_error,
                    "tool": "ghidra_decompile"}
        actual = str(d.get("address") or "")
        actual_name = str(d.get("function") or "")
        target_matches = True
        if selector_is_address:
            target_matches = _address_key(actual) == _address_key(function_addr)
            if not target_matches and function_addr.isdigit():
                try:
                    target_matches = int(_address_key(actual), 16) == int(function_addr, 10)
                except ValueError:
                    target_matches = False
        elif function_addr.casefold() != "entry":
            target_matches = actual_name.casefold() == function_addr.casefold()
        if not target_matches:
            return {"ok": False, "status": "failed",
                    "reason_code": "ghidra_target_mismatch",
                    "requested": function_addr, "actual_address": actual,
                    "actual_function": actual_name,
                    "pyghidra_error": pyghidra_error,
                    "tool": "ghidra_decompile"}
        return {"ok": True, "tool": "ghidra_decompile", "engine": "headless",
                "requested": function_addr, "pyghidra_error": pyghidra_error,
                "code": decompiled[:12000],
                **d}
    except json.JSONDecodeError as e:
        return {"ok": False, "error": f"parse: {e}", "tail": blob[start:start + 300],
                "tool": "ghidra_decompile"}


def main() -> int:
    import argparse
    # Supplemental gap tools (pure-python / r2) live in kb_gap_tools.py
    try:
        from kb_gap_tools import TOOL_FUNCS as KB_TOOL_FUNCS
    except Exception:
        KB_TOOL_FUNCS = {}
    TOOL_FUNCS = {"capa": capa, "floss": floss, "lief": lief_parse,
                  "diec": diec, "ilspy": ilspy, "yarascan": yarascan,
                  "strings": strings,
                  "pe_import_signals": pe_import_signals,
                  "api_hash_resolver": api_hash_resolver,
                  "kesakode_offline": kesakode_offline,
                  "threat_intel": threat_intel,
                  "signature_match": signature_match,
                  "xor_string_search": xor_string_search,
                  "olevba": olevba_analyze, "peepdf": peepdf_analyze,
                  "speakeasy": speakeasy_emulate,
                  "frida_static_probe": frida_static_probe,
                  "r2_decompile": r2_decompile, "upx": upx_unpack,
                  "shellcode_extract": shellcode_extract,
                  "dotnet_analyze": dotnet_analyze,
                  "pyc_analyze": pyc_analyze,
                  "z3_solve": z3_solve, "angr_analyze": angr_analyze,
                  "ghidra_decompile": ghidra_decompile,
                  **KB_TOOL_FUNCS}
    ap = argparse.ArgumentParser(description="RevAI-parity static evidence wrappers")
    ap.add_argument("tool", choices=list(TOOL_FUNCS.keys()) + ["all"])
    ap.add_argument("sample")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--json-args", default=None,
                    help="base64-encoded JSON kwargs for the tool call")
    a = ap.parse_args()
    kwargs = {}
    if a.json_args:
        import base64 as _b64
        try:
            kwargs = json.loads(_b64.b64decode(a.json_args).decode("utf-8"))
            if not isinstance(kwargs, dict):
                kwargs = {}
        except Exception:
            kwargs = {}
    if a.tool == "all":
        core = ("capa", "floss", "lief", "diec", "yarascan", "strings",
                "pe_import_signals", "api_hash_resolver", "xor_string_search",
                "crypto_constants", "mitigations", "ioc_extract",
                "threat_intel")
        out = {t: TOOL_FUNCS[t](a.sample) for t in core}
    elif a.tool == "signature_match":
        # signature_match is the odd tool: first param is func_name, no sample
        out = {a.tool: TOOL_FUNCS[a.tool](**kwargs)}
    else:
        out = {a.tool: TOOL_FUNCS[a.tool](a.sample, **kwargs)}
    print(json.dumps(out, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
