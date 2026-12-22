"""winre.debug.dumps — submodule of winre.debug_loops (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403

def _module_range(xc: X64DbgClient, sample_stem: str) -> tuple[int | None, int]:
    """(base, size) for the sample module from ListModules."""
    try:
        lm = xc.list_modules()
        res = lm.get("result") or {}
        if isinstance(res.get("content"), list) and res["content"]:
            for line in str(res["content"][0].get("text", "")).splitlines():
                parts = [p.strip() for p in line.split("|")]
                if len(parts) >= 3 and sample_stem.lower() in parts[2].lower():
                    return int(parts[0], 16), int(parts[1], 16)
    except Exception:
        pass
    return None, 0


def _module_base_and_sections(xc: X64DbgClient, sample_stem: str) -> tuple[int | None, list[dict]]:
    """Module base + sections, bounded by the module's ListModules range.

    GetMemoryMap format: `start | size | perm | name` (name quoted for
    sections, e.g. `"UPX0"`, `".text"`, `".reloc"`; unquoted for the header
    page/module file). Perms are x64dbg codes: R--/RW-/RC-/--X/R-X/RWX/RCX
    (RCX = execute+writecopy — UPX0 shows this). Sections are attributed to
    the module by ADDRESS RANGE, not by name: packed sections like UPX0 do
    not contain the module stem, and `.reloc` is the decompression target
    for non-UPX packers."""
    mm = xc.get_memory_map()
    res = mm.get("result") or {}
    text = ""
    if isinstance(res.get("content"), list) and res.get("content"):
        text = res["content"][0].get("text", "")

    mod_base, mod_size = _module_range(xc, sample_stem)

    sections: list[dict] = []
    base = mod_base
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 3:
            continue
        try:
            start = int(parts[0], 16)
            size = int(parts[1], 16)
        except ValueError:
            continue
        perm = parts[2].upper()
        name = parts[3].strip().strip('"') if len(parts) >= 4 else ""
        if base is None:
            # no ListModules range — fall back to name matching
            if sample_stem.lower() not in name.lower():
                continue
            base = start
        elif not (base <= start < base + (mod_size or 0)):
            continue
        sections.append({"start": start, "size": size, "perm": perm,
                         "name": name,
                         "va": start - base,
                         "owner": name})
    return base, sections


def _in_range(addr: int, base: int | None, size: int | None) -> bool:
    return bool(base is not None and size
                and base <= addr < base + size)


def _heap_region_for(xc: X64DbgClient, addr: int) -> dict | None:
    """Committed memory-map region containing addr (heap-OEP destinations)."""
    try:
        mm = xc.get_memory_map()
        res = mm.get("result") or {}
        text = ""
        if isinstance(res.get("content"), list) and res["content"]:
            text = str(res["content"][0].get("text", ""))
        for line in text.splitlines():
            parts = [p.strip() for p in line.split("|")]
            if len(parts) < 3:
                continue
            try:
                start = int(parts[0], 16)
                size = int(parts[1], 16)
            except ValueError:
                continue
            if start <= addr < start + size:
                name = parts[3].strip().strip('"') if len(parts) >= 4 else ""
                return {"start": start, "size": size,
                        "perm": parts[2].upper(), "name": name}
    except Exception:
        pass
    return None


def _dump_heap_region(xc: X64DbgClient, oep: int, out_path: str,
                      max_bytes: int = 64 * 1024 * 1024) -> dict:
    """Dump the committed region containing a heap OEP (DumpMemory).

    Scylla-style IAT rebuild is not scriptable on this image (OllyDumpEx is
    GUI-only) — the caller records an honest parse/rebuild flag instead.
    """
    reg = _heap_region_for(xc, oep)
    if not reg:
        return {"ok": False, "error": "no committed region at OEP"}
    size = min(reg["size"], max_bytes)
    r = xc.call("DumpMemory", {"address": hex(reg["start"]),
                               "size": size, "filePath": out_path})
    return {"ok": bool(r.get("ok")),
            "region": {**reg, "start": hex(reg["start"]),
                       "size": hex(reg["size"])},
            "truncated": reg["size"] > size,
            "error": r.get("error")}


def _last_json_line(text: str) -> dict | None:
    """Last {...} line in mixed stdout (compact probe results)."""
    for ln in reversed((text or "").splitlines()):
        ln = ln.strip()
        if ln.startswith("{"):
            try:
                d = json.loads(ln)
            except Exception:
                continue
            if isinstance(d, dict):
                return d
    return None


def _short_err(text: str, n: int = 300) -> str:
    """Last non-empty line of an error stream (exception, not traceback head)."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    return (lines[-1] if lines else "unknown error")[:n]


def _dump_parse_check(dump_path: str) -> dict:
    """Best-effort pefile check of the dump (imports present? parses?).

    Failures record the REAL exception type+message, not a truncation of the
    traceback head: the VM-side probe handles its own exceptions and prints a
    compact JSON error line; local (on-VM) checks return the exception
    directly. `where` says which side ran the probe.
    """
    pefile = None
    try:
        import pefile  # type: ignore
    except ImportError:
        pefile = None
    if pefile is not None and os.path.isfile(dump_path):
        try:
            p = pefile.PE(dump_path, fast_load=True)
            p.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            return {"parses": True, "checked": True,
                    "imports": len(getattr(p, "DIRECTORY_ENTRY_IMPORT", []) or []),
                    "machine": hex(p.FILE_HEADER.Machine),
                    "where": "local"}
        except Exception as e:
            # we DID run pefile and it refused the file: a real negative
            return {"parses": False, "checked": True, "where": "local",
                    "error": f"{type(e).__name__}: {e}"[:300]}
    # driver side (dump lives on the VM): same probe, compact error contract
    try:
        from winre.remote_driver import flare_cfg, ssh_ps, _remote_py
        cfg = flare_cfg()
        if not cfg.get("host"):
            return {"parses": False, "checked": False, "where": "driver",
                    "error": "pefile not importable locally and no VM host "
                             "configured"}
        code = (
            "import json\n"
            "try:\n"
            "    import pefile\n"
            f"    p = pefile.PE(r'{dump_path}', fast_load=True)\n"
            "    p.parse_data_directories(directories="
            "[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])\n"
            "    print(json.dumps({'ok': True, 'imports': len(getattr(p, "
            "'DIRECTORY_ENTRY_IMPORT', []) or []), 'machine': "
            "hex(p.FILE_HEADER.Machine)}))\n"
            "except Exception as e:\n"
            "    print(json.dumps({'ok': False, "
            "'error': type(e).__name__ + ': ' + str(e)}))\n"
        )
        py = _remote_py(cfg)
        ps = "$c = @'\n" + code + f"'@\n& {py} -c $c"
        r = ssh_ps(cfg, ps, timeout=60)
        d = _last_json_line(r.stdout or "")
        if d is None:
            return {"parses": False, "checked": False, "where": "vm",
                    "error": _short_err(r.stderr or r.stdout)}
        if d.get("ok"):
            return {"parses": True, "checked": True, "imports": d.get("imports"),
                    "machine": d.get("machine"), "where": "vm"}
        # the VM probe ran pefile and it refused the file: a real negative
        return {"parses": False, "checked": True, "where": "vm",
                "error": str(d.get("error"))[:300]}
    except Exception as e:
        return {"parses": False, "checked": False, "where": "driver",
                "error": f"{type(e).__name__}: {e}"[:300]}


def _pick_oep_target(sections: list[dict], base: int, rcx: int | None,
                     text_offset: int = 0x1000) -> tuple[int, int, str]:
    """Pack-destination preference (returns start, size, why):

      1. UPX0-style section (classic UPX)
      2. section containing RCX at the stub EP — packers decompress into
         .reloc-style sections and hand the destination in RCX (do NOT
         require it to be executable yet; the stub VirtualProtects it)
      3. writable+executable non-.text section (RCX/RWX, largest)
      4. first executable non-.text section
      5. first executable section
      6. base+text_offset
    """
    def _exec(s: dict) -> bool:
        return "X" in (s.get("perm") or "").upper()

    def _writable(s: dict) -> bool:
        p = (s.get("perm") or "").upper()
        return "W" in p or "C" in p  # RCX = execute+writecopy

    def _name(s: dict) -> str:
        return (s.get("name") or "").lower()

    upx0 = next((s for s in sections if "upx0" in _name(s)), None)
    if upx0:
        return upx0["start"], upx0["size"], "upx0"
    if rcx is not None:
        cont = next((s for s in sections
                     if s["start"] <= rcx < s["start"] + s["size"]), None)
        if cont and "upx" not in _name(cont):
            return cont["start"], cont["size"], "rcx-section"
    wx = [s for s in sections if _exec(s) and _writable(s)
          and ".text" not in _name(s) and s["start"] > base]
    if wx:
        best = max(wx, key=lambda s: s["size"])
        return best["start"], best["size"], "wx-section"
    execs = [s for s in sections if _exec(s) and s["start"] > base
             and ".text" not in _name(s)]
    if execs:
        return execs[0]["start"], execs[0]["size"], "exec-section"
    execs = [s for s in sections if _exec(s) and s["start"] > base]
    if execs:
        return execs[0]["start"], execs[0]["size"], "exec-any"
    return base + text_offset, 0x10000, "fallback"


def _address_int(value: Any) -> int | None:
    """Parse a debugger address without treating booleans as integers."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            try:
                return int(value, 16)
            except ValueError:
                return None
    return None


def oep_by_section(sample: str, xc: X64DbgClient | None = None,
                   text_offset: int = 0x1000, max_wait_s: int = 90) -> dict:
    """Unpack OEP via MEMORY-EXECUTE breakpoint on the unpack section.

    Method (analyst-standard, verified on UPX x64): EP break, find the
    unpack-target section (UPX0: the RWX region the stub decompresses into),
    set a memory-execute bp over it via raw `bpmrange start, size, x`, run.
    Exclude the page containing the original entry point so the stub's first
    instruction cannot be mistaken for the unpacked OEP. A hit must be inside
    the remaining target range and differ from the original entry point.
    """
    xc = xc or X64DbgClient()
    evidence: list[dict] = []
    stem = _win_stem(sample)
    r = ep_break(sample, xc)
    if not r.get("ok"):
        return r
    evidence.extend(r["evidence"])
    entrypoint = _address_int(r.get("oep"))
    if entrypoint is None:
        return {"ok": False,
                "error": "initial entry point unavailable; cannot prove a later OEP",
                "evidence": evidence}

    base, sections = _module_base_and_sections(xc, stem)
    if base is None:
        return {"ok": False, "error": "module base not found", "evidence": evidence}

    # packer-destination preference (see _pick_oep_target)
    rcx = _parse_reg(_regs(xc), "rcx")
    target, tsize, why = _pick_oep_target(sections, base, rcx, text_offset)
    tsize = tsize or 0x10000
    section_end = target + tsize
    probe_ranges = [(target, tsize)]
    excluded_page: dict | None = None
    if target <= entrypoint < section_end:
        page_start = entrypoint & ~0xFFF
        page_end = page_start + 0x1000
        probe_ranges = []
        if target < page_start:
            probe_ranges.append((target, page_start - target))
        if page_end < section_end:
            probe_ranges.append((page_end, section_end - page_end))
        excluded_page = {"start": hex(page_start), "size": "0x1000"}
    evidence.append({"label": "oep_membp_target",
                     "target": hex(target), "size": hex(tsize),
                     "why": why, "rcx": hex(rcx) if rcx else None,
                     "initial_entrypoint": hex(entrypoint),
                     "entrypoint_page_excluded": excluded_page,
                     "breakpoint_ranges": [{"start": hex(start),
                                            "size": hex(size)}
                                           for start, size in probe_ranges],
                     "sections": [{k: s[k] for k in ("start", "size", "perm", "name")}
                                  for s in sections[:10]]})

    if not probe_ranges:
        return {"ok": False,
                "error": "selected unpack section has no range outside the original entry-point page",
                "entrypoint": hex(entrypoint),
                "target": {"start": hex(target), "size": hex(tsize),
                           "why": why},
                "evidence": evidence}

    # `bpm` accepts an address, restore flag, and access type; it does not
    # accept a start/size range. Use x64dbg's range command so the arguments
    # match the section interval selected above.
    for bp_start, bp_size in probe_ranges:
        cmd = f"bpmrange {hex(bp_start)}, {hex(bp_size)}, x"
        cr = xc.execute_command(cmd)
        bp_text = _bp_text(xc)
        registered = hex(bp_start).lower() in bp_text.lower()
        cr_result = cr.get("result") if isinstance(cr, dict) else None
        cr_content = cr_result.get("content") if isinstance(cr_result, dict) else None
        cr_text = (cr_content[0].get("text", "")
                   if isinstance(cr_content, list) and cr_content
                   and isinstance(cr_content[0], dict)
                   else str(cr_result or (cr.get("error")
                                          if isinstance(cr, dict) else "") or ""))
        evidence.append({"label": "oep_membp_set", "cmd": cmd,
                         "range": {"start": hex(bp_start),
                                   "size": hex(bp_size)},
                         "ok": bool(cr.get("ok")), "registered": registered,
                         "command_result": cr_text[:300],
                         "breakpoints": bp_text[:600]})
        if not registered:
            return {"ok": False,
                    "error": f"memory bp range {hex(bp_start)} not registered",
                    "entrypoint": hex(entrypoint),
                    "evidence": evidence}

    xc.run()
    w = _await_pause(xc, max_wait_s)
    if not w.get("paused"):
        ended = bool(w.get("ended"))
        return {"ok": False,
                "error": ("session ended after membp run" if ended
                          else "never paused after membp run"),
                "session_ended": ended,
                "diagnostics": _debugger_diagnostics(xc),
                "evidence": evidence}
    rip = w["rip"]
    if rip == entrypoint:
        rejected = _pause_evidence(xc, "oep_rejected", rip)
        rejected.update({
            "reason": "breakpoint hit the original entry point",
            "entrypoint": hex(entrypoint),
        })
        evidence.append(rejected)
        return {"ok": False,
                "error": "memory-execute breakpoint hit the original entry point; unpacked OEP not established",
                "entrypoint": hex(entrypoint), "oep": hex(rip),
                "evidence": evidence}
    if not any(start <= rip < start + size
               for start, size in probe_ranges):
        rejected = _pause_evidence(xc, "oep_rejected", rip)
        rejected.update({
            "reason": "pause address is outside the selected probe ranges",
            "entrypoint": hex(entrypoint),
            "allowed_ranges": [{"start": hex(start), "size": hex(size)}
                               for start, size in probe_ranges],
        })
        evidence.append(rejected)
        return {"ok": False,
                "error": "memory-execute pause was outside the selected unpack-section range",
                "entrypoint": hex(entrypoint), "oep": hex(rip),
                "evidence": evidence}
    evidence.append(_pause_evidence(xc, "oep_membp_hit", rip))
    return {"ok": True, "oep": rip, "entrypoint": hex(entrypoint),
            "module_base": hex(base),
            "target": {"start": hex(target), "size": hex(tsize),
                       "why": why, "rcx": hex(rcx) if rcx else None,
                       "breakpoint_ranges": [{"start": hex(start),
                                              "size": hex(size)}
                                             for start, size in probe_ranges],
                       "entrypoint_page_excluded": excluded_page},
            "evidence": evidence}


def oep_by_esp(sample: str, xc: X64DbgClient | None = None,
               max_wait_s: int = 90) -> dict:
    """Unpack OEP via the classic ESP trick (as x64dbg's own DetectOEP
    recommends): at the stub EP, set a HARDWARE bp on ESP/RSP. The stub's
    final ret/popad changes the stack pointer — the first instruction after
    that change is the OEP (unpacked code). Bounded wait; evidence per pause."""
    xc = xc or X64DbgClient()
    evidence: list[dict] = []
    r = ep_break(sample, xc)
    if not r.get("ok"):
        return r
    evidence.extend(r["evidence"])
    entrypoint = _address_int(r.get("oep"))
    if entrypoint is None:
        return {"ok": False,
                "error": "initial entry point unavailable; cannot prove a later OEP",
                "evidence": evidence}

    # Read the architecture-appropriate stack pointer at the stub EP. The
    # x32dbg register view exposes ESP, while x64dbg exposes RSP.
    regs = _regs(xc)
    m = re.search(r"\b(rsp|esp):\s*(0x[0-9A-Fa-f]+)", regs, re.I)
    if not m:
        return {"ok": False,
                "error": "stack pointer (rsp/esp) not in regs",
                "evidence": evidence}
    sp_name = m.group(1).lower()
    sp = int(m.group(2), 16)
    bp_size = 4 if sp_name == "esp" else 8
    evidence.append({"label": "stack_pointer_at_ep",
                     "register": sp_name, "address": hex(sp)})

    # Watch the top stack slot for the return-address read/write. The MCP
    # contract takes a hex-string address and r/w/x type; `access` and an
    # integer address are not valid plugin arguments.
    hw = xc.set_hw_breakpoint(sp, bp_type="r", size=bp_size)
    bp_list = _bp_text(xc)
    registered = hex(sp).lower() in bp_list.lower()
    evidence.append({"label": "stack_hwbp", "register": sp_name,
                     "address": hex(sp), "type": "r", "size": bp_size,
                     "ok": bool(hw.get("ok")), "registered": registered,
                     "breakpoints": bp_list[:500]})
    if not registered:
        return {"ok": False,
                "error": "hardware stack breakpoint did not register",
                "evidence": evidence}

    xc.run()
    w = _await_pause(xc, max_wait_s)
    if not w.get("paused"):
        ended = bool(w.get("ended"))
        return {"ok": False,
                "error": ("session ended after ESP-bp run" if ended
                          else "never paused after ESP-bp run"),
                "session_ended": ended,
                "diagnostics": _debugger_diagnostics(xc),
                "evidence": evidence}
    rip = w["rip"]
    if rip == entrypoint:
        rejected = _pause_evidence(xc, "oep_rejected", rip)
        rejected.update({
            "reason": "stack breakpoint hit the original entry point",
            "entrypoint": hex(entrypoint),
        })
        evidence.append(rejected)
        return {"ok": False,
                "error": "stack breakpoint hit the original entry point; unpacked OEP not established",
                "entrypoint": hex(entrypoint), "oep": hex(rip),
                "evidence": evidence}
    evidence.append(_pause_evidence(xc, "oep_esp_hit", rip))
    return {"ok": True, "oep": rip, "entrypoint": hex(entrypoint),
            "evidence": evidence,
            "module": _parse_state(xc.get_state()).get("currentModule")}


def _parse_reg(regs: str, name: str) -> int | None:
    m = re.search(rf"\b{name}: (0x[0-9A-Fa-f]+)", regs, re.I)
    if not m:
        return None
    try:
        return int(m.group(1), 16)
    except ValueError:
        return None


def _read_buf(xc: X64DbgClient, addr: int, size: int) -> bytes:
    """Read target memory; the plugin may return hex text or base64."""
    r = xc.read_memory(addr, min(size, 65536))
    res = r.get("result") or {}
    content = res.get("content") if isinstance(res, dict) else None
    text = ""
    if isinstance(content, list) and content:
        text = content[0].get("text", "") or ""
    elif isinstance(content, str):
        text = content
    # try: raw hex dump lines ("  ADDR: bb bb ... <ascii>") -> bytes.
    # The ASCII column can start with hex-looking chars ("DE..."), so take
    # at most 16 whitespace-separated 2-char hex tokens per line (the plugin
    # prints 16 bytes/line) and stop at the first non-pair token.
    out = bytearray()
    for line in text.splitlines():
        m = re.match(r"\s*(?:0x)?[0-9A-Fa-f]+\s*:\s*(.*)", line)
        if not m:
            continue
        count = 0
        for tok in m.group(1).split():
            if count >= 16 or len(tok) != 2:
                break
            try:
                out.append(int(tok, 16))
                count += 1
            except ValueError:
                break
    if out:
        return bytes(out)
    # fall back: printable ASCII runs in the text
    return text.encode("utf-8", errors="replace")


    if out:
        return bytes(out)
    # fall back: printable ASCII runs in the text
    return text.encode("utf-8", errors="replace")


def _read_u64(xc: X64DbgClient, addr: int) -> int | None:
    """Read an 8-byte little-endian pointer from target memory."""
    buf = _read_buf(xc, addr, 8)
    if len(buf) < 8:
        return None
    return int.from_bytes(buf[:8], "little")


def _read_u32(xc: X64DbgClient, addr: int) -> int | None:
    """Read a 4-byte little-endian DWORD from target memory."""
    buf = _read_buf(xc, addr, 4)
    if len(buf) < 4:
        return None
    return int.from_bytes(buf[:4], "little")


def crypt_dump(sample: str, xc: X64DbgClient | None = None,
               max_hits: int = 2, max_wait_s: int = 60,
               dump_dir: str | None = None) -> dict:
    """BP CryptDecrypt -> on hit decode x64 args + stack args
    (rcx=hKey, rdx=hHash, r8=Final, r9=dwFlags, [rsp+0x28]=pbData,
    [rsp+0x30]=pdwDataLen), capture the CIPHERTEXT buffer, StepOut back to
    the caller, re-read the buffer as PLAINTEXT. Bounded hits.

    This is the crypto-unpack primitive: what malware decrypts in memory.
    """
    xc = xc or X64DbgClient()
    evidence: list[dict] = []
    # CryptDecrypt lives in advapi32/cryptsp, which is NOT mapped at load
    # time — setting the BP immediately would silently drop. Flow: load,
    # run (target executes its lead-in), wait until the crypto module is
    # mapped, THEN set the BP (test harnesses sleep first for this reason).
    try:
        xc.call("DeleteAllBreakpoints")
    except Exception:
        pass
    r = xc.load_binary(sample)
    if not r.get("ok"):
        return {"ok": False, "error": f"load failed: {r.get('error')}",
                "evidence": evidence}
    import time as _t
    _t.sleep(2)
    evidence.append({"label": "loaded", "sample": sample})

    xc.run()
    mod_found = False
    mod_deadline = time.time() + 60
    resumed_once = False
    while time.time() < mod_deadline:
        _t.sleep(2)
        mm = xc.get_memory_map()
        mr = mm.get("result") or {}
        mc = mr.get("content") or [{}]
        t = mc[0].get("text", "") if isinstance(mc, list) else ""
        if "cryptsp" in t.lower() or "advapi32" in t.lower():
            mod_found = True
            break
        st = _parse_state(xc.get_state())
        if st.get("isRunning") == "false" and not resumed_once:
            # paused at entry (native): DLLs are mapped now; resume so the
            # target proceeds toward the crypto call while we keep watching
            resumed_once = True
            xc.run()
        if "NO_TARGET" in _state_text(xc.get_state()):
            break
    if not mod_found:
        return {"ok": False,
                "error": "crypto module (cryptsp/advapi32) never mapped",
                "evidence": evidence}
    evidence.append({"label": "crypto_module_mapped"})

    bp = xc.set_breakpoint("CryptDecrypt")
    if not bp.get("ok"):
        return {"ok": False,
                "error": f"bp CryptDecrypt failed: {bp.get('error')}",
                "evidence": evidence}

    def _bp_count() -> int:
        return _bp_text(xc).count("[Normal]")
    if _bp_count() == 0:
        return {"ok": False, "error": "CryptDecrypt bp did not register",
                "evidence": evidence}
    evidence.append({"label": "crypt_bp_set"})

    hits: list[dict] = []
    for n in range(1, max_hits + 1):
        xc.run()
        deadline = time.time() + max_wait_s
        rip = None
        exited = False
        while time.time() < deadline:
            time.sleep(2)
            raw = _state_text(xc.get_state())
            if "NO_TARGET" in raw or "isDebugging: false" in raw:
                exited = True
                break
            st = _parse_state(xc.get_state())
            if st.get("isRunning") == "false":
                rip = _rip(xc)
                break
        if exited:
            evidence.append({"label": f"crypt_hit{n}_exited"})
            break
        if rip is None:
            evidence.append({"label": f"crypt_hit{n}_timeout"})
            break
        regs = _regs(xc)
        hkey = _parse_reg(regs, "rcx")
        final = _parse_reg(regs, "r8")
        flags = _parse_reg(regs, "r9")
        rsp = _parse_reg(regs, "rsp")
        pb_data = _read_u64(xc, rsp + 0x28) if rsp else None
        len_ptr = _read_u64(xc, rsp + 0x30) if rsp else None
        data_len = _read_u32(xc, len_ptr) if len_ptr else None
        hit = {"hit": n, "rip": hex(rip), "hKey": hex(hkey) if hkey else None,
               "final": final, "flags": flags,
               "pbData": hex(pb_data) if pb_data else None,
               "data_len": data_len}
        if pb_data and data_len and 0 < data_len <= 1_048_576:
            cipher = _read_buf(xc, pb_data, data_len)
            hit["cipher_len"] = len(cipher)
            hit["cipher_preview"] = cipher[:64].hex(" ")
        else:
            hit["note"] = "pbData/len not decodable at entry"
        # step out of CryptDecrypt back to caller, re-read as plaintext
        xc.step_out()
        _t.sleep(1)
        # wait for the step-out to land back in caller code
        so_deadline = time.time() + 20
        while time.time() < so_deadline:
            _t.sleep(1)
            st2 = _parse_state(xc.get_state())
            if st2.get("isRunning") == "false":
                break
        if pb_data and data_len and 0 < data_len <= 1_048_576:
            # length may have been updated in place — re-read it
            new_len = _read_u32(xc, len_ptr) if len_ptr else data_len
            plain = _read_buf(xc, pb_data, new_len or data_len)
            hit["plain_len"] = len(plain)
            hit["plain_preview"] = plain[:64].hex(" ")
            ascii_part = plain[:data_len]
            try:
                txt = ascii_part.decode("ascii")
                if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt):
                    hit["plain_ascii"] = txt[:200]
            except Exception:
                pass
            if dump_dir and plain:
                try:
                    from pathlib import Path as _P
                    dp = _P(dump_dir)
                    dp.mkdir(parents=True, exist_ok=True)
                    fp = dp / f"crypt-hit{n}-{len(plain)}b.bin"
                    fp.write_bytes(plain)
                    hit["dumped"] = str(fp)
                except Exception as e:
                    hit["dump_error"] = str(e)[:100]
        hits.append(hit)
        evidence.append({"label": f"crypt_hit{n}", **hit})
        st = _parse_state(xc.get_state())
        if "NO_TARGET" in _state_text(xc.get_state()):
            break
    return {"ok": True, "hits": hits, "api": "CryptDecrypt",
            "evidence": evidence}


def wpm_dump(sample: str, xc: X64DbgClient | None = None,
             max_hits: int = 3, max_wait_s: int = 60,
             dump_dir: str | None = None) -> dict:
    """BP WriteProcessMemory -> on each hit decode x64 args
    (rcx=hProcess, rdx=dst, r8=src, r9=size), ReadMemory the SRC buffer and
    dump it. Bounded hits; evidence per hit with hex preview.

    This is the injection/unpack primitive: what malware writes elsewhere.
    """
    xc = xc or X64DbgClient()
    evidence: list[dict] = []
    # NOTE: do NOT rely on auto-EP-break here — .NET/managed binaries run
    # straight through `run` without pausing. Set the API BP immediately
    # after load; its hit is the first (and only needed) pause.
    try:
        xc.call("DeleteAllBreakpoints")
    except Exception:
        pass
    r = xc.load_binary(sample)
    if not r.get("ok"):
        return {"ok": False, "error": f"load failed: {r.get('error')}",
                "evidence": evidence}
    import time as _t
    _t.sleep(2)
    evidence.append({"label": "loaded", "sample": sample})

    bp = xc.set_breakpoint("WriteProcessMemory")
    if not bp.get("ok"):
        return {"ok": False,
                "error": f"bp WriteProcessMemory failed: {bp.get('error')}",
                "evidence": evidence}
    # verify registration: the plugin lists resolved addresses
    # ("... kernel32.dll!"), not the symbol name — so count entries.
    def _bp_count() -> int:
        return _bp_text(xc).count("[Normal]")
    if _bp_count() == 0:
        return {"ok": False, "error": "WPM bp did not register",
                "evidence": evidence}
    evidence.append({"label": "wpm_bp_set"})

    hits: list[dict] = []
    for n in range(1, max_hits + 1):
        xc.run()
        deadline = time.time() + max_wait_s
        rip = None
        while time.time() < deadline:
            time.sleep(2)
            st = _parse_state(xc.get_state())
            if st.get("isRunning") == "false":
                rip = _rip(xc)
                break
        if rip is None:
            evidence.append({"label": f"wpm_hit{n}_timeout"})
            break
        regs = _regs(xc)
        hproc = _parse_reg(regs, "rcx")
        dst = _parse_reg(regs, "rdx")
        src = _parse_reg(regs, "r8")
        size = _parse_reg(regs, "r9")
        hit = {"hit": n, "rip": hex(rip), "hProcess": hex(hproc) if hproc else None,
               "dst": hex(dst) if dst else None,
               "src": hex(src) if src else None, "size": size}
        if src and size and 0 < size <= 1_048_576:
            buf = _read_buf(xc, src, size)
            hit["buf_len"] = len(buf)
            hit["buf_preview"] = buf[:64].hex(" ")
            try:
                txt = buf.decode("ascii")
                if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt[:64]):
                    hit["buf_ascii"] = txt[:200]
            except Exception:
                pass
            if dump_dir and buf:
                try:
                    from pathlib import Path as _P
                    dp = _P(dump_dir)
                    dp.mkdir(parents=True, exist_ok=True)
                    fp = dp / f"wpm-hit{n}-{size}b.bin"
                    fp.write_bytes(buf)
                    hit["dumped"] = str(fp)
                except Exception as e:
                    hit["dump_error"] = str(e)[:100]
        else:
            hit["note"] = "src/size not decodable — regs snapshot kept"
            hit["regs"] = regs[:600]
        hits.append(hit)
        evidence.append({"label": f"wpm_hit{n}", **hit})
        # check target still alive before continuing
        st = _parse_state(xc.get_state())
        if "NO_TARGET" in _state_text(xc.get_state()):
            break
    return {"ok": True, "hits": hits, "api": "WriteProcessMemory",
            "evidence": evidence}

