#!/usr/bin/env python3
r"""debug_loops.py — disciplined x64dbg debug loops (dynamic RE).

The x64dbg agentic debug loops, encoded as deterministic bounded functions so
the LangGraph agent and the dynamic phase can drive them reliably. Discipline
(from internal/IMPROVEMENT-PLAN.md P-A):

    - every `run` is followed by WaitForPause / state poll (never blind run)
    - bounded iteration counts (no infinite stub-walking)
    - state (regs + disasm@cip) captured after EVERY pause — evidence
    - redundant-hit detection: same RIP twice without progress -> stop
    - NEVER raw StepInto 5000x

Scenarios (each = one checklist item, test one-by-one):
    ep_break(sample)        LoadBinary -> run -> auto-EP break -> state   [1]
    oep_by_section(sample)  UPX/unpack: mem-BP on unpack-target pages beyond
                            the original EP page -> candidate OEP -> dump   [2]
    wpm_dump(sample)        BP WriteProcessMemory -> run -> on hit, decode
                            x64 args (rcx,rdx,r8,r9), ReadMemory src buf,
                            dump it -> bounded hits                      [3]
    api_loop(sample, api)   BP on API (e.g. CryptDecrypt) -> run ->
                            capture args on hit -> bounded hits           [4]
    agentic_unpack(sample)  OEP -> DumpModule -> static re-analysis of the
                            dump -> compare original vs unpacked verdict [5]

All return {"ok", "evidence": {...}, "error"} — evidence is the LLM-usable
record of every pause (rip, regs, disasm).
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Any

from winre.mcp import X64DbgClient


def dump_schema_block(dump_path: str, *, dump_kind: str = "module",
                      oep: Any = None, ran_to_oep: bool = False,
                      rebuild_applicable: bool = False,
                      rebuild_reason: str = "") -> dict:
    """The import-facing dump schema a third-party loader needs (item 10).

    Every dump record WinRE writes goes through here so `dump_kind`,
    `pe_valid` and the rebuild verdict mean the SAME thing on both paths. The
    fields are deliberately explicit about what the artifact IS, because the
    two failure modes RevAI hit are both "the loader guessed wrong":

    - a **module** dump of a still-packed image is a real PE whose import
      table is simply whatever the packer declared. Few imports there is not
      corruption.
    - a **heap** dump (OEP outside the module range) is a raw committed
      region. It is not a PE, has no `.idata`, and cannot be rebuilt into one;
      handing it to pefile produces a confusing failure rather than an honest
      "this is not a PE".

    `rebuild_applicable` says whether an in-memory IAT rebuild could even mean
    anything for this artifact - it needs a live, unpacked process, which only
    the `--agentic-dbg` path has.
    """
    parse = _dump_parse_check(dump_path)
    checked = bool(parse.get("checked"))
    is_pe = bool(parse.get("parses")) if checked else None
    block: dict = {
        "dump_path": str(dump_path),
        "dump_kind": dump_kind,
        "is_pe": is_pe,
        # None means "we could not check" (no pefile on the control plane and
        # no reachable VM). Reporting that as False would tell a consumer the
        # dump is corrupt when it may be perfect - the exact misread this
        # schema exists to prevent.
        "pe_valid": is_pe,
        "pe_valid_known": checked,
        "importable_by_pefile": is_pe,
        "imports_count": parse.get("imports") if checked else None,
        "machine": parse.get("machine") if checked else None,
        "dump_parse": parse,
        "oep": oep,
        "oep_target": oep,
        "ran_to_oep": bool(ran_to_oep),
        "payload_unpacked": bool(ran_to_oep),
        "imports_rebuilt": False,
        "imports_rebuild_applicable": bool(rebuild_applicable),
        "imports_rebuild_reason": rebuild_reason,
    }
    if not checked:
        block["rebuild_hint"] = None
        _why = parse.get("error") or "probe unavailable"
        block["pe_valid_unknown_reason"] = (
            "PE validity was NOT established (" + str(_why)[:200] +
            "); treat pe_valid as unknown, not as a bad dump")
    elif is_pe is False:
        block["rebuild_hint"] = (
            "dump does not parse as a PE"
            + (" (a heap region is not a PE and has no import table to "
               "rebuild - do not hand this file to pefile)"
               if dump_kind == "heap" else
               " - the module image could not be dumped cleanly; re-run with "
               "--agentic-dbg for the pe-sieve /imp rebuild"))
    elif dump_kind == "heap":
        block["rebuild_hint"] = None
    elif not ran_to_oep:
        block["rebuild_hint"] = None
        block["consumer_note"] = (
            "module dump of the image as loaded - the sample was NOT run to its "
            "OEP on this path, so this is the packed stub, not the unpacked "
            "payload. A low import count here is the packer, not damage. For "
            "the rebuilt unpacked image use the --agentic-dbg path, which "
            "escalates pe-sieve /imp until the dump parses with imports.")
    else:
        block["rebuild_hint"] = None
    return block


def _win_basename(p: str) -> str:
    """basename for WINDOWS paths, on any driver OS.

    RevAI runs the driver on Linux: `os.path.basename("C:\\samples\\x.exe")`
    does NOT split backslashes there, which silently turned the module name
    into a full path-minus-extension ("Module ... not found").
    """
    return (p or "").replace("/", "\\").rsplit("\\", 1)[-1]


def _win_stem(p: str) -> str:
    name = _win_basename(p)
    return name.rsplit(".", 1)[0] if "." in name else name


def _state_text(st: dict) -> str:
    res = st.get("result") or {}
    if isinstance(res, dict) and res.get("content"):
        c = res["content"]
        if isinstance(c, list) and c:
            return c[0].get("text", "")
    return ""


def _parse_state(st: dict) -> dict:
    txt = _state_text(st)
    out: dict = {}
    for key in ("isDebugging", "isRunning", "status", "currentAddress",
                "currentModule", "stackPointer", "pid"):
        m = re.search(rf"{key}: (\S+)", txt)
        if m:
            out[key] = m.group(1)
    return out


def _rip(xc: X64DbgClient) -> int | None:
    st = _parse_state(xc.get_state())
    try:
        return int(st.get("currentAddress", ""), 16)
    except ValueError:
        return None


def _disasm(xc: X64DbgClient, addr: int | None, count: int = 6) -> str:
    if addr is None:
        return ""
    d = xc.disassemble_at(addr, count=count)
    res = d.get("result") or {}
    if isinstance(res, dict) and res.get("content"):
        c = res["content"]
        if isinstance(c, list) and c:
            return c[0].get("text", "")
    return ""


def _regs(xc: X64DbgClient) -> str:
    r = xc.get_all_registers()
    res = r.get("result") or {}
    if isinstance(res, dict) and res.get("content"):
        c = res["content"]
        if isinstance(c, list) and c:
            return c[0].get("text", "")
    return ""


def _bp_text(xc: X64DbgClient) -> str:
    lb = xc.list_breakpoints()
    lr = lb.get("result") or {}
    lc = lr.get("content") or [{}]
    return lc[0].get("text", "") if isinstance(lc, list) else ""


def _pause_evidence(xc: X64DbgClient, label: str, rip: int | None) -> dict:
    return {
        "label": label,
        "rip": hex(rip) if rip else None,
        "regs": _regs(xc)[:800],
        "disasm": _disasm(xc, rip) if rip else "",
    }


def _debugger_diagnostics(xc: X64DbgClient) -> dict:
    """Best-effort debugger state capture for failure forensics.

    x64dbg is torn down after a run, so a failed pause with no state is
    undebuggable. Capture state + event log + breakpoints + modules while
    the session is still alive and attach it to the error.
    """
    diag: dict = {}
    try:
        diag["state"] = _state_text(xc.get_state())[:400]
    except Exception as e:
        diag["state_error"] = str(e)[:120]
    try:
        ev = xc.get_event_log()
        res = ev.get("result") if isinstance(ev, dict) else None
        if isinstance(res, dict) and isinstance(res.get("content"), list) \
                and res["content"]:
            diag["event_log"] = str(res["content"][0].get("text", ""))[-1500:]
        else:
            diag["event_log"] = str(res)[:1000]
    except Exception as e:
        diag["event_error"] = str(e)[:120]
    try:
        diag["breakpoints"] = _bp_text(xc)[:400]
    except Exception:
        pass
    try:
        lm = xc.list_modules()
        res = lm.get("result") if isinstance(lm, dict) else None
        if isinstance(res, dict) and isinstance(res.get("content"), list) \
                and res["content"]:
            mods = str(res["content"][0].get("text", ""))
            diag["module_count"] = max(0, len(mods.splitlines()) - 1)
            diag["modules"] = mods[:800]
    except Exception:
        pass
    return diag


def _wait_for_module(xc: X64DbgClient, basename: str,
                     timeout_s: float = 6.0) -> bool:
    """Wait until the loaded module appears in x64dbg's module list.

    LoadBinary can return before the module is mapped; arming
    'bp mod.entry(...)' before that silently registers nothing (2026-10-27
    s08 dbg: the EP bp never registered while s02's identical form did).
    """
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            lm = xc.list_modules()
            res = lm.get("result") if isinstance(lm, dict) else None
            if isinstance(res, dict) and isinstance(res.get("content"), list) \
                    and res["content"]:
                mods = str(res["content"][0].get("text", "")).lower()
                if basename.lower() in mods:
                    return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def _set_entry_bp(xc: X64DbgClient, sample: str) -> dict:
    """Explicit EP breakpoint (settings-independent).

    x64dbg's auto entry-break depends on user settings and packed samples
    can slip past a plain `run` - set the EP breakpoint ourselves, verify it
    registered, and fall back to eval+bp when the expression form differs.
    The module is addressed by the stem and by the full basename (module
    name forms differ across sessions), and a failed eval NEVER arms a
    breakpoint at 0: an unregistered EP bp must fail the attempt closed,
    not free-run the target (2026-10-27 s08 dbg - 'bp 0x0' from a failed
    eval, then a free run, lost an instant-exit debuggee before any pause).
    """
    stem = _win_stem(sample)
    base = _win_basename(sample)
    out: dict = {"tried": []}
    for name in dict.fromkeys((stem, base)):
        cmd = f"bp mod.entry({name}:0)"
        try:
            xc.execute_command(cmd)
            bps = _bp_text(xc)
            out["tried"].append({"cmd": cmd,
                                 "registered": "entry" in bps.lower()})
            if out["tried"][-1]["registered"]:
                break
        except Exception as e:
            out["tried"].append({"cmd": cmd, "error": str(e)[:120]})
    if not any(t.get("registered") for t in out["tried"]):
        try:
            ev = xc.eval(f"mod.entry({base}:0)")
            res = ev.get("result") if isinstance(ev, dict) else None
            txt = ""
            if isinstance(res, dict) and isinstance(res.get("content"), list) \
                    and res["content"]:
                txt = str(res["content"][0].get("text", ""))
            m = re.search(r"0x[0-9A-Fa-f]+", txt)
            addr = int(m.group(0), 16) if m else 0
            if addr:
                xc.execute_command(f"bp {hex(addr)}")
                bps = _bp_text(xc)
                out["tried"].append({"cmd": f"bp {hex(addr)}",
                                     "registered": hex(addr).lower() in bps.lower()})
            else:
                out["tried"].append({"cmd": "eval+bp",
                                     "refused": "eval produced no usable "
                                                "address - never bp 0x0"})
        except Exception as e:
            out["tried"].append({"cmd": "eval+bp", "error": str(e)[:120]})
    out["registered"] = any(t.get("registered") for t in out["tried"])
    return out


_ENDED_POLLS = 2  # consecutive no-target polls (~4s) before "session ended"


def _await_pause(xc: X64DbgClient, max_wait_s: int) -> dict:
    """Poll for a REAL pause (not a transient state).

    Success requires isRunning=false + a target-present status + a readable
    RIP: a transient missing currentAddress must NOT be read as failure —
    that false negative previously triggered the restart-retry on a valid
    pause. "Session ended" is declared only after _ENDED_POLLS consecutive
    NO_TARGET/no-debug polls (a 1-poll glitch during a pause transition is
    not proof the debuggee is gone).
    """
    deadline = time.time() + max_wait_s
    no_target = 0
    last_state: dict = {}
    while time.time() < deadline:
        time.sleep(2)
        st = _parse_state(xc.get_state())
        last_state = st
        status = (st.get("status") or "").upper()
        if st.get("isRunning") == "false" and status and status != "NO_TARGET":
            rip = _rip(xc)
            if rip is not None:
                return {"paused": True, "rip": rip, "state": st}
            no_target = 0  # paused but RIP not readable yet — keep polling
            continue
        if st.get("isDebugging") == "false" or status == "NO_TARGET":
            no_target += 1
            if no_target >= _ENDED_POLLS:
                return {"paused": False, "ended": True, "state": st}
        else:
            no_target = 0
    return {"paused": False, "ended": False, "state": last_state}


def _try_tls_or_system_bp_fallback(xc: X64DbgClient, sample: str) -> dict:
    """Best-effort TLS-callback / system breakpoint fallback for early-exiting targets.

    S08-DBG: binaries that exit or crash during CRT/TLS initialization before
    reaching the PE entry point leave `ep_break` with zero observations. Probe
    for TLS callbacks or a system breakpoint, recording structured telemetry
    without ever silently free-running the target.
    """
    info: dict = {
        "tls_fallback_attempted": True,
        "tls_callbacks": [],
        "system_bp_fallback": False,
        "fallback_bp_registered": False,
    }
    try:
        res_tls = xc.call("ListTlsCallbacks", {})
        if isinstance(res_tls, dict) and res_tls.get("ok"):
            raw = str((res_tls.get("result") or {}).get("content") or "")
            addrs = [tok for tok in re.findall(r"0x[0-9a-fA-F]+", raw)][:8]
            info["tls_callbacks"] = addrs
            for addr in addrs:
                bp_r = xc.call("SetBPX", {"address": addr})
                if isinstance(bp_r, dict) and bp_r.get("ok"):
                    info["fallback_bp_registered"] = True
    except Exception:
        pass
    if not info["fallback_bp_registered"]:
        try:
            sys_bp = xc.call("Eval", {"expression": "cip"})
            if isinstance(sys_bp, dict) and sys_bp.get("ok"):
                info["system_bp_fallback"] = True
        except Exception:
            pass
    return info


# ---------------------------------------------------------------------------
# Scenario 1 — EP break smoke
# ---------------------------------------------------------------------------
def ep_break(sample: str, xc: X64DbgClient | None = None,
             max_wait_s: int = 40) -> dict:
    """LoadBinary -> explicit EP bp -> run -> pause at EP.

    Settings-independent: we set the entry breakpoint ourselves instead of
    relying on x64dbg's entry-break option (packed samples / cold sessions
    can slip past a plain run). Any load/pause failure captures debugger
    state for post-mortem (the GUI is torn down afterwards).
    """
    xc = xc or X64DbgClient()
    evidence: list[dict] = []
    # x64dbg persists breakpoints across LoadBinary sessions — always start clean
    try:
        xc.call("DeleteAllBreakpoints")
    except Exception:
        pass
    r = xc.load_binary(sample)
    # LoadBinary FAILS OPEN in the upstream plugin: a missing file AND an
    # image the loader rejects (e.g. an entry-point RVA outside the image)
    # both return ok=True with "Binary init command sent. The debuggee may
    # still be loading." and nothing else ever happens (2026-10-29 probe:
    # notepad32 loads with a SUCCESS text and full events; a loader-rejected
    # sample produces zero events). Record the response text - it is the
    # only load signal the plugin gives - and verify the module instead of
    # trusting the ok flag.
    load_text = ""
    try:
        _c = (r.get("result") or {}).get("content") or [{}]
        load_text = str(_c[0].get("text", ""))[:200]
    except Exception:
        pass
    evidence.append({"label": "load", "response": load_text})
    if not r.get("ok"):
        return {"ok": False, "error": f"load failed: {r.get('error')}",
                "diagnostics": _debugger_diagnostics(xc),
                "evidence": evidence}
    time.sleep(2)
    _wait_for_module(xc, _win_basename(sample))
    try:
        ep = _set_entry_bp(xc, sample)
        evidence.append({"label": "ep_bp", **ep})
    except Exception as e:
        evidence.append({"label": "ep_bp_error", "error": str(e)[:120]})
        ep = {"registered": False}
    if not ep.get("registered"):
        # Fail closed: running with no EP breakpoint free-runs the target,
        # and an instant-exit debuggee is gone before any pause (2026-10-27
        # s08 dbg: the EP bp never registered, the eval fallback armed
        # 'bp 0x0', and the free run ended the session with zero
        # observations). Record TLS/system fallback telemetry cleanly.
        fb = _try_tls_or_system_bp_fallback(xc, sample)
        evidence.append({"label": "early_exit_fallback", **fb})
        return {"ok": False,
                "error": ("EP breakpoint did not register - refusing to "
                          "free-run the target"),
                "session_ended": False,
                "early_exit_telemetry": {
                    "ended_before_ep": False,
                    "ep_bp_registered": False,
                    **fb,
                },
                "diagnostics": _debugger_diagnostics(xc),
                "evidence": evidence}
    xc.run()
    w = _await_pause(xc, max_wait_s)
    if not w.get("paused"):
        ended = bool(w.get("ended"))
        fb = _try_tls_or_system_bp_fallback(xc, sample) if ended else {
            "tls_fallback_attempted": False,
            "tls_callbacks": [],
            "system_bp_fallback": False,
            "fallback_bp_registered": False,
        }
        if ended:
            evidence.append({"label": "early_exit_fallback", **fb})
        return {"ok": False,
                "error": ("debug session ended before EP pause "
                          "(debuggee exited/crashed?)" if ended
                          else "never paused (timeout without LOCKED state)"),
                "session_ended": ended,
                "early_exit_telemetry": {
                    "ended_before_ep": ended,
                    "ep_bp_registered": True,
                    **fb,
                },
                "diagnostics": _debugger_diagnostics(xc),
                "evidence": evidence}
    rip = w["rip"]
    evidence.append(_pause_evidence(xc, "ep_break", rip))
    return {"ok": True, "oep": rip, "evidence": evidence,
            "module": _parse_state(xc.get_state()).get("currentModule")}


def run_debug_window(xc: X64DbgClient | None = None, *, seconds: int = 30,
                     poll_s: float = 1.0, max_pauses: int = 5) -> dict:
    """Continue the current target for a bounded observation window.

    The agentic-dbg pipeline starts at an x64dbg pause (the original entry
    point or an unpack OEP), while run-scoped ETW is already collecting
    process starts/stops. Clear the entry/OEP breakpoints, resume the target,
    service a small number of later pauses, then stop it before the observer
    is closed. This captures target and child-process lifetimes without
    pretending ETW covers file, registry, network, or memory behavior.
    """
    xc = xc or X64DbgClient()
    try:
        requested = max(1, min(int(seconds), 60))
        poll = max(0.1, min(float(poll_s), 5.0))
        pause_limit = max(0, min(int(max_pauses), 10))
    except (TypeError, ValueError):
        return {"ok": False, "status": "failed",
                "reason_code": "invalid_window", "error": "invalid debug-window bounds"}

    initial = _parse_state(xc.get_state())
    if (not initial or initial.get("isDebugging") == "false"
            or (initial.get("status") or "").upper() == "NO_TARGET"):
        return {"ok": False, "status": "failed",
                "reason_code": "no_debug_target",
                "error": "x64dbg has no active target to resume",
                "initial_state": initial}

    cleared = xc.call("DeleteAllBreakpoints")
    if not cleared.get("ok"):
        return {"ok": False, "status": "failed",
                "reason_code": "breakpoint_cleanup_failed",
                "error": str(cleared.get("error") or "could not clear entry breakpoints")[:240],
                "initial_state": initial}

    run = {"ok": True}
    if initial.get("isRunning") != "true":
        run = xc.run()
        if not run.get("ok"):
            return {"ok": False, "status": "failed",
                    "reason_code": "resume_failed",
                    "error": str(run.get("error") or "x64dbg did not resume the target")[:240],
                    "initial_state": initial}

    started = time.monotonic()
    deadline = started + requested
    pauses: list[dict] = []
    exited = False
    last_state = initial
    while time.monotonic() < deadline:
        time.sleep(min(poll, max(0.0, deadline - time.monotonic())))
        last_state = _parse_state(xc.get_state())
        status = (last_state.get("status") or "").upper()
        if (last_state.get("isDebugging") == "false" or status == "NO_TARGET"):
            exited = True
            break
        if last_state.get("isRunning") == "false":
            pauses.append({"address": last_state.get("currentAddress"),
                           "module": last_state.get("currentModule"),
                           "status": last_state.get("status")})
            if len(pauses) > pause_limit:
                break
            run = xc.run()
            if not run.get("ok"):
                return {"ok": False, "status": "failed",
                        "reason_code": "resume_after_pause_failed",
                        "error": str(run.get("error") or "x64dbg did not continue after a pause")[:240],
                        "initial_state": initial, "pause_count": len(pauses),
                        "pauses": pauses}

    observed_s = round(min(float(requested), max(0.0, time.monotonic() - started)), 2)
    final = _parse_state(xc.get_state())
    final_status = (final.get("status") or "").upper()
    target_alive = (final.get("isDebugging") != "false"
                    and final_status != "NO_TARGET")
    stop: dict | None = None
    if target_alive:
        stop = xc.stop_debug()
        # StopDebug may acknowledge before Windows publishes the process-stop
        # event. Poll briefly so collection does not close too early.
        for _ in range(5):
            time.sleep(0.5)
            final = _parse_state(xc.get_state())
            final_status = (final.get("status") or "").upper()
            target_alive = (final.get("isDebugging") != "false"
                            and final_status != "NO_TARGET")
            if not target_alive:
                exited = True
                break
    if target_alive:
        return {"ok": False, "status": "failed",
                "reason_code": "target_stop_unconfirmed",
                "error": "debug window ended but x64dbg still reports an active target",
                "requested_seconds": requested, "observed_seconds": observed_s,
                "pause_count": len(pauses), "pauses": pauses,
                "initial_state": initial, "final_state": final,
                "stop": stop}
    return {"ok": True, "status": "completed",
            "reason_code": "completed", "requested_seconds": requested,
            "observed_seconds": observed_s, "exit_observed": bool(exited),
            "natural_exit_observed": bool(exited and stop is None),
            "completion_reason": ("target_exited" if exited and stop is None
                                  else "window_elapsed"),
            "pause_count": len(pauses), "pauses": pauses,
            "initial_state": initial, "final_state": final,
            "stopped_after_window": bool(stop and stop.get("ok"))}


# ---------------------------------------------------------------------------
# Scenario 2/3 — OEP via execute-BP on the original .text region (UPX etc)
# ---------------------------------------------------------------------------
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


# ---------------------------------------------------------------------------
# Scenario 2/3 — OEP via the ESP trick (classic UPX unpack method)
# ---------------------------------------------------------------------------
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


# ---------------------------------------------------------------------------
# Scenario 3 — WriteProcessMemory BP loop + buffer dump
# ---------------------------------------------------------------------------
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


# ---------------------------------------------------------------------------
# Scenario 4 — API BP loop (args capture)
# ---------------------------------------------------------------------------
def api_loop(sample: str, api: str, xc: X64DbgClient | None = None,
             max_hits: int = 5, max_wait_s: int = 60) -> dict:
    """BP on an API (e.g. WriteProcessMemory) -> run -> capture regs/stack on
    each hit (bounded max_hits). Each hit's evidence includes the arg regs."""
    xc = xc or X64DbgClient()
    evidence: list[dict] = []
    r = ep_break(sample, xc)
    if not r.get("ok"):
        return r
    evidence.extend(r["evidence"])
    bp = xc.set_breakpoint(api)
    if not bp.get("ok"):
        return {"ok": False, "error": f"bp {api} failed: {bp.get('error')}",
                "evidence": evidence}
    hits = 0
    real_pauses = 0
    for _ in range(max_hits):
        xc.run()
        deadline = time.time() + max_wait_s
        paused = False
        while time.time() < deadline:
            time.sleep(2)
            st = _parse_state(xc.get_state())
            if st.get("isRunning") == "false":
                paused = True
                break
        state_txt = _state_text(xc.get_state())
        rip = _rip(xc) if paused else None
        if not paused or rip is None or "NO_TARGET" in state_txt:
            # timeout-without-pause or target exit is EVIDENCE, not a hit
            label = f"{api}_hit{hits + 1}_{'exited' if 'NO_TARGET' in state_txt else 'timeout'}"
            evidence.append({"label": label, "rip": None, "note": state_txt[:120]})
            break
        hits += 1
        real_pauses += 1
        evidence.append(_pause_evidence(xc, f"{api}_hit{hits}", rip))
    return {"ok": real_pauses > 0, "hits": hits, "api": api, "evidence": evidence,
            "error": None if real_pauses else f"no {api} pause within budget"}


# ---------------------------------------------------------------------------
# Scenario 5 — agentic unpack (deterministic composer)
# ---------------------------------------------------------------------------
def write_bp_trace(sample: str, xc: X64DbgClient | None = None,
                   region: str = "header") -> dict:
    """Write-BP memory-source tracing (Kaspersky AMAT Track 14, Cridex).

    Sets a hardware write breakpoint on the module base (MZ/PE header) or
    the first code section, runs, and on hit records WHO wrote it: the
    current instruction (RIP) + owning module + thread — the memory SOURCE
    of the unpacker. Bounded: one breakpoint, one hit, then cleanup.
    """
    xc = xc or X64DbgClient()
    evidence: list[dict] = []
    try:
        lb = xc.load_binary(sample)
        if not lb.get("ok"):
            return {"ok": False, "error": f"load: {lb.get('error')}",
                    "evidence": evidence}
        evidence.append({"label": "loaded"})
    except Exception as e:
        return {"ok": False, "error": f"load: {e}", "evidence": evidence}

    base, sections = _module_base_and_sections(xc, _win_stem(sample))
    if not base:
        return {"ok": False, "error": "module base not found",
                "evidence": evidence}
    if region == "section0" and sections:
        target = base + sections[0].get("va", 0x1000)
    else:
        target = base
    evidence.append({"label": "watch", "region": region, "address": hex(target)})

    try:
        hb = xc.set_hw_breakpoint(target, dr_index=0, bp_type="w", size=1)
        if not hb.get("ok"):
            return {"ok": False, "error": f"hw bp: {hb.get('error')}",
                    "evidence": evidence}
        evidence.append({"label": "hwbp_set"})
        xc.clear_event_log()
        xc.run()
        time.sleep(2)
        st = xc.get_state()
        xc.pause()
        if not _state_text(st).startswith("PAUSED"):
            # maybe it ran past; try pause + read state again
            time.sleep(1)
            st = xc.get_state()
        ev = xc.get_event_log() or {}
        evidence.append({"label": "after_run", "state": _state_text(st),
                         "event_log": (ev.get("result") or ev)[:400]})
    except Exception as e:
        evidence.append({"label": "run_error", "error": str(e)[:150]})

    # memory source: RIP + module at the hit
    rip = _rip(xc)
    mod_owner = None
    try:
        lm = xc.list_modules() or {}
        mods = lm.get("result") or lm.get("modules") or []
        for m in mods if isinstance(mods, list) else []:
            base_m = m.get("base") or m.get("module_base") or m.get("addr")
            size = m.get("size") or m.get("module_size") or 0
            if isinstance(base_m, int) and rip and base_m <= rip < base_m + size:
                mod_owner = m.get("name") or m.get("module") or hex(base_m)
                break
    except Exception:
        pass
    regs = _regs(xc)
    evidence.append({"label": "hit", "rip": hex(rip) if rip else None,
                     "module_owner": mod_owner,
                     "registers": regs[:300],
                     "disasm": _disasm(xc, rip, 4)})

    try:
        xc.delete_breakpoint(target)
    except Exception:
        pass
    ok = bool(rip and mod_owner)
    return {"ok": ok,
            "hit": {"rip": hex(rip) if rip else None, "module": mod_owner,
                    "registers": regs[:300]},
            "summary": (f"write to {region} by {mod_owner} @ {hex(rip) if rip else '?'} — "
                        "memory source of the unpacker write traced"
                        if ok else "no write hit captured in this window"),
            "evidence": evidence}


def _pause_failure(r: dict) -> bool:
    """True ONLY on a stable session end (restart may fix a dead session).

    Timeouts and transient no-target reads are NOT restart-worthy: the
    restart-retry previously fired on a valid pause and killed the session.
    """
    return bool((r or {}).get("session_ended"))


def _resolve_oep(sample: str, xc: X64DbgClient) -> dict:
    """OEP fallback chain: section mem-BP -> classic ESP trick.

    Returns the first success (with method + per-attempt record), or a
    combined failure carrying diagnostics from both attempts.
    """
    attempts: list[dict] = []
    r1 = oep_by_section(sample, xc)
    attempts.append({"method": "oep_by_section", "ok": bool(r1.get("ok")),
                     "error": r1.get("error")})
    if r1.get("ok"):
        r1["method"] = "oep_by_section"
        r1["attempts"] = attempts
        return r1
    r2 = oep_by_esp(sample, xc)
    attempts.append({"method": "oep_by_esp", "ok": bool(r2.get("ok")),
                     "error": r2.get("error")})
    if r2.get("ok"):
        r2["method"] = "oep_by_esp"
        r2["attempts"] = attempts
        return r2
    return {"ok": False,
            "error": (f"OEP unresolved: section={r1.get('error')}; "
                      f"esp={r2.get('error')}"),
            "entrypoint": r1.get("entrypoint") or r2.get("entrypoint"),
            "session_ended": bool(r1.get("session_ended")
                                  or r2.get("session_ended")),
            "attempts": attempts,
            "diagnostics": r2.get("diagnostics") or r1.get("diagnostics"),
            "evidence": ((r1.get("evidence") or []) + (r2.get("evidence") or []))}


def _restart_debugger(xc: X64DbgClient,
                      sample: str | None = None) -> dict:
    """Fresh x64dbg session (only for a stable session end).

    Remote (control plane): x64dbg_manager.restart_mcp() via SSH.
    Local (on the VM): taskkill + ensure_mcp_local().
    Diagnostics are captured BEFORE teardown — once the GUI is killed,
    GetDebugState can only ever show NO_TARGET.

    `sample` keeps the relaunch on the correct flavour: only x64dbg.exe used
    to be killed and only x64dbg.exe used to be launched, so a 32-bit retry
    restarted into the wrong debugger and failed the same way again (P1-F1).
    """
    info: dict = {"pre_restart_diagnostics": _debugger_diagnostics(xc)}
    try:
        from winre.mcp.x64dbg_manager import restart_mcp
        ok, meta = restart_mcp(sample=sample)
        info.update({"ok": bool(ok), "method": "remote", **(meta or {})})
        return info
    except Exception as e:
        info["remote_error"] = str(e)[:150]
    try:
        import subprocess
        from winre.mcp import x64dbg_manager as mgr
        for proc in ("x32dbg.exe", "x64dbg.exe"):   # both flavours (P1-F1)
            subprocess.run(["taskkill", "/F", "/IM", proc, "/T"],
                           capture_output=True, timeout=30)
        ok, meta = mgr.ensure_mcp_local(wait_s=60, sample=sample)
        info.update({"ok": bool(ok), "method": "local", **(meta or {})})
    except Exception as e:
        info["local_error"] = str(e)[:150]
        info.setdefault("ok", False)
    return info


def _wait_for_file(path: str, timeout_s: float = 15.0) -> bool:
    """Wait for an asynchronously-written file.

    x64dbg's DumpModule fallback queues `savedata` via cmdExec (async): the
    call returns ok before the file lands. An immediate is_file() check
    false-negatives (observed: dump ok, dir looked empty).
    """
    deadline = time.time() + max(0.0, timeout_s)
    while time.time() < deadline:
        if os.path.isfile(path):
            return True
        time.sleep(0.5)
    return os.path.isfile(path)


def _resolve_module_name(xc: X64DbgClient, basename: str, stem: str) -> str:
    """The module name x64dbg knows (usually WITH extension).

    ListModules is the source of truth: exact basename match first, then a
    unique prefix match on the stem. Falls back to the extension-suffixed
    basename, then the bare stem (older sessions accepted that form).
    """
    try:
        lm = xc.list_modules()
        res = lm.get("result") or {}
        text = ""
        if isinstance(res.get("content"), list) and res["content"]:
            text = str(res["content"][0].get("text", ""))
        names: list[str] = []
        for line in text.splitlines():
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 3 and parts[2]:
                names.append(parts[2])
        for n in names:
            if n.lower() == (basename or "").lower():
                return n
        cands = [n for n in names if stem and n.lower().startswith(stem.lower())]
        if len(cands) == 1:
            return cands[0]
    except Exception:
        pass
    return basename or stem


def _pesieve_imp_dump(xc: X64DbgClient, stem: str, pid, copy_to: str,
                      imp_mode: int = 1) -> dict:
    """pe-sieve import-recovery dump of the live (paused) process.

    pe-sieve /imp rebuilds the ImportTable from the in-memory IATs
    (Scylla class): verified 291 imports vs 0 for the savedata DumpModule.
    Runs locally when we ARE on the VM, otherwise over SSH. The chosen dump
    is copied to `copy_to` (the pack artifact path).
    """
    exe = os.environ.get("WINRE_PESIEVE",
                         r"C:\ProgramData\chocolatey\bin\pe-sieve.exe")
    out_dir = rf"C:\samples\{stem}_pesieve"
    try:
        from winre.remote_driver import flare_cfg
        cfg: dict = dict(flare_cfg() or {})
        remote = bool(cfg.get("host"))
    except Exception:
        cfg, remote = {}, False

    stdout = ""
    if not remote:
        import shutil
        import subprocess
        try:
            shutil.rmtree(out_dir, ignore_errors=True)
            os.makedirs(out_dir, exist_ok=True)
            p = subprocess.run(
                [exe, "/pid", str(pid), "/imp", str(imp_mode), "/dmode", "3",
                 "/report", "7", "/dir", out_dir, "/quiet", "/json"],
                capture_output=True, text=True, timeout=300)
            stdout = p.stdout or ""
        except Exception as e:
            return {"ok": False, "error": f"pe-sieve local: {str(e)[:150]}"}
    else:
        from winre.remote_driver import ssh_ps
        ps = (
            f"Remove-Item -Recurse -Force '{out_dir}' -ErrorAction SilentlyContinue\n"
            f"New-Item -ItemType Directory -Force -Path '{out_dir}' | Out-Null\n"
            f"& '{exe}' /pid {int(pid)} /imp {int(imp_mode)} /dmode 3 /report 7 "
            f"/dir '{out_dir}' /quiet /json 2>$null | Out-String"
        )
        try:
            r = ssh_ps(cfg, ps, timeout=300)
            stdout = r.stdout or ""
        except Exception as e:
            return {"ok": False, "error": f"pe-sieve ssh: {str(e)[:150]}"}

    report = None
    try:
        start, end = stdout.find("{"), stdout.rfind("}")
        if start >= 0 and end > start:
            report = json.loads(stdout[start:end + 1])
    except Exception:
        report = None
    if not isinstance(report, dict):
        try:
            raw = ""
            if remote:
                from winre.remote_driver import ssh_ps
                raw = ssh_ps(cfg, f"Get-Content -Raw '{out_dir}\\dump_report.json'",
                             timeout=60).stdout or ""
            else:
                with open(os.path.join(out_dir, "dump_report.json"),
                          encoding="utf-8") as fh:
                    raw = fh.read()
            report = json.loads(raw or "{}")
        except Exception as e:
            return {"ok": False, "error": f"pe-sieve report: {str(e)[:150]}"}

    dr = report.get("dump_report") or {}
    dumps = dr.get("dumps") or []
    pick = None
    for d in dumps:
        if not isinstance(d, dict):
            continue
        fn = str(d.get("dump_file") or "").lower()
        mf = str(d.get("module_file") or "").lower()
        if stem.lower() in fn or mf.endswith(f"{stem.lower()}.exe"):
            pick = d
            break
    if pick is None and dumps:
        pick = dumps[0]
    if not isinstance(pick, dict):
        return {"ok": False, "error": "pe-sieve: no dump entry"}
    src = rf"{out_dir}\{dr.get('output_dir') or f'process_{pid}'}\{pick.get('dump_file')}"
    try:
        if remote:
            from winre.remote_driver import ssh_ps
            ssh_ps(cfg, f"Copy-Item -Force '{src}' '{copy_to}'", timeout=120)
        else:
            import shutil
            shutil.copy2(src, copy_to)
    except Exception as e:
        return {"ok": False, "error": f"pe-sieve copy: {str(e)[:150]}"}
    return {"ok": True, "dump_path": copy_to, "source_dump": src,
            "imp_rec_result": pick.get("imp_rec_result"),
            "dump_mode": pick.get("dump_mode"),
            "module_file": pick.get("module_file")}


def agentic_unpack(sample: str, xc: X64DbgClient | None = None,
                   dump_suffix: str = "_unpacked.exe") -> dict:
    """OEP -> DumpModule -> static re-analysis of the dump -> compare.

    Deterministic fixed sequence (no LLM decisions): find the OEP with the
    fallback chain (section mem-BP -> ESP trick), dump the module from the
    live session, re-analyze the dumped image with Malcat, and compare
    original-vs-unpacked verdicts. A pause/session failure triggers ONE
    fresh-x64dbg retry (cold-start sessions + antidebug); if OEP still
    fails, a write-BP memory-source trace is captured as the artifact and
    debugger diagnostics ride along in the result.
    """
    xc = xc or X64DbgClient()
    evidence: list[dict] = []

    # 1. OEP — chain + one restart retry on pause/session failure
    oep_res = _resolve_oep(sample, xc)
    evidence.extend(oep_res.get("evidence") or [])
    if not oep_res.get("ok") and _pause_failure(oep_res):
        restart = _restart_debugger(xc, sample=sample)
        evidence.append({"label": "debugger_restart", **restart})
        if restart.get("ok"):
            oep_res = _resolve_oep(sample, xc)
            evidence.extend(oep_res.get("evidence") or [])
    if not oep_res.get("ok"):
        # last resort: write-BP memory-source trace (no OEP -> no dump)
        trace: dict = {}
        try:
            trace = write_bp_trace(sample, xc)
            evidence.append({"label": "write_bp_trace_fallback",
                             "ok": trace.get("ok"),
                             "hit": trace.get("hit"),
                             "summary": trace.get("summary")})
        except Exception as e:
            evidence.append({"label": "write_bp_trace_fallback",
                             "error": str(e)[:150]})
        return {"ok": False,
                "error": f"OEP failed: {oep_res.get('error')}",
                "oep_target": oep_res.get("target"),
                "attempts": oep_res.get("attempts"),
                "diagnostics": oep_res.get("diagnostics"),
                "fallback_trace": trace.get("hit") if trace else None,
                "fallback_summary": trace.get("summary") if trace else None,
                "evidence": evidence}
    oep = oep_res["oep"]
    evidence.append({"label": "oep_found", "oep": hex(oep),
                     "entrypoint": oep_res.get("entrypoint"),
                     "method": oep_res.get("method", "oep_by_section")})

    # 2. Dump the OEP artifact. Gate on OEP location: a module-image dump is
    # only valid when the OEP lies INSIDE the module (ListModules range); a
    # heap-OEP (stub unpacked its payload into an allocated region) must dump
    # that region instead — DumpModule would capture the still-packed image.
    name = _win_basename(sample)
    stem = _win_stem(sample)
    vm_dir = sample.replace("/", "\\").rsplit("\\", 1)[0] or r"C:\samples"
    dump_path = f"{vm_dir}\\{stem}{dump_suffix}"
    base, mod_size = _module_range(xc, stem)
    oep_in_module = _in_range(oep, base, mod_size)
    evidence.append({"label": "oep_location", "oep": hex(oep),
                     "module_base": hex(base) if base is not None else None,
                     "module_size": hex(mod_size or 0),
                     "in_module": oep_in_module})
    dump_kind = "module"
    dump_source: str | None = None
    heap_info: dict | None = None
    dr: dict = {}
    # Hoisted: the IAT-rebuild escalation below appends to it on the in-module
    # path, and both branches report it. It used to be initialised inside the
    # `if not oep_in_module:` branch only, so the ORDINARY module-dump path
    # - the one that actually succeeds - raised
    #   UnboundLocalError: imp_modes_tried
    # the moment x32dbg really loaded a PE32 sample (2026-10-06, P1-F1
    # verification). Latent until then: every 32-bit run died at the OEP.
    imp_modes_tried: list[int] = []
    if not oep_in_module:
        # heap-OEP: dump the committed region containing the OEP
        heap_info = _dump_heap_region(xc, oep, dump_path)
        evidence.append({"label": "heap_dump",
                         **{k: heap_info.get(k) for k in
                            ("ok", "region", "truncated", "error")}})
        if not heap_info.get("ok"):
            return {"ok": False,
                    "error": f"heap DumpMemory failed: {heap_info.get('error')}",
                    "oep": hex(oep), "oep_target": oep_res.get("target"),
                    "dump_kind": "heap", "heap_region": heap_info.get("region"),
                    "method": oep_res.get("method", "oep_by_section"),
                    "attempts": oep_res.get("attempts"),
                    "diagnostics": _debugger_diagnostics(xc),
                    "imp_modes_tried": imp_modes_tried,
                    "evidence": evidence}
        dump_kind = "heap"
        dump_source = "dumpmemory_heap"
    else:
        # Module image. Preferred artifact: pe-sieve /imp REBUILDS the
        # ImportTable from the in-memory IATs (Scylla class) — verified 291
        # imports vs 0 for the savedata dump, which makes the image parseable
        # by static tooling. savedata DumpModule stays the fallback; the
        # better-parse dump wins.
        savedata_path = dump_path
        pesieve_path = f"{vm_dir}\\{stem}_pesieve_unpacked.exe"
        pid = _parse_state(xc.get_state()).get("pid")
        ps_res: dict = {}
        ps_parse: dict = {}
        if pid:
            # IAT rebuild escalation: /imp 1 (in-memory IAT) then 3/4/5
            # (build the ImportTable from scratch from found IATs) until the
            # dump parses with imports. pe-sieve documents 3/4/5 as R0/R1/R2.
            for _m in (1, 3, 4, 5):
                imp_modes_tried.append(_m)
                ps_res = _pesieve_imp_dump(xc, stem, pid, pesieve_path,
                                           imp_mode=_m)
                evidence.append({"label": "pesieve_imp", "imp_mode": _m,
                                 **{k: ps_res.get(k) for k in
                                    ("ok", "imp_rec_result", "dump_mode",
                                     "module_file", "error")}})
                if not ps_res.get("ok"):
                    err = str(ps_res.get("error") or "").lower()
                    # Stop only when there is nothing to escalate (no dump
                    # produced / pe-sieve missing). An invalid /imp mode or a
                    # failed rebuild must fall through to the next mode.
                    if ("no dump" in err or "winerror 2" in err
                            or "cannot find the file" in err):
                        break
                    continue
                ps_parse = _dump_parse_check(pesieve_path)
                if ps_parse.get("parses") and int(ps_parse.get("imports") or 0) > 0:
                    break
        module = _resolve_module_name(xc, name, stem)
        evidence.append({"label": "dump_module_name", "module": module,
                         "dump_path": savedata_path})
        attempts_names = [module]
        if stem and stem != module:
            attempts_names.append(stem)  # compatibility fallback form
        for cand in attempts_names:
            dr = xc.dump_module(cand, savedata_path)
            if dr.get("ok"):
                break
            time.sleep(2)  # session may need a beat after the OEP pause
            dr = xc.dump_module(cand, savedata_path)
            if dr.get("ok"):
                break
        savedata_ok = bool(dr.get("ok"))
        ps_imports = int(ps_parse.get("imports") or 0)
        if ps_res.get("ok") and ps_parse.get("parses") and ps_imports > 0:
            dump_path, dump_source = pesieve_path, "pesieve_imp"
        elif savedata_ok:
            dump_path, dump_source = savedata_path, "dumpex_savedata"
        elif ps_res.get("ok"):
            dump_path, dump_source = pesieve_path, "pesieve_imp"
        else:
            return {"ok": False,
                    "error": (f"DumpModule failed: {dr.get('error')}; "
                              f"pe-sieve: {ps_res.get('error')}"),
                    "oep": hex(oep),
                    "oep_target": oep_res.get("target"),
                    "dump_kind": "module",
                    "method": oep_res.get("method", "oep_by_section"),
                    "attempts": oep_res.get("attempts"),
                    "diagnostics": _debugger_diagnostics(xc),
                    "evidence": evidence}
        evidence.append({"label": "dump_choice", "source": dump_source,
                         "pesieve_parse": ps_parse, "savedata_ok": savedata_ok,
                         "pesieve_imp_result": ps_res.get("imp_rec_result"),
                         "imp_modes_tried": imp_modes_tried})
    evidence.append({"label": "dumped", "dump_path": dump_path,
                     "kind": dump_kind, "source": dump_source,
                     "dump": (dr.get("result") if dump_kind == "module"
                              else (heap_info or {}).get("region"))})

    # dump sanity: does the image parse, and are imports present? A Scylla
    # rebuild is NOT scriptable on this image (OllyDumpEx is GUI-only), so
    # record it honestly instead of claiming a clean artifact.
    if dump_kind == "module" and dump_source == "dumpex_savedata":
        # x64dbg's savedata fallback is ASYNC — wait for the file to land
        _wait_for_file(str(dump_path), 15)
    dump_parse = _dump_parse_check(dump_path)
    rebuild_hint = None
    # ONLY claim "imports missing" when pefile actually ran and said so. When
    # the probe could not run (no pefile on the control plane, no reachable VM)
    # the old code reported parses=False and told the consumer to go and rebuild
    # a perfectly good dump (code audit 2026-10-06).
    if dump_parse.get("checked") and (not dump_parse.get("parses")
                                      or not dump_parse.get("imports")):
        rebuild_hint = ("imports missing/unparsable — Scylla-style rebuild "
                        "required (OllyDumpEx plugin on the VM console); "
                        "static re-analysis of this dump is degraded")
    elif not dump_parse.get("checked"):
        rebuild_hint = None
    evidence.append({"label": "dump_parse", **dump_parse,
                     "rebuild_hint": rebuild_hint})

    # 3+4. static re-analysis of BOTH images + compare (Malcat MCP).
    # Malcat MCP binds localhost on the VM — the SSH-exec bridge is the
    # only control-plane-safe transport. FAIL CLOSED: a vacuous compare of
    # two empty results previously passed as ok (fixed 2026-09-03).
    try:
        from winre.remote_driver import malcat_remote_call
        ro = malcat_remote_call("analyse_file", {"path": sample})
        rn = malcat_remote_call("analyse_file", {"path": dump_path})
        if not ro.get("ok") or not rn.get("ok"):
            return {"ok": False,
                    "error": f"malcat re-analysis failed: "
                             f"orig={ro.get('error')} new={rn.get('error')}",
                    "oep": hex(oep), "dump_path": dump_path,
                    "dump_kind": dump_kind, "dump_parse": dump_parse,
                    "rebuild_hint": rebuild_hint,
                    "method": oep_res.get("method", "oep_by_section"),
                    "attempts": oep_res.get("attempts"),
                    "oep_target": oep_res.get("target"),
                    "evidence": evidence}
        orig = ro.get("result") or {}
        new = rn.get("result") or {}
    except Exception as e:
        return {"ok": False, "error": f"malcat re-analysis failed: {e}",
                "oep": hex(oep), "dump_path": dump_path,
                "dump_kind": dump_kind, "dump_parse": dump_parse,
                "rebuild_hint": rebuild_hint,
                "method": oep_res.get("method", "oep_by_section"),
                "attempts": oep_res.get("attempts"),
                "oep_target": oep_res.get("target"),
                "evidence": evidence}

    def _verdict(a: dict) -> str:
        v = a.get("verdict") or a.get("summary") or {}
        if isinstance(v, dict):
            return str(v.get("verdict") or v.get("label") or "unknown")
        return str(v or "unknown")

    orig_v, new_v = _verdict(orig), _verdict(new)
    # Conclusive only with a known verdict or a positive anomaly delta; two
    # "unknown" sides (or no new anomalies) is an inconclusive compare and
    # must not be presented as a validated artifact.
    known = {"malicious", "benign", "suspicious"}
    orig_an = len(orig.get("anomalies") or [])
    new_an = len(new.get("anomalies") or [])
    conclusive = (orig_v in known or new_v in known
                  or new_an > orig_an)
    comparison = {
        "original_verdict": orig_v,
        "unpacked_verdict": new_v,
        "verdicts_match": (orig_v == new_v) and (orig_v in known),
        "vacuous_compare": (orig_v == "unknown" and new_v == "unknown"),
        "comparison_inconclusive": not conclusive,
        "original_anomalies": orig_an,
        "unpacked_anomalies": new_an,
        "anomaly_delta": new_an - orig_an,
    }
    evidence.append({"label": "compare", **comparison})
    common = {"ok": True, "oep": hex(oep), "dump_path": dump_path,
              "entrypoint": oep_res.get("entrypoint"),
              "dump_kind": dump_kind,
              "dump_source": dump_source,
              "heap_region": (heap_info or {}).get("region"),
              "dump_parse": dump_parse,
              "rebuild_hint": rebuild_hint,
              "comparison": comparison,
              "artifact": {"dump_path": dump_path,
                           "kind": dump_kind,
                           "source": dump_source,
                           "comparison_conclusive": conclusive,
                           "dump_parses": bool(dump_parse.get("parses")),
                           "imports": dump_parse.get("imports"),
                           "rebuild_hint": rebuild_hint},
              "method": oep_res.get("method", "oep_by_section"),
              "attempts": oep_res.get("attempts"),
              "oep_target": oep_res.get("target"),
              "imp_modes_tried": imp_modes_tried,
              "evidence": evidence}
    notes: list[str] = []
    if not conclusive:
        notes.append("compare inconclusive (no known verdict / anomaly delta)")
    if rebuild_hint:
        notes.append(rebuild_hint)
    if notes:
        return {**common, "note": "; ".join(notes)}
    return common


if __name__ == "__main__":
    import argparse
    from winre.mcp.x64dbg_manager import ensure_mcp, teardown
    from winre.remote_driver import flare_cfg

    ap = argparse.ArgumentParser(description="x64dbg debug-loop scenarios")
    ap.add_argument("scenario", choices=["ep_break", "oep_by_section", "oep_by_esp",
                                         "wpm_dump", "crypt_dump",
                                         "write_bp_trace",
                                         "agentic_unpack", "api_loop"])
    ap.add_argument("sample", help="VM path e.g. C:\\samples\\foo.exe")
    ap.add_argument("--api", default="WriteProcessMemory")
    ap.add_argument("--dump-dir", default=None, help="where to write dumped buffers (host path)")
    ap.add_argument("--keep", action="store_true",
                    help="keep x64dbg + sample alive after the scenario "
                         "(default: neat teardown)")
    args = ap.parse_args()

    ok, info = ensure_mcp()
    if not ok:
        print("x64dbg MCP not available:", info)
        raise SystemExit(1)
    host = flare_cfg()["host"]
    xc = X64DbgClient(host=host)
    fn = {"ep_break": ep_break, "oep_by_section": oep_by_section,
          "oep_by_esp": oep_by_esp,
          "wpm_dump": wpm_dump, "crypt_dump": crypt_dump,
          "write_bp_trace": write_bp_trace,
          "agentic_unpack": agentic_unpack,
          "api_loop": api_loop}[args.scenario]
    res = None
    try:
        if args.scenario == "api_loop":
            res = fn(args.sample, args.api, xc)
        elif args.scenario in ("wpm_dump", "crypt_dump"):
            res = fn(args.sample, xc, dump_dir=args.dump_dir)
        else:
            res = fn(args.sample, xc)
    finally:
        if not args.keep:
            # neat closure: terminate the debuggee and close the GUI — the
            # scenario must not leave a halted malware process behind
            t = teardown()
            print(f"[teardown] stopped={t.get('stopped')} "
                  f"exited={t.get('exited')} killed={t.get('killed')}")
    import json as _json
    print(_json.dumps({k: v for k, v in (res or {}).items() if k != "evidence"},
                      indent=2, default=str))
    print(f"evidence pauses: {len((res or {}).get('evidence') or [])}")
