"""winre.debug.session — submodule of winre.debug_loops (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403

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

