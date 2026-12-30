"""winre.tools_agent.loop — submodule of winre.agentic (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403
from winre.budget import BudgetExceeded, RunBudget

def run_langgraph_deep_dive(sample_name: str, sha: str, *,
                            max_steps: int = 28,
                            log_dir: Path | None = None,
                            dry: bool = False,
                            dynamic: bool = False,
                            available_tools: "Sequence[str] | None" = None,
                            mode: str = "remote",
                            quick: dict | None = None,
                            remote_sample: str | None = None,
                            budget: RunBudget | None = None) -> dict:
    """Run the LangGraph ReAct agent over the static toolset.

    available_tools: optional subset filter (commercial-optional tools are
    stripped by the caller when absent on the VM, e.g. Malcat).

    quick: optional quick-stage dict — a compact brief is injected into the
    opening message so the agent verifies rather than re-discovers.

    Set dynamic=True to also expose the bounded x64dbg debug-loop tools
    (oep/wpm_dump/crypt_dump/unpack). They run inside the VM snapshot and
    are deterministic primitives — the LLM only composes them.

    Returns {"verdict": ..., "source": "llm_judge"|"deterministic_fallback",
             "history": [...], "llm_analysis": text}
    """
    from langchain_openai import ChatOpenAI
    from langgraph.prebuilt import create_react_agent
    from langchain_core.tools import StructuredTool
    from langchain_core.messages import HumanMessage
    from winre import llm_client

    cfg = remote_driver.flare_cfg()
    r_budget = budget or RunBudget.from_env(scope="deep_agent")
    registry = ToolRegistry(sample_name, sha, cfg, mode=mode,
                            remote_sample=remote_sample)

    # ---- the debugger is PART OF THE CONTRACT, not a planner's whim --------
    #
    # The defect this closes: --agentic-dbg exposed the bounded x64dbg tools to
    # the planner but never started the debugger. The only code that launches
    # the x64dbg MCP server lives INSIDE a tool call (_dbg_gate), so a planner
    # that did not pick a debug tool left the server down - and with it down
    # there was nothing to pick. The mode was circular: the real run recorded
    # 17 turns, one windbg call, zero x64dbg calls, and a pack whose dbg_ensure
    # was null while ports 9094/9095 were dead.
    #
    # In agentic-dbg mode the debugger does not get a veto. It is started
    # here, before the planner sees a single tool, on the VM snapshot, and the
    # outcome is journaled so a pack can tell "the debugger was never
    # available" (a product defect) from "the agent declined it".
    dbg_preflight: dict | None = None
    if dynamic and mode == "remote":
        try:
            gate = registry._dbg_gate()
            info = getattr(registry, "_dbg_ensure_info", None)
            if gate and gate.get("error"):
                dbg_preflight = {"ok": False, "error": gate["error"]}
            elif isinstance(info, dict):
                dbg_preflight = {"ok": True, **{
                    k: info.get(k) for k in
                    ("arch", "debugger", "exe", "already_up", "launched",
                     "replaced_wrong_arch", "port")
                    if info.get(k) is not None}}
            else:
                # autostart disabled: say so plainly up front rather than
                # letting the agent discover it one failed tool call at a time
                dbg_preflight = {
                    "ok": False,
                    "error": "x64dbg MCP was not started: "
                             "remote_driver.mcp_autostart_enabled() is "
                             "False. Set WINRE_MCP_AUTOSTART=1 for "
                             "agentic-dbg runs."}
        except Exception as e:
            dbg_preflight = {"ok": False, "error": f"{type(e).__name__}: {e}"}

    history: list[dict] = []
    findings: dict[str, Any] = {}
    state = {"calls": 0, "redundant": 0, "seen": set(), "chars": 0}
    budget = max(10, int(max_steps) * 2)
    budget_chars = _ctx_budget_chars()
    managed = _is_managed_quick(quick)
    debug_terminal_recorded = False

    def _budget_stop(where: str, **extra) -> dict:
        return {
            "verdict": None, "source": "deterministic_fallback",
            "history": history,
            "llm_analysis": f"wall-clock budget exhausted before {where}",
            "fallback_reason": f"wall_clock_budget: {where}",
            "budget_exhausted": True, "reason_code": "wall_clock_budget",
            "error": f"wall-clock budget exhausted before {where}",
            "budget": r_budget.as_dict(),
            "packed_signal": extra.get("packed_signal"),
            "unpack_prepass": extra.get("unpack_prepass"),
            "windbg_dump": extra.get("windbg_dump"),
            "dbg_ensure": extra.get("dbg_ensure"),
            "llm_roles": _llm_roles(),
            "capability_census": None,
            "tool_failures": [],
        }

    # The readiness gate is a required input to verdict calibration, so it
    # cannot depend on the planner choosing to call it. Run it once before
    # the agent sees the sample and record its structured outcome for audit.
    if r_budget.expired():
        return _budget_stop("decrypt_gate preflight")
    try:
        readiness_gate = registry.call("decrypt_gate", {})
    except Exception as e:
        readiness_gate = {"status": "failed", "reason_code": "tool_exception",
                          "error": f"decrypt_gate failed: {str(e)[:180]}"}
    history.append({"step": len(history) + 1, "tool": "decrypt_gate",
                    "args": {}, "result": readiness_gate,
                    "reason": "mandatory deterministic analysis-readiness preflight"})
    findings["decrypt_gate_preflight"] = readiness_gate
    state["calls"] += 1
    state["seen"].add(json.dumps(("decrypt_gate", {}), sort_keys=True,
                                 default=str))

    # PE parsing is also a required static capability. Run it before the
    # planner so a final verdict cannot conceal that the core format analysis
    # was skipped.
    if r_budget.expired():
        return _budget_stop("pe_parse preflight",
                            **{"packed_signal": _packer_signal(quick)})
    try:
        pe_parse_preflight = registry.call("pe_parse", {})
    except Exception as e:
        pe_parse_preflight = {"status": "failed", "reason_code": "tool_exception",
                              "error": f"pe_parse failed: {str(e)[:180]}"}
    history.append({"step": len(history) + 1, "tool": "pe_parse",
                    "args": {}, "result": pe_parse_preflight,
                    "reason": "mandatory deterministic PE parse preflight"})
    findings["pe_parse_preflight"] = pe_parse_preflight
    state["calls"] += 1
    state["seen"].add(json.dumps(("pe_parse", {}), sort_keys=True,
                                 default=str))

    # Capa is part of the required static evidence contract. Do not leave this
    # deterministic operation to the planner: an otherwise successful agentic
    # run could omit it and fail the quality gate after producing a verdict.
    if r_budget.expired():
        return _budget_stop("capa preflight",
                            **{"packed_signal": _packer_signal(quick)})
    try:
        capa_preflight = registry.call("capa", {})
    except Exception as e:
        capa_preflight = {"status": "failed", "reason_code": "tool_exception",
                          "error": f"capa failed: {str(e)[:180]}"}
    history.append({"step": len(history) + 1, "tool": "capa",
                    "args": {}, "result": capa_preflight,
                    "reason": "mandatory deterministic capa evidence preflight"})
    findings["capa_preflight"] = capa_preflight
    state["calls"] += 1
    state["seen"].add(json.dumps(("capa", {}), sort_keys=True,
                                 default=str))

    # Ghidra is in the required capability set (see the census), so it must
    # be ATTEMPTED before the planner as well: an agentic run whose plan
    # happened not to include the Ghidra query produced a verdict without
    # the function census and failed the quality gate afterwards. The
    # planner may still use Ghidra for more; this guarantees the required
    # capability is exercised and its outcome recorded either way.
    ghidra_preflight_args = {
        "sql": "SELECT name, addr AS address, size FROM funcs ORDER BY size DESC LIMIT 20",
        "max_rows": 20,
    }
    if r_budget.expired():
        return _budget_stop("ghidra_query preflight",
                            **{"packed_signal": _packer_signal(quick)})
    try:
        ghidra_preflight = registry.call("ghidra_query", ghidra_preflight_args)
    except Exception as e:
        ghidra_preflight = {"status": "failed", "reason_code": "tool_exception",
                            "error": f"ghidra_query failed: {str(e)[:180]}"}
    history.append({"step": len(history) + 1, "tool": "ghidra_query",
                    "args": ghidra_preflight_args, "result": ghidra_preflight,
                    "reason": "mandatory deterministic Ghidra census preflight"})
    findings["ghidra_query_preflight"] = ghidra_preflight
    state["calls"] += 1
    state["seen"].add(json.dumps(("ghidra_query", ghidra_preflight_args),
                                 sort_keys=True, default=str))

    def _debug_run_record() -> dict:
        calls = [h for h in history if h.get("tool") in {
            "x64dbg_oep", "x64dbg_wpm_dump", "x64dbg_crypt_dump",
            "x64dbg_unpack", "x64dbg_write_bp_trace",
            "x64dbg_run_window"}]
        if not dynamic:
            return {"requested": False, "attempted": False,
                    "status": "not_requested", "applicability": "not_requested",
                    "target": {"sha256": sha, "sample_name": sample_name},
                    "evidence": [], "limitations": []}
        if managed:
            return {"requested": True, "attempted": False,
                    "status": "not_applicable", "applicability": "managed_dotnet",
                    "target": {"sha256": sha, "sample_name": sample_name},
                    "evidence": [],
                    "limitations": ["native x64dbg debug loops do not apply to this managed sample"]}
        evidence = []
        successes = 0
        for h in calls:
            result = h.get("result") if isinstance(h.get("result"), dict) else {}
            if result.get("ok") is True:
                successes += 1
            # Keep the terminal summary reviewable and bounded; the full
            # result remains in the history entry it cites.
            detail = {k: result.get(k) for k in (
                "ok", "status", "oep", "entrypoint", "oep_target", "method", "hits", "hit",
                "dump_path", "dump_kind", "dump_source", "rebuild_hint",
                "error", "reason_code", "requested_seconds", "observed_seconds",
                "exit_observed", "natural_exit_observed", "completion_reason",
                "pause_count", "stopped_after_window",
                "final_state") if k in result}
            evidence.append({"tool": h.get("tool"), "step": h.get("step"),
                             "source_ref": f"deep.json#/agent/history/{h.get('step')}",
                             "result": detail})
        if not calls:
            status = "failed"
            reason = "debug was requested but no x64dbg operation was attempted"
        elif successes:
            status = "completed"
            reason = None
        else:
            status = "failed"
            reason = "all attempted x64dbg operations failed or were blocked"
        target_path = (getattr(registry, "_dbg_sample_path", None)
                       or remote_sample or sample_name)
        return {
            "requested": True, "attempted": bool(calls), "status": status,
            "applicability": "applicable",
            "target": {"sha256": sha, "sample_name": sample_name,
                       "staged_path": target_path,
                       "debugger": (dbg_ensure or {}).get("debugger"),
                       "arch": (dbg_ensure or {}).get("arch")},
            "startup": dbg_ensure, "evidence": evidence,
            "successful_operations": successes,
            "limitations": ([reason] if reason else []) + [
                "zero breakpoint hits can be a valid observation; they do not prove behavior is absent",
                "ETW records process starts and stops only; it does not cover file, registry, network, or memory activity",
            ],
        }

    def _capability_fields() -> dict:
        from ..capabilities import census
        nonlocal debug_terminal_recorded
        debug_run = _debug_run_record()
        required = None
        if dynamic and not managed:
            required = ("pe_parse", "decrypt_gate", "capa", "ghidra_query",
                        "debug_run")
        if dynamic and not debug_terminal_recorded:
            # The synthetic terminal invocation makes a requested but skipped
            # debug capability visible to the same capability/audit contract.
            history.append({"step": len(history) + 1, "tool": "debug_run",
                            "args": {"requested": True},
                            "result": {"ok": debug_run["status"] == "completed",
                                       "status": debug_run["status"],
                                       "reason_code": "debug_" + debug_run["status"],
                                       "error": (debug_run.get("limitations") or [None])[0]},
                            "reason": "debug terminal record"})
            debug_terminal_recorded = True
        report = census(history,
                        required_tools=required or ("pe_parse", "decrypt_gate",
                                                    "capa", "ghidra_query"),
                        budget_exhausted=state["calls"] >= budget)
        return {"capability_census": report,
                "tool_failures": report["required_failures"],
                "debug_run": debug_run}

    def _budget_note() -> str:
        remaining = budget - state["calls"]
        if remaining <= 0:
            return "\n[BUDGET] tool budget exhausted — submit your final answer now."
        if remaining <= 3:
            return (f"\n[FINALIZE NOW] {remaining} tool call(s) left — stop "
                    f"investigating and submit your final verdict JSON.")
        return ""

    def _make(name: str) -> StructuredTool:
        model = _ARG_MODELS.get(name, EmptyArgs)

        def _runner(**kwargs):
            sig = json.dumps((name, kwargs), sort_keys=True, default=str)
            if sig in state["seen"]:
                state["redundant"] += 1
                history.append({"step": len(history) + 1, "tool": name, "args": kwargs,
                                "reason": "redundant, skipped"})
                return ("[REDUNDANT] identical call already made — reuse earlier "
                        "output." + _budget_note())
            if r_budget.expired():
                state["budget_exhausted"] = True
                history.append({"step": len(history) + 1, "tool": name,
                                "args": kwargs,
                                "reason": "wall-clock budget exhausted; call skipped"})
                return ("[BUDGET] wall-clock budget exhausted — stop "
                        "investigating and submit your final answer now.")
            state["seen"].add(sig)
            state["calls"] += 1
            result = registry.call(name, kwargs)
            history.append({"step": len(history) + 1, "tool": name, "args": kwargs,
                            "result": result})
            findings[f"{name}_{len(history)}"] = result
            # full-context policy: send as much of the raw tool result as the
            # model window allows (was a hard 2000-char cap)
            payload = json.dumps(result, default=str)
            remaining = max(0, budget_chars - int(state.get("chars") or 0))
            if not remaining:
                return ("[BUDGET] evidence context exhausted; the full tool result "
                        "is preserved in the run artifacts. Submit your final "
                        "answer from the evidence already supplied.")
            cap = min(240_000, remaining)
            sent = _truncate(payload, cap)
            state["chars"] = int(state.get("chars") or 0) + len(sent)
            return sent + _budget_note()

        _runner.__name__ = name
        _runner.__doc__ = f"Run tool `{name}` on the current sample."
        return StructuredTool.from_function(func=_runner, name=name,
                                            description=_runner.__doc__,
                                            args_schema=model)

    # These deterministic required operations already ran as preflight; do not
    # spend planner turns repeating them.
    names = [name for name in TOOL_NAMES
             if name not in {"decrypt_gate", "pe_parse", "capa"}]
    if available_tools is not None:
        names = [n for n in names if n in set(available_tools)]
    tools = [_make(n) for n in names]
    dyn_names = list(DYNAMIC_TOOL_NAMES)
    if managed:
        # native OEP/unpack primitives do not apply to managed assemblies
        dyn_names = [n for n in dyn_names
                     if n not in ("x64dbg_oep", "x64dbg_unpack",
                                  "x64dbg_crypt_dump")]
    dyn_note = ""
    if dynamic:
        tools += [_make(n) for n in dyn_names]
        dyn_note = """
Dynamic debugger tools (x64dbg in the VM snapshot — bounded primitives):
x64dbg_oep (find unpack OEP), x64dbg_wpm_dump (capture process-injected
buffers), x64dbg_crypt_dump (capture pre/post-decrypt buffers),
x64dbg_write_bp_trace (HW write-BP on the module header -> who wrote it:
memory-source of the unpacker write — use for multi-stage unpack where a
single OEP is misleading),
x64dbg_unpack (full OEP->dump compare in one call — prefer this for
packed samples over composing primitives yourself).
Debugger discipline: prefer x64dbg_unpack for packed binaries; keep hit
counts small (<=3); every dynamic claim needs a dump/evidence field; if a
dynamic tool errors, fall back to static — do not retry more than once.
The pipeline performs one deterministic OEP/unpack probe, resumes the target
for a bounded 30-second observation window, then stops it before the ETW
process observer closes. Do not start another sample session. After the
deterministic execution starts, guest-side static tools are refused and any
returned debugger evidence is tagged dirty_plane; do not cite dirty-plane
results as clean static evidence.
"""

    # packer-signal routing (W1): deterministic-first — when quick evidence
    # says packed, run the unpack primitive BEFORE the agent instead of
    # hoping the LLM picks it (0/14 calls on a packed sample happened).
    packed_sig = _packer_signal(quick)
    registry.packed_signal = packed_sig
    unpack_prepass: dict | None = None
    debug_prepass: dict | None = None
    if dynamic and packed_sig and not managed:
        try:
            r = registry.call("x64dbg_unpack", {})
        except Exception as e:
            r = {"error": str(e)[:200]}
        history.append({"step": len(history) + 1, "tool": "x64dbg_unpack",
                        "args": {}, "result": r,
                        "reason": "packer-signal deterministic route"})
        findings[f"x64dbg_unpack_{len(history)}"] = r
        state["calls"] += 1
        state["seen"].add(json.dumps(("x64dbg_unpack", {}), sort_keys=True))
        unpack_prepass = {k: r.get(k) for k in
                          ("ok", "oep", "entrypoint", "dump_path", "comparison", "note",
                           "error", "method", "attempts", "diagnostics",
                           "oep_target", "dump_kind", "dump_source",
                           "heap_region", "dump_parse", "rebuild_hint",
                           "imp_modes_tried", "artifact", "evidence", "fallback_trace",
                           "fallback_summary")
                          if k in r}
    elif dynamic and not managed:
        # `agentic-dbg` promises a debugger-assisted run. Merely starting the
        # x64dbg MCP server left the mode silently static whenever the planner
        # did not choose a debugger tool (observed live: x32dbg launched, zero
        # x64dbg calls, ETW never saw the target). For an unpacker signal the
        # full unpack prepass above is the one execution. Otherwise, make one
        # bounded OEP probe before the planner so the target is actually
        # loaded and run under the debugger and the concurrent ETW observer
        # can correlate its process lifetime.
        try:
            r = registry.call("x64dbg_oep", {})
        except Exception as e:
            r = {"ok": False, "error": f"{type(e).__name__}: {str(e)[:200]}"}
        debug_prepass = {k: r.get(k) for k in
                         ("ok", "status", "method", "oep", "entrypoint", "error")
                         if k in r}
        history.append({"step": len(history) + 1, "tool": "x64dbg_oep",
                        "args": {}, "result": r,
                        "reason": "agentic-dbg deterministic load/OEP probe"})
        findings[f"x64dbg_oep_{len(history)}"] = r
        state["calls"] += 1
        state["seen"].add(json.dumps(("x64dbg_oep", {}), sort_keys=True))

    if dynamic and not managed:
        # The OEP/unpack probe normally leaves the target paused at the entry
        # point or first unpacked instruction. Continue it for a fixed window
        # while the independent ETW observer is active, then stop it before
        # ETW collection closes. This makes agentic-dbg a real execution pass
        # even when a plain, non-packed image has no later unpack OEP.
        try:
            r = registry.call("x64dbg_run_window", {})
        except Exception as e:
            r = {"ok": False, "status": "failed",
                 "reason_code": "debug_window_exception",
                 "error": f"{type(e).__name__}: {str(e)[:200]}"}
        history.append({"step": len(history) + 1,
                        "tool": "x64dbg_run_window", "args": {},
                        "result": r,
                        "reason": "mandatory bounded debugger observation window"})
        findings[f"x64dbg_run_window_{len(history)}"] = r
        state["calls"] += 1
        state["seen"].add(json.dumps(("x64dbg_run_window", {}), sort_keys=True))
        # From here on the guest has executed the sample: refuse guest-side
        # static tools from the planner (dirty-plane boundary, P1-6).
        try:
            registry.dirty_guest = True
        except Exception:
            pass
    # Which debugger actually served the unpack? x32dbg for a PE32 image,
    # x64dbg otherwise (P1-F1). Recorded so a pack is self-describing: if the
    # flavour were wrong the OEP failure would be otherwise indistinguishable
    # from a genuine "sample refused to unpack".
    dbg_ensure: dict | None = dbg_preflight or None
    try:
        _i = getattr(registry, "_dbg_ensure_info", None)
        if isinstance(_i, dict):
            dbg_ensure = {k: _i.get(k) for k in
                          ("arch", "debugger", "exe", "already_up",
                           "launched", "replaced_wrong_arch", "port", "error")
                          if _i.get(k) is not None}
    except Exception:
        dbg_ensure = None

    packer_note = _packer_note(packed_sig, unpack_prepass, dynamic)
    debug_note = ""
    if debug_prepass is not None:
        debug_note = (
            "\nDEBUG PREFLIGHT: deterministic x64dbg load/entrypoint observation "
            "already ran before the planner: "
            f"{json.dumps(debug_prepass, default=str)[:2000]}. "
            "Use this result as evidence and do not repeat the same probe.")
    if managed:
        packer_note = ("\nPACKER SIGNAL (managed): packer/compression signals on a "
                       ".NET assembly do NOT route to native unpack - use "
                       "dotnet_analyze for IL/metadata and windbg for dumps.")

    # WinDbg dump analysis is owned by the host post-pull/rebuild path
    # (winre.analysis), never by a dbg-time deterministic stub: at deep time no
    # detonation minidump exists, and the old call injected an inapplicable
    # tool record into history. Keep the key as None for contract stability.
    windbg_dump: dict | None = None
    windbg_note = ""
    if dynamic:
        try:
            registry.dirty_guest = True
        except Exception:
            pass

    if dry:
        # no LLM — deterministic fallback stub (the unpack prepass, if any,
        # still ran and is recorded in the history)
        return {"verdict": None, "source": "deterministic_fallback",
                "history": history, "llm_analysis": None, "dry": True,
                "packed_signal": packed_sig, "unpack_prepass": unpack_prepass,
                "windbg_dump": windbg_dump, "dbg_ensure": dbg_ensure,
                "llm_roles": _llm_roles(), **_capability_fields()}

    api_key = os.environ.get("WINRE_LLM_API_KEY", "")
    api_url = (os.environ.get("WINRE_LLM_BASE_URL", "http://127.0.0.1:8000/v1")
               ).rstrip("/")
    if api_url.endswith("/chat/completions"):
        api_url = api_url[: -len("/chat/completions")]
    if not api_key and "127.0.0.1" not in api_url:
        return {"verdict": None, "source": "deterministic_fallback",
                "history": history,
                "llm_analysis": "WINRE_LLM_API_KEY not set for remote endpoint",
                "packed_signal": packed_sig, "unpack_prepass": unpack_prepass,
                "windbg_dump": windbg_dump, "dbg_ensure": dbg_ensure,
                "llm_roles": _llm_roles(), **_capability_fields()}

    try:
        _max_out = int(os.environ.get("WINRE_LLM_MAX_OUTPUT_TOKENS", "32768"))
    except ValueError:
        _max_out = 32768
    # Role separation (RevAI handoff item 7): the ReAct tool loop is the
    # call-heavy/token-heavy role, the final judge is the judgment role. Both
    # default to WINRE_LLM_MODEL; WINRE_LLM_PLANNER_MODEL /
    # WINRE_LLM_VERDICT_MODEL pin them independently. Resolved ONLY through
    # llm_client.roles() — no role variable is read here.
    llm_roles = _llm_roles()
    _mk = lambda role: ChatOpenAI(          # noqa: E731 - one-line factory
        model=llm_roles[role], api_key=api_key or "none",
        base_url=api_url, temperature=llm_client.request_temperature(default=0.0),
        **llm_client.chat_openai_options(_max_out, api_url))
    llm = _mk("planner")        # tool selection / investigation
    judge = _mk("judgment")     # verdict + finalize pass
    system_prompt = f"""You are an agentic malware reverse-engineering assistant on a Windows
FlareVM analysis pipeline. Sample: {sample_name} (SHA {sha[:16]}).

Known SQL schemas (do NOT waste turns discovering them — query directly):
Ghidra: funcs(name, addr, size) - the column is addr, there is NO
  'address' column (alias it yourself: SELECT addr AS address). imports
  (name,module/name,library), strings(content,addr); LIMIT small (25).
IDA: funcs(name, addr, size, prototype, arg_count, calling_conv) - the
  column is addr, there is NO 'address' column. imports(name,module),
  strings(content,addr), segments, names. Use LIMIT 20. IDs are strings in
  most rows.
Malcat (only if reachable): analyse_file / fns_top_list / fn_decompile.

Static evidence tools (no args — call and read the JSON):
capa: ATT&CK-mapped capabilities (e.g. "encode data using XOR") — cite the
  capability name + attack technique. STRONG signal for verdicts.
pe_import_signals: import→ATT&CK high-signal map (pefile). NOT capa.
api_hash_resolver: detects runtime API-hash import resolvers (4-byte
  constants == hashes of API names, murmur/djb2/sdbm/fnv). signal=true =>
  anti-import-table; matched names reveal the resolved API surface.
floss: deobfuscated/stack strings — decoded strings often reveal config,
  URLs, mutexes the raw strings hide.
pe_parse: imports (per-DLL function lists), sections + entropy, digital
  signature (signed true/false) — packing = few imports + high entropy.
diec: packer/protector/compiler identification.
strings_tool: raw ASCII strings (may be garbage if packed).
yarascan: ruleset scan. `high_signal` = curated family-distinctive hits
  (the verdict floor applies). `auto_generated` = CADRE_v2_* auto rules:
  LEADS only - they routinely match legit tools, never decisive alone.
  `generic` = common API/DLL/DOS literals: noise, never lean on them.
  `packer_signal` = packer-family hits (expected on packed legit binaries).
xor_string_search: XOR/ROL/ADD encoded-string brute force — finds hidden
  config/URLs when plain strings are garbage.
speakeasy_emulate: Windows-native emulation — API calls/events WITHOUT
  executing the sample (static-adjacent behavioral evidence).
dotnet_analyze: .NET metadata + IL + C# decompile (for .NET samples).
ghidra_decompile: decompile one function (addr/FUN_ name/'entry') — use
  after finding a suspicious function via SQL.
ida_decompile: fetch IDA Pro 9.3 Hex-Rays C pseudocode from the `pseudocode`
  table (fast SQL lookup by hex addr or symbol name — preferred for Go/C++!).
pyc_analyze: CPython .pyc decompile/disassembly via pycdc/pycdas.
r2_decompile / upx_unpack / shellcode_extract / frida_static_probe:
  second-engine disasm, UPX -d unpack, shellcode+scdbg, hook candidates.
olevba_analyze / peepdf_analyze: Office/PDF triage (not for PE).
signature_match: crypto/stdlib/winapi function signature DBs (pass the
  function's imports/strings/constants from other tool output).
crypto_constants: crypto magic constants + AES S-box in exec sections ->
  crypto_identified tags (RC4/XTEA/SHA256/... leads for config extraction).
decrypt_gate: analysis-readiness gate — import-stripped + sparse strings +
  packer taxonomy. gate_decision='gate' (status='completed') means capa/string
  evidence is UNRELIABLE: do NOT lean a malicious verdict on capa clusters when gated.
The pipeline runs decrypt_gate deterministically before the planner and
supplies its result in the opening evidence brief. Treat that result as
authoritative; do not assume the gate passed if its output is missing or failed.
string_decode_emulate: encoded-config recovery (xor/add/sub/rol 1-2-byte +
  date-seeded keys) over high-entropy blobs -> plaintext config candidates.
rolling_xor: known-plaintext-guided rolling/date-seeded XOR keys (nested PE,
  compile-date seeds) — beats fixed-key bruteforce on loader-class samples.
mitigations: PE hardening catalog (ASLR/DEP/SEH/CFG). Weak signal only.
sink_sites: dangerous-API call sites with caller-function provenance (r2 + pefile IAT).
script_decode: script-stage deobfuscation (base64/deflate/fromcharcode) +
  embedded PE/shellcode flags for PS/JS/VBS/HTA delivery.
ioc_extract: wallets + defanged URLs + domains/IPs/emails from strings.
goresym_analyze: Go symbol recovery (fast 0.2s; invoke early on Go PEs, honest skip when not Go).
rtf_predecode: RTF container decode; embedded OLE2 -> then olevba.
z3_solve / angr_analyze: deobfuscation solvers — only for confirmed
  obfuscation (MBA/CFF), never first-line.

VERDICT METHOD (ACH): frame the verdict as competing hypotheses
(malicious | benign (tool/legit) | unknown). Weight the DIAGNOSTICITY of each piece
of evidence, not its volume. Explicitly try to DISPROVE your leading
hypothesis (e.g., is the C2 string actually a kill-switch? is the
high-entropy section a legitimate packer?). Protection/obfuscation alone
never proves malicious. Report which evidence you tried to disprove and
why it held.

Your job:
1. Ground the verdict first: pe_parse + capa + malcat_analyze
   (+ pe_import_signals). Then 1-3 targeted calls: ghidra/ida SQL for
   functions/strings, floss/xor_string_search when strings are garbage or CRT/compiler boilerplate,
   ghidra_decompile on the most suspicious function, speakeasy_emulate
   for behavioral confirmation.
   For Go PEs, invoke goresym_analyze + ida_decompile early for user symbols.
   DBG ORDERING: in agentic-dbg runs, invoke ALL needed static tools
   (yarascan, malcat_analyze, threat_intel, ioc_extract, ghidra_query,
   ida_decompile) BEFORE calling x64dbg_unpack or x64dbg_run_window, because
   execution locks the guest (dirty_guest_after_execution).
   Do not repeat identical calls — reuse earlier outputs.
2. When done, reply with a FINAL flat JSON object ONLY (no markdown, no extra
   prose) with keys: verdict (malicious/unknown/benign), confidence
   (high/medium/low), summary, key_evidence (list of strings).
Converge quickly: 3-6 tool calls is enough for triage. Cite concrete
tool/SQL evidence. Never claim behavior without tool output.
IDENTITY & MASQUERADE: VersionInfo/company metadata is trivially forged,
but so is every unsigned build - "unsigned + has VersionInfo" is NOT a
masquerade. A masquerade verdict needs identity mismatch PLUS decisive
behavioral evidence (C2/config, persistence, injection, crypto+exfil).
Malcat anomalies, packer hits, auto-generated CADRE_v2_* YARA leads and
high-signal imports alone never justify malicious.

KNOWN TOOLS: consult threat_intel early (signer + security-tool markers).
known_tool=true means dual-use behavior (debug/injection APIs, packing,
high entropy, credential-adjacent imports) is EXPECTED for that tool:
verdict must be benign (tool/legit) or unknown unless a curated family-exact YARA
hit or concrete malicious artifacts (C2 config, persistence, exfil) exist.
Kesakode/tool-tags in Malcat metadata corroborate known-tool identity.
BUDGET DISCIPLINE: limited tool calls; when a [BUDGET] note appears, converge
to your final answer immediately.
{dyn_note}{packer_note}{debug_note}{windbg_note}"""
    if r_budget.expired():
        return _budget_stop("planner start", packed_signal=packed_sig,
                            unpack_prepass=unpack_prepass,
                            windbg_dump=windbg_dump, dbg_ensure=dbg_ensure)
    agent = create_react_agent(llm, tools=tools, prompt=system_prompt)
    recursion_limit = max(24, int(max_steps) * 2 + 10)
    def _build_static_to_dbg_note() -> str:
        ev = (quick or {}).get("evidence") if isinstance(quick, dict) else {}
        if not isinstance(ev, dict):
            ev = {}
        hints: list[str] = []
        go = ev.get("goresym_analyze") or {}
        if isinstance(go, dict) and go.get("user_function_details"):
            items = [f"{d.get('name')}@{d.get('start')}" for d in go["user_function_details"][:8]
                     if isinstance(d, dict) and d.get("name")]
            if items:
                hints.append("Go user functions for BP/crypt_dump targeting: " + ", ".join(items))
        cc = ev.get("crypto_constants") or {}
        if isinstance(cc, dict) and cc.get("crypto_identified"):
            hints.append("Static crypto constants detected (" + ", ".join(cc["crypto_identified"][:6])
                         + ") — consider x64dbg_crypt_dump / x64dbg_wpm_dump!")
        pe = ev.get("pe") or ev.get("pe_parse") or {}
        if isinstance(pe, dict) and int(pe.get("overlay_bytes") or 0) > 0:
            hints.append(f"PE overlay present ({pe['overlay_bytes']} bytes at offset {pe.get('overlay_offset')}) — monitor ReadFile/unpack targets.")
        dc = ev.get("diec") or {}
        if isinstance(dc, dict) and dc.get("detects"):
            hints.append("DIE detections: " + ", ".join(str(x) for x in dc["detects"][:5]))
        if isinstance(unpack_prepass, dict):
            cmp_obj = unpack_prepass.get("comparison") or {}
            ut = cmp_obj.get("unpacked_triage") or {}
            if ut.get("import_count") or ut.get("persistence_markers"):
                hints.append(
                    f"Host-side unpacked dump triage: imports={ut.get('import_count', 0)}, "
                    f"strong_signals={ut.get('strong_signals') or []}, "
                    f"persistence_markers={(ut.get('persistence_markers') or [])[:6]}, "
                    f"unpacked_verdict={cmp_obj.get('unpacked_verdict')}"
                )
        return ("\nSTATIC-TO-DBG SEED HINTS:\n- " + "\n- ".join(hints) + "\n") if hints else ""

    static_dbg_note = _build_static_to_dbg_note() if dynamic else ""
    try:
        brief = _quick_brief(quick)
        result = agent.invoke(
            {"messages": [HumanMessage(content=(
                f"Analyze sample {sha}. Mandatory decrypt_gate preflight result: "
                f"{json.dumps(readiness_gate, default=str)[:12000]}\n"
                f"Mandatory pe_parse preflight result: "
                f"{json.dumps(pe_parse_preflight, default=str)[:12000]}\n"
                f"Mandatory capa preflight result: "
                f"{json.dumps(capa_preflight, default=str)[:12000]}\n"
                f"{brief}{static_dbg_note}{packer_note}{debug_note}{windbg_note}Use SQL + Malcat to "
                "deepen, then produce the final flat JSON verdict."))]},
            config={"recursion_limit": recursion_limit},
        )
    except Exception as e:
        return {"verdict": None, "source": "deterministic_fallback",
                "history": history, "llm_analysis": f"agent error: {e}",
                "packed_signal": packed_sig, "unpack_prepass": unpack_prepass,
                "windbg_dump": windbg_dump, "dbg_ensure": dbg_ensure,
                "llm_roles": _llm_roles(), **_capability_fields()}
    if state.get("budget_exhausted") or r_budget.expired():
        return _budget_stop("planner/tool loop", packed_signal=packed_sig,
                            unpack_prepass=unpack_prepass,
                            windbg_dump=windbg_dump, dbg_ensure=dbg_ensure)

    # parse final flat JSON from AI messages (newest first). Models wrap
    # verdicts in prose/fences, so try every {...} candidate, not just the
    # first-to-last span.
    import re as _re
    verdict = None
    llm_text = ""
    tool_dump = ""
    for msg in reversed(result.get("messages") or []):
        content = getattr(msg, "content", None)
        if isinstance(content, list):
            # tool-call content blocks — join text parts
            content = " ".join(
                str(p.get("text", "")) for p in content
                if isinstance(p, dict) and p.get("type") == "text")
        if not isinstance(content, str) or not content.strip():
            continue
        mtype = getattr(msg, "type", "")
        if not tool_dump and mtype == "tool":
            tool_dump = content.strip()[:120_000]
        if not llm_text and mtype not in ("human", "tool"):
            llm_text = content.strip()[:200_000]
        # A verdict may only come from the ASSISTANT's own message. Tool output
        # is evidence, not judgement: a tool payload carrying a nested
        # {"verdict": ...} object used to be parsed and promoted to this run's
        # verdict (code audit 2026-09-28, MEDIUM).
        if mtype == "tool":
            continue
        # strip code fences, then try each balanced {...} span
        text = _re.sub(r"```(?:json)?", "", content)
        for m in _re.finditer(r"\{[^{}]*\"verdict\"[^{}]*\}", text,
                              _re.IGNORECASE | _re.DOTALL):
            try:
                data = json.loads(m.group(0))
            except Exception:
                continue
            if isinstance(data, dict):
                v = data.get("verdict") or data.get("Verdict")
                if isinstance(v, str) and v.strip():
                    verdict = _normalize_verdict(data)
                    llm_text = content.strip()[:200_000]
                    break
        if verdict is not None:
            break
        # fallback: first-to-last span (original behavior)
        try:
            start = text.find("{")
            end = text.rfind("}")
            if start >= 0 and end > start:
                data = json.loads(text[start:end + 1])
                if isinstance(data, dict) and data.get("verdict"):
                    verdict = _normalize_verdict(data)
                    llm_text = content.strip()[:200_000]
                    break
        except Exception:
            continue
    # Finalize pass: agents sometimes end with prose analysis instead of the
    # required JSON. One extra LLM call converts their own analysis into the
    # verdict object instead of falling back deterministically.
    fallback_reason = "no verdict JSON in agent output"
    basis = llm_text or tool_dump
    finalized_by_judge = False
    if verdict is None and basis:
        for _attempt in (1, 2, 3):
            if r_budget.expired():
                return _budget_stop("verdict finalize", packed_signal=packed_sig,
                                    unpack_prepass=unpack_prepass,
                                    windbg_dump=windbg_dump,
                                    dbg_ensure=dbg_ensure)
            try:
                _extra = ("" if _attempt == 1 else
                          "\n\nSTRICT: reply with ONLY the flat JSON object, "
                          "starting with { and ending with }.")
                fid = judge.invoke([HumanMessage(content=(
                    "Convert the following analysis into the required flat JSON "
                    "verdict object ONLY (keys: verdict (malicious/unknown/benign), "
                    "confidence (high/medium/low), summary, key_evidence (list of "
                    "strings)). No prose, no code fences." + _extra + "\n\n"
                    + basis[:300_000]))])
                ftext = str(getattr(fid, "content", "") or "")
                ftext = _re.sub(r"```(?:json)?", "", ftext)
                fm = _re.search(r"\{.*\}", ftext, _re.DOTALL)
                if fm:
                    fdata = json.loads(fm.group(0))
                    if isinstance(fdata, dict) and fdata.get("verdict"):
                        normalized = _normalize_verdict(fdata)
                        if normalized.get("verdict"):
                            verdict = normalized
                            finalized_by_judge = True
                            llm_text = (llm_text + "\n\n[finalize] " + ftext)[:250_000]
                            fallback_reason = ""
                            break
                fallback_reason = (f"finalize unparseable (attempt {_attempt}): "
                                   + repr(ftext[:120]))
                _time.sleep(1.5)
            except Exception as e:
                fallback_reason = (f"finalize failed (attempt {_attempt}): "
                                   f"{str(e)[:180]}")
                _time.sleep(1.5)
    # The verdict must come from the JUDGMENT role. When a distinct
    # WINRE_LLM_VERDICT_MODEL is pinned, the object parsed out of the planner's
    # final message is only a DRAFT: hand it to the judge, which produces the
    # authoritative verdict. Without this, deep.json / report.json / audit.json
    # all claimed the pinned judgment model produced a verdict it never saw
    # (code audit 2026-09-28, HIGH).
    verdict_judged_by = "judgment" if finalized_by_judge else "planner"
    judgment_pass_error = None
    planner_draft = None
    if (verdict is not None and llm_roles.get("judgment")
            and llm_roles.get("judgment") != llm_roles.get("planner")):
        if r_budget.expired():
            return _budget_stop("judgment pass", packed_signal=packed_sig,
                                unpack_prepass=unpack_prepass,
                                windbg_dump=windbg_dump, dbg_ensure=dbg_ensure)
        planner_draft = dict(verdict)
        try:
            _jv = judge.invoke([HumanMessage(content=(
                "Convert this DRAFT verdict into the authoritative flat JSON "
                "verdict object ONLY (keys: verdict (malicious/unknown/benign), "
                "confidence (high/medium/low), summary, key_evidence (list of "
                "strings)). Correct any label or citation the evidence does not "
                "support. No prose, no code fences.\n\n"
                f"Draft: {json.dumps(verdict)[:4000]}\n\n"
                f"Evidence: {basis[:120000]}"))])
            _jtxt = _re.sub(r"```(?:json)?", "", str(getattr(_jv, "content", "") or ""))
            _jm = _re.search(r"\{.*\}", _jtxt, _re.DOTALL)
            if _jm:
                _jd = json.loads(_jm.group(0))
                if isinstance(_jd, dict) and _jd.get("verdict"):
                    normalized = _normalize_verdict(_jd)
                    if normalized.get("verdict"):
                        verdict = normalized
                        verdict_judged_by = "judgment"
                    else:
                        judgment_pass_error = "judgment response contained an invalid verdict label"
                else:
                    judgment_pass_error = "judgment response omitted a verdict"
            else:
                judgment_pass_error = "judgment response was not valid JSON"
        except Exception as e:
            judgment_pass_error = f"{type(e).__name__}: {str(e)[:150]}"
    if judgment_pass_error:
        # A planner draft is not a completed judgment when a distinct judge
        # was configured. Preserve the draft for diagnosis, but fail the stage
        # closed rather than publishing it under the judgment-role contract.
        llm_roles["judgment_pass_error"] = judgment_pass_error
        return {"verdict": None, "source": "deterministic_fallback",
                "history": history, "llm_analysis": llm_text[:200_000],
                "fallback_reason": "distinct judgment pass failed: " + judgment_pass_error,
                "planner_draft": planner_draft,
                "judgment_pass_error": judgment_pass_error,
                "packed_signal": packed_sig, "unpack_prepass": unpack_prepass,
                "windbg_dump": windbg_dump, "dbg_ensure": dbg_ensure,
                "llm_roles": llm_roles, **_capability_fields()}

    # curated-YARA verdict floor (W2): never let a below-malicious verdict
    # contradict a family-distinctive rule match
    verdict = _apply_verdict_floor(verdict, _curated_yara_hits(quick, findings))
    verdict = _apply_vt_detection_floor(verdict, _vt_heavy_detection(quick))
    if verdict is None:
        return {"verdict": None, "source": "deterministic_fallback",
                "history": history, "llm_analysis": llm_text[:200_000],
                "fallback_reason": fallback_reason,
                "packed_signal": packed_sig, "unpack_prepass": unpack_prepass,
                "windbg_dump": windbg_dump, "dbg_ensure": dbg_ensure,
                "llm_roles": llm_roles, **_capability_fields()}
    return {"verdict": verdict, "source": "llm_judge",
            "verdict_judged_by": verdict_judged_by,
            "history": history, "llm_analysis": llm_text[:200_000],
            "packed_signal": packed_sig, "unpack_prepass": unpack_prepass,
            "windbg_dump": windbg_dump, "dbg_ensure": dbg_ensure,
            "judgment_pass_error": None,
            "llm_roles": llm_roles, **_capability_fields()}

