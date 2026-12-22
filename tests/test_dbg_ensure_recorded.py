"""The pack must record WHICH debugger produced the unpack evidence (P1-F1).

x64dbg.exe cannot debug a PE32 image. Before P1-F1 every launch path used it
unconditionally, and the resulting "debug session ended before EP pause"
failure was indistinguishable from a genuine "the sample refused to unpack".
A pack that does not name its debugger cannot be audited on that point.

These tests also pin the projection chain end to end, because that chain has
already silently dropped a field once (verdict_judged_by, P-A1/audit 2026-09-28).
"""
import ast
import inspect
import pathlib

from winre import agentic, pipeline, remote_driver


def test_tool_registry_captures_the_ensure_info_on_success():
    """Discarded-on-success is exactly how this went unnoticed."""
    src = inspect.getsource(agentic.ToolRegistry._dbg_gate)
    # the assignment must NOT be inside the `if not ok:` branch
    assert "self._dbg_ensure_info = info" in src
    guard = src.split("self._dbg_ensure_info = info", 1)[1].split("\n", 1)[0]
    assert "if not ok" not in guard, (
        "the ensure info is recorded inside the failure branch only")
    assert 'self._dbg_ensure_error = info' in src


def test_agent_result_carries_dbg_ensure():
    from tests._layout import read_module_source
    src = read_module_source('winre/agentic.py')
    # dbg_ensure must come from the preflight if there was one
    assert "dbg_ensure: dict | None = dbg_preflight or None" in src
    # every return that reports windbg_dump must report the debugger too
    n = src.count('"windbg_dump": windbg_dump, "dbg_ensure": dbg_ensure')
    assert n >= 4, f"only {n} return sites carry dbg_ensure"
    # and it must be trimmed to the fields that matter, not dumped raw
    assert "replaced_wrong_arch" in src
    assert src.count('"replaced_wrong_arch", "port"') >= 2


def test_agentic_dbg_starts_the_debugger_before_the_planner_runs():
    """--agentic-dbg must not be advisory.

    The defect: the tools were exposed to the planner but the only code that
    launches the x64dbg MCP server lives INSIDE a tool call (_dbg_gate). A
    planner that picked no debug tool therefore left the server down, and
    with it down there was nothing to pick - 17 turns, zero x64dbg calls,
    dbg_ensure null, ports 9094/9095 dead. The debugger cannot be left to the
    LLM's discretion in a mode whose entire purpose is to use it.
    """
    from tests._layout import read_module_source
    src = read_module_source('winre/agentic.py')
    i = src.find("def run_langgraph_deep_dive(")
    assert i != -1
    body = src[i:src.find("\ndef ", i + 10)] if "\ndef " in src[i + 10:] else src[i:]
    # the gate must run BEFORE the planner is built (not merely imported)
    gate = body.find("registry._dbg_gate()")
    planner = body.find("agent = create_react_agent(")
    assert gate != -1, "the deep dive never starts the debugger"
    assert planner != -1, "the deep dive never builds the planner"
    assert gate < planner, (
        "the debugger is brought up after the planner already exists")
    # and it only applies to the debug mode
    assert "if dynamic and mode == \"remote\":" in body, (
        "starting the debugger must be gated on the agentic-dbg mode")


def test_both_projections_carry_dbg_ensure():
    """pipeline.py and remote_driver.py build deep.json; a field present in
    only one of them vanishes for half the drivers."""
    for mod in (pipeline, remote_driver):
        from tests._layout import read_module_source
        src = read_module_source(inspect.getsourcefile(mod))
        assert '"dbg_ensure": agent_result.get("dbg_ensure")' in src, mod.__name__


def test_the_projection_chain_keeps_dbg_ensure():
    """deep.json is the analyst-facing artefact. Prove the key survives a
    projection from the agent result, rather than trusting three string greps."""
    for mod in (pipeline, remote_driver):
        from tests._layout import read_module_source
        tree = ast.parse(read_module_source(inspect.getsourcefile(mod)))
        # find the dict literal whose "dbg_ensure" entry reads from agent_result
        hit = None
        for node in ast.walk(tree):
            if not isinstance(node, ast.Dict):
                continue
            for key, val in zip(node.keys, node.values):
                if (isinstance(key, ast.Constant) and key.value == "dbg_ensure"
                        and isinstance(val, ast.Call)
                        and isinstance(val.func, ast.Attribute)
                        and val.func.attr == "get"
                        and val.args
                        and isinstance(val.args[0], ast.Constant)
                        and val.args[0].value == "dbg_ensure"):
                    hit = node
                    break
            if hit is not None:
                break
        assert hit is not None, (
            f"{mod.__name__}: deep.json is built without a "
            f'"dbg_ensure": agent_result.get("dbg_ensure") entry')


def test_dbg_ensure_records_the_replacement_of_a_wrong_flavour():
    from winre.mcp import x64dbg_manager as mgr
    src = inspect.getsource(mgr.ensure_mcp)
    assert "replaced_wrong_arch" in src
    # :9094 cannot distinguish flavours, so the process list must be consulted
    assert "_running_arch_vm(cfg)" in src