"""winre.transport.mcp_health — submodule of winre.remote_driver (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403

def malcat_remote_call(name: str, arguments: dict | None = None,
                       timeout: int = 180,
                       method: str = "tools/call") -> dict:
    """Call the VM's Malcat MCP (localhost-bound :9009) via SSH-exec.

    Control-plane-safe transport: the JSON-RPC body is base64'd into a
    `powershell -EncodedCommand` (zero nested-quoting), POSTed to
    http://127.0.0.1:9009/mcp ON the VM, raw JSON printed to stdout.
    Returns the MalcatClient shape: {"ok","result","error","name"}.
    method="tools/list" ignores name/arguments (cheap liveness probe).
    """
    import base64
    import json as _json
    cfg = flare_cfg()
    if method == "tools/list":
        payload: dict = {"jsonrpc": "2.0", "id": 1, "method": method,
                         "params": {}}
    else:
        payload = {"jsonrpc": "2.0", "id": 1, "method": method,
                   "params": {"name": name, "arguments": arguments or {}}}
    body = _json.dumps(payload)
    ps = (
        "$ErrorActionPreference='Stop';"
        f"$t={int(timeout)};"
        "$b=[Text.Encoding]::Utf8.GetString([Convert]::FromBase64String('"
        + base64.b64encode(body.encode("utf-8")).decode("ascii") + "'));"
        "$r=Invoke-RestMethod -Uri http://127.0.0.1:9009/mcp -Method Post "
        "-ContentType 'application/json' -Body $b -TimeoutSec $t;"
        "$r|ConvertTo-Json -Depth 16 -Compress"
    )
    enc = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
    try:
        p = ssh_run(cfg, f"powershell -NoProfile -EncodedCommand {enc}",
                    timeout=timeout + 60)
    except Exception as e:
        return {"ok": False, "error": f"ssh-exec malcat failed: {e}",
                "result": None, "name": name}
    if p.returncode != 0:
        return {"ok": False,
                "error": f"malcat remote exit={p.returncode}: "
                         f"{(p.stderr or '')[:300]}",
                "result": None, "name": name}
    try:
        raw = _json.loads(p.stdout)
    except Exception as e:
        return {"ok": False,
                "error": f"malcat remote non-JSON: {e}: "
                         f"{(p.stdout or '')[:200]}",
                "result": None, "name": name}
    if isinstance(raw, dict) and "error" in raw:
        return {"ok": False, "error": str(raw["error"]),
                "result": raw, "name": name}
    res = raw.get("result") if isinstance(raw, dict) else raw
    return {"ok": True, "error": None, "result": res, "name": name}


def malcat_remote_is_up(timeout: int = 20) -> bool:
    """SSH-exec probe: is Malcat MCP answering on the VM's localhost?"""
    r = malcat_remote_call("", None, timeout=timeout, method="tools/list")
    if not r.get("ok"):
        return False
    tools = ((r.get("result") or {}).get("tools")) or []
    return len(tools) > 0


def malcat_remote_aid(path: str, _cache: dict | None = None) -> tuple[int | None, dict | None]:
    """Resolve path -> analysis_id via the SSH-exec bridge (cached).

    malcat.mcp.py view tools expect {"analysis_id"}, NOT {"path"}.
    Returns (analysis_id, error_dict).
    """
    cache = _cache if _cache is not None else {}
    if path in cache:
        return cache[path], None
    r = malcat_remote_call("analyse_file", {"path": path})
    if not r.get("ok"):
        return None, r
    res = r.get("result") or {}
    aid = (res.get("structuredContent") or {}).get("analysis_id")
    if aid is None:
        try:
            for part in (res.get("content") or []):
                if isinstance(part, dict) and part.get("type") == "text":
                    import json as _json
                    aid = (_json.loads(part.get("text", "")) or {}).get("analysis_id")
                    break
        except Exception:
            aid = None
    if aid is None:
        return None, {"ok": False, "error": "no analysis_id from analyse_file",
                      "result": res}
    cache[path] = aid
    return aid, None


def malcat_installed(cfg: dict | None = None, timeout: int = 30) -> bool:
    """Is Malcat (commercial-optional) present on the VM at all?
    Checks the known bin locations for malcat.mcp.py. 'Not installed' is
    NOT a malfunction - the pipeline degrades to Ghidra-primary."""
    cfg = cfg or flare_cfg()
    script = (
        "@('C:\\Tools\\malcat\\bin', 'C:\\Program Files\\Malcat\\bin', "
        "'C:\\Users\\FLARE-VM\\Downloads\\malcat\\bin') | "
        "Where-Object { Test-Path (Join-Path $_ 'malcat.mcp.py') } | "
        "Select-Object -First 1")
    r = ssh_ps(cfg, script, timeout=timeout)
    return bool((r.stdout or "").strip())


def vm_port_listening(port: int, cfg: dict | None = None,
                      timeout: int = 60) -> bool:
    """SSH port probe for VM services bound to 127.0.0.1 (Malcat :9009,
    mcp-windbg :9097). A direct HTTP probe from the control plane can never
    reach a loopback bind — always go through SSH."""
    try:
        r = ssh_ps(cfg or flare_cfg(),
                   f"if (Get-NetTCPConnection -LocalPort {int(port)} -State "
                   "Listen -ErrorAction SilentlyContinue) { 'listening' } "
                   "else { 'down' }", timeout=timeout)
        return (r.stdout or "").strip() == "listening"
    except Exception:
        return False


def mcp_autostart_enabled() -> bool:
    """Driver-side MCP healing switch (WINRE_MCP_AUTOSTART=0 disables)."""
    return os.environ.get("WINRE_MCP_AUTOSTART", "1").strip().lower() not in (
        "0", "false", "no", "off")


def ensure_mcp_servers(cfg: dict | None = None, *,
                       only: tuple[str, ...] = ("malcat", "windbg"),
                       wait_s: int = 60) -> dict:
    """Heal the VM's headless MCP servers (boot launcher is the primary path).

    Malcat :9009 and mcp-windbg :9097 run headless, so the driver can start
    them over SSH in session 0 via the idempotent
    winre\\mcp\\start_servers.ps1 -NoX64dbg. x64dbg :9094 needs the interactive
    session — that path is winre.mcp.x64dbg_manager.ensure_mcp (agentic-dbg).

    Opt out with WINRE_MCP_AUTOSTART=0. Never raises; returns probe results.
    """
    out: dict = {"enabled": mcp_autostart_enabled(), "healed": False,
                 "malcat": None, "windbg": None}
    if not out["enabled"]:
        return out
    cfg = cfg or flare_cfg()

    def _probe(name: str, timeout: int) -> bool:
        if name == "malcat":
            return bool(malcat_remote_is_up(timeout=timeout))
        return bool(vm_port_listening(9097, cfg, timeout=timeout))

    for name in only:
        if name == "malcat":
            # commercial-optional: nothing to heal when not installed
            try:
                if not malcat_installed(cfg, timeout=30):
                    out["malcat"] = "not-installed"
                    continue
            except Exception:
                pass
        try:
            out[name] = _probe(name, 15 if name == "malcat" else 30)
        except Exception:
            out[name] = False
    if all(out.get(n) for n in only):
        return out

    # one idempotent heal attempt. -Detach re-runs the launcher via a
    # scheduled task: Win32-OpenSSH kills this connection's process tree on
    # disconnect, so servers started directly from the SSH shell would die
    # with it (same reason x64dbg_manager uses a task).
    try:
        r = ssh_run(cfg, "powershell -NoProfile -ExecutionPolicy Bypass "
                         r"-File C:\WinRE\winre\mcp\start_servers.ps1 "
                         "-NoX64dbg -Detach", timeout=60)
        out["heal_exit"] = r.returncode
    except Exception as e:
        out["error"] = f"heal failed: {str(e)[:200]}"
        return out
    out["healed"] = True

    deadline = time.time() + max(0, wait_s)
    while not all(out.get(n) for n in only) and time.time() < deadline:
        time.sleep(3)
        for name in only:
            if out.get(name):
                continue
            try:
                out[name] = _probe(name, 10 if name == "malcat" else 15)
            except Exception:
                pass
    return out


def _debug_target_image(agent_result: dict | None, fallback: str) -> str:
    """Basename of the exact sample copy x64dbg was asked to load.

    Debug-safe staging may rename a sample whose module name would be parsed
    as an x64dbg expression. ETW correlation must follow that actual path,
    while retaining the supplied sample name as a fallback for old packs.
    """
    from pathlib import PureWindowsPath
    target = (agent_result or {}).get("debug_run") or {}
    target = target.get("target") or {}
    candidate = target.get("staged_path") or target.get("sample_name") or fallback
    return PureWindowsPath(str(candidate)).name or PureWindowsPath(fallback).name


def _debug_monitor_failure(capture: dict) -> str | None:
    """Require a run-matched trace, target observation, and confirmed cleanup."""
    if capture.get("status") != "collected":
        return str(capture.get("error") or capture.get("reason")
                   or capture.get("status") or "collection_failed")
    summary = capture.get("summary") or {}
    if summary.get("target_observed") is not True:
        return "target_process_not_observed"
    cleanup = capture.get("cleanup")
    if not isinstance(cleanup, dict) or cleanup.get("ok") is not True:
        return "active_process_cleanup_failed"
    return None


def remote_mcp_health(cfg: dict) -> dict:
    """Probe the VM's MCP servers.

    x64dbg binds 0.0.0.0 - direct HTTP from this host, but its port depends
    on which plugin build is loaded (dp64 -> 9094, dp32 -> 9095, measured
    2026-10-06), so every candidate is probed rather than assuming 9094.
    Malcat :9009 and WinDbg :9097 bind 127.0.0.1 on the VM - those go via
    SSH-exec.
    """
    out = {}
    # per-port results are kept (they diagnose a wrong-port client), and
    # out["x64dbg"] is the OR - the server is up if ANY candidate answers
    xdbg_ports = {}
    import urllib.request
    for port in X64DbgClient.MCP_PORTS:
        url = "http://{}:{}/".format(cfg["host"], port)
        try:
            req = urllib.request.Request(url, data=b"{}", method="POST")
            with urllib.request.urlopen(req, timeout=8) as resp:
                xdbg_ports[str(port)] = resp.status == 200
        except Exception:
            xdbg_ports[str(port)] = False
    out["x64dbg_ports"] = xdbg_ports
    out["x64dbg"] = any(xdbg_ports.values())
    try:
        out["malcat"] = malcat_remote_is_up()
    except Exception:
        out["malcat"] = False
    try:
        out["windbg"] = vm_port_listening(9097, cfg, timeout=30)
    except Exception:
        out["windbg"] = False
    return out

