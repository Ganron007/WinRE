"""winre.transport._shared — shared imports & constants for remote_driver (v2.0.0)."""
from __future__ import annotations

import json

import os

import re

import shutil

import subprocess

import sys

import time

from datetime import datetime, timezone

from pathlib import Path

from ..envfile import load_dotenv  # noqa: F401  (ensures .env is loaded)

from ..evidence import (EvidencePack, stage_result, verdict_fields
                       as _verdict_fields, write_execution_plan,
                       archive_stage_for_fresh_run, malcat_has_evidence)

from .. import run_nonce

from ..run_nonce import new_run_id

from ..mcp.x64dbg_client import X64DbgClient

from .. import findings as _findings  # host-side analysis plane; no VM tools

REPO = Path(__file__).resolve().parents[2]

from ..paths import evidence_root as _evidence_root

LOCAL_LOGS = _evidence_root()

REMOTE_QUICK_HELPER = r'''# GENERATED FILE — DO NOT EDIT DIRECTLY.
# Source: winre/remote_driver.py
"""Remote quick-triage helper — runs on FlareVM, prints JSON to stdout.

Usage: python _remote_quick_helper.py <sample_path> --json
Output: {"evidence": {ghidra: {...}, ida: {...}, malcat: {...}}}

Malcat triage runs HERE on the VM (localhost :9009) — the commercial tool
is optional: absent/down => honest `skipped` annotation, never a failure.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

sample = Path(sys.argv[1])
out = {"ghidra": {}, "ida": {}, "malcat": {}}
py = sys.executable
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from winre.process_util import run_bounded  # noqa: E402

def run(script, *args, timeout=1800):
    p = run_bounded([py, str(script), *args], timeout=timeout,
                    max_output_bytes=32 * 1024 * 1024)
    if getattr(p, "timed_out", False):
        return {"ok": False, "error": f"timeout after {timeout}s"}
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        return {"ok": False, "error": (p.stderr or p.stdout)[-200:]}

tools = Path(__file__).resolve().parents[1] / "tools"
g = run(tools / "flare_ghidra_sql.py", "query",
        "SELECT count(*) AS cnt FROM funcs", "--file", str(sample), "--json")
if g.get("ok"):
    _grows = g.get("rows") or []
    _cnt = _grows[0][0] if (_grows and _grows[0]) else 0
    out["ghidra"] = {"func_rows": int(_cnt or 0)}
else:
    g2 = run(tools / "flare_ghidra_sql.py", "query", "@funcs", "--file", str(sample), "--json")
    if g2.get("ok"):
        out["ghidra"] = {"func_rows": g2.get("total_row_count") or len(g2.get("rows") or [])}
    else:
        out["ghidra"] = {"error": g.get("error") or g2.get("error")}

g_imp = run(tools / "flare_ghidra_sql.py", "query", "@imports", "--file", str(sample), "--json")
if g_imp.get("ok"):
    rows = g_imp.get("rows") or []
    out["ghidra"]["imports"] = [r[0] for r in rows if r][:20]

# Malcat triage (optional commercial): HTTP MCP on VM-localhost :9009 with
# dedicated view endpoints (the CLI --views path returns empty on this build).
try:
    from tools.malcat_win import MALCAT_BIN_DIR  # type: ignore
    installed = MALCAT_BIN_DIR is not None
except Exception:
    try:
        sys.path.insert(0, str(tools))
        from malcat_win import MALCAT_BIN_DIR  # type: ignore
        installed = MALCAT_BIN_DIR is not None
    except Exception:
        installed = False
if not installed:
    out["malcat"] = {"skipped": "not installed (optional) — Ghidra-primary static path"}
else:
    from winre.mcp import MalcatClient  # noqa: E402
    mc = MalcatClient(default_timeout=180)
    if not mc.is_up():
        out["malcat"] = {"skipped": "server not running on :9009"}
    else:
        def _m(call):
            r = call()
            if not r.get("ok"):
                return {"error": (r.get("error") or "")[:120]}
            res = r.get("result") or {}
            # structuredContent first (view endpoints), then content[].text JSON
            sc = res.get("structuredContent")
            if sc:
                return sc
            txt = ""
            for part in (res.get("content") or []):
                if isinstance(part, dict) and part.get("type") == "text":
                    txt = part.get("text", "")
                    break
            try:
                return json.loads(txt)
            except json.JSONDecodeError:
                return {"raw": txt[:1000]}
        out["malcat"] = {
            "file": _m(lambda: mc.analyse_file(str(sample))),
            "anomalies": _m(lambda: mc.anomalies_list(str(sample))),
            "yara_hits": _m(lambda: mc.yara_list(str(sample))),
            "strings": (_m(lambda: mc.strings_top_list(str(sample), 60))
                        .get("strings") if True else []),
        }
        try:
            _magic = sample.read_bytes()[:8]
            if _magic.startswith((b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", b"%PDF-", b"PK\x03\x04")):
                out["malcat"]["carved"] = _m(lambda: mc.file_list_carved(str(sample)))
                out["malcat"]["virtual_files"] = _m(lambda: mc.file_list_virtual_files(str(sample)))
                out["malcat"]["script_decompile"] = _m(lambda: mc.script_decompile(str(sample)))
        except Exception:
            pass

# RevAI-parity static evidence (all free, all tolerant of absence)
try:
    st = run(tools / "flare_static_tools.py", "all", str(sample), timeout=2700)
    if isinstance(st, dict):
        for k in ("capa", "floss", "diec", "yarascan", "strings",
                  "pe_import_signals", "api_hash_resolver", "threat_intel",
                  "xor_string_search"):
            v = st.get(k)
            if isinstance(v, dict):
                out[k] = v
        pe = st.get("lief")
        if isinstance(pe, dict):
            out["pe"] = pe
except Exception as e:
    out["static_tools_error"] = str(e)[:120]

# threat-intel enrichment: Malcat kesakode + publisher from the file view
try:
    ti = out.get("threat_intel")
    mc_file = ((out.get("malcat") or {}).get("file") or {})
    if isinstance(ti, dict) and isinstance(mc_file, dict):
        ks = mc_file.get("kesakode_verdict")
        if ks is not None:
            ti["kesakode"] = ks
            try:
                import json as _json
                ks_txt = _json.dumps(ks).lower()
                if "hacktool" in ks_txt or "securitytool" in ks_txt \
                        or "security tool" in ks_txt or "toolware" in ks_txt:
                    ti["known_tool"] = True
                    ti.setdefault("reasons", []).append("malcat kesakode: tool tag")
            except Exception:
                pass
        # offline Kesakode (Malcat headless): OEM-only; honest skip otherwise
        try:
            ks2 = run(tools / "flare_static_tools.py", "kesakode_offline",
                      str(sample), timeout=900)
            # the CLI wraps a single-tool payload: {"kesakode_offline": {...}}
            p2 = ks2.get("kesakode_offline") if isinstance(ks2, dict) else None
            if isinstance(p2, dict):
                if p2.get("skipped"):
                    ti["kesakode_offline"] = {"skipped": p2.get("skipped")}
                elif p2.get("ok"):
                    ti["kesakode_offline"] = {
                        "flavor": p2.get("flavor"),
                        "verdict": p2.get("verdict"),
                        "top": p2.get("top"), "matches": p2.get("matches")}
                    if p2.get("top"):
                        ti["known_tool"] = False
                        ti.setdefault("reasons", []).append(
                            "Kesakode: " + ", ".join(p2["top"][:3]))
                elif p2.get("error"):
                    ti["kesakode_offline"] = {"error": p2.get("error")}
        except Exception:
            pass
        md = mc_file.get("metadata")
        if isinstance(md, dict):
            comp = str(md.get("company") or md.get("Company") or "")
            prod = str(md.get("product") or md.get("Product") or "")
            if comp:
                ti["malcat_company"] = comp[:60]
            if prod:
                ti["malcat_product"] = prod[:60]
except Exception:
    pass

i = run(tools / "flarevm_ida_query.py", str(sample), "SELECT count(*) FROM funcs",
        "--json", timeout=1500)
if i.get("ok"):
    rows = i.get("rows") or []
    _first = rows[0] if rows else None
    if isinstance(_first, dict):
        _ida_cnt = next(iter(_first.values()), None)
    else:
        _ida_cnt = _first[0] if _first else None
    out["ida"] = {"func_count": _ida_cnt}
else:
    err_txt = i.get("error") or ""
    if "timeout" in err_txt.lower():
        out["ida"] = {"error": err_txt[:120],
                      "note": "idat auto-analysis budget exceeded; .i64 may exist partially"}
    else:
        out["ida"] = {"error": err_txt[:200]}

print(json.dumps({"evidence": out}))
'''

REMOTE_DYNAMIC_HELPER = r'''# GENERATED FILE — DO NOT EDIT DIRECTLY.
# Source: winre/remote_driver.py
"""Remote dynamic helper — runs orchestrator --mode local on the VM.

Usage: python _remote_dynamic_helper.py <sha> <sample_path> <max_seconds> [--pesieve] [--section=agentic|static] [--run-id=<nonce>]
Writes the session file, sets env, runs orchestrator, prints META.json tail.
--section pins detonation into logs/<sha>/<section>/dynamic (mode-sectioned
packs); default agentic for legacy callers.
--run-id passes the control plane's per-run nonce through to the
orchestrator, which stamps it into META.json; the control plane then decides
pack freshness by that value instead of comparing clocks (winre/run_nonce.py).
"""
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from winre.evidence import MODES  # the four producer modes (design section 3)
from winre.process_util import run_bounded  # bounded tree-kill runner

sha = sys.argv[1]
sample = sys.argv[2]
max_seconds = int(sys.argv[3])
pesieve = "--pesieve" in sys.argv[4:]
# behaviour gate passthrough (RevAI handoff item 9): the window ends
# early once the sample does something notable and settles
stop_on = "network,file"
stop_on_settle = 20
for _a in sys.argv[4:]:
    if _a.startswith("--stop-on-settle="):
        stop_on_settle = int(_a.split("=", 1)[1])
    elif _a.startswith("--stop-on="):
        stop_on = _a.split("=", 1)[1]
idle_stop = 10
section = "agentic"
run_id = None
dll_entry = None
for _a in sys.argv[4:]:
    if _a.startswith("--section=") and _a.split("=", 1)[1] in MODES:
        section = _a.split("=", 1)[1]
    if _a.startswith("--idle-stop="):
        try:
            idle_stop = int(_a.split("=", 1)[1])
        except ValueError:
            idle_stop = 10
    if _a.startswith("--run-id=") and _a.split("=", 1)[1].strip():
        run_id = _a.split("=", 1)[1].strip()
    if _a.startswith("--dll-entry=") and _a.split("=", 1)[1].strip():
        dll_entry = _a.split("=", 1)[1].strip()

pipeline = Path(__file__).resolve().parents[1]
sessions = pipeline / "sessions"
session_file = sessions / "runs" / f"{run_id or sha}.json"
session_file.parent.mkdir(parents=True, exist_ok=True)
session_file.write_text(json.dumps({
    "sha256": sha,
    "sample_path": sample,
    "file_type": {"format": "pe"},
}), encoding="utf-8")

env = os.environ.copy()
env["WINRE_ORCHESTRATOR_MODE"] = "local"
env.setdefault("WINRE_ORCH_LOCK", str(pipeline / "lock" / "orchestrator.lock"))
env["WINRE_PIPELINE_LOGS"] = str(pipeline / "logs")
env["WINRE_DYNAMIC_DIR"] = str(
    pipeline / "logs" / sha / section / "dynamic" / "runs" / (run_id or sha))
env["WINRE_SESSIONS_DIR"] = str(sessions)
env["WINRE_SESSION_FILE"] = str(session_file)
env["PYTHONPATH"] = str(pipeline) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
# phase 3 (docs/internal/DESIGN.md section 2): the orchestrator always defers
# interpretation; this control-plane process runs it after a verified pull.
if run_id:
    env["WINRE_RUN_ID"] = run_id

cmd = [sys.executable, str(pipeline / "winre" / "orchestrator.py"), sha,
       "--sample", sample, "--mode", "local", "--max-seconds", str(max_seconds)]
if run_id:
    cmd += ["--run-id", run_id]
if pesieve:
    cmd.append("--pesieve")
if stop_on:
    cmd += ["--stop-on", stop_on, "--stop-on-settle", str(stop_on_settle)]
if dll_entry:
    # only takes effect when the target is a DLL; the tracer decides that from
    # the PE header and ignores it for an executable
    cmd += ["--dll-entry", dll_entry]
print(f"run_id={run_id or 'none'}")
_deadline_epoch = None
try:
    _raw_deadline = (env.get("WINRE_DEADLINE_EPOCH") or "").strip()
    if _raw_deadline:
        _deadline_epoch = float(_raw_deadline)
except (TypeError, ValueError):
    _deadline_epoch = None
if _deadline_epoch is None:
    import time as _time
    _deadline_epoch = _time.time() + int(max_seconds) + 600
    env["WINRE_DEADLINE_EPOCH"] = str(_deadline_epoch)
    env["WINRE_DEADLINE_UTC"] = _time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", _time.gmtime(_deadline_epoch))


def _stale_sweep():
    """Kill the guest-side job tree and any collector left by a timeout."""
    for _im in ("sample.exe", "frida-helper-64.exe", "frida-helper-32.exe",
                "fakenet.exe", "Procmon64.exe", "Procmon.exe",
                "Procdump64.exe", "hollows_hunter.exe", "pe-sieve.exe",
                "idasql.exe", "ghidrasql.exe", "java.exe",
                "windbg.exe", "x64dbg.exe", "x32dbg.exe"):
        try:
            run_bounded(["taskkill", "/F", "/IM", _im, "/T"], timeout=15)
        except Exception:
            pass
    try:
        _ps = (
            "Get-CimInstance Win32_Process | Where-Object { "
            "$_.CommandLine -match '_monitor_suspended|_input_jiggle|"
            "_delayed_procdump' } | ForEach-Object { "
            "taskkill /F /T /PID $_.ProcessId 2>$null }")
        run_bounded(["powershell", "-NoProfile", "-Command", _ps], timeout=30)
    except Exception:
        pass


try:
    import time as _time
    _remaining = int(_deadline_epoch - _time.time())
    _timeout = max(30, min(int(max_seconds) + 600, _remaining))
    r = run_bounded(cmd, timeout=_timeout, env=env,
                    cwd=str(pipeline), raise_on_timeout=True)
    print(f"RC={r.returncode}")
    print((r.stdout or "")[-600:])
    if r.returncode != 0 and r.stderr:
        print((r.stderr or "")[-600:])
except subprocess.TimeoutExpired:
    print("RC=-1 TIMEOUT")
    _stale_sweep()
except Exception as _exc:
    print(f"RC=-1 {type(_exc).__name__}: {_exc}")
    _stale_sweep()
'''

