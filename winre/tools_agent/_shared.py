"""winre.tools_agent._shared — shared imports & constants for agentic (v2.0.0)."""
from __future__ import annotations

import json

import os

import sys

import time as _time

from pathlib import Path

from typing import Any, Callable

from collections.abc import Sequence

REPO = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(REPO))

from pydantic import BaseModel, Field  # noqa: E402

from ..envfile import load_dotenv  # noqa: F401  (ensures .env is loaded)

from winre import remote_driver  # noqa: E402

from winre.evidence import EvidencePack  # noqa: E402

_REMOTE_SQL_HELPER = r'''# GENERATED FILE — DO NOT EDIT DIRECTLY.
# Source: winre/agentic.py
"""Remote SQL helper for the LangGraph agent — runs on FlareVM.

Usage: python _remote_sql_helper.py <b64_engine> <b64_sample> <b64_sql>
Prints JSON: {"ok": true, "columns": [...], "rows": [...], "row_count": N}
Args are base64 (no quoting issues through SSH/powershell).
"""
import base64
import json
import subprocess
import sys
from pathlib import Path

engine = base64.b64decode(sys.argv[1]).decode()
sample = Path(base64.b64decode(sys.argv[2]).decode())
sql = base64.b64decode(sys.argv[3]).decode()
py = sys.executable
tools = Path(__file__).resolve().parents[1] / "tools"

if engine == "ghidra":
    p = subprocess.run([py, str(tools / "flare_ghidra_sql.py"), "query", sql,
                        "--file", str(sample), "--json"],
                       capture_output=True, text=True, timeout=900,
                       encoding="utf-8", errors="replace")
else:  # ida
    # HTTP transport FIRST (idasql --http): the one-shot `idasql -q` spawn
    # hangs on this idasql build (P-B5). Only fall back to one-shot when the
    # HTTP wrapper fails to produce valid JSON.
    out = None
    p = subprocess.run([py, str(tools / "flarevm_ida_query.py"), "--http",
                        str(sample), sql, "--json"],
                       capture_output=True, text=True, timeout=180,
                       encoding="utf-8", errors="replace")
    try:
        out = json.loads(p.stdout)
    except json.JSONDecodeError:
        out = None
    if not (isinstance(out, dict) and out.get("ok")):
        p = subprocess.run([py, str(tools / "flarevm_ida_query.py"),
                            str(sample), sql, "--json"],
                           capture_output=True, text=True, timeout=120,
                           encoding="utf-8", errors="replace")
        try:
            out = json.loads(p.stdout)
        except json.JSONDecodeError:
            out = {"ok": False, "error": (p.stderr or p.stdout)[-300:]}
    print(json.dumps(out))
    raise SystemExit(0)
try:
    out = json.loads(p.stdout)
    print(json.dumps(out))
except json.JSONDecodeError:
    print(json.dumps({"ok": False, "error": (p.stderr or p.stdout)[-300:]}))
'''

_REMOTE_GHDEC_HELPER = r'''# GENERATED FILE — DO NOT EDIT DIRECTLY.
# Source: winre/agentic.py
"""Remote Ghidra-decompile helper — runs on FlareVM via scp.

Usage: python _remote_ghdec_helper.py <b64_sample> <b64_func>
Prints JSON: {"ghidra_decompile": {...}}. Args are base64 (no quoting
issues through SSH/powershell) — same pattern as _remote_sql_helper.
"""
import base64
import json
import sys
from pathlib import Path

sample = base64.b64decode(sys.argv[1]).decode()
func = base64.b64decode(sys.argv[2]).decode()
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import flare_static_tools as fst
try:
    out = fst.ghidra_decompile(sample, func)
except Exception as e:
    out = {"ok": False, "error": str(e)[:250]}
print(json.dumps({"ghidra_decompile": out}, default=str))
'''

TOOL_NAMES = ("ghidra_query", "ida_query", "malcat_analyze",
              "malcat_functions", "malcat_decompile",
              "capa", "floss", "pe_parse", "diec", "strings_tool", "yarascan",
              "pe_import_signals", "api_hash_resolver", "xor_string_search",
              "olevba_analyze",
              "peepdf_analyze", "speakeasy_emulate", "frida_static_probe",
              "r2_decompile", "upx_unpack", "shellcode_extract",
              "dotnet_analyze", "z3_solve", "angr_analyze", "ghidra_decompile",
              "crypto_constants", "mitigations", "sink_sites",
              "rtf_predecode", "string_decode_emulate", "rolling_xor",
              "script_decode", "ioc_extract", "goresym_analyze",
              "decrypt_gate", "threat_intel")

DYNAMIC_TOOL_NAMES = ("x64dbg_oep", "x64dbg_wpm_dump",
                      "x64dbg_crypt_dump", "x64dbg_unpack",
                      "x64dbg_write_bp_trace", "windbg_analyze_dump")



_PACKER_WORDS = (
    "upx", "aspack", "fsg", "mew", "mpress", "pecompact", "petite", "upack",
    "nspack", "armadillo", "themida", "vmprotect", "enigma", "obsidium",
    "protector", "protect", "packer", "packed", "custom virtual", "spaghetti",
    "crypter",
)

_PACKED_ENTROPY_BPB = 7.2

_PACKED_SECTION_BPB = 6.5

_MALCAT_ENTROPY_SCALE = 32.0

