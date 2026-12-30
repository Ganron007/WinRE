"""winre.tools_agent.registry — submodule of winre.agentic (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403
from winre.process_util import kill_process_tree, run_bounded

def _ps_py(py: str, code: str) -> str:
    """Build a `powershell -EncodedCommand` command that runs a python
    one-liner on the VM, with zero quoting hazards over SSH.

    The encoded payload must be a POWERSHELL script (not the python code):
    the python source rides inside a single-quoted PowerShell here-string
    and is handed to `python -c $c`. This is the only nesting-safe form —
    embedding python directly in -EncodedCommand parses as PowerShell, and
    -Command "..." breaks on the inner quotes.
    """
    import base64 as _b64
    ps = "$c = @'\n" + code + "\n'@\n& " + py + " -c $c\n"
    enc = _b64.b64encode(ps.encode("utf-16-le")).decode("ascii")
    return ("powershell -NoProfile -ExecutionPolicy Bypass "
            f"-EncodedCommand {enc}")


class ToolRegistry:
    """Deterministic tool calls the agent may make (static phase).

    mode="local"  — running ON the FlareVM; tools execute via subprocess
                    (no SSH hop). Malcat MCP at 127.0.0.1:9009.
    mode="remote" — running on the control plane; tools execute via
                    SSH-exec / scp'd helpers (default).

    Both modes produce the SAME evidence — the transport differs only.
    """

    def _remote_py(self) -> str:
        """Unified guest Python interpreter path."""
        return remote_driver._remote_py(self.cfg)

    def __init__(self, sample_name: str, sha: str, cfg: dict | None = None,
                 mode: str = "remote", remote_sample: str | None = None):
        self.sample_name = sample_name
        self.sha = sha
        self.cfg = cfg or remote_driver.flare_cfg()
        self.mode = mode  # "local" = VM-side subprocess; "remote" = SSH
        self.remote_sample = remote_sample or rf"C:\samples\{sample_name}"
        self._dbg_ensured = False
        self._dbg_ensure_error: dict | None = None
        self._dbg_ensure_info: dict | None = None
        self._dbg_sample_path: str | None = None
        self.packed_signal: dict | None = None
        # Set by the deep loop once deterministic execution starts: guest-side
        # static tools are no longer trustworthy after the sample ran.
        self.dirty_guest = False

    def call(self, name: str, args: dict) -> dict:
        fn = getattr(self, name, None)
        if fn is None:
            return {"status": "failed", "reason_code": "unknown_tool",
                    "error": f"unknown tool {name}"}
        if self.dirty_guest and name in TOOL_NAMES:
            return {"ok": False, "status": "blocked",
                    "reason_code": "dirty_guest_after_execution",
                    "dirty_plane": True,
                    "evidence_plane": "dirty_guest_post_execution",
                    "error": (f"{name} refused: guest-side static tools cannot "
                              "run after sample execution; use host-pulled evidence")}
        import time as _time
        t0 = _time.time()
        print(f"[agentic] tool={name} started", flush=True)
        try:
            result = fn(**args)
        except TypeError as e:
            result = {"status": "failed", "reason_code": "invalid_arguments",
                      "error": f"bad args for {name}: {e}"}
        except Exception as e:
            result = {"status": "failed", "reason_code": "tool_exception",
                      "error": f"{name} failed: {e}"}
        if isinstance(result, dict) and self.dirty_guest:
            result.setdefault("dirty_plane", True)
            result.setdefault("evidence_plane", "dirty_guest_post_execution")
        from ..capabilities import decorate_result
        result = decorate_result(name, result)
        _st = (result.get("status") if isinstance(result, dict) else None) or "ok"
        print(f"[agentic] tool={name} {_st} ({_time.time() - t0:.1f}s)", flush=True)
        # Applicability is based on a producer's structured format field, not
        # on English skip text. Preserve the check itself as an explicit state.
        if isinstance(result, dict) and name == "peepdf_analyze" \
                and result.get("is_pdf") is False:
            result.update(status="not_applicable",
                          reason_code="input_not_pdf")
        if isinstance(result, dict) and name == "olevba_analyze" \
                and result.get("is_office_doc") is False:
            result.update(status="not_applicable",
                          reason_code="input_not_office_document")
        return result

    # --- static tools ------------------------------------------------------

    def _run_remote_py(self, helper_name: str, *args: str, timeout: int = 900,
                       helper_src: str | None = None) -> dict:
        """Run a scp'd helper .py on the VM and parse its JSON stdout.

        Args are base64-encoded (single safe tokens) so spaces/quotes/parens
        in SQL can never be mangled by the SSH→powershell nesting. The helper
        decodes them back.
        """
        import base64
        src = helper_src if helper_src is not None else _REMOTE_SQL_HELPER
        local = REPO / "winre" / f"_{helper_name}.py"
        local.write_text(src, encoding="utf-8")
        remote = rf'{self.cfg["remote_pipeline"]}\winre\_{helper_name}.py'
        try:
            remote_driver.scp_to(self.cfg, local, remote.replace("\\", "/"))
        except Exception as e:
            return {"error": f"scp helper: {e}"}
        py = self._remote_py()
        b64args = [base64.b64encode(a.encode("utf-8")).decode() for a in args]
        joined = " ".join(b64args)
        cmd = (f'powershell -NoProfile -ExecutionPolicy Bypass -Command "& {py} '
               f'{remote} {joined} 2>&1"')
        r = remote_driver.ssh_run(self.cfg, cmd, timeout=timeout)
        if r.returncode != 0:
            return {"error": (r.stderr or r.stdout)[-300:]}
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            return {"error": f"non-JSON: {r.stdout[-200:]}"}

    def ghidra_query(self, sql: str, max_rows: int = 25) -> dict:
        """SQL against the Ghidra tables on the VM (funcs/strings/imports)."""
        if self.mode == "local":
            tools = Path(r"C:\WinRE\tools")
            p = run_bounded([sys.executable, str(tools / "flare_ghidra_sql.py"),
                             "query", sql, "--file", self.remote_sample, "--json"],
                            timeout=900)
            try:
                out = json.loads(p.stdout)
            except json.JSONDecodeError:
                out = {"ok": False, "error": (p.stderr or p.stdout)[-300:]}
        else:
            out = self._run_remote_py("_remote_sql_helper", "ghidra",
                                      self.remote_sample, sql)
        if isinstance(out, dict) and out.get("ok") is not None:
            rows = out.get("rows") or []
            if max_rows and len(rows) > max_rows:
                out["rows"] = rows[:max_rows]
                out["row_count"] = len(rows[:max_rows])
        return out

    def malcat_analyze(self, path: str | None = None) -> dict:
        """Malcat analysis (:9009, localhost-bound on VM)."""
        if self.mode == "local":
            from winre.mcp import MalcatClient
            mc = MalcatClient()
            r = mc.analyse_file(path or self.remote_sample)
            if not r.get("ok"):
                return {"error": r.get("error")}
            return r.get("result") or {}
        try:
            return self._malcat("analyse_file",
                                {"path": path or self.remote_sample})
        except Exception as e:
            return {"error": str(e)}

    # --- RevAI-parity static evidence tools (free surface) -----------------

    def _vm_tool(self, tool: str, timeout: int = 1200) -> dict:
        """Run tools/flare_static_tools.py <tool> on the sample.

        mode="local": subprocess directly (we ARE on the FlareVM — no SSH).
        mode="remote": SSH-exec to the VM.
        Both produce the same JSON — transport differs only.
        """
        tools_dir = r"C:\WinRE\tools"
        if self.mode == "local":
            try:
                p = run_bounded([sys.executable, tools_dir + r"\flare_static_tools.py",
                                 tool, self.remote_sample], timeout=timeout)
                if getattr(p, "timed_out", False):
                    return {"ok": False, "status": "budget_exhausted",
                            "reason_code": "tool_timeout",
                            "error": f"{tool} timeout after {timeout}s"}
                if p.returncode != 0:
                    return {"error": (p.stderr or p.stdout)[-250:]}
                out = json.loads(p.stdout)
                return out.get(tool) or {"error": "no tool payload"}
            except Exception as e:
                return {"error": str(e)[:250]}
        # remote mode: SSH-exec
        py = self._remote_py()
        cmd = (f'powershell -NoProfile -ExecutionPolicy Bypass -Command "& {py} '
               f'{tools_dir}\\flare_static_tools.py '
               f'{tool} "{self.remote_sample}" 2>&1"')
        r = remote_driver.ssh_run(self.cfg, cmd, timeout=timeout)
        if r.returncode != 0:
            return {"error": (r.stderr or r.stdout)[-250:]}
        try:
            out = json.loads(r.stdout)
            return out.get(tool) or {"error": "no tool payload"}
        except json.JSONDecodeError:
            return {"error": f"non-JSON: {(r.stdout or '')[-200:]}"}

    def capa(self) -> dict:
        """capa capability detection (mandiant rules) — ATT&CK-mapped."""
        return self._vm_tool("capa")

    def floss(self) -> dict:
        """floss decoded strings (stack/string deobfuscation)."""
        return self._vm_tool("floss")

    def pe_parse(self) -> dict:
        """PE structure via pefile: imports, sections+entropy, signature."""
        return self._vm_tool("lief")

    def diec(self) -> dict:
        """Detect It Easy: packer/compiler/protector identification."""
        return self._vm_tool("diec")

    def threat_intel(self) -> dict:
        """Known-tool/vendor identification: Authenticode signer, version
        info, security-tool markers, Malcat kesakode (when keyed)."""
        return self._vm_tool("threat_intel")

    def strings_tool(self) -> dict:
        """ASCII/unicode strings from the sample."""
        return self._vm_tool("strings")

    def yarascan(self) -> dict:
        """yara-x scan against the staged curated ruleset."""
        return self._vm_tool("yarascan")

    def pe_import_signals(self) -> dict:
        """High-signal import→ATT&CK map (pefile; NOT capa)."""
        return self._vm_tool("pe_import_signals")

    def api_hash_resolver(self) -> dict:
        """Detect runtime API-hash import resolvers (AMAT Track 8 / MalTrak
        Emotet). Scans executable sections for 4-byte constants matching
        known-algorithm hashes of common Windows API names. signal=true =>
        the binary resolves imports by hash at runtime (anti-import-table);
        matched names reveal the resolved API surface."""
        return self._vm_tool("api_hash_resolver")

    def crypto_constants(self) -> dict:
        """FindCrypt-class scan: crypto magic constants + AES S-box in
        executable sections -> crypto_identified tags (config/key recovery
        leads)."""
        return self._vm_tool("crypto_constants")

    def mitigations(self) -> dict:
        """PE mitigation catalog (ASLR/DEP/SEH/CFG...). Low-coverage is a
        weak evasion-pipeline signal, never a verdict driver."""
        return self._vm_tool("mitigations")

    def sink_sites(self) -> dict:
        """Dangerous-API call sites in top functions (r2). Provenance =
        caller function name. Evidence for the report sinks section."""
        return self._vm_tool("sink_sites")

    def rtf_predecode(self) -> dict:
        """RTF container decode (control words/hex/\\bin/OLE2) — run BEFORE
        olevba; embedded OLE2 means extract + olevba that blob."""
        return self._vm_tool("rtf_predecode")

    def string_decode_emulate(self) -> dict:
        """Encoded-config recovery: high-entropy blob windows decoded with
        xor/add/sub/rol keys (1-2 byte + date-seeded) -> plaintext config
        candidates. Seed for the config-extractor deliverable."""
        return self._vm_tool("string_decode_emulate")

    def rolling_xor(self) -> dict:
        """Rolling/date-seeded XOR key recovery via known-plaintext guidance
        (nested PE 'MZ', compile-date keys) — beats fixed single-key
        bruteforce on Qakbot-class loaders."""
        return self._vm_tool("rolling_xor")

    def script_decode(self) -> dict:
        """Script-stage deobfuscation: base64/deflate layers, FromCharCode
        chains, embedded PE/shellcode in scripts (PS/JS/VBS/HTA)."""
        return self._vm_tool("script_decode")

    def ioc_extract(self) -> dict:
        """IOC extraction: wallets (btc/eth/xmr/ltc) + defanged URLs +
        domains/IPs/emails from strings."""
        return self._vm_tool("ioc_extract")

    def goresym_analyze(self) -> dict:
        """Go binary symbol recovery (goresym); honest skip when not Go."""
        return self._vm_tool("goresym_analyze")

    def decrypt_gate(self) -> dict:
        """Analysis-readiness gate (AMAT Track 7): import-stripped + sparse
        strings + packer taxonomy -> 'gated' status. When gated, capa/strings
        evidence is UNRELIABLE and must not drive the verdict."""
        return self._vm_tool("decrypt_gate")

    def signature_match(self, func_name: str = "", imports: list | None = None,
                        strings: list | None = None, constants: list | None = None,
                        size: int = 0) -> dict:
        """Match a function against crypto/stdlib/winapi signature DBs."""
        payload = json.dumps({"func_name": func_name, "imports": imports or [],
                              "strings": strings or [], "constants": constants or [],
                              "size": size}, default=str)
        import base64
        b64 = base64.b64encode(payload.encode()).decode()
        if self.mode == "local":
            # VM-side: run the tool via subprocess (no ssh hop)
            import sys as _sys
            tools_dir = r"C:\WinRE\tools"
            try:
                p = run_bounded(
                    [_sys.executable, tools_dir + r"\flare_static_tools.py",
                     "signature_match", self.remote_sample,
                     "--json-args", b64],
                    timeout=300)
                if p.returncode != 0:
                    return {"error": (p.stderr or p.stdout)[-250:]}
                return json.loads(p.stdout).get("signature_match") or {}
            except Exception as e:
                return {"error": str(e)[:250]}
        py = self._remote_py()
        # Ship payload via SCP temp file instead of inline base64 so large
        # import/string sets never exceed Windows cmd.exe's 8,191-char limit.
        import os as _os
        import tempfile as _tempfile
        import uuid as _uuid
        tag = _uuid.uuid4().hex[:12]
        remote_tmp = f"C:/WinRE/logs/_sigmatch_{tag}.json"
        fd, local_tmp = _tempfile.mkstemp(prefix="winre_sigmatch_", suffix=".json")
        try:
            with _os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            remote_driver.scp_to(self.cfg, Path(local_tmp), remote_tmp)
        finally:
            try:
                _os.unlink(local_tmp)
            except OSError:
                pass
        _oneliner = (
            "import os,sys,json; "
            "sys.path.insert(0, r'C:\\WinRE\\tools'); "
            "import flare_static_tools as fst; "
            f"p = r'{remote_tmp}'; "
            "kw = json.loads(open(p, encoding='utf-8').read()); "
            "os.unlink(p) if os.path.exists(p) else None; "
            "print(json.dumps({'signature_match': "
            "fst.signature_match(**kw)}))")
        cmd = _ps_py(py, _oneliner)
        r = remote_driver.ssh_run(self.cfg, cmd, timeout=300)
        try:
            return json.loads(r.stdout).get("signature_match") or {}
        except Exception:
            return {"error": (r.stderr or r.stdout)[-200:]}

    def xor_string_search(self) -> dict:
        """XOR/ROL/ADD/SHIFT encoded-string brute force (pure python)."""
        return self._vm_tool("xor_string_search")

    def olevba_analyze(self) -> dict:
        """VBA macro extraction (Office docs)."""
        return self._vm_tool("olevba")

    def peepdf_analyze(self) -> dict:
        """PDF analysis (JS/objects/embedded files)."""
        return self._vm_tool("peepdf")

    def speakeasy_emulate(self) -> dict:
        """Windows-native PE emulation (Mandiant Speakeasy)."""
        return self._vm_tool("speakeasy", timeout=1500)

    def frida_static_probe(self) -> dict:
        """Frida availability + PE hook candidates (no injection)."""
        return self._vm_tool("frida_static_probe")

    def r2_decompile(self, function_addrs: list | None = None) -> dict:
        """radare2 disassembly (asm, 2nd engine)."""
        import base64
        if function_addrs:
            b64 = base64.b64encode(json.dumps(function_addrs).encode()).decode()
            _oneliner = (
                "import sys,json,base64; "
                "sys.path.insert(0, r'C:\\WinRE\\tools'); "
                "import flare_static_tools as fst; "
                f"fa = json.loads(base64.b64decode('{b64}').decode()); "
                f"print(json.dumps({{'r2_decompile': fst.r2_decompile("
                f"r'{self.remote_sample}', fa)}}))")
            cmd = _ps_py(self._remote_py(), _oneliner)
            r = remote_driver.ssh_run(self.cfg, cmd, timeout=900)
            try:
                return json.loads(r.stdout).get("r2_decompile") or {}
            except Exception:
                return {"error": (r.stderr or r.stdout)[-200:]}
        return self._vm_tool("r2_decompile")

    def upx_unpack(self) -> dict:
        """Detect + unpack UPX (writes .unpacked beside the sample)."""
        return self._vm_tool("upx")

    def shellcode_extract(self) -> dict:
        """High-entropy exec-section extraction + scdbg emulation."""
        return self._vm_tool("shellcode_extract")

    def dotnet_analyze(self) -> dict:
        """.NET analysis: dnfile metadata + ilspycmd C# decompile."""
        return self._vm_tool("dotnet_analyze")

    def pyc_analyze(self) -> dict:
        """CPython bytecode (.pyc) decompile/disassembly via pycdc/pycdas."""
        return self._vm_tool("pyc_analyze")

    def z3_solve(self, claim_text: str = "") -> dict:
        """MBA identity solving (z3 via deobfuscation extension). Requires claim_text."""
        if not str(claim_text or "").strip():
            return {"ok": False, "status": "not_applicable",
                    "reason_code": "no_mba_claim",
                    "tool": "z3_solve",
                    "error": "z3_solve requires an explicit MBA claim_text expression"}
        return self._vm_tool("z3_solve")

    def angr_analyze(self) -> dict:
        """CFF dispatcher analysis (angr via deobfuscation extension)."""
        return self._vm_tool("angr_analyze")

    def ghidra_decompile(self, function_addr: str = "") -> dict:
        """Ghidra decompile one function (headless post-script; address,
        FUN_ name, or 'entry'). Uses the scp'd helper pattern (same as
        _remote_sql_helper) — no inline code over SSH."""
        function_addr = str(function_addr or "").strip()
        # Reject control characters and quote/statement syntax before this
        # value is embedded in the local helper source or passed to Ghidra.
        if (not function_addr or len(function_addr) > 80
                or any(ord(ch) < 32 for ch in function_addr)
                or not __import__("re").fullmatch(r"[A-Za-z0-9_.$:@?+-]+", function_addr)):
            return {"ok": False, "status": "failed",
                    "reason_code": "invalid_function_selector",
                    "error": "function_addr must be a short address or function name"}
        if self.mode == "local":
            tools = Path(r"C:\WinRE\tools")
            code = (
                "import sys, json\n"
                "sys.path.insert(0, r'C:\\WinRE\\tools')\n"
                "import flare_static_tools as fst\n"
                f"print(json.dumps({{'ghidra_decompile': fst.ghidra_decompile(r'{self.remote_sample}', "
                f"'{(function_addr or 'entry').replace(chr(39), '')}')}}))\n"
            )
            helper = REPO / "winre" / "_local_ghdec_helper.py"
            helper.write_text(code, encoding="utf-8")
            p = run_bounded([sys.executable, str(helper)], timeout=2400)
            if getattr(p, "timed_out", False):
                return {"ok": False, "status": "failed",
                        "reason_code": "ghidra_timeout",
                        "error": f"ghidra_decompile timeout after 2400s"}
            if p.returncode != 0:
                return {"error": (p.stderr or p.stdout)[-250:]}
            try:
                return json.loads(p.stdout).get("ghidra_decompile") or {}
            except json.JSONDecodeError:
                return {"error": f"non-JSON: {(p.stdout or '')[-200:]}"}
        out = self._run_remote_py("_remote_ghdec_helper", self.remote_sample,
                                  function_addr or "entry", timeout=2400,
                                  helper_src=_REMOTE_GHDEC_HELPER)
        if "error" in out:
            return out
        return out.get("ghidra_decompile") or out

    def ida_query(self, sql: str) -> dict:
        """SQL against the IDA database on the VM (funcs/imports/strings/pseudocode).
        Checks both isolated WINRE_IDA_CACHE and legacy <sample>.i64 paths."""
        if self.mode == "local":
            import hashlib as _hashlib
            legacy_i64 = Path(self.remote_sample).with_suffix(
                Path(self.remote_sample).suffix + ".i64")
            cache_dir = Path(os.environ.get("WINRE_IDA_CACHE", r"C:\WinRE\cache\ida"))
            cached_i64 = None
            try:
                if Path(self.remote_sample).is_file():
                    dig = _hashlib.sha256(Path(self.remote_sample).read_bytes()).hexdigest()[:16]
                    cand = cache_dir / f"{dig}_{Path(self.remote_sample).name}.i64"
                    if cand.is_file():
                        cached_i64 = cand
            except OSError:
                cached_i64 = None
            if not legacy_i64.is_file() and cached_i64 is None:
                return {"status": "unavailable", "reason_code": "ida_database_missing",
                        "skipped": "no .i64 on VM yet",
                        "hint": "use ghidra_query / ghidra_decompile instead"}
            tools = Path(r"C:\WinRE\tools")
            p = run_bounded([sys.executable, str(tools / "flarevm_ida_query.py"),
                             self.remote_sample, sql, "--http", "--json"],
                            timeout=120)
            try:
                res = json.loads(p.stdout)
            except json.JSONDecodeError:
                return {"status": "unavailable", "reason_code": "ida_query_failed",
                        "skipped": "idasql http query failed",
                        "detail": (p.stderr or p.stdout)[-200:],
                        "hint": "use ghidra_query instead"}
            if not res.get("ok"):
                return {"status": "unavailable", "reason_code": "ida_server_unavailable",
                        "skipped": "idasql server unavailable",
                        "detail": str(res.get("error") or "")[:200],
                        "hint": "use ghidra_query instead"}
            return res
        # remote mode: SSH existence check for legacy OR isolated cache .i64
        i64_remote = f"{self.remote_sample}.i64"
        cache_check = (
            f"powershell -NoProfile -Command \"if (Test-Path -LiteralPath '{i64_remote}') {{ 'True' }} "
            f"elseif (Test-Path -Path 'C:\\WinRE\\cache\\ida\\*{(self.sha or '')[:16]}*.i64') {{ 'True' }} "
            f"else {{ 'False' }}\""
        )
        r = remote_driver.ssh_run(self.cfg, cache_check, timeout=30)
        if "True" not in (r.stdout or ""):
            return {"status": "unavailable", "reason_code": "ida_database_missing",
                    "skipped": "no .i64 on VM yet (deep dive pre-step creates it)",
                    "hint": "use ghidra_query / ghidra_decompile instead"}
        return self._run_remote_py("_remote_sql_helper", "ida",
                                   self.remote_sample, sql, timeout=600)

    def ida_decompile(self, function_selector: str = "", max_rows: int = 200) -> dict:
        """Query IDA Pro 9.3 Hex-Rays `pseudocode` table via idasql.

        Live idasql schema uses funcs(addr, name, ...) and
        pseudocode(func_addr, line_num, line, addr, comment, comment_placement).
        """
        import re as _re
        sel = str(function_selector or "").strip()
        lim = int(max(1, min(int(max_rows or 200), 500)))
        if not sel:
            sql = (
                "SELECT f.name, f.addr, p.line_num, p.line "
                "FROM pseudocode p JOIN funcs f ON f.addr = p.func_addr "
                f"ORDER BY p.func_addr, p.line_num LIMIT {lim}"
            )
        elif _re.fullmatch(r"(?i)(?:0x)?[0-9a-f]+", sel):
            addr_val = int(sel, 16)
            sql = (
                "SELECT f.name, f.addr, p.line_num, p.line "
                "FROM pseudocode p JOIN funcs f ON f.addr = p.func_addr "
                f"WHERE p.func_addr = {addr_val} ORDER BY p.line_num LIMIT {lim}"
            )
        else:
            esc = sel.replace("'", "''")
            sql = (
                "SELECT f.name, f.addr, p.line_num, p.line "
                "FROM pseudocode p JOIN funcs f ON f.addr = p.func_addr "
                f"WHERE f.name = '{esc}' ORDER BY p.line_num LIMIT {lim}"
            )
        res = self.ida_query(sql)
        if not isinstance(res, dict) or not res.get("ok"):
            return res
        rows = res.get("rows") or []
        lines = [
            str((r.get("line") if r.get("line") is not None else r.get("code"))
                if isinstance(r, dict) else (r[-1] if r else ""))
            for r in rows
        ]
        return {
            **res,
            "tool": "ida_decompile",
            "selector": sel or None,
            "decompiled": "\n".join(lines)[:16000],
            "line_count": len(lines),
        }


    def _malcat(self, tool: str, args: dict) -> dict:
        """Malcat MCP via SSH-exec bridge (port is localhost-bound on VM).

        View tools (fns_top_list, fn_decompile, anomalies_list, yara_list,
        strings_*) expect {"analysis_id"} — resolved once per sample and
        cached on the registry.
        """
        from winre.remote_driver import malcat_remote_call, malcat_remote_aid
        if tool in ("fns_top_list", "fn_decompile", "anomalies_list",
                    "yara_list", "strings_top_list", "strings_search",
                    "fn_disassemble", "fn_infos", "constants_list"):
            path = args.get("path") or self.remote_sample
            if not hasattr(self, "_malcat_aids"):
                self._malcat_aids = {}
            aid, err = malcat_remote_aid(path, self._malcat_aids)
            if err is not None:
                return err
            params = {"analysis_id": aid}
            for k in ("ea", "address", "count", "pattern", "index", "subfile"):
                if k in args:
                    params["ea" if k == "address" else k] = args[k]
            r = malcat_remote_call(tool, params)
        else:
            r = malcat_remote_call(tool, args)
        return r.get("result") or {"error": r.get("error")}

    def malcat_functions(self, count: int = 10) -> dict:
        """Top-N most interesting functions (Malcat heuristics)."""
        if self.mode == "local":
            from winre.mcp import MalcatClient
            mc = MalcatClient()
            r = mc.fns_top_list(self.remote_sample, count=count)
            if not r.get("ok"):
                return {"error": r.get("error")}
            return r.get("result") or {}
        try:
            return self._malcat("fns_top_list",
                                {"path": self.remote_sample, "count": count})
        except Exception as e:
            return {"error": str(e)}

    def malcat_decompile(self, address: int) -> dict:
        """Decompile one function by address (Malcat MCP)."""
        if self.mode == "local":
            from winre.mcp import MalcatClient
            mc = MalcatClient()
            r = mc.fn_decompile(self.remote_sample, address=address)
            if not r.get("ok"):
                return {"error": r.get("error")}
            return r.get("result") or {}
        try:
            return self._malcat("fn_decompile",
                                {"path": self.remote_sample,
                                 "address": address})
        except Exception as e:
            return {"error": str(e)}

    # --- dynamic tools (x64dbg debug loops; opt-in, bounded) ---------------

    def _dbg_client(self):
        from winre.mcp import X64DbgClient
        return X64DbgClient(host=self.cfg["host"])

    def _dbg_sample(self) -> str:
        """Private expression-safe VM copy for x64dbg tools (staged once).

        x64dbg resolves module names via its expression parser: hyphens become
        subtraction and hex-looking stems become numbers, so DumpModule /
        DetectOEP / AnalyzeModule fail on names like `notepad-sys32.exe`.
        """
        if self._dbg_sample_path is None:
            from winre.mcp.x64dbg_manager import stage_safe_sample
            self._dbg_sample_path = stage_safe_sample(
                self.cfg, self.remote_sample, tag=(self.sha or "")[:12])
        return self._dbg_sample_path

    def _dbg_gate(self) -> dict | None:
        """Preflight before ANY debugger execution on the VM: snapshot gate
        plus a one-time x64dbg MCP heal.

        enforce: the FIRST debug call consumes the marker (same-sha calls
        later in this agent run pass via session scope); blocked -> tools
        return an error, agent falls back to static. enforce (default):
        advisory only — never blocks testing. If :9094 is down, bring x64dbg
        up once via the scheduled-task launcher (interactive session).
        """
        from winre import snapshot_gate
        g = snapshot_gate.preflight("debug", sha=self.sha, cfg=self.cfg)
        if not g.get("allowed"):
            return {"error": f"{g.get('error')} — falling back to static analysis"}
        if self.mode == "remote" and not self._dbg_ensured:
            self._dbg_ensured = True
            if remote_driver.mcp_autostart_enabled():
                try:
                    from winre.mcp.x64dbg_manager import ensure_mcp
                    ok, info = ensure_mcp(wait_s=90,
                                          sample=self._dbg_sample(),
                                          cfg=self.cfg)
                    # recorded on SUCCESS too: the pack must show WHICH
                    # debugger produced the unpack evidence (x32dbg for a PE32
                    # image, x64dbg otherwise - P1-F1), otherwise a
                    # silently-wrong-flavour run is indistinguishable from a
                    # correct one
                    self._dbg_ensure_info = info
                    if not ok:
                        self._dbg_ensure_error = info
                except Exception as e:
                    self._dbg_ensure_error = {"error": str(e)[:150]}
            if self._dbg_ensure_error:
                return {"error": "x64dbg MCP :9094 unavailable: "
                                 + str(self._dbg_ensure_error.get("error")
                                       or self._dbg_ensure_error)[:200]}
        return None

    def x64dbg_oep(self) -> dict:
        """Load at the entry point, then find a later OEP only for packed files."""
        gate = self._dbg_gate()
        if gate:
            return gate
        try:
            from winre import debug_loops
            sample = self._dbg_sample()
            client = self._dbg_client()
            if not self.packed_signal:
                r = debug_loops.ep_break(sample, xc=client)
                return {"ok": r.get("ok"),
                        "status": "completed" if r.get("ok") else "failed",
                        "method": "entrypoint_observation",
                        "entrypoint": r.get("oep"),
                        "error": r.get("error"),
                        "diagnostics": r.get("diagnostics"),
                        "evidence": r.get("evidence") or []}
            r = debug_loops.oep_by_section(sample, xc=client)
            return {"ok": r.get("ok"),
                    "status": "completed" if r.get("ok") else "failed",
                    "method": "memory_execute_oep", "oep": r.get("oep"),
                    "oep_target": r.get("target"),
                    "error": r.get("error"),
                    "diagnostics": r.get("diagnostics"),
                    "evidence": r.get("evidence") or []}
        except Exception as e:
            return {"error": str(e)}

    def x64dbg_run_window(self) -> dict:
        """Resume the current debug target for a bounded process-observation window."""
        gate = self._dbg_gate()
        if gate:
            return {"ok": False, "status": "failed",
                    "reason_code": "debug_gate_blocked",
                    "error": gate.get("error")}
        try:
            from winre import debug_loops
            return debug_loops.run_debug_window(
                xc=self._dbg_client(), seconds=30)
        except Exception as e:
            return {"ok": False, "status": "failed",
                    "reason_code": "debug_window_exception",
                    "error": f"{type(e).__name__}: {str(e)[:200]}"}

    def _dbg_buffer_dir(self) -> Path:
        import os as _os
        import tempfile as _tempfile
        configured = (_os.environ.get("WINRE_DBGBUFFER_DIR") or "").strip()
        if configured:
            root = Path(configured)
        else:
            root = (Path(_tempfile.gettempdir()) / "winre-x64dbg-buffers"
                    / (self.sha or "run")[:16])
        root.mkdir(parents=True, exist_ok=True)
        return root

    def _classify_dbg_hits(self, hits: list, *, source_tool: str) -> dict:
        """Persist-classify dumped buffers through the shared 4-bucket rules."""
        import json as _json
        artifacts: list[dict] = []
        try:
            from winre.memory_classifier import classify_artifact
        except Exception:
            classify_artifact = None  # type: ignore
        for hit in hits or []:
            if not isinstance(hit, dict):
                continue
            dumped = str(hit.get("dumped") or "")
            if not dumped or not Path(dumped).is_file():
                continue
            if classify_artifact is not None:
                try:
                    rec = classify_artifact(
                        dumped, display_path=dumped,
                        producer=source_tool, source_tool=source_tool,
                        explicit_pe_claim=False)
                    hit["artifact_class"] = rec.get("artifact_class")
                    hit["sha256"] = rec.get("sha256")
                    hit["is_pe"] = rec.get("is_pe")
                    hit["pe_valid"] = rec.get("pe_valid")
                    hit["size_bytes"] = rec.get("size_bytes")
                    hit["excluded_reason"] = rec.get("excluded_reason")
                    artifacts.append(rec)
                except Exception as exc:
                    hit["classify_error"] = str(exc)[:160]
        return {"artifacts": artifacts}

    def x64dbg_wpm_dump(self, max_hits: int = 3) -> dict:
        """BP WriteProcessMemory, dump written buffers (bounded hits)."""
        gate = self._dbg_gate()
        if gate:
            return gate
        try:
            from winre import debug_loops
            buf_dir = self._dbg_buffer_dir()
            r = debug_loops.wpm_dump(self._dbg_sample(),
                                     xc=self._dbg_client(),
                                     max_hits=max(1, min(int(max_hits), 5)),
                                     dump_dir=str(buf_dir))
            hits = r.get("hits") or []
            classified = self._classify_dbg_hits(hits, source_tool="x64dbg_wpm_dump")
            return {"ok": r.get("ok"), "hits": hits,
                    "buffer_dir": str(buf_dir),
                    "artifacts": classified["artifacts"],
                    "error": r.get("error")}
        except Exception as e:
            return {"error": str(e)}

    def x64dbg_crypt_dump(self, max_hits: int = 2) -> dict:
        """BP CryptDecrypt, capture ciphertext then plaintext (bounded)."""
        gate = self._dbg_gate()
        if gate:
            return gate
        try:
            from winre import debug_loops
            buf_dir = self._dbg_buffer_dir()
            r = debug_loops.crypt_dump(self._dbg_sample(),
                                       xc=self._dbg_client(),
                                       max_hits=max(1, min(int(max_hits), 3)),
                                       dump_dir=str(buf_dir))
            hits = r.get("hits") or []
            classified = self._classify_dbg_hits(hits, source_tool="x64dbg_crypt_dump")
            return {"ok": r.get("ok"), "hits": hits,
                    "buffer_dir": str(buf_dir),
                    "artifacts": classified["artifacts"],
                    "error": r.get("error")}
        except Exception as e:
            return {"error": str(e)}

    def x64dbg_unpack(self) -> dict:
        """Full unpack: OEP -> DumpModule -> Malcat compare (deterministic)."""
        gate = self._dbg_gate()
        if gate:
            return gate
        try:
            from winre import debug_loops
            r = debug_loops.agentic_unpack(self._dbg_sample(),
                                           xc=self._dbg_client())
            return {"ok": r.get("ok"), "oep": r.get("oep"),
                    "entrypoint": r.get("entrypoint"),
                    "dump_path": r.get("dump_path"),
                    "comparison": r.get("comparison"),
                    "error": r.get("error"),
                    "method": r.get("method"),
                    "attempts": r.get("attempts"),
                    "oep_target": r.get("oep_target"),
                     "evidence": r.get("evidence") or [],
                    "dump_kind": r.get("dump_kind"),
                    "dump_source": r.get("dump_source"),
                    "heap_region": r.get("heap_region"),
                    "dump_parse": r.get("dump_parse"),
                    "rebuild_hint": r.get("rebuild_hint"),
                    "artifact": r.get("artifact"),
                    "diagnostics": r.get("diagnostics"),
                    "fallback_trace": r.get("fallback_trace"),
                    "fallback_summary": r.get("fallback_summary")}
        except Exception as e:
            return {"error": str(e)}

    def x64dbg_write_bp_trace(self) -> dict:
        """Write-BP memory-source trace (AMAT Track 14): HW write bp on the
        module header, run, capture WHO wrote it (RIP + module + regs) —
        the memory SOURCE of the unpacker write."""
        gate = self._dbg_gate()
        if gate:
            return gate
        try:
            from winre import debug_loops
            r = debug_loops.write_bp_trace(self._dbg_sample(),
                                           xc=self._dbg_client())
            return {"ok": r.get("ok"), "hit": r.get("hit"),
                    "summary": r.get("summary"), "error": r.get("error")}
        except Exception as e:
            return {"error": str(e)}

    def windbg_analyze_dump(self, dump: str = "") -> dict:
        """Dump interpretation runs on the control plane after evidence pull.

        The agent tool must not ask the guest that ran the sample to interpret
        its dump, even though opening a dump is passive. The post-pull analysis
        step owns that work and records missing local cdb as unavailable.
        """
        return {"status": "not_applicable",
                "reason_code": "no_current_run_minidump",
                "skipped": "WinDbg analysis runs on the control-plane host "
                           "after the dynamic pack is pulled",
                "requested_dump": Path(str(dump)).name if dump else None}


class GhidraQueryArgs(BaseModel):
    sql: str = Field(..., description="SQL against Ghidra tables (funcs/strings/imports)")
    max_rows: int = Field(25, description="max rows")


class IdaQueryArgs(BaseModel):
    sql: str = Field(..., description="SQL against IDA tables (funcs/imports/strings/pseudocode)")


class IdaDecompileArgs(BaseModel):
    function_selector: str = Field(
        "", description="Exact IDA function name or hex address (0x...) to fetch Hex-Rays pseudocode")
    max_rows: int = Field(200, description="max pseudocode lines")


class Z3SolveArgs(BaseModel):
    claim_text: str = Field(
        "", description="Explicit MBA equality expression (e.g. '(x^y) + 2*(x&y) == x+y')")


class GhidraDecompileArgs(BaseModel):
    function_addr: str = Field(
        ..., min_length=1, max_length=80,
        description="Exact Ghidra function address or function name to decompile")


class EmptyArgs(BaseModel):
    pass


class MalcatFnArgs(BaseModel):
    count: int = Field(10, description="how many top functions")


class MalcatDecompileArgs(BaseModel):
    address: int = Field(..., description="function address to decompile")


class X64DbgHitsArgs(BaseModel):
    max_hits: int = Field(3, description="max BP hits to service (bounded)")


class WindbgDumpArgs(BaseModel):
    dump: str = Field("", description="dump filename inside dynamic/memory/ "
                                      "(default: newest capture)")



_ARG_MODELS: dict[str, type[BaseModel]] = {
    "ghidra_query": GhidraQueryArgs,
    "ida_query": IdaQueryArgs,
    "ida_decompile": IdaDecompileArgs,
    "malcat_analyze": EmptyArgs,
    "malcat_functions": MalcatFnArgs,
    "malcat_decompile": MalcatDecompileArgs,
    "capa": EmptyArgs,
    "floss": EmptyArgs,
    "pe_parse": EmptyArgs,
    "diec": EmptyArgs,
    "strings_tool": EmptyArgs,
    "yarascan": EmptyArgs,
    "pe_import_signals": EmptyArgs,
    "api_hash_resolver": EmptyArgs,
    "xor_string_search": EmptyArgs,
    "crypto_constants": EmptyArgs,
    "mitigations": EmptyArgs,
    "sink_sites": EmptyArgs,
    "rtf_predecode": EmptyArgs,
    "string_decode_emulate": EmptyArgs,
    "rolling_xor": EmptyArgs,
    "script_decode": EmptyArgs,
    "ioc_extract": EmptyArgs,
    "goresym_analyze": EmptyArgs,
    "decrypt_gate": EmptyArgs,
    "olevba_analyze": EmptyArgs,
    "peepdf_analyze": EmptyArgs,
    "speakeasy_emulate": EmptyArgs,
    "frida_static_probe": EmptyArgs,
    "r2_decompile": EmptyArgs,
    "upx_unpack": EmptyArgs,
    "shellcode_extract": EmptyArgs,
    "dotnet_analyze": EmptyArgs,
    "pyc_analyze": EmptyArgs,
    "z3_solve": Z3SolveArgs,
    "angr_analyze": EmptyArgs,
    "ghidra_decompile": GhidraDecompileArgs,
    "x64dbg_oep": EmptyArgs,
    "x64dbg_wpm_dump": X64DbgHitsArgs,
    "x64dbg_crypt_dump": X64DbgHitsArgs,
    "x64dbg_unpack": EmptyArgs,
    "x64dbg_write_bp_trace": EmptyArgs,
    "windbg_analyze_dump": WindbgDumpArgs,
}
