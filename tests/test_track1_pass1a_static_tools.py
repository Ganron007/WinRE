"""Regression tests for WinRE Track 1 Remediation — Pass 1A (static tools,
engines, IDA Hex-Rays, SignatureDB, and report/IOC survival)."""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TOOLS = REPO / "tools"
DEOBF = TOOLS / "deobfuscation"
for p in (str(REPO), str(TOOLS), str(DEOBF)):
    if p not in sys.path:
        sys.path.insert(0, p)

import flare_static_tools as fst  # noqa: E402
import kb_gap_tools as kbg  # noqa: E402
import invoke_z3_or_angr as iza  # noqa: E402
import ghidra_sql_client as gsc  # noqa: E402
import flarevm_ida_query as fiq  # noqa: E402
import ida_sql_client as isc  # noqa: E402
from winre import capabilities, reporting, static_deep  # noqa: E402
from winre.evidence import EvidencePack  # noqa: E402
from winre.tools_agent import registry as reg_mod  # noqa: E402


# ── 1. threat_intel false-positive elimination ───────────────────────────────

def test_threat_intel_rejects_raw_substring_false_positives(tmp_path):
    """UnmapViewOfFile, FindFirstFileExW, 'capabilities' must NEVER trigger known_tool."""
    blob = (
        b"\x7fELF" + b"\x00" * 32
        + b"UnmapViewOfFile FindFirstFileExW capabilities die hard soc team "
        + b"nmap capa dfir sysmon procmon "
    )
    sample = tmp_path / "random_sample.bin"
    sample.write_bytes(blob)
    res = fst.threat_intel(str(sample))
    assert res["ok"] is True
    assert res["known_tool"] is False
    assert res["tool_markers"] == []


def test_threat_intel_matches_exact_known_tool_filename():
    """Exact known tool executable name still matches structured identity."""
    assert "procmon64.exe" in fst._KNOWN_TOOL_FILENAMES
    assert fst._match_word_bounded("process monitor", "sysinternals process monitor v4.0")
    assert not fst._match_word_bounded("nmap", "unmapviewoffile")
    assert not fst._match_word_bounded("capa", "capabilities")
    assert not fst._match_word_bounded("dfir", "findfirstfileexw")


# ── 2. diec nested JSON schema + decrypt_gate non-PE & status decoupling ─────

def test_diec_parses_nested_values_and_filters_unknown(tmp_path, monkeypatch):
    fake_diec = tmp_path / "diec.exe"
    fake_diec.write_bytes(b"")
    sample = tmp_path / "packed.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    monkeypatch.setattr(fst, "DIEC_EXE", fake_diec)

    seen_cmd = {}

    def fake_run(cmd, timeout, env=None):
        seen_cmd["cmd"] = cmd
        payload = {
            "detects": [{
                "filetype": "PE32",
                "values": [
                    {"name": "UPX", "type": "Packer", "version": "1.24",
                     "string": "Packer: UPX(1.24)[NRV,brute]"},
                    {"name": "Borland C++", "type": "Compiler", "version": "",
                     "string": "Compiler: Borland C++"},
                    {"name": "Unknown", "type": "Unknown", "version": "",
                     "string": "Unknown: Unknown"},
                ],
            }]
        }
        return 0, "[!] Heuristic scan...\n" + json.dumps(payload), ""

    monkeypatch.setattr(fst, "_run", fake_run)
    res = fst.diec(str(sample))
    assert "--heuristicscan" in seen_cmd["cmd"]
    assert res["ok"] is True
    assert res["detected"] is True
    assert any("UPX(1.24)" in x for x in res["detects"])
    assert any("Borland C++" in x for x in res["detects"])
    assert not any("Unknown" in x for x in res["detects"])


def test_decrypt_gate_non_pe_is_not_applicable_and_passes_census(tmp_path):
    elf = tmp_path / "sample.elf"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 64)
    res = kbg.decrypt_gate(str(elf))
    assert res["status"] == "not_applicable"
    assert res["gate_decision"] == "not_applicable"

    # Non-PE not_applicable must NOT fail CORE_REQUIRED_TOOLS audit
    history = [
        {"step": 1, "tool": "pe_parse", "result": {"ok": False, "status": "not_applicable", "reason_code": "input_not_pe"}},
        {"step": 2, "tool": "decrypt_gate", "result": res},
        {"step": 3, "tool": "capa", "result": {"ok": True, "capabilities": []}},
        {"step": 4, "tool": "ghidra_query", "result": {"ok": True, "rows": []}},
    ]
    c = capabilities.census(history)
    assert c["required_failures"] == []


def test_static_deep_respects_decoupled_gate_decision():
    v = static_deep._rules_verdict({
        "decrypt_gate": {"ok": True, "status": "completed",
                         "gate_decision": "gate", "taxonomy": "compression",
                         "import_count": 5},
        "capa": {"ok": True, "capabilities": [
            {"name": "encrypt files"},
            {"name": "delete volume shadow copies"},
        ]},
    })
    assert "capa-ransomware-cluster" not in (v.get("rules_fired") or [])


# ── 3. pe_parse non-PE gate + full import counting, ordinals, overlay, exports

def test_pe_parse_non_pe_and_other_pe_tools_gate_cleanly(tmp_path):
    pdf = tmp_path / "doc.pdf"
    pdf.write_bytes(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n")
    for fn in (fst.lief_parse, fst.pe_import_signals, fst.api_hash_resolver,
               fst.shellcode_extract, kbg.crypto_constants, kbg.mitigations,
               kbg.string_decode_emulate):
        r = fn(str(pdf))
        assert r["status"] == "not_applicable", f"{fn.__name__} crashed/missed gate: {r}"
        assert r["reason_code"] == "input_not_pe"


def test_pe_parse_counts_over_40_imports_ordinals_overlay_exports_versioninfo(tmp_path, monkeypatch):
    sample = tmp_path / "rich.exe"
    # 1024 B image + 5000 B overlay
    sample.write_bytes(b"MZ" + b"\x00" * 1022 + b"O" * 5000)

    class _ImpEntry:
        def __init__(self, name=None, ordinal=None):
            self.name = name
            self.ordinal = ordinal

    class _ImpDesc:
        def __init__(self, dll, imports):
            self.dll = dll
            self.imports = imports

    class _ExpSym:
        def __init__(self, name, ordinal, address):
            self.name = name
            self.ordinal = ordinal
            self.address = address

    class _Section:
        Name = b".text\x00\x00\x00"
        Misc_VirtualSize = 512
        PointerToRawData = 512
        SizeOfRawData = 512
        def get_entropy(self):
            return 6.1

    class _DD:
        def __init__(self, va=0, sz=0):
            self.VirtualAddress = va
            self.Size = sz

    class _ST:
        entries = {b"CompanyName": b"Acme Corp", b"ProductName": b"DemoTool"}

    class _FI:
        StringTable = [_ST()]

    class _FakePE:
        def __init__(self, *a, **kw):
            self.sections = [_Section()]
            self.FILE_HEADER = types.SimpleNamespace(Machine=0x14C, TimeDateStamp=1700000000)
            self.OPTIONAL_HEADER = types.SimpleNamespace(
                AddressOfEntryPoint=0x1000,
                DATA_DIRECTORY=[_DD() for _ in range(16)],
            )
            imps = [_ImpEntry(name=f"Func{i}".encode()) for i in range(45)]
            imps += [_ImpEntry(name=None, ordinal=101), _ImpEntry(name=None, ordinal=102)]
            self.DIRECTORY_ENTRY_IMPORT = [_ImpDesc(b"KERNEL32.dll", imps)]
            self.DIRECTORY_ENTRY_EXPORT = types.SimpleNamespace(
                symbols=[_ExpSym(b"RunMe", 1, 0x1234)]
            )
            self.FileInfo = [[_FI()]]
        def parse_data_directories(self, directories=None):
            pass
        def close(self):
            pass

    import importlib.util
    fake_pefile = types.ModuleType("pefile")
    fake_pefile.PE = _FakePE
    fake_pefile.DIRECTORY_ENTRY = {
        "IMAGE_DIRECTORY_ENTRY_IMPORT": 1,
        "IMAGE_DIRECTORY_ENTRY_EXPORT": 0,
        "IMAGE_DIRECTORY_ENTRY_RESOURCE": 2,
        "IMAGE_DIRECTORY_ENTRY_SECURITY": 4,
        "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR": 14,
    }
    monkeypatch.setattr(importlib.util, "find_spec",
                        lambda name: object() if name == "pefile" else None)
    monkeypatch.setitem(sys.modules, "pefile", fake_pefile)

    res = fst.lief_parse(str(sample))
    assert res["ok"] is True
    assert res["import_function_count"] == 47  # NOT truncated to 40!
    assert res["ordinal_import_count"] == 2
    assert len(res["imports"][0]["functions"]) == 40  # display capped
    assert res["overlay_bytes"] == 5000
    assert res["overlay_offset"] == 1024
    assert res["export_count"] == 1
    assert res["exports"][0]["name"] == "RunMe"
    assert res["version_info"]["CompanyName"] == "Acme Corp"


# ── 4. goresym_analyze CLI invocation ────────────────────────────────────────

def test_goresym_uses_t_d_p_flags_and_no_pe_arg(tmp_path, monkeypatch):
    sample = tmp_path / "go_bin.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64 + b"Go build ID: abc123 go1.20.14 runtime.main")
    captured = {}

    orig_is_file = Path.is_file
    def fake_is_file(self):
        if str(self).lower().endswith("goresym.exe"):
            return True
        return orig_is_file(self)

    def fake_run(cmd, timeout):
        captured["cmd"] = cmd
        return 0, json.dumps({
            "Version": "go1.20.14",
            "BuildInfo": {"Path": "example.com/loader"},
            "UserFunctions": [{"FullName": "main.isSandbox", "Start": 0x4E4000}],
            "StdFunctions": [{"FullName": "fmt.Println"}] * 5,
        }), ""

    monkeypatch.setattr(Path, "is_file", fake_is_file)
    monkeypatch.setattr(kbg, "_run", fake_run)
    res = kbg.goresym_analyze(str(sample))
    assert res["ok"] is True
    assert "-t" in captured["cmd"] and "-d" in captured["cmd"] and "-p" in captured["cmd"]
    assert "PE" not in captured["cmd"]
    assert res["go_version"] == "go1.20.14"
    assert res["user_functions"] == ["main.isSandbox"]
    assert res["user_function_details"][0]["start"] == "0x4e4000"
    assert res["std_function_count"] == 5


# ── 5. speakeasy_emulate v2/3+ schema recovery ───────────────────────────────

def test_speakeasy_extracts_v2_runs_and_nested_strings():
    v2_report = {
        "runs": [{
            "start_address": "0x401000",
            "api_call_count": 2,
            "apis": [
                {"api_name": "kernel32.VirtualAlloc", "args": ["0x0", "0x1000"], "ret_val": "0x500000"},
                {"api_name": "advapi32.CreateServiceW", "args": ["Lcss"], "ret_val": "0x1"},
            ],
            "file_access": [{"path": "C:\\Windows\\system32\\lcss.exe"}],
            "registry": [{"key": "HKLM\\Services\\Lcss"}],
            "strings": {
                "static": {"ansi": ["http://evil.example/c2"], "unicode": ["Lcss"]},
                "in_memory": {"ansi": ["decoded_cfg"], "unicode": ["wlogon.dll"]},
            },
        }],
        "processes": [{"pid": 1000}],
    }
    s = fst._extract_speakeasy_summary(v2_report, fallback_base="0x400000")
    assert s["speakeasy_ok"] is True
    assert s["runs_count"] == 1
    assert s["processes_count"] == 1
    assert s["api_call_count"] == 2
    assert len(s["api_calls"]) == 2
    assert any(e["kind"] == "file_access" for e in s["key_events"])
    assert "decoded_cfg" in s["strings"]
    assert "wlogon.dll" in s["strings"]


# ── 6. peepdf_analyze & olevba_analyze ───────────────────────────────────────

def test_peepdf_builtin_parser_finds_counts_and_live_url_without_pdfid(tmp_path):
    pdf = tmp_path / "phish.pdf"
    pdf.write_bytes(
        b"%PDF-1.4\n"
        b"1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Page /URI (https://vifibobiluvap.tevav.co.za/login?x=1) >>\nendobj\n"
        b"3 0 obj\n<< /Length 5 >>\nstream\nhello\nendstream\nendobj\n"
    )
    res = fst.peepdf_analyze(str(pdf))
    assert res["ok"] is True
    assert res["is_pdf"] is True
    assert res["elements"]["/Obj"] == 3
    assert res["elements"]["/Stream"] == 1
    assert res["elements"]["/OpenAction"] == 1
    assert "https://vifibobiluvap.tevav.co.za/login?x=1" in res["urls"]
    assert res["is_suspicious"] is True


def test_olevba_surfaces_filepass_xlm_and_hidden_sheet(tmp_path, monkeypatch):
    doc = tmp_path / "sample.doc"
    doc.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64)
    fake_out = (
        "FILEPASS record detected (password protected)\n"
        "XLM_MACRO found in workbook\n"
        "BOUNDSHEET: hidden Sheet1\n"
        "|AutoExec|Auto_Open|Runs on open|\n"
        "|IOC|http://drop.invalid/p.exe|URL|\n"
    )
    monkeypatch.setattr(fst, "_run", lambda cmd, timeout: (1, fake_out, ""))
    res = fst.olevba_analyze(str(doc))
    assert res["ok"] is True
    assert res["has_filepass"] is True
    assert res["has_xlm_macro"] is True
    assert res["hidden_sheets"]
    assert res["is_suspicious"] is True
    assert any("drop.invalid" in u for u in res["iocs"])


# ── 7. dotnet_analyze & ilspy ────────────────────────────────────────────────

def test_dotnet_analyze_returns_not_dotnet_when_pe_net_falsy(tmp_path, monkeypatch):
    native = tmp_path / "native.exe"
    native.write_bytes(b"MZ" + b"\x00" * 64)

    class _FakeDnPE:
        net = None
        def __init__(self, path):
            pass
        def close(self):
            pass

    import importlib.util
    fake_dnfile = types.ModuleType("dnfile")
    fake_dnfile.dnPE = _FakeDnPE
    monkeypatch.setattr(importlib.util, "find_spec",
                        lambda name: object() if name == "dnfile" else None)
    monkeypatch.setitem(sys.modules, "dnfile", fake_dnfile)
    res = fst.dotnet_analyze(str(native))
    assert res["is_dotnet"] is False
    assert res["status"] == "not_applicable"


def test_ilspy_omits_deprecated_lc_flag(tmp_path, monkeypatch):
    fake_ilspy = tmp_path / "ilspycmd.exe"
    fake_ilspy.write_bytes(b"")
    sample = tmp_path / "app.exe"
    sample.write_bytes(b"MZ")
    monkeypatch.setattr(fst, "ILSPY", fake_ilspy)
    seen = {}
    def fake_run(cmd, timeout):
        seen["cmd"] = cmd
        return 0, "class Program {}", ""
    monkeypatch.setattr(fst, "_run", fake_run)
    res = fst.ilspy(str(sample))
    assert res["ok"] is True
    assert "-lc" not in seen["cmd"]


# ── 8. z3_solve no-op fix & AST safety ───────────────────────────────────────

def test_z3_solve_without_claim_returns_not_applicable(tmp_path):
    s = tmp_path / "a.exe"
    s.write_bytes(b"MZ")
    r = fst.z3_solve(str(s))
    assert r["ok"] is False
    assert r["status"] == "not_applicable"
    assert r["result"]["result"] == "no_claim"


def test_invoke_z3_rejects_arbitrary_call_or_attribute():
    import pytest
    with pytest.raises(ValueError, match="disallowed"):
        iza._safe_eval_z3_expr("__import__('os').system('echo pwned')", {"x": 0, "y": 0, "z": 0, "w": 0})
    with pytest.raises(ValueError, match="disallowed"):
        iza._safe_eval_z3_expr("x.__class__", {"x": 0, "y": 0, "z": 0, "w": 0})
    # Valid arithmetic/bitwise MBA expression parses cleanly
    assert iza._safe_eval_z3_expr("(x ^ y) + 2 * (x & y)", {"x": 5, "y": 3, "z": 0, "w": 0}) == 8


# ── 9. ioc_extract live URLs + OSS/code-garbage filtering ────────────────────

def test_ioc_extract_catches_live_url_and_drops_noise(tmp_path):
    sample = tmp_path / "blob.bin"
    sample.write_bytes(
        b"https://vifibobiluvap.tevav.co.za/327514372823103198?foo=1 "
        b"hxxps://c2-defang[.]example[.]biz/gate "
        b"http://ns.adobe.com/xap/1.0/ http://www.gnu.org/licenses/ "
        b"16.6.0.0 103.73.161.238 Inf-Inf.bat.cmd.com eq.io System.IO "
        b"appro@openssl.org"
    )
    res = kbg.ioc_extract(str(sample))
    assert res["ok"] is True
    assert any("vifibobiluvap.tevav.co.za" in u for u in res["urls"])
    assert "103.73.161.238" in res["ips"]
    assert "16.6.0.0" not in res["ips"]
    for bad in ("ns.adobe.com", "www.gnu.org", "inf-inf.bat.cmd.com", "eq.io", "system.io"):
        assert bad not in res["domains"]
    assert not any("openssl.org" in e for e in res["emails"])


# ── 10. ghidra_sql_client bounded retries, JDK detect, IDA GetLastError & pseudocode

def test_ghidra_sql_client_bounded_failure_marker_stops_rebuild_loop(tmp_path, monkeypatch):
    sample = tmp_path / "huge_rust.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    monkeypatch.setattr(gsc, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(gsc, "GHIDRA_HOME", tmp_path / "ghidra")
    calls = {"n": 0}

    def fake_run_bounded(cmd, timeout, env=None):
        calls["n"] += 1
        return types.SimpleNamespace(returncode=1, stdout="", stderr="boom", timed_out=True)

    monkeypatch.setattr(gsc, "run_bounded", fake_run_bounded)
    r1 = gsc.ensure_project(sample, timeout=5, max_retries=1)
    assert r1["ok"] is False
    assert calls["n"] == 1
    # Simulate retry #2 -> fails and reaches cap
    r2 = gsc.ensure_project(sample, timeout=5, max_retries=1)
    assert r2["ok"] is False
    assert calls["n"] == 2
    # Call #3 MUST short-circuit via .winre_analysis_failed (NO rebuild storm!)
    r3 = gsc.ensure_project(sample, timeout=5, max_retries=1)
    assert r3["ok"] is False
    assert "bounded retry limit" in r3["error"]
    assert calls["n"] == 2


def test_flarevm_ida_query_allows_getlasterror_and_returns_dicts(tmp_path, monkeypatch):
    db = tmp_path / "a.i64"
    db.write_bytes(b"fake")
    table = (
        "+--------------+\n"
        "| name         |\n"
        "+--------------+\n"
        "| GetLastError |\n"
        "+--------------+\n"
        "1 row(s)\n"
    )
    monkeypatch.setattr(fiq, "run_bounded",
                        lambda cmd, timeout: types.SimpleNamespace(returncode=0, stdout=table, stderr="", timed_out=False))
    res = fiq.query_oneshot(str(db), "SELECT name FROM funcs LIMIT 1")
    assert res["ok"] is True
    assert res["rows"] == [{"name": "GetLastError"}]


def test_ida_decompile_queries_pseudocode_table(monkeypatch):
    reg = reg_mod.ToolRegistry("s.exe", "a" * 64, mode="local")
    seen = {}
    def fake_ida_query(sql):
        seen["sql"] = sql
        return {"ok": True, "columns": ["func_name", "ea", "line_num", "code"],
                "rows": [{"func_name": "main.mutateSelf", "ea": 4200, "line_num": 1, "code": "int f() { return 1; }"}]}
    monkeypatch.setattr(reg, "ida_query", fake_ida_query)
    r = reg.ida_decompile("main.mutateSelf")
    assert r["ok"] is True
    assert "FROM pseudocode" in seen["sql"]
    assert "main.mutateSelf" in seen["sql"]
    assert "int f()" in r["decompiled"]


# ── 11. signature_match normalized scoring ───────────────────────────────────

def test_signature_match_winapi_and_crypto_reach_threshold():
    w = fst.signature_match(func_name="sub_1", imports=["VirtualAlloc"])
    assert w["matched"] is True
    assert w["score"] >= 0.80
    assert w["source_db"] == "winapi.json"

    c = fst.signature_match(func_name="sub_2", imports=["AES_decrypt"], strings=["aes"])
    assert c["matched"] is True
    assert c["score"] >= 0.80
    assert c["source_db"] == "crypto.json"


# ── 12. Report & IOC survival ────────────────────────────────────────────────

def test_report_builder_and_iocs_surface_static_cards_and_urls(tmp_path):
    sha = "b" * 64
    pack = EvidencePack(tmp_path, sha, mode="static").ensure()
    pack.write("intake", "intake.json", {"sha256": sha, "file": "sample.exe", "size": 1000, "format": "pe"})
    quick = {
        "evidence": {
            "pe": {
                "ok": True, "machine": "0x14c", "entrypoint": 4096, "compile_ts": 1700000000,
                "signed": False, "sections": [{"name": ".text", "entropy": 6.4}],
                "imports": [{"dll": "KERNEL32.dll", "functions": ["CreateFileW", "ord_12"]}],
                "import_dll_count": 1, "import_function_count": 2, "ordinal_import_count": 1,
                "overlay_bytes": 102912, "overlay_offset": 75776,
                "exports": [{"name": "Run", "ordinal": 1, "rva": "0x100"}], "export_count": 1,
                "version_info": {"CompanyName": "Acme"},
            },
            "diec": {"ok": True, "detected": True, "detects": ["Packer: UPX(1.24)"]},
            "yarascan": {"ok": True, "total": 1, "rules_scanned": 60, "rules_failed": 0,
                         "high_signal": ["TestRule"]},
            "goresym_analyze": {"ok": True, "is_go": True, "go_version": "go1.20.14",
                                "build_info": {"path": "ex/loader"}, "user_functions": ["main.isSandbox"],
                                "function_count": 1, "std_function_count": 10},
            "olevba_analyze": {"ok": True, "is_office_doc": True, "is_suspicious": True,
                               "has_filepass": True, "has_xlm_macro": True,
                               "hidden_sheets": ["Sheet1"], "iocs": ["https://drop.example.biz/x"]},
            "peepdf_analyze": {"ok": True, "is_pdf": True, "elements": {"/Obj": 3},
                               "flags": ["OpenAction", "URI"],
                               "urls": ["https://vifibobiluvap.tevav.co.za/p"]},
            "script_decode": {"ok": True, "is_script_like": True, "layers": [{"layer": 1}],
                              "embedded": {"pe": False, "shellcode": False,
                                           "urls": ["https://script.example.biz/a"]}},
            "speakeasy": {"ok": True, "runs_count": 1, "api_call_count": 5,
                          "key_events": [{"kind": "file_access"}],
                          "api_calls": [{"api_name": "kernel32.CreateFileW"}],
                          "strings": ["cfg"]},
            "ioc_extract": {"ok": True, "urls": ["https://c2.example.biz/g"],
                            "domains": ["ns.adobe.com", "evil.example.biz"],
                            "ips": ["16.6.0.0", "103.73.161.238"], "emails": []},
            "ghidra": {"func_rows": 424, "imports": ["CreateFileW"]},
        }
    }
    pack.write("quick", "quick.json", quick)
    pack.write("deep", "deep.json", {"agent": {"source": "rules", "verdict": {"verdict": "suspicious", "confidence": "medium"}, "history": []}})
    pack.write("yara", "rule_report.json", {"rule_id": "R1", "empty_rule": False})

    ioc_out = reporting.extract_iocs(quick, {}, None)
    assert "https://vifibobiluvap.tevav.co.za/p" in ioc_out["urls"]
    assert "https://script.example.biz/a" in ioc_out["urls"]
    assert "https://c2.example.biz/g" in ioc_out["urls"]
    assert "103.73.161.238" in ioc_out["ips"]
    assert "16.6.0.0" not in ioc_out["ips"]
    assert "ns.adobe.com" not in ioc_out["domains"]
    pack.write("report", "iocs.json", ioc_out)

    reporting.build_report_v3(pack.root, review_claims=False)
    md = (pack.root / "report" / "REPORT-TECHNICAL-v3.md").read_text(encoding="utf-8")
    for expected in (
        "Overlay: 102912 bytes",
        "UPX(1.24)",
        "go1.20.14",
        "main.isSandbox",
        "FILEPASS: `True`",
        "XLM macro: `True`",
        "vifibobiluvap.tevav.co.za",
        "Speakeasy Emulation",
        "Curated `yarascan`",
        "TestRule",
        "script.example.biz",
    ):
        assert expected in md, f"Missing from REPORT-TECHNICAL-v3.md: {expected}"
