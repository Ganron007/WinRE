"""Regression tests for WinRE Track 2 Pass 2B (v4.0.0 prep)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))


def test_version_bumped_to_400():
    import winre
    assert winre.__version__ == "4.0.0"
    pyproject = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "4.0.0"' in pyproject


def test_yara_gen_rejects_go_upx_crt_and_benign_sigma_stub(tmp_path: Path):
    from winre import yara_gen

    # Reject Go/x64 REX.W junk and mangled DLL/section names from host check
    for bad_host in ("B.symtab", "ntdll.dlH", "winmm.dlH", "A.text", "kernel32.dll"):
        assert not yara_gen._is_url_or_host(bad_host), f"false host: {bad_host}"
    assert yara_gen._is_url_or_host("c2.example-bad.org")
    assert yara_gen._is_url_or_host("185.220.101.4")
    assert not yara_gen._is_url_or_host("4.01.1.1")

    for junk in (
        "B.symtab",
        "debugCal",
        "runtime.H9",
        "runtime H",
        "W0H9P0tK",
        "kernel32H",
        "advapi32H",
        "ntdll.dlH",
        "winmm.dlH",
        "G0I9F0t9",
        "X0H;CPtTH",
        "unsigned char>6",
        "LoadLibra#",
        "l*rcmpiA",
        "GetEDLL,",
        "AEAEmcs,",
        "Assertion failed: hlocks, file handles.c, line 220",
        "bad_alloc *",
        "std::bad_typeid",
        "ThreadingModel",
        "Impersonate",
        "Asynchronous",
        "Description",
        "wsprintfA",
    ):
        assert yara_gen._is_crt_or_noise_string(junk), f"missed junk: {junk}"

    # Benign control produces BOTH YARA stub AND Sigma stub (0 selections)
    ev_dir = tmp_path / "ev"
    (ev_dir / "quick").mkdir(parents=True)
    (ev_dir / "deep").mkdir(parents=True)
    (ev_dir / "META.json").write_text(json.dumps({"sha256": "a" * 64}), encoding="utf-8")
    (ev_dir / "quick" / "quick.json").write_text(json.dumps({"evidence": {}}), encoding="utf-8")
    (ev_dir / "deep" / "deep.json").write_text(
        json.dumps({"agent": {"verdict": {"verdict": "benign"}}}), encoding="utf-8"
    )
    out_dir = tmp_path / "yara_out"
    rep = yara_gen.generate_rules(ev_dir, out_dir)
    assert rep["quality"] == "stub"
    assert rep["severity"] == "informational"
    assert rep["empty_rule"] is True
    assert rep["sigma_status"] == "stub"
    assert rep["sigma_selection_count"] == 0
    sigma_txt = Path(rep["sigma"]).read_text(encoding="utf-8")
    assert "status: unsupported" in sigma_txt
    assert "condition: false" in sigma_txt


def test_iocs_rejects_version_tuple_ips():
    from winre import reporting
    extract_iocs = reporting.extract_iocs

    quick = {
        "evidence": {
            "strings": {
                "strings": [
                    "1.0.9.0",
                    "1.1.3.5",
                    "4.01.1.1",
                    "6.6.7.0",
                    "83.0.1.0",
                    "16.6.0.0",
                    "http://185.220.101.4/gate",
                    "203.0.113.45:8443",
                ]
            }
        }
    }
    res = extract_iocs(quick, {}, None)
    for fake in ("1.0.9.0", "1.1.3.5", "4.01.1.1", "6.6.7.0", "83.0.1.0", "16.6.0.0"):
        assert fake not in res["ips"], f"fake version tuple leaked: {fake}"
    assert "185.220.101.4" in res["ips"]
    assert any(ip.startswith("203.0.113.45") for ip in res["ips"])


def test_audit_accepts_benign_yara_stub(tmp_path: Path):
    from winre.audit import audit

    pack = tmp_path / ("b" * 64) / "dynamic"
    (pack / "intake").mkdir(parents=True)
    (pack / "quick").mkdir(parents=True)
    (pack / "deep").mkdir(parents=True)
    (pack / "yara").mkdir(parents=True)
    (pack / "report").mkdir(parents=True)
    (pack / "intake" / "intake.json").write_text(
        json.dumps({"sha256": "b" * 64, "size": 100}), encoding="utf-8"
    )
    (pack / "quick" / "quick.json").write_text(
        json.dumps({"ok": True, "evidence": {}}), encoding="utf-8"
    )
    (pack / "deep" / "deep.json").write_text(
        json.dumps({"agent": {"source": "llm_judge", "verdict": {"verdict": "benign"}}}),
        encoding="utf-8",
    )
    (pack / "yara" / "rule_report.json").write_text(
        json.dumps({
            "rule_id": "CADRE_bbbbbbbb",
            "empty_rule": True,
            "match_condition": "false",
            "compiled": True,
            "sigma_valid": True,
            "quality": "stub",
            "severity": "informational",
            "verdict_basis": "benign",
        }),
        encoding="utf-8",
    )
    (pack / "report" / "report.json").write_text(
        json.dumps({"ok": True, "source": "llm_judge"}), encoding="utf-8"
    )
    res = audit(pack)
    assert "generated YARA rule is empty/unsatisfiable" not in (res.get("unmet_expectations") or [])


def test_manifest_hollows_hunter_optional_subdir(tmp_path: Path):
    from winre.manifest import _coverage_v2

    stage = tmp_path / "dynamic"
    mem = stage / "memory"
    mem.mkdir(parents=True)
    hh = mem / "hollows_hunter_report.json"
    hh.write_text(json.dumps({"scanned_count": 0, "failed_count": 0}), encoding="utf-8")

    cov = _coverage_v2(
        seen={"hollows_hunter": ["memory/hollows_hunter_report.json"]},
        requested={"hollows_hunter": {"requested": True, "required": True}},
        meta={"hollows_hunter_requested": True},
        stage_dir=stage,
        job_meta={"hollows_hunter_requested": True, "hollows_hunter_ran": True},
        validations={"hollows_hunter": {"status": "completed", "reason": "ok", "validation": {"status": "valid"}}},
        run_id="r1",
    )
    assert cov["hollows_hunter"]["status"] == "complete"


def test_llm_reviewer_config_independence(monkeypatch: pytest.MonkeyPatch):
    from winre import llm_client

    monkeypatch.setenv("WINRE_LLM_BASE_URL", "https://api.deeprelay.ai/v1")
    monkeypatch.setenv("WINRE_LLM_MODEL", "model-a")
    monkeypatch.setenv("WINRE_LLM_API_KEY", "k-main")
    monkeypatch.delenv("WINRE_LLM_VERDICT_MODEL", raising=False)
    monkeypatch.delenv("WINRE_LLM_REVIEWER_MODEL", raising=False)
    monkeypatch.delenv("WINRE_LLM_REVIEWER_BASE_URL", raising=False)
    monkeypatch.delenv("WINRE_LLM_REVIEWER_API_URL", raising=False)
    monkeypatch.delenv("WINRE_LLM_REVIEWER_API_KEY", raising=False)

    same = llm_client.reviewer_config()
    assert same["is_independent"] is False
    assert same["model"] == "model-a"
    assert same["key_set"] is True

    monkeypatch.setenv("WINRE_LLM_REVIEWER_MODEL", "model-b")
    diff_m = llm_client.reviewer_config()
    assert diff_m["is_independent"] is True
    assert diff_m["model"] == "model-b"

    monkeypatch.delenv("WINRE_LLM_REVIEWER_MODEL", raising=False)
    monkeypatch.setenv("WINRE_LLM_REVIEWER_API_URL", "https://other.example/v1/chat/completions")
    diff_u = llm_client.reviewer_config()
    assert diff_u["is_independent"] is True
    assert diff_u["base_url"] == "https://other.example/v1/chat/completions"


def test_builder_dirty_guest_yarascan_and_notable_imports(tmp_path: Path):
    from winre import reporting
    build_report_v3 = reporting.build_report_v3

    pack = tmp_path / ("c" * 64) / "dbg"
    for sub in ("intake", "quick", "deep", "yara", "report"):
        (pack / sub).mkdir(parents=True)
    (pack / "intake" / "intake.json").write_text(
        json.dumps({"sha256": "c" * 64, "size": 1000, "sample_name": "t.exe"}), encoding="utf-8"
    )
    (pack / "quick" / "quick.json").write_text(
        json.dumps({
            "evidence": {
                "pe": {
                    "machine": "x86",
                    "entrypoint": 0x1000,
                    "signed": False,
                    "imports": [{"dll": "advapi32.dll", "functions": ["CreateServiceW"]}],
                    "import_dll_count": 1,
                    "import_function_count": 1,
                    "sections": [{"name": ".text", "entropy": 6.1}],
                },
                "ida": {"func_count": 123},
                "yarascan": {"status": "blocked", "reason": "dirty_guest_after_execution", "total": 0},
            }
        }),
        encoding="utf-8",
    )
    (pack / "deep" / "deep.json").write_text(
        json.dumps({"agent": {"source": "llm_judge", "verdict": {"verdict": "suspicious"}, "history": []}}),
        encoding="utf-8",
    )
    (pack / "yara" / "rule_report.json").write_text(
        json.dumps({"rule_id": "CADRE_cccccccc", "empty_rule": False}), encoding="utf-8"
    )
    build_report_v3(pack, review_claims=False)
    md = (pack / "report" / "REPORT-TECHNICAL-v3.md").read_text(encoding="utf-8")
    assert "blocked (dirty_guest_after_execution)" in md
    assert "total=0 hits (rules_scanned=0, rules_failed=0)" not in md
    assert "CreateServiceW" in md
    assert "123 functions recorded in quick evidence" in md


def test_agent_prompt_updates():
    src = (REPO / "winre" / "tools_agent" / "loop.py").read_text(encoding="utf-8")
    assert "gate_decision='gate'" in src
    assert "r2 + pefile IAT" in src
    assert "DBG ORDERING:" in src
    assert "goresym_analyze + ida_decompile" in src


def test_polish_xor_speakeasy_wer_decoded_strings():
    from tools.flare_static_tools import _extract_speakeasy_summary
    from winre import procmon_approvelists as pma

    # WER\ReportArchive in approvelist
    assert any("ReportArchive" in p for p in pma._RAW_FILE_PATTERNS)

    # Speakeasy 3.x dict-shaped apis & entry_points fallback
    s = _extract_speakeasy_summary({
        "runs": [{"start_address": "0x401000", "api_call_count": 2, "api_trace": [
            {"api_name": "kernel32.VirtualAlloc", "args": [], "ret_val": "0x10000"},
            {"api_name": "advapi32.CreateServiceW", "args": [], "ret_val": "0x1"},
        ]}],
    })
    assert s["api_call_count"] == 2
    assert len(s["api_calls"]) == 2
    assert s["api_calls"][0]["api_name"] == "kernel32.VirtualAlloc"

    # Speakeasy 3.x / report_version 7.2.0 `runs[].events[]` API traces
    s7 = _extract_speakeasy_summary({
        "report_version": "7.2.0",
        "runs": [{"start_address": "0x4010fc", "api_call_count": 2, "events": [
            {"event": "api", "api_name": "kernel32.GetModuleHandleA", "args": [{"name": "lpModuleName", "value": "0x0"}]},
            {"event": "api", "api_name": "advapi32.CreateServiceW", "args": []},
        ]}],
    })
    assert s7["api_call_count"] == 2
    assert len(s7["api_calls"]) == 2
    assert s7["api_calls"][0]["api_name"] == "kernel32.GetModuleHandleA"

    # xor_string_search rejects synthetic sequential '4.3.2.1' / '4.3.2.12' octets
    from tools.flare_static_tools import xor_string_search
    import tempfile
    for payload in (b"4.3.2.1.02" * 4, b"\x5b\x41\x5c\x41\x5d\x41\x5e\x5d\xc3\x66\x0f\x1f"):
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(payload if payload.startswith(b"\x5b") else bytes(b ^ 0x6F for b in payload))
            tmp_p = Path(tf.name)
        try:
            xr = xor_string_search(str(tmp_p), timeout=5)
            assert not any("4.3.2." in str(c.get("string") or "") for c in xr.get("candidates") or [])
        finally:
            tmp_p.unlink(missing_ok=True)


def test_ui_routes_404_slim_export_mode_root_mcp_help_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from winre.ui import app as ui_app

    logs = tmp_path / "logs"
    sha = "d" * 64
    sect = logs / sha / "dynamic"
    (sect / "report").mkdir(parents=True)
    (sect / "dynamic" / "memory").mkdir(parents=True)
    (sect / "META.json").write_text(json.dumps({"sample_name": "s.exe", "sha256": sha}), encoding="utf-8")
    (sect / "findings.json").write_text(
        json.dumps({"verdict": {"level": "benign", "confidence": "medium"}}), encoding="utf-8"
    )
    (sect / "composite.json").write_text(
        json.dumps({"level": "benign", "confidence": "medium", "deciding_mode": "dynamic"}), encoding="utf-8"
    )
    (sect / "audit.json").write_text(
        json.dumps({
            "truly_green": True,
            "all_green": True,
            "quality_green": True,
            "huge_blob": "x" * 20000,
        }),
        encoding="utf-8",
    )
    (sect / "dynamic" / "revai_leads.json").write_text(
        json.dumps({"schema": "winre-revai-leads/v2", "unpacked_pe_dumps": [], "shellcode_blobs": [],
                    "dropped_files": [], "registry_persistence": [], "c2_endpoints": [],
                    "frida_decoded_strings_count": 0}),
        encoding="utf-8",
    )
    (sect / "dynamic" / "memory" / "hollows_hunter_report.json").write_text(
        json.dumps({"scanned_count": 0, "suspicious_count": 0, "failed_count": 0}), encoding="utf-8"
    )
    (sect / "report" / "report.json").write_text(
        json.dumps({"phase": "static+dynamic", "source": "llm_judge"}), encoding="utf-8"
    )
    monkeypatch.setattr(ui_app, "LOGS_DIR", logs)
    monkeypatch.setattr(ui_app, "_llm_cached", lambda: False)
    monkeypatch.setattr(
        ui_app,
        "_vm_health_cached",
        lambda: {"ssh": False, "mcp": {"x64dbg": False, "x32dbg": False, "malcat": False, "windbg": False}},
    )

    client = ui_app.create_app().test_client()

    # Missing valid 64-hex SHA returns 404 (not 500)
    assert client.get(f"/packs/{'0' * 64}").status_code == 404

    # Slim /api/packs drops huge_blob
    r_packs = client.get("/api/packs")
    assert r_packs.status_code == 200
    assert len(r_packs.data) < 2048
    pj = r_packs.get_json()
    assert pj[0]["verdict"] == "benign"
    assert pj[0]["truly_green"] is True
    assert "huge_blob" not in json.dumps(pj)

    # /packs/<sha> surfaces composite, revai_leads, hollows_hunter, version
    r_detail = client.get(f"/packs/{sha}?mode=dynamic")
    assert r_detail.status_code == 200
    html = r_detail.get_data(as_text=True)
    assert "composite: benign" in html
    assert "leads:" in html
    assert "hh: 0 scan / 0 susp" in html
    assert "v4.0.0" in html

    # Mode-root file works; path traversal blocked
    assert client.get(f"/packs/{sha}/dynamic/findings.json").status_code == 200
    assert client.get(f"/packs/{sha}/../../etc/passwd").status_code in (400, 404)

    # ?format=json on export returns JSON summary
    r_exp = client.get(f"/packs/{sha}/export?mode=dynamic&format=json")
    assert r_exp.status_code == 200
    assert r_exp.get_json()["verdict"] == "benign"

    # /mcp shows x32dbg :9095
    assert "x32dbg-MCP" in client.get("/mcp").get_data(as_text=True)
    assert ":9095" in client.get("/mcp").get_data(as_text=True)

    # /settings shows reviewer panel, never leaks key
    monkeypatch.setenv("WINRE_LLM_REVIEWER_API_KEY", "super-secret-xyz")
    settings_html = client.get("/settings").get_data(as_text=True)
    assert "WINRE_LLM_REVIEWER_MODEL" in settings_html
    assert "super-secret-xyz" not in settings_html

    # /help renders cleanly even without markdown package
    help_html = client.get("/help").get_data(as_text=True)
    assert "docs unavailable" not in help_html
    assert "v4.0.0" in help_html


def test_pass2c_yara_rexw_unpacked_iocs_sub_and_builder_locators(tmp_path: Path):
    from winre import reporting, yara_gen

    # Go x64 REX.W 8-byte fragments & bare prefixes rejected
    for junk in ("AddVectoH", "redContiH", "SystemFuH", "memprofiH", "runtime.", "reflect.H9", "r09q0s-f", "8noneuZ1"):
        assert yara_gen._is_crt_or_noise_string(junk), f"missed Go junk: {junk}"

    # iocs.py ignores sub/add numeric-table false IPs lacking network context
    res = reporting.extract_iocs(
        {
            "evidence": {
                "xor_string_search": {
                    "candidates": [
                        {"mode": "sub", "key": 41, "string": "3C2453435:4.3.207.6-3--?6"},
                        {"mode": "sub", "key": 44, "string": "-109.0.4.4"},
                        {"mode": "xor", "key": 66, "string": "185.220.101.4"},
                        {"mode": "sub", "key": 10, "string": "http://198.51.100.7/x"},
                    ]
                }
            }
        },
        {},
        None,
    )
    assert "4.3.207.6" not in res["ips"]
    assert "109.0.4.4" not in res["ips"]
    assert "185.220.101.4" in res["ips"]
    assert "198.51.100.7" in res["ips"]

    # yara_gen enriches packed stub from pulled deep/x64dbg/*_unpacked.exe
    ev = tmp_path / "dbg_ev"
    (ev / "quick").mkdir(parents=True)
    (ev / "deep" / "x64dbg").mkdir(parents=True)
    (ev / "META.json").write_text(json.dumps({"sha256": "e" * 64}), encoding="utf-8")
    (ev / "quick" / "quick.json").write_text(json.dumps({"evidence": {}}), encoding="utf-8")
    (ev / "deep" / "deep.json").write_text(json.dumps({"agent": {"verdict": {"verdict": "suspicious"}}}), encoding="utf-8")
    (ev / "deep" / "x64dbg" / "sample_pesieve_unpacked.exe").write_bytes(
        b"MZ" + b"\x00" * 64 + b"ServRelLcss\x00C:\\unm0ve.txt\x00WinCryptography.Encrypt.1\x00"
    )
    yrep = yara_gen.generate_rules(ev, ev / "yara")
    assert yrep["empty_rule"] is False
    assert yrep["quality"] == "detection"
    assert "ServRelLcss" in (yrep["evidence"]["strings_used"] or [])

    # builder.py cites compact leaf locators for speakeasy_emulate and LATEST ghidra_decompile
    pack = tmp_path / ("f" * 64) / "dynamic"
    for sub in ("intake", "quick", "deep", "yara", "report"):
        (pack / sub).mkdir(parents=True)
    (pack / "intake" / "intake.json").write_text(json.dumps({"sha256": "f" * 64, "size": 500, "sample_name": "a.exe"}), encoding="utf-8")
    (pack / "quick" / "quick.json").write_text(json.dumps({"evidence": {}}), encoding="utf-8")
    (pack / "yara" / "rule_report.json").write_text(json.dumps({"rule_id": "CADRE_ffffffff", "empty_rule": False}), encoding="utf-8")
    (pack / "deep" / "deep.json").write_text(
        json.dumps({
            "agent": {
                "source": "llm_judge",
                "verdict": {"verdict": "malicious"},
                "history": [
                    {"tool": "ghidra_decompile", "result": {"ok": True, "address": "004010fc", "function": "entry", "requested": "004010fc", "status": "completed", "engine": "ghidra", "decompiled": "void entry(){}"}},
                    {"tool": "speakeasy_emulate", "result": {"ok": True, "runs_count": 4, "entry_points_run": 4, "api_call_count": 580, "key_events": [], "strings": ["s1"], "api_calls": [{"api_name": "kernel32.GetModuleHandleA"}]}},
                    {"tool": "ghidra_decompile", "result": {"ok": True, "address": "0040bd6a", "function": "FUN_0040bd6a", "requested": "0040bd6a", "status": "completed", "engine": "ghidra", "decompiled": "void f(){}"}},
                ],
            }
        }),
        encoding="utf-8",
    )
    reporting.build_report_v3(pack, review_claims=False)
    el_txt = (pack / "report" / "evidence-locators.json").read_text(encoding="utf-8")
    assert "deep/deep.json#$.agent.history[1].result.api_call_count" in el_txt
    assert "deep/deep.json#$.agent.history[1].result.api_calls[0].api_name" in el_txt
    assert "deep/deep.json#$.agent.history[2].result.address" in el_txt
    assert "deep/deep.json#$.agent.history[0].result.address" not in el_txt

    # Single high-entropy Go build ID emits valid detection rule (never condition: false)
    y_go = yara_gen._yara_body(
        "CADRE_testgo",
        ['Go build ID: "za5dQUEsLJi8dX3aUsdy/sk-1L2HZ8pflXi4ueBG8/tbxvTvPN8NYWIldkmQ7g/q8NPtMplMU8I3mpFUiZL"'],
        [],
        verdict_label="malicious",
    )
    assert "any of ($s*)" in y_go
    assert "condition:\n        false" not in y_go


def test_pass2d_ui_polish_and_markdown_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from winre.ui import app as ui_app

    # Markdown fallback renders tables, joined paragraphs, blockquotes, links, and clean <pre>
    md_src = (
        "# Heading\n\n"
        "> Scope: test\n\n"
        "Line one\nline two.\n\n"
        "| Col A | Col B |\n"
        "|---|---|\n"
        "| `foo` | **bar** |\n\n"
        "See [OpenAI](https://example.com) and [Local](OTHER.md).\n\n"
        "```\n\nfirst line\n```\n"
    )
    html = ui_app._render_markdown_fallback(md_src)
    assert "<table><thead><tr><th>Col A</th><th>Col B</th></tr></thead>" in html
    assert "<td><code>foo</code></td><td><b>bar</b></td>" in html
    assert "<blockquote><p>Scope: test</p></blockquote>" in html
    assert "<p>Line one line two.</p>" in html
    assert '<a href="https://example.com"' in html
    assert "<pre><code>first line</code></pre>" in html

    monkeypatch.setattr(ui_app, "LOGS_DIR", tmp_path / "logs")
    monkeypatch.setattr(ui_app, "_llm_cached", lambda: False)
    monkeypatch.setattr(
        ui_app,
        "_vm_health_cached",
        lambda: {"ssh": False, "mcp": {"x64dbg": False, "x32dbg": False, "malcat": False, "windbg": False}},
    )
    client = ui_app.create_app().test_client()

    home_html = client.get("/").get_data(as_text=True)
    assert "x32dbg :9095" in home_html

    mcp_html = client.get("/mcp").get_data(as_text=True)
    assert 'class="mcp-grid"' in mcp_html
    assert "MCP ports bound beyond loopback and they are scoped" in mcp_html

    run_html = client.get("/run").get_data(as_text=True)
    assert 'type="text" name="sample"' in run_html
    assert "cap if adaptive" not in run_html

    # Confirm CSS styles bare inputs too
    css = (REPO / "winre" / "ui" / "static" / "winre.css").read_text(encoding="utf-8")
    assert "input:not([type=checkbox]):not([type=radio])" in css
