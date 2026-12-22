"""Contract tests for WinRE v1.1.0: DUAL-ORCH, VERDICT-FIELDS, RE-4 leads, CLIs, Q7 bench."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from winre import correlation, evidence, stage_core

REPO = Path(__file__).resolve().parents[1]
FIXTURE = REPO / "tests" / "fixtures" / "sample_pack"
FIXTURE_SHA = "a1b2c3d4" * 8


def test_stage_core_ordering_trace_and_error_handling(tmp_path):
    seen = []
    res = stage_core.run_stage_sequence({
        "audit": lambda: (seen.append("audit"), {"ok": True})[1],
        "intake": lambda: (seen.append("intake"), {"ok": True})[1],
        "quick": lambda: (seen.append("quick"), {"ok": True})[1],
    })
    assert res["ok"] is True
    assert seen == ["intake", "quick", "audit"]

    out = stage_core.record_stage_trace(tmp_path, res["stages"], run_id="r1", mode="agentic", driver="local")
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["schema"] == "winre-stage-core/v1"
    assert data["driver"] == "local"

    fail_res = stage_core.run_stage_sequence({
        "intake": lambda: {"ok": True},
        "quick": lambda: (_ for _ in ()).throw(RuntimeError("boom")),
        "deep": lambda: {"ok": True},
    })
    assert fail_res["ok"] is False
    assert fail_res["failed_stage"] == "quick"
    assert [s["stage"] for s in fail_res["stages"]] == ["intake", "quick"]

    timing = stage_core.compute_stage_timing([
        {"stage": "intake", "elapsed_s": 2.0},
        {"stage": "deep", "elapsed_s": 8.0},
        {"stage": "report", "elapsed_s": 2.0},
    ])
    assert timing == {"re_seconds": 10.0, "publish_seconds": 2.0, "re_share_pct": 83.33}


def test_read_verdict_contract_separates_composite_and_mode():
    vc = evidence.read_verdict_contract({
        "selected_verdict": "suspicious",
        "static_verdict": "suspicious",
        "deep_verdict": "malicious",
        "deep_verdict_source": "llm_judge",
        "composite": {"level": "suspicious", "confidence": "medium", "deciding_mode": "static", "conflicts": [{"kind": "disagreement"}]},
    })
    assert vc["composite_verdict"] == "suspicious"
    assert vc["mode_verdict"] == "malicious"
    assert vc["deciding_mode"] == "static"
    assert len(vc["conflicts"]) == 1


def test_correlation_emits_revai_leads_schema():
    dyn_root = FIXTURE / FIXTURE_SHA / "dynamic"
    corr = correlation.build(dyn_root, run_id="fixture-run-v110")
    leads = corr["revai_leads"]
    assert leads["schema"] == "winre-revai-leads/v1"
    assert leads["run_id"] == "fixture-run-v110"
    assert leads["unpacked_dumps"]
    dump = leads["unpacked_dumps"][0]
    assert set(dump.keys()) >= {"path", "sha256", "va", "source_tool"}
    assert "198.51.100.7:443" in leads["c2_endpoints"]
    assert "http://c2.example.invalid/gate" in leads["frida_decoded_strings"]
    assert "connect" in leads["runtime_apis"]
    assert "C:\\drop\\cfg.dat" in leads["attributed_writes"]


def test_all_nine_winre_clis_support_version():
    mods = [
        "winre.pipeline",
        "winre.remote_driver",
        "winre.orchestrator",
        "winre.snapshot_gate",
        "winre.ui.app",
        "winre.casepack",
        "winre.corpus_registry",
        "winre.sandbox_realism",
        "winre.audit",
    ]
    from winre import __version__ as expected_version
    for mod in mods:
        r = subprocess.run([sys.executable, "-m", mod, "--version"], capture_output=True, text=True, timeout=15)
        assert r.returncode == 0, f"{mod} --version failed: {r.stderr}"
        assert expected_version in (r.stdout + r.stderr), f"{mod} missing version {expected_version}: {r.stdout + r.stderr}"


def test_bench_pipeline_fixture_json():
    r = subprocess.run(
        [sys.executable, str(REPO / "ops" / "bench_pipeline.py"), "--fixture"],
        capture_output=True, text=True, timeout=20,
    )
    assert r.returncode == 0, r.stderr
    payload = json.loads(r.stdout)
    assert payload["schema"] == "winre-bench/v1"
    assert payload["ok"] is True
    assert payload["pack_count"] == 4
    assert payload["re_share_pct"] > 0
    assert payload["claim_support_rate_pct"] == 100.0


def test_casepack_handles_stage_core_list_trace(tmp_path):
    """Regression: casepack._timeline must read winre-stage-core/v1 list stages."""
    from winre import casepack
    sha = "a" * 64
    pack_root = tmp_path / sha / "static"
    pack_root.mkdir(parents=True)
    (pack_root / "stage_trace.json").write_text(json.dumps({
        "schema": "winre-stage-core/v1",
        "stages": [
            {"stage": "intake", "ok": True, "elapsed_s": 0.4, "summary": "ok"},
            {"stage": "quick", "ok": True, "elapsed_s": 1.2, "summary": "capa"},
        ],
    }), encoding="utf-8")
    events = casepack._timeline(pack_root, sha)
    assert [e["phase"] for e in events] == ["intake", "quick"]


def test_signature_match_avoids_inline_cmdline_for_large_payloads(monkeypatch):
    """Regression: large imports/strings must travel via temp JSON, not cmdline."""
    from types import SimpleNamespace
    from winre import agentic, remote_driver
    seen = {"scp": None, "cmd": ""}

    def fake_scp(cfg, local, remote):
        seen["scp"] = (Path(local).read_text(encoding="utf-8"), remote)

    def fake_ssh(cfg, cmd, timeout=300):
        seen["cmd"] = cmd
        return SimpleNamespace(returncode=0, stdout='{"signature_match": {"matches": []}}', stderr="")

    monkeypatch.setattr(remote_driver, "scp_to", fake_scp)
    monkeypatch.setattr(remote_driver, "ssh_run", fake_ssh)
    tb = agentic.ToolRegistry.__new__(agentic.ToolRegistry)
    tb.mode = "remote"
    tb.cfg = {"user": "u", "host": "h"}
    tb.remote_sample = "C:/samples/x.exe"
    tb._remote_py = lambda: "C:/Python313/python.exe"
    big_strings = [f"s_{i}_" + ("A" * 40) for i in range(400)]
    res = tb.signature_match(func_name="FUN_00401000", imports=["CreateFileW"] * 100, strings=big_strings)
    assert res == {"matches": []}
    assert seen["scp"] is not None
    assert "FUN_00401000" in seen["scp"][0]
    assert len(seen["cmd"]) < 2000
