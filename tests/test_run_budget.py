"""RunBudget propagation: deep agent, claim review, pcap beacon, audit (P0-5)."""
from __future__ import annotations

import json
import types
from pathlib import Path

from winre import pcap_beacon
from winre.budget import RunBudget


def test_deep_agent_returns_budget_exhausted_before_planner_tool_loop(
        monkeypatch):
    from winre import agentic

    now = [0.0]
    budget = RunBudget(1.0, clock=lambda: now[0], scope="test")
    calls = []

    class FakeRegistry:
        def __init__(self, *args, **kwargs):
            self.remote_sample = "C:/samples/x.exe"
            self.dirty_guest = False

        def call(self, name, args):
            calls.append(name)
            if name == "ghidra_query":
                now[0] = 10.0  # expire after the mandatory preflights
            return {"ok": True, "status": "clear", "reason_code": "clear"}

    monkeypatch.setattr(agentic, "ToolRegistry", FakeRegistry)
    monkeypatch.setenv("WINRE_LLM_API_KEY", "test")
    monkeypatch.setenv("WINRE_LLM_BASE_URL", "http://127.0.0.1:9/v1")
    res = agentic.run_langgraph_deep_dive(
        "x.exe", "a" * 64, dry=False, mode="remote", budget=budget)
    assert res["budget_exhausted"] is True
    assert res["reason_code"] == "wall_clock_budget"
    assert calls == ["decrypt_gate", "pe_parse", "capa", "ghidra_query"]
    assert res["verdict"] is None


def test_claim_review_budget_stops_batches_with_budget_exhausted_status(
        tmp_path, monkeypatch):
    from tests.test_report_locator_contract import _pack
    from winre import llm_client, reporting
    from winre.report_quality import review_report

    pack_root = _pack(tmp_path)
    built = reporting.build_report_v3(pack_root, review_claims=False)
    assert built.get("ok")

    now = [0.0]
    budget = RunBudget(1.0, clock=lambda: now[0], scope="test")
    calls = []

    def fake_chat_result(messages, **kwargs):
        calls.append(1)
        now[0] = 10.0  # expire after the first batch
        prompt = next(m.get("content") for m in messages
                      if m.get("role") == "user")
        claims = json.loads(prompt.split("CLAIMS: ", 1)[-1])
        reviews = [{"claim_id": item["id"], "verdict": "supported",
                    "locator_ids": [str(ev.get("locator"))
                                    for ev in item.get("evidence") or []]}
                   for item in claims]
        return {"content": "", "finish_reason": "tool_calls",
                "tool_calls": [{"function": {
                    "name": "submit_claim_reviews",
                    "arguments": json.dumps({"reviews": reviews})}}],
                "usage": {}, "model": "stub", "response_id": "stub",
                "error": None}

    monkeypatch.setattr(llm_client, "chat_result", fake_chat_result)
    monkeypatch.setattr(llm_client, "model_for", lambda role: "stub-model")
    monkeypatch.setattr(llm_client, "API_KEY", "stub-key")
    monkeypatch.setattr(llm_client, "BASE_URL", "http://127.0.0.1:9/v1")
    res = review_report(pack_root, enabled=True, budget=budget)
    assert res["ok"] is False
    assert res["budget_exhausted"] is True
    assert res["status"] == "budget_exhausted"
    assert calls, "first batch should start before the clock expires"
    assert any(c.get("status") == "not-reviewed"
               for c in res["claims"]), res["claims"][:3]


def test_pcap_beacon_budget_stops_tshark_loop(tmp_path, monkeypatch):
    dyn = tmp_path / "dynamic"
    raw = dyn / "network_raw"
    raw.mkdir(parents=True)
    (raw / "a.pcap").write_bytes(b"pcap-a")
    (raw / "b.pcap").write_bytes(b"pcap-b")
    now = [0.0]
    budget = RunBudget(1.0, clock=lambda: now[0], scope="test")
    monkeypatch.setattr(pcap_beacon, "_tshark", lambda: "tshark.exe")
    calls = []

    def fake_bounded(argv, timeout, **kw):
        calls.append(argv)
        now[0] = 10.0
        return types.SimpleNamespace(returncode=0, stdout="", stderr="",
                                     timed_out=False)

    monkeypatch.setattr(pcap_beacon, "run_bounded", fake_bounded)
    res = pcap_beacon.analyze_pcaps(dyn, budget=budget)
    assert res["ok"] is False
    assert res["timed_out"] is True
    assert res["status"] == "budget_exhausted"
    assert len(calls) == 1, calls


def test_audit_is_not_green_when_budget_exhausted(tmp_path):
    from winre import audit
    from winre.evidence import EvidencePack

    sha = "e" * 64
    pack = EvidencePack(tmp_path, sha, mode="agentic").ensure()
    (pack.root / "META.json").write_text(json.dumps({
        "sha256": sha, "mode": "agentic", "pack_mode": "agentic",
        "run_id": "f" * 32, "status": "completed",
        "budget_exhausted": True,
    }), encoding="utf-8")
    res = audit.audit(pack.root)
    assert res["truly_green"] is False
    assert any("wall-clock budget exhausted" in u
               for u in res.get("unmet_expectations") or [])
