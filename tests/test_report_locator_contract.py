"""Controls for the report locator contract (2026-10-21/22).

The first live standalone static acceptance run (s02) failed its audit with
`truly_green=False` although every stage ran and the verdict was correct.
The claim review had marked 19 of 79 claims "unverifiable", all with the
same cause: "evidence excerpt exceeds review limit".

report_quality caps an evidence excerpt at 6,000 characters and REJECTS a
truncated excerpt, so a locator that points at a whole array (the capa
capability list, the deep tool history, the whole quick evidence, the
coverage map) can never be shown to the reviewer - the claim is
unverifiable whatever the reviewer answers, and the audit gate
(supported == total) then refuses the run.

Two contracts are therefore enforced here:

  1. the builder never publishes a locator whose evidence excerpt exceeds
     the review limit (it narrows the locator instead);
  2. the call-record files the reviewer writes hash to the same digest the
     audit recomputes - a Windows newline translation used to break this,
     so the claim review could never be green on the FlareVM.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from winre import reporting
from winre.evidence import EvidencePack
from winre.report_quality import resolve_reference

SHA = "a" * 64


def _pack(tmp_path):
    """A minimal static pack whose quick evidence holds a capa list big
    enough to blow the excerpt limit if it is cited as one object."""
    pack_root = tmp_path / SHA / "static"
    (pack_root / "quick").mkdir(parents=True, exist_ok=True)
    (pack_root / "deep").mkdir(parents=True, exist_ok=True)
    (pack_root / "report").mkdir(parents=True, exist_ok=True)
    (pack_root / "META.json").write_text(json.dumps({
        "sha256": SHA, "mode": "static", "pack_mode": "static",
        "run_id": "b" * 32, "status": "in_progress",
    }), encoding="utf-8")
    # a capa list far larger than the 6,000 char review limit
    capabilities = [{"name": f"capability number {index}",
                     "attack": ["Discovery::Discovery [T1083]"],
                     "count": index,
                     "namespace": "host-interaction/x" * 3,
                     "mbc": ["Discovery::Discovery [E1083]"]}
                    for index in range(120)]
    (pack_root / "quick" / "quick.json").write_text(json.dumps({
        "evidence": {
            "capa": {"ok": True, "tool": "capa", "capabilities": capabilities,
                     "total": len(capabilities)},
            "pe": {"machine": "0x14c", "entrypoint": 728700, "signed": False,
                   "compile_ts": 1786354838, "imports": [],
                   "sections": [{"name": ".text", "entropy": 6.39}]},
            "ghidra": {"func_rows": 20, "imports": []},
            "ida": {"func_count": "3550", "i64_created": True},
        },
        "verdict": "malicious",
    }), encoding="utf-8")
    (pack_root / "deep" / "deep.json").write_text(json.dumps({
        "agent": {"source": "static_deterministic", "verdict": {
            "verdict": "malicious", "confidence": "high", "summary": "s"},
            "history": [{"tool": "capa", "result": {
                "ok": True, "capabilities": capabilities,
                "total": len(capabilities)}}]},
    }), encoding="utf-8")
    (pack_root / "composite.json").write_text(json.dumps({
        "level": "malicious", "confidence": "high", "basis": ["capa:x"],
        "deciding_mode": "static",
        "selection": {"static": {"selected": True, "run_id": "b" * 32}},
    }), encoding="utf-8")
    return pack_root


def test_the_builder_never_publishes_an_over_limit_locator(tmp_path):
    """THE control. Every locator the report publishes must resolve to an
    excerpt the reviewer can actually see."""
    pack_root = _pack(tmp_path)
    res = reporting.build_report_v3(pack_root, review_claims=False)
    assert res.get("ok"), res

    manifest = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(encoding="utf-8"))
    locators = manifest.get("locators") or {}
    assert locators, "the report published no locator at all"

    over = []
    for locator_id, meta in locators.items():
        reference = (meta or {}).get("reference") or ""
        resolved = resolve_reference(pack_root, reference)
        if not resolved.get("ok") or resolved.get("excerpt_truncated"):
            over.append((locator_id, reference))
    assert not over, f"locators the reviewer cannot see: {over}"


def test_the_builder_refuses_and_records_an_over_broad_locator(tmp_path):
    """A locator that cannot be shown is not published, and the refusal is
    recorded instead of being hidden."""
    pack_root = _pack(tmp_path)
    res = reporting.build_report_v3(pack_root, review_claims=False)
    refused = res.get("over_broad_refs") or []
    manifest = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(encoding="utf-8"))
    published = {(m or {}).get("reference") for m in (manifest.get("locators") or {}).values()}
    for reference in refused:
        assert reference not in published, (
            f"{reference} was recorded as over-broad but still published")


def _stubbed_review(monkeypatch):
    """A reviewer that supports every claim with the locators it was given."""
    from winre import llm_client

    def fake_chat_result(messages, **kwargs):
        prompt = next((m.get("content") for m in messages
                       if m.get("role") == "user"), "")
        claims = json.loads(prompt.split("CLAIMS: ", 1)[-1])
        reviews = [{"claim_id": item["id"], "verdict": "supported",
                    "locator_ids": [str(entry.get("locator"))
                                    for entry in (item.get("evidence") or [])]}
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


def test_the_claim_review_accepts_its_own_verdicts_and_records_digests(
        tmp_path, monkeypatch):
    """The whole review path must reach a green result for every claim that
    HAS evidence, and the call records it writes must hash to the digests it
    records.

    A Windows newline translation used to break exactly this: the digest was
    taken over the string while the audit re-hashed the file, so the claim
    review could never be green on the FlareVM.
    """
    pack_root = _pack(tmp_path)
    _stubbed_review(monkeypatch)
    res = reporting.build_report_v3(pack_root, review_claims=True)
    review = res.get("claim_review") or {}
    assert review.get("status") in ("complete", "failed"), review

    statuses = review.get("by_status") or {}
    assert "invalid-review" not in statuses, (
        f"the review machinery rejected its own verdicts: {review}")
    evidenced = [claim for claim in (review.get("claims") or [])
                 if claim.get("status") != "unverifiable"]
    assert evidenced, "the fixture produced no reviewable claim"
    for claim in evidenced:
        assert claim.get("status") == "supported", claim

    for attempt in review.get("review_attempts") or []:
        artifacts = attempt.get("call_artifacts") or {}
        for path_key, digest_key in (("request_path", "request_sha256"),
                                     ("response_path", "response_sha256")):
            path = (pack_root / str(artifacts.get(path_key))).resolve()
            assert path.is_file(), path
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            assert digest == artifacts.get(digest_key), (
                f"{path.name}: the bytes on disk must hash to the recorded "
                "digest (a newline translation used to break this on Windows)")


def test_a_claim_must_cite_evidence_that_states_it(tmp_path):
    """A claim that names a source no evidence states is not verifiable: the
    report must name the mode composite.json says was selected."""
    pack_root = _pack(tmp_path)
    reporting.build_report_v3(pack_root, review_claims=False)
    markdown = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(encoding="utf-8")
    assert "source `static`" in markdown, (
        "the report must name the selected mode, not an internal label")
    assert "mode-composite" not in markdown


def test_the_model_summary_is_attributed_not_presented_as_a_finding(tmp_path):
    """The deep agent's free-text summary is a model judgment over the
    evidence, not a finding in its own right.

    Presented as a bare fact ("Summary: ...") the reviewer contradicted it
    when it disagreed with the cited evidence (2026-10-24 dbg run: the
    summary said "not malware" beside a cited 16/71 VT ratio). The report now
    attributes it, so the claim is what the evidence actually states - that
    the agent recorded this judgment - while the evidence sections state what
    is known.
    """
    pack_root = _pack(tmp_path)
    reporting.build_report_v3(pack_root, review_claims=False)
    markdown = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(encoding="utf-8")
    assert "Agent's recorded summary (model judgment over the cited evidence; " \
           "not an independent finding):**" in markdown
    assert "\n  - Summary:" not in markdown, (
        "a bare 'Summary:' line presents a model judgment as a report finding")


def _dynamic_pack(tmp_path):
    """A minimal dynamic pack whose frida_coverage record is far larger than
    the review limit if cited whole (installed_exports alone is ~5.6 KB)."""
    pack_root = tmp_path / SHA / "dynamic"
    for stage in ("deep", "dynamic", "report"):
        (pack_root / stage).mkdir(parents=True, exist_ok=True)
    (pack_root / "META.json").write_text(json.dumps({
        "sha256": SHA, "mode": "dynamic", "pack_mode": "dynamic",
        "run_id": "c" * 32, "status": "in_progress",
    }), encoding="utf-8")
    exports = [{"pid": 100 + i, "api": f"Api{i}", "module": "KERNEL32.DLL",
                "address": f"0x{0x75000000 + i * 16:x}"} for i in range(120)]
    (pack_root / "findings.json").write_text(json.dumps({
        "schema": "winre-findings/v1", "mode": "dynamic", "sha256": SHA,
        "ok": True, "run_id": "c" * 32,
        "verdict": {"level": "unknown", "confidence": "low", "basis": ["gate:x"]},
        "findings": {
            "frida_coverage": {
                "status": "reported",
                "requested": ["CreateFileW", "WriteFile", "ReadFile"],
                "installed": ["CreateFileW", "WriteFile"],
                "apis_fired": ["CreateFileW", "WriteFile"],
                "installed_exports": exports,
            },
        },
    }), encoding="utf-8")
    (pack_root / "dynamic" / "STAGE.json").write_text(json.dumps({
        "stage": "dynamic", "ok": True, "ran": True,
        "detonation_ran": True}), encoding="utf-8")
    (pack_root / "dynamic" / "META.json").write_text(json.dumps({
        "ok": True, "detonation_ran": True, "sample_pid": 1376}),
        encoding="utf-8")
    (pack_root / "deep" / "deep.json").write_text(json.dumps({
        "agent": {"source": "llm_judge",
                  "verdict": {"verdict": "benign", "confidence": "medium",
                              "summary": "s"},
                  "history": [{"tool": "capa", "result": {"ok": True}},
                              {"tool": "yarascan", "result": {"ok": True}}]},
    }), encoding="utf-8")
    (pack_root / "composite.json").write_text(json.dumps({
        "level": "unknown", "confidence": "low", "deciding_mode": "dynamic",
        "basis": ["gate:x"],
        "selection": {"dynamic": {"selected": True, "run_id": "c" * 32}}}),
        encoding="utf-8")
    return pack_root


def test_dynamic_claims_cite_the_fields_they_report(tmp_path):
    """Two dynamic claims were refused on the 2026-10-24 run:

    * "No signature-match invocation appears..." was contradicted because
      "signature-match" reads like YARA scanning (which DID run). The claim
      must name the `signature_match` tool.
    * the Frida coverage line cited the whole frida_coverage record (>6 KB,
      installed_exports alone 5.6 KB), so it had no usable excerpt at all and
      came back unverifiable. It must cite the fields it reports.
    """
    pack_root = _dynamic_pack(tmp_path)
    reporting.build_report_v3(pack_root, review_claims=False)
    markdown = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    assert "did not invoke the `signature_match` tool" in markdown

    manifest = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(encoding="utf-8"))
    refs = {(meta or {}).get("reference")
            for meta in (manifest.get("locators") or {}).values()}
    for field in ("status", "requested", "installed", "apis_fired"):
        assert f"findings.json#$.findings.frida_coverage.{field}" in refs, field
    assert "findings.json#$.findings.frida_coverage" not in refs, (
        "the whole coverage record cannot be shown to the reviewer")


def test_a_truncated_review_response_is_retried_as_smaller_batches(
        tmp_path, monkeypatch):
    """One oversized model response must not discard the rest of the review.

    On the 2026-10-24 dynamic run a single batch came back
    finish_reason=length with empty content; the reviewer marked that batch
    verification-error and every LATER batch "not-reviewed", costing 19 of 79
    claims. The review now retries the failed batch as two smaller ones.
    """
    from winre import llm_client

    def fake_chat_result(messages, **kwargs):
        prompt = next((m.get("content") for m in messages
                       if m.get("role") == "user"), "")
        claims = json.loads(prompt.split("CLAIMS: ", 1)[-1])
        if len(claims) > 6:
            raise RuntimeError("LLM response missing content: finish_reason=length")
        reviews = [{"claim_id": item["id"], "verdict": "supported",
                    "locator_ids": [str(entry.get("locator"))
                                    for entry in (item.get("evidence") or [])]}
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

    pack_root = _pack(tmp_path)
    res = reporting.build_report_v3(pack_root, review_claims=True)
    review = res.get("claim_review") or {}
    statuses = review.get("by_status") or {}
    assert "not-reviewed" not in statuses, review
    assert "verification-error" not in statuses, review
    reviewable = [claim for claim in (review.get("claims") or [])
                  if claim.get("status") != "unverifiable"]
    assert reviewable, "the fixture produced no reviewable claim"
    assert all(claim.get("status") == "supported" for claim in reviewable), review
    assert review.get("review_failures"), (
        "the truncated call must be recorded, not hidden")


def test_frida_selectors_are_only_built_for_api_names():
    """A basis label that is not an API must not become an @api selector.

    The dynamic verdict basis mixes API names with gate/unpack labels
    ("gate:drop:CreateFileW", "unpack:oep:0x8b2003", "packed-section:overlay").
    Building "@api=gate:drop:CreateFileW" produced a locator that resolves to no
    rows, and the audit refuses any claim with an unresolved locator
    (2026-10-24 dynamic run, claim C0053).
    """
    from winre.reporting import _raw_frida_refs

    refs = _raw_frida_refs(apis=["CreateFileW", "gate:drop:CreateFileW",
                                 "unpack:oep:0x8b2003", "packed-section:overlay",
                                 "VirtualAlloc"])
    assert refs == ["dynamic/frida_trace.jsonl#@api=CreateFileW",
                    "dynamic/frida_trace.jsonl#@api=VirtualAlloc"]
    assert _raw_frida_refs(event_refs=["a1b2c3"]) == [
        "dynamic/frida_trace.jsonl#@invocation_id=a1b2c3"]


def _pack_with_cli_strings(pack_root: Path, imports: list | None = None):
    """The s07 shape: switch-like strings in the quick strings evidence and
    a strings_tool result, with the packed stub's import table (or an
    import table the caller supplies)."""
    quick = json.loads(
        (pack_root / "quick" / "quick.json").read_text(encoding="utf-8"))
    quick["evidence"]["strings"] = {"strings": ["/Qmlv%uwjbwdh%fdkkjq%g`%wpk%"]}
    quick["evidence"]["strings_tool"] = {
        "strings": ["/Qmlv%uwjbwdh%fdkkjq%g`%wpk%"]}
    if imports is not None:
        quick["evidence"]["pe"]["imports"] = imports
    (pack_root / "quick" / "quick.json").write_text(
        json.dumps(quick), encoding="utf-8")
    return pack_root


def test_the_cli_switch_line_does_not_attribute_an_import_the_pack_lacks(tmp_path):
    """THE 2026-10-27 s07 control. The template asserted "switches from
    strings + GetCommandLine imports" for switch-like strings while the
    pack's imports were the UPX stub's LoadLibraryA/GetProcAddress only -
    GetCommandLine appeared nowhere in the evidence, the claim review
    correctly refused the claim, and the run went red on one insufficient
    claim of 58. The attribution must follow the import evidence."""
    pack_root = _pack_with_cli_strings(_pack(tmp_path))
    reporting.build_report_v3(pack_root, review_claims=False)
    markdown = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    assert "CLI-switch string candidates" in markdown, (
        "switch-like strings must still be reported, without the import claim")
    assert "GetCommandLine" not in markdown, (
        "the report attributed an import the evidence never showed "
        "(2026-10-27 s07 red run)")


def test_the_cli_switch_line_attributes_the_import_when_the_evidence_shows_it(tmp_path):
    """The other direction: when the imports evidence does show
    GetCommandLine and the reviewer can see that evidence, the attribution
    stays and cites the imports the reviewer can read."""
    pack_root = _pack_with_cli_strings(
        _pack(tmp_path),
        imports=[{"dll": "kernel32.dll",
                  "functions": ["GetCommandLineA", "lstrcatA"]}])
    reporting.build_report_v3(pack_root, review_claims=False)
    markdown = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    assert "switches from strings + GetCommandLine imports" in markdown
    locators = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(
            encoding="utf-8")).get("locators") or {}
    assert any((meta or {}).get("reference") == "quick/quick.json#$.evidence.pe.imports"
               for meta in locators.values()), (
        "the import attribution must cite a locator the reviewer can resolve")


def test_the_decrypt_gate_line_cites_the_tool_result_it_reports(tmp_path):
    """2026-10-27 s09 static control: the "Decrypt gate: GATED" line cited
    quick/quick.json#$.evidence.decrypt_gate (never present - the result
    lives only in the deep history) and the whole-history wildcard (dropped
    as over-broad), so the line published with no locator and the claim
    review refused it as unverifiable. The line must cite the decrypt_gate
    tool's own history result."""
    pack_root = _pack(tmp_path)
    deep = json.loads(
        (pack_root / "deep" / "deep.json").read_text(encoding="utf-8"))
    deep["agent"]["history"].insert(0, {
        "tool": "decrypt_gate",
        "result": {"ok": True, "tool": "decrypt_gate", "status": "gate",
                   "taxonomy": "none", "import_count": 222,
                   "import_dlls": ["WS2_32.dll", "USER32.dll"]}})
    (pack_root / "deep" / "deep.json").write_text(
        json.dumps(deep), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    markdown = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    line = [ln for ln in markdown.splitlines()
            if "Decrypt gate: GATED" in ln]
    assert line, "the gated decrypt-gate line must still be reported"
    ids = re.findall(r"\[E(\d+)\]", line[0])
    assert ids, f"the decrypt-gate line published with no locator: {line[0]}"
    locators = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(
            encoding="utf-8")).get("locators") or {}
    refs = [(locators.get(f"E{eid}") or {}).get("reference") for eid in ids]
    assert "deep/deep.json#$.agent.history[0].result" in refs, refs


def test_a_foreign_locator_id_is_discarded_not_invalidating(tmp_path, monkeypatch):
    """2026-10-27 s09 dbg C0006: the reviewer answered "supported" with the
    claim's own four locator ids plus one id belonging to the NEIGHBOUR
    claim, and the pipeline invalidated the whole decision. A foreign id
    carries no information about this claim: discard it and judge the
    decision on the ids that resolve - a supported verdict still needs at
    least one resolvable own locator plus valid quotes."""
    pack_root = _pack(tmp_path)
    from winre import llm_client

    def fake_chat_result(messages, **kwargs):
        prompt = next((m.get("content") for m in messages
                       if m.get("role") == "user"), "")
        claims = json.loads(prompt.split("CLAIMS: ", 1)[-1])
        reviews = []
        for index, item in enumerate(claims):
            own = [str(entry.get("locator"))
                   for entry in (item.get("evidence") or [])]
            if index == 0 and len(claims) > 1:
                neighbour = [str(entry.get("locator"))
                             for entry in (claims[1].get("evidence") or [])]
                foreign = next((x for x in neighbour if x not in own), None)
                if foreign:
                    own = own + [foreign]
            reviews.append({"claim_id": item["id"], "verdict": "supported",
                            "locator_ids": own})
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

    res = reporting.build_report_v3(pack_root, review_claims=True)
    review = res.get("claim_review") or {}
    statuses = review.get("by_status") or {}
    assert "invalid-review" not in statuses, review
    flagged = [c for c in (review.get("claims") or [])
               if c.get("unknown_locators")]
    assert flagged, "no claim recorded a discarded foreign locator id"
    for claim in flagged:
        assert claim.get("status") == "supported", claim
        # The decision binds to the RESOLVED selection only: the audit
        # re-checks reviewed_locators against the claim's own locator set,
        # so a discarded foreign id must not appear there (2026-10-27 s09
        # dbg run 4: 77/77 supported yet the audit refused the pack).
        assert set(claim["unknown_locators"]).isdisjoint(
            claim["reviewed_locators"]), claim
        assert set(claim["reviewed_locators"]).issubset(
            set(claim["locators"])), claim


def test_the_summary_cites_the_dbg_fields_it_asserts(tmp_path):
    """2026-10-27 s09 dbg run 2: the attributed summary asserted prepass/OEP
    results with no citable locator behind them and the review judged the
    claim insufficient. The summary line must cite the agent fields that can
    back such assertions (set_evidence drops those a pack does not carry)."""
    pack_root = _pack(tmp_path)
    deep = json.loads(
        (pack_root / "deep" / "deep.json").read_text(encoding="utf-8"))
    deep["agent"]["unpack_prepass"] = {"ok": True,
                                       "method": "deterministic_prepass",
                                       "oep": "0x1400", "unpacked": True}
    deep["agent"]["packed_signal"] = {"sections": [".data"],
                                      "high_entropy": True}
    (pack_root / "deep" / "deep.json").write_text(
        json.dumps(deep), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    locators = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(
            encoding="utf-8")).get("locators") or {}
    refs = {(m or {}).get("reference") for m in locators.values()}
    assert "deep/deep.json#$.agent.unpack_prepass" in refs, sorted(refs)[:8]
    assert "deep/deep.json#$.agent.packed_signal" in refs


def test_the_review_prompt_carries_the_attributed_summary_contract(
        tmp_path, monkeypatch):
    """2026-10-27 contract decision: a recorded-model-judgment claim is
    judged on (a) the judgment being genuinely recorded and (b) its factual
    assertions being covered by the cited evidence - not on whether the
    reviewer agrees with the recorded conclusion. Both s09 dbg refusals
    turned on exactly this distinction."""
    pack_root = _pack(tmp_path)
    captured = {}
    from winre import llm_client

    def fake_chat_result(messages, **kwargs):
        captured["prompt"] = next((m.get("content") for m in messages
                                   if m.get("role") == "user"), "")
        return {"content": "", "finish_reason": "stop", "tool_calls": [],
                "usage": {}, "model": "stub", "response_id": "stub",
                "error": None}

    monkeypatch.setattr(llm_client, "chat_result", fake_chat_result)
    monkeypatch.setattr(llm_client, "model_for", lambda role: "stub-model")
    monkeypatch.setattr(llm_client, "API_KEY", "stub-key")
    monkeypatch.setattr(llm_client, "BASE_URL", "http://127.0.0.1:9/v1")
    reporting.build_report_v3(pack_root, review_claims=True)
    prompt = captured.get("prompt") or ""
    assert "not an independent finding" in prompt
    assert "Refuse such a claim ONLY when the quoted judgment does not match" in prompt
    assert "directly contradicts the recorded judgment" in prompt
    assert "because some factual clause is not separately covered" in prompt


def test_the_strings_bullets_skip_fragments_and_duplicates(tmp_path):
    """2026-10-27 s08 static C0024: the report's deep-strings bullets took
    the first 10 strings raw - code-byte fragments with no analytic value,
    duplicates included - and each bullet became a claim; a reviewer
    noise-refused one fragment ('contradicted' with no reason on a claim
    that is its own quote). The bullets now emit DISTINCT strings that
    contain a 4-character alphanumeric run, with original-row locators."""
    pack_root = _pack(tmp_path)
    deep = json.loads(
        (pack_root / "deep" / "deep.json").read_text(encoding="utf-8"))
    deep["agent"]["history"].append({
        "tool": "strings_tool",
        "result": {"ok": True, "tool": "strings_tool", "total": 9,
                   "strings": [r"D$\;D$pt", r"D$\;D$pt", "L$> L$?t",
                               "!This program cannot be run in DOS mode.",
                               "<GtC<Tt?1", "GetCommandLineA",
                               "GetCommandLineA", r"Software\Classes\ms-settings",
                               "u3<.t/<Rt"]}})
    (pack_root / "deep" / "deep.json").write_text(
        json.dumps(deep), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    assert r"`D$\;D$pt`" not in md, "code fragments must not become claims"
    assert "`L$> L$?t`" not in md
    assert "`<GtC<Tt?1`" not in md
    assert "`u3<.t/<Rt`" not in md
    assert "!This program cannot be run in DOS mode." in md
    assert md.count("`GetCommandLineA`") == 1, "duplicates must be emitted once"
    assert r"Software\Classes\ms-settings" in md


def test_the_strings_bullets_filter_pure_uppercase_x64_prologues(tmp_path):
    r"""2026-10-29 s12 static C0023: on x64 samples the enumeration order
    starts with function-prologue fragments that are PURE uppercase alnum
    runs ("SUVWATAUAVAWH", "\$ UWAWH") - they pass the 4-alnum filter
    and one was noise-refused as a self-quoting claim. Bullets require a
    lowercase letter (real identifiers are mixed case)."""
    pack_root = _pack(tmp_path)
    deep = json.loads(
        (pack_root / "deep" / "deep.json").read_text(encoding="utf-8"))
    deep["agent"]["history"].append({
        "tool": "strings_tool",
        "result": {"ok": True, "tool": "strings_tool", "total": 5,
                   "strings": ["SUVWATAUAVAWH", "\\$ UWAWH",
                               "@UATAUAVAWH",
                               "!This program cannot be run in DOS mode.",
                               "ms-settings Shell\\Open\\command"]}})
    (pack_root / "deep" / "deep.json").write_text(
        json.dumps(deep), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    assert "SUVWATAUAVAWH" not in md
    assert "UWAWH" not in md
    assert "!This program cannot be run in DOS mode." in md
    assert "ms-settings" in md


def test_the_review_prompt_carries_the_bare_value_claim_contract(
        tmp_path, monkeypatch):
    """2026-10-29 s12 static C0023: a bare quoted-value claim (the string
    bullet) was noise-refused 'contradicted' - a verdict that cannot apply
    to an existence claim. The review prompt must state the semantics:
    supported when the excerpt contains the value, insufficient when it
    does not, never contradicted."""
    pack_root = _pack(tmp_path)
    captured = {}
    from winre import llm_client

    def fake_chat_result(messages, **kwargs):
        captured["prompt"] = next((m.get("content") for m in messages
                                   if m.get("role") == "user"), "")
        return {"content": "", "finish_reason": "stop", "tool_calls": [],
                "usage": {}, "model": "stub", "response_id": "stub",
                "error": None}

    monkeypatch.setattr(llm_client, "chat_result", fake_chat_result)
    monkeypatch.setattr(llm_client, "model_for", lambda role: "stub-model")
    monkeypatch.setattr(llm_client, "API_KEY", "stub-key")
    monkeypatch.setattr(llm_client, "BASE_URL", "http://127.0.0.1:9/v1")
    reporting.build_report_v3(pack_root, review_claims=True)
    prompt = captured.get("prompt") or ""
    assert "existence claim" in prompt
    assert "never " in prompt and "contradicted" in prompt


def test_the_review_prompt_carries_the_enumeration_restatement_contract(
        tmp_path, monkeypatch):
    """2026-11-07 s17 dbg C0041 (second instance after s16 dbg attempt 1):
    the 'Process images observed' line enumerates values that the cited
    excerpt verbatim contains, yet the reviewer noise-refused it
    'insufficient' (no reason, while selecting the exact locator). An
    enumeration restatement is the plural of the bare-value existence
    claim; the prompt must say so."""
    pack_root = _pack(tmp_path)
    captured = {}
    from winre import llm_client

    def fake_chat_result(messages, **kwargs):
        captured["prompt"] = next((m.get("content") for m in messages
                                   if m.get("role") == "user"), "")
        return {"content": "", "finish_reason": "stop", "tool_calls": [],
                "usage": {}, "model": "stub", "response_id": "stub",
                "error": None}

    monkeypatch.setattr(llm_client, "chat_result", fake_chat_result)
    monkeypatch.setattr(llm_client, "model_for", lambda role: "stub-model")
    monkeypatch.setattr(llm_client, "API_KEY", "stub-key")
    monkeypatch.setattr(llm_client, "BASE_URL", "http://127.0.0.1:9/v1")
    reporting.build_report_v3(pack_root, review_claims=True)
    prompt = captured.get("prompt") or ""
    assert "enumeration" in prompt
    assert "process images" in prompt
    assert "raw list shape" in prompt


def test_a_failed_floss_run_is_not_reported_as_a_zero_result(tmp_path):
    """2026-10-27 s08 static C0030: floss crashed ('Invalid File') and the
    report rendered the crash as 'none decoded (0 total)' - the reviewer
    correctly judged the claim insufficient against the cited error record.
    A failed tool must say so; the silent-degradation class B forbids
    rendering a capability that did not run as one that found nothing."""
    pack_root = _pack(tmp_path)
    quick = json.loads(
        (pack_root / "quick" / "quick.json").read_text(encoding="utf-8"))
    quick["evidence"]["floss"] = {"ok": False, "tool": "floss",
                                  "total_decoded": 0,
                                  "error": "Exception: Invalid File: None"}
    (pack_root / "quick" / "quick.json").write_text(
        json.dumps(quick), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    assert "floss failed on this sample" in md
    assert "Exception: Invalid File" in md
    assert "none decoded" not in md


def test_an_honest_zero_decoded_result_still_says_none_decoded(tmp_path):
    """The other direction: when floss genuinely ran and decoded nothing,
    the zero result stays."""
    pack_root = _pack(tmp_path)
    quick = json.loads(
        (pack_root / "quick" / "quick.json").read_text(encoding="utf-8"))
    quick["evidence"]["floss"] = {"ok": True, "tool": "floss",
                                  "decoded_strings": [], "total_decoded": 0}
    (pack_root / "quick" / "quick.json").write_text(
        json.dumps(quick), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    assert "none decoded (0 total)" in md
    assert "floss failed" not in md


def test_a_multi_line_error_is_one_report_line(tmp_path):
    """2026-10-27 s08 static M0001/U0001-3: the floss error carries an
    ASCII-art banner with newlines; embedding it raw split the claim into
    three visible lines that no longer matched the claim ledger. One A()
    call is one report line - multi-line content is collapsed."""
    pack_root = _pack(tmp_path)
    quick = json.loads(
        (pack_root / "quick" / "quick.json").read_text(encoding="utf-8"))
    quick["evidence"]["floss"] = {
        "ok": False, "tool": "floss", "total_decoded": 0,
        "error": "banner\n| in getFileMeta:3010                         |\n"
                 "+---------------------------------------------+\n"
                 "Exception: Invalid File: None"}
    (pack_root / "quick" / "quick.json").write_text(
        json.dumps(quick), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    line = [ln for ln in md.splitlines() if "floss failed on this sample" in ln]
    assert len(line) == 1, f"the failure line must render exactly once: {line}"
    assert "Exception: Invalid File: None" in line[0], line[0]
    assert not any(ln.lstrip().startswith("| in getFileMeta")
                   for ln in md.splitlines()), (
        "the banner must not become standalone report lines")
    ledger = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(
            encoding="utf-8")).get("claims") or []
    matched = [row for row in ledger
               if "floss failed on this sample" in str(row.get("text"))]
    assert matched, "the collapsed line must be in the claim ledger"
    assert "\n" not in str(matched[0].get("text"))


def test_the_pe_header_lines_cite_leaves_when_the_pe_object_is_over_limit(tmp_path):
    """2026-10-29 s12 static control: the pe evidence object exceeded the
    6 KB review limit (6572 chars - large import/version blocks), the
    whole-object locator was refused as over-broad, and the Machine and
    Signed lines published with no locator - both claims unverifiable.
    The lines must cite the leaf fields they state, which always fit."""
    pack_root = _pack(tmp_path)
    quick = json.loads(
        (pack_root / "quick" / "quick.json").read_text(encoding="utf-8"))
    quick["evidence"]["pe"]["imports"] = [
        {"dll": f"library_number_{i:03d}.dll",
         "functions": [f"ImportedFunctionNameNumber{i}_{j}" for j in range(8)]}
        for i in range(15)]
    quick["evidence"]["pe"]["version_info"] = [
        {"key": f"SomeVersionKeyNumber{i}", "value": f"value number {i} "}
        for i in range(30)]
    (pack_root / "quick" / "quick.json").write_text(
        json.dumps(quick), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    machine_line = [ln for ln in md.splitlines() if "entrypoint" in ln]
    signed_line = [ln for ln in md.splitlines() if "Signed:" in ln]
    assert machine_line and signed_line, "the header lines must render"
    locators = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(
            encoding="utf-8")).get("locators") or {}
    refs = {(m or {}).get("reference") for m in locators.values()}
    for line, needed in ((machine_line[0], "quick/quick.json#$.evidence.pe.machine"),
                         (signed_line[0], "quick/quick.json#$.evidence.pe.signed")):
        ids = re.findall(r"\[E(\d+)\]", line)
        assert ids, f"line published with no locator: {line}"
        line_refs = {(locators.get(f"E{eid}") or {}).get("reference")
                     for eid in ids}
        assert needed in line_refs, (line, line_refs)


def test_the_dbg_phase_line_cites_the_pack_identity(tmp_path):
    """2026-10-29 s13 dbg C0004: the 'Phase: dbg' line cited only the debug
    observation record, which never states a phase - the reviewer judged
    the claim insufficient. The dbg branch must cite the pack's own
    META.json (pack_mode states 'dbg') like the other branches do."""
    pack_root = _pack(tmp_path)
    (pack_root / "META.json").write_text(json.dumps({
        "sha256": SHA, "mode": "dbg", "pack_mode": "dbg",
        "run_id": "d" * 32, "status": "completed",
    }), encoding="utf-8")
    deep = json.loads(
        (pack_root / "deep" / "deep.json").read_text(encoding="utf-8"))
    deep["agent"]["debug_run"] = {"requested": True, "attempted": True,
                                  "status": "completed"}
    (pack_root / "deep" / "deep.json").write_text(
        json.dumps(deep), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    line = [ln for ln in md.splitlines() if "**Mode:**" in ln or "**Phase:**" in ln]
    assert line, "the phase line must render"
    ids = re.findall(r"\[E(\d+)\]", line[0])
    assert ids, f"the phase line published with no locator: {line[0]}"
    locators = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(
            encoding="utf-8")).get("locators") or {}
    line_refs = {(locators.get(f"E{eid}") or {}).get("reference")
                 for eid in ids}
    assert "META.json#$.pack_mode" in line_refs, line_refs


def test_the_process_images_line_cites_the_unique_images_array(tmp_path):
    """2026-10-29 s13 dbg C0064: the 'Process images observed' line cited
    the whole monitor summary, whose excerpt truncates far before the
    unique_images list - the claimed images were invisible to the reviewer
    and the claim was refused insufficient. The line must cite the exact
    array field."""
    _pack(tmp_path)  # seed the case dirs; the dbg pack reads its own mode root
    pack_root = tmp_path / SHA / "dbg"
    (pack_root / "deep").mkdir(parents=True, exist_ok=True)
    (pack_root / "report").mkdir(parents=True, exist_ok=True)
    (pack_root / "META.json").write_text(json.dumps({
        "sha256": SHA, "mode": "dbg", "pack_mode": "dbg",
        "run_id": "d" * 32, "status": "completed"}), encoding="utf-8")
    deep = json.loads(
        (tmp_path / SHA / "static" / "deep" / "deep.json").read_text(
            encoding="utf-8"))
    deep["agent"]["debug_run"] = {"requested": True, "attempted": True,
                                  "status": "completed"}
    (pack_root / "deep" / "deep.json").write_text(
        json.dumps(deep), encoding="utf-8")
    findings = {
        "schema": "winre-findings/v1", "mode": "dbg", "sha256": SHA,
        "ok": True, "run_id": "d" * 32,
        "findings": {"debug_observation": {
            "requested": True, "attempted": True, "window_completed": True,
            "observed_seconds": 30.0, "exit_observed": True,
            "monitor_status": "collected", "target_observed": True,
            "process_starts": 5, "process_stops": 5,
            "unique_images": ["SIHClient.exe", "WMIADAP.exe"]}}}
    (pack_root / "findings.json").write_text(
        json.dumps(findings), encoding="utf-8")
    (pack_root / "deep" / "debug_monitor").mkdir(parents=True, exist_ok=True)
    (pack_root / "deep" / "debug_monitor" / "process_summary.json").write_text(
        json.dumps({"unique_images": ["SIHClient.exe", "WMIADAP.exe"]}),
        encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    line = [ln for ln in md.splitlines() if "Process images observed" in ln]
    assert line, "the images line must render"
    ids = re.findall(r"\[E(\d+)\]", line[0])
    assert ids, f"the images line published with no locator: {line[0]}"
    locators = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(
            encoding="utf-8")).get("locators") or {}
    line_refs = {(locators.get(f"E{eid}") or {}).get("reference")
                 for eid in ids}
    assert ("deep/debug_monitor/process_summary.json"
            "#$.unique_images") in line_refs, line_refs


def test_the_process_images_line_renders_stored_values_verbatim(tmp_path):
    """2026-11-07 s17 dbg C0041 (second instance after s16 dbg attempt 1):
    the line truncated every image to 100 chars, turning long \\Device\\
    paths into corrupt prefixes (...\\Microsof, ...\\ServiceH) that do not
    literally match the cited array values - a strict reviewer correctly
    refused the claim 'insufficient'. Every rendered value must be the
    stored value verbatim."""
    _pack(tmp_path)  # seed the case dirs; the dbg pack reads its own mode root
    pack_root = tmp_path / SHA / "dbg"
    (pack_root / "deep").mkdir(parents=True, exist_ok=True)
    (pack_root / "report").mkdir(parents=True, exist_ok=True)
    (pack_root / "META.json").write_text(json.dumps({
        "sha256": SHA, "mode": "dbg", "pack_mode": "dbg",
        "run_id": "d" * 32, "status": "completed"}), encoding="utf-8")
    deep = json.loads(
        (tmp_path / SHA / "static" / "deep" / "deep.json").read_text(
            encoding="utf-8"))
    deep["agent"]["debug_run"] = {"requested": True, "attempted": True,
                                  "status": "completed"}
    (pack_root / "deep" / "deep.json").write_text(
        json.dumps(deep), encoding="utf-8")
    long_path = ("\\Device\\HarddiskVolume3\\Program Files (x86)\\Microsoft"
                 " Office\\root\\vfs\\ProgramFilesCommonX86\\Microsoft Shared"
                 "\\Office16\\ActionsServer\\ActionsServer.exe")
    findings = {
        "schema": "winre-findings/v1", "mode": "dbg", "sha256": SHA,
        "ok": True, "run_id": "d" * 32,
        "findings": {"debug_observation": {
            "requested": True, "attempted": True, "window_completed": True,
            "observed_seconds": 30.0, "exit_observed": True,
            "monitor_status": "collected", "target_observed": True,
            "process_starts": 2, "process_stops": 2,
            "unique_images": ["SIHClient.exe", long_path]}}}
    (pack_root / "findings.json").write_text(
        json.dumps(findings), encoding="utf-8")
    (pack_root / "deep" / "debug_monitor").mkdir(parents=True, exist_ok=True)
    (pack_root / "deep" / "debug_monitor" / "process_summary.json").write_text(
        json.dumps({"unique_images": ["SIHClient.exe", long_path]}),
        encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    line = [ln for ln in md.splitlines() if "Process images observed" in ln]
    assert line, "the images line must render"
    assert long_path in line[0], (
        "the stored value must render verbatim, not truncated: " + line[0])


def test_the_coverage_gap_line_cites_its_reason(tmp_path):
    """2026-10-29 s13 dynamic C0062: the coverage-gap bullet printed the
    reason ('windbg: failed - cdb exit ...') but cited only requested+status,
    so the printed reason was invisible to the reviewer and the claim was
    refused insufficient. The reason field must be cited."""
    pack_root = _pack(tmp_path)
    inv_path = pack_root / "artifact-manifest.json"
    inv = json.loads(inv_path.read_text(encoding="utf-8")) if inv_path.is_file() else {}
    inv.setdefault("coverage", {})["windbg"] = {
        "requested": True, "required": False, "status": "failed",
        "reason": "cdb exit 3489661214: "}
    inv["coverage_gaps"] = 1
    inv_path.write_text(json.dumps(inv), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    line = [ln for ln in md.splitlines() if "`windbg`:" in ln]
    assert line, "the gap line must render"
    ids = re.findall(r"\[E(\d+)\]", line[0])
    assert ids, f"the gap line published with no locator: {line[0]}"
    locators = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(
            encoding="utf-8")).get("locators") or {}
    line_refs = {(locators.get(f"E{eid}") or {}).get("reference")
                 for eid in ids}
    assert ("artifact-manifest.json#$.coverage.windbg.reason") in line_refs, (
        line_refs)


def test_the_emu_diff_line_cites_its_computed_fields(tmp_path):
    """2026-10-29 s13 dynamic C0074: the Emulation-vs-detonation line
    printed overlap_count and divergence_score but cited only
    predicted/observed - the printed figures were invisible to the reviewer
    and the claim was refused insufficient. The computed fields must be
    cited."""
    pack_root = _pack(tmp_path)
    (pack_root / "dynamic").mkdir(parents=True, exist_ok=True)
    (pack_root / "dynamic" / "STAGE.json").write_text(json.dumps({
        "detonation_ran": True}), encoding="utf-8")
    (pack_root / "dynamic" / "META.json").write_text(json.dumps({
        "detonation_ran": True, "sample_pid": 4242}), encoding="utf-8")
    (pack_root / "dynamic" / "emu_diff.json").write_text(json.dumps({
        "ok": True, "predicted": 0, "observed": 5, "overlap": [],
        "overlap_count": 0, "only_observed": ["createfile"],
        "only_observed_count": 5, "divergence_score": 1.0}),
        encoding="utf-8")
    (pack_root / "dynamic" / "frida_summary.json").write_text(
        json.dumps({"top_apis": ["createfile"]}), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(
        encoding="utf-8")
    line = [ln for ln in md.splitlines() if "Emulation-vs-detonation" in ln]
    assert line, "the emu-diff line must render"
    ids = re.findall(r"\[E(\d+)\]", line[0])
    assert ids, f"the emu-diff line published with no locator: {line[0]}"
    locators = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(
            encoding="utf-8")).get("locators") or {}
    line_refs = {(locators.get(f"E{eid}") or {}).get("reference")
                 for eid in ids}
    assert "dynamic/emu_diff.json#$.overlap_count" in line_refs, line_refs
    assert "dynamic/emu_diff.json#$.divergence_score" in line_refs, line_refs


def test_the_created_files_line_distinguishes_confirmed_from_unconfirmed(tmp_path):
    """2026-10-31 s16 dynamic C0042: the report said 'successful create/truncate
    effects without a confirmed write: 1' but the findings data showed the file
    HAD 4 successful writes (851968 bytes) AND was a proven drop. The report
    must distinguish confirmed-write entries from unconfirmed ones."""
    pack_root = _pack(tmp_path)
    (pack_root / "dynamic").mkdir(parents=True, exist_ok=True)
    (pack_root / "dynamic" / "STAGE.json").write_text(json.dumps({"detonation_ran": True}), encoding="utf-8")
    (pack_root / "dynamic" / "META.json").write_text(json.dumps({"detonation_ran": True, "sample_pid": 4242}), encoding="utf-8")
    findings = {
        "schema": "winre-findings/v1", "mode": "dynamic", "sha256": SHA,
        "ok": True, "run_id": "d" * 32,
        "findings": {"created_files": [
            {"path": r"C:\windows\test.exe", "successful_create_or_truncate": 4,
             "successful_writes": 4, "bytes_written": 851968, "event_refs": []}]}
    }
    (pack_root / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(encoding="utf-8")
    assert "confirmed file writes on drop-target paths" in md, (
        "confirmed-write entries must be reported accurately")
    assert "without a confirmed write" not in md, (
        "the old text contradicts the data when writes are confirmed")
    assert r"C:\windows\test.exe" in md, (
        "the file path must be visible so the reviewer can verify it")


def test_the_created_files_line_reports_unconfirmed_separately(tmp_path):
    """The other direction: entries WITHOUT confirmed writes are still
    reported as 'without a confirmed write' (the honest zero-result)."""
    pack_root = _pack(tmp_path)
    (pack_root / "dynamic").mkdir(parents=True, exist_ok=True)
    (pack_root / "dynamic" / "STAGE.json").write_text(json.dumps({"detonation_ran": True}), encoding="utf-8")
    (pack_root / "dynamic" / "META.json").write_text(json.dumps({"detonation_ran": True, "sample_pid": 4242}), encoding="utf-8")
    findings = {
        "schema": "winre-findings/v1", "mode": "dynamic", "sha256": SHA,
        "ok": True, "run_id": "d" * 32,
        "findings": {"created_files": [
            {"path": r"C:\windows\test.exe", "successful_create_or_truncate": 2,
             "successful_writes": 0, "bytes_written": 0, "event_refs": []}]}
    }
    (pack_root / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(encoding="utf-8")
    assert "without a confirmed write" in md, (
        "unconfirmed entries must still be reported as such")
    assert "confirmed file writes on drop-target paths" not in md


def test_large_imports_and_failed_pe_ghidra_never_emit_uncited_claims(tmp_path):
    """W9: oversized pe.imports and failed pe/ghidra runs must never publish
    empty locators or contradict error excerpts with '0 functions'."""
    pack_big = _pack(tmp_path / "big")
    qj = json.loads((pack_big / "quick" / "quick.json").read_text(encoding="utf-8"))
    qj["evidence"]["pe"]["imports"] = [
        {"dll": f"KERNEL{i}.dll", "functions": [f"FuncNameLong_{i}_{j}" for j in range(40)]}
        for i in range(12)
    ]
    qj["evidence"]["pe_import_signals"] = {"import_count": 480, "signals": []}
    (pack_big / "quick" / "quick.json").write_text(json.dumps(qj), encoding="utf-8")
    reporting.build_report_v3(pack_big, review_claims=False)
    manifest = json.loads(
        (pack_big / "report" / "evidence-locators.json").read_text(encoding="utf-8"))
    pe_claims = [c for c in manifest["claims"]
                 if any(tok in c["text"] for tok in ("Imports", "KERNEL0", "import", "Sections", "Machine:"))]
    assert pe_claims and not [c for c in pe_claims if not c["locators"]], (
        f"PE claims without locators: {[c for c in pe_claims if not c['locators']]}")

    pack_err = _pack(tmp_path / "err")
    qj2 = json.loads((pack_err / "quick" / "quick.json").read_text(encoding="utf-8"))
    qj2["evidence"]["pe"] = {"ok": False, "error": "Unable to read the DOS Header", "tool": "pefile"}
    qj2["evidence"]["ghidra"] = {"error": "ghidrasql server died during startup"}
    (pack_err / "quick" / "quick.json").write_text(json.dumps(qj2), encoding="utf-8")
    reporting.build_report_v3(pack_err, review_claims=False)
    md_err = (pack_err / "report" / "REPORT-TECHNICAL-v3.md").read_text(encoding="utf-8")
    manifest2 = json.loads(
        (pack_err / "report" / "evidence-locators.json").read_text(encoding="utf-8"))
    assert "Machine: `None`" not in md_err
    assert "Ghidra: 0 functions" not in md_err
    assert "Ghidra: failed/unavailable" in md_err
    err_claims = [c for c in manifest2["claims"]
                  if any(tok in c["text"] for tok in ("DOS Header", "Ghidra:", "pefile"))]
    assert err_claims and not [c for c in err_claims if not c["locators"]], (
        f"error claims without locators: {[c for c in err_claims if not c['locators']]}")


def test_behavior_context_and_oversized_capture_keep_leaf_locators(tmp_path):
    """W9: Section 6 behavior notes and >6 KB network_intel captures must cite
    resolvable leaf locators instead of losing all refs to the 6 KB cap."""
    pack_root = _pack(tmp_path)
    qj = json.loads((pack_root / "quick" / "quick.json").read_text(encoding="utf-8"))
    pad_strings = [f"PADDING_STRING_{i}_" + ("x" * 60) for i in range(120)]
    pad_strings[5] = "evil-c2.example.com"
    pad_strings[6] = "--silent"
    pad_strings[7] = "Global\\Mtx1"
    qj["evidence"]["strings_tool"] = {"strings": pad_strings}
    qj["evidence"]["floss"] = {"decoded_strings": [f"FLOSS_{i}_" + ("y" * 60) for i in range(120)]}
    (pack_root / "quick" / "quick.json").write_text(json.dumps(qj), encoding="utf-8")

    (pack_root / "dynamic").mkdir(parents=True, exist_ok=True)
    (pack_root / "dynamic" / "STAGE.json").write_text(json.dumps({"detonation_ran": True}), encoding="utf-8")
    (pack_root / "dynamic" / "META.json").write_text(json.dumps({"detonation_ran": True, "sample_pid": 123}), encoding="utf-8")
    big_dns = [f"host-{i}-" + ("a" * 40) + ".example.com" for i in range(130)]
    (pack_root / "dynamic" / "network_intel.json").write_text(json.dumps({
        "captures": [{"name": "eth0", "dns_queries": big_dns[:40], "http_requests": ["GET /a"],
                      "tls_sni": [], "stats": {"packets": 10}, "padding": "z" * 4000}]
    }), encoding="utf-8")
    (pack_root / "findings.json").write_text(json.dumps({
        "schema": "winre-findings/v1", "mode": "dynamic", "sha256": SHA, "ok": True,
        "findings": {"network": {"pcap_deep_dive": "DNS queries observed on eth0"}},
    }), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    manifest = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(encoding="utf-8"))
    targeted = [c for c in manifest["claims"]
                if any(tok in c["text"] for tok in ("FLOSS_", "evil-c2.example.com", "--silent", "Mtx1", "eth0", "DNS queries"))]
    empty = [c for c in targeted if not c["locators"]]
    assert targeted and not empty, f"targeted claims without locators: {empty}"
    refs = {v["reference"] for v in manifest["locators"].values()}
    assert "quick/quick.json#$.evidence.floss.decoded_strings[0]" in refs
    assert "quick/quick.json#$.evidence.strings_tool.strings[5]" in refs
    assert "quick/quick.json#$.evidence.strings_tool.strings[6]" in refs
    assert "quick/quick.json#$.evidence.strings_tool.strings[7]" in refs
    assert "dynamic/network_intel.json#$.captures[0].dns_queries" in refs


def test_incomplete_dynamic_phase_still_cites_pack_mode(tmp_path):
    """When dynamic detonation failed before writing dynamic/META.json
    (detonation_ran=None), the '- **Phase:** dynamic' claim must still cite
    META.json#$.mode so claim review never marks it insufficient."""
    pack_root = _pack(tmp_path)
    (pack_root / "META.json").write_text(json.dumps({
        "sha256": SHA, "mode": "dynamic", "pack_mode": "dynamic",
        "run_id": "b" * 32, "status": "completed",
    }), encoding="utf-8")
    (pack_root / "dynamic").mkdir(parents=True, exist_ok=True)
    (pack_root / "dynamic" / "STAGE.json").write_text(json.dumps({
        "stage": "dynamic", "ok": False, "detonation_ran": None,
        "error": "ssh disconnect",
    }), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    manifest = json.loads(
        (pack_root / "report" / "evidence-locators.json").read_text(encoding="utf-8"))
    phase_claims = [c for c in manifest["claims"] if "**Mode:**" in c["text"] or "**Phase:**" in c["text"]]
    assert phase_claims
    locs = {manifest["locators"][lid]["reference"] for lid in phase_claims[0]["locators"]}
    assert "META.json#$.mode" in locs


def test_memory_coverage_claim_includes_exact_raw_bytes(tmp_path):
    """Memory coverage claims include raw byte count alongside MB/MiB so binary
    vs decimal rounding never triggers a claim-review contradiction."""
    pack_root = _pack(tmp_path)
    (pack_root / "dynamic").mkdir(parents=True, exist_ok=True)
    (pack_root / "dynamic" / "STAGE.json").write_text(json.dumps({"detonation_ran": True}), encoding="utf-8")
    (pack_root / "dynamic" / "META.json").write_text(json.dumps({"detonation_ran": True, "sample_pid": 123}), encoding="utf-8")
    (pack_root / "findings.json").write_text(json.dumps({
        "schema": "winre-findings/v1", "mode": "dynamic", "sha256": SHA, "ok": True,
        "findings": {"memory": {"dumps": 2, "bytes": 128665914}},
    }), encoding="utf-8")
    reporting.build_report_v3(pack_root, review_claims=False)
    md = (pack_root / "report" / "REPORT-TECHNICAL-v3.md").read_text(encoding="utf-8")
    assert "128665914 bytes" in md
    assert "128.7 MB" in md
    assert "122.7 MiB" in md


def test_report_section_9_is_populated_and_yara_filters_crt(tmp_path):
    """W13 + W14 + W15: Section 9 must render cited quality/interpretation lines,
    PE-sieve findings must cite findings.json, and yara_gen must resolve the parent
    SHA on 4-mode packs while filtering MSVC CRT boilerplate strings."""
    from winre import yara_gen

    pack_root = _pack(tmp_path)
    (pack_root / "dynamic").mkdir(parents=True, exist_ok=True)
    (pack_root / "dynamic" / "STAGE.json").write_text(json.dumps({"detonation_ran": True}), encoding="utf-8")
    (pack_root / "dynamic" / "META.json").write_text(json.dumps({"detonation_ran": True, "sample_pid": 5804}), encoding="utf-8")
    (pack_root / "dynamic" / "network_intel.json").write_text(json.dumps({
        "captures": [{"name": "eth0", "dns_queries": ["evil.c2.example", "1.77.168.192.in-addr.arpa"], "http_requests": []}]
    }), encoding="utf-8")
    qj = json.loads((pack_root / "quick" / "quick.json").read_text(encoding="utf-8"))
    qj["evidence"]["strings"] = {"strings": [
        "!This program cannot be run in DOS mode.",
        "CorExitProcess",
        "mscoree.dll",
        "Microsoft Visual C++ Runtime Library",
        "UniquePayloadMutexName_XYZ",
    ]}
    (pack_root / "quick" / "quick.json").write_text(json.dumps(qj), encoding="utf-8")
    dp = json.loads((pack_root / "deep" / "deep.json").read_text(encoding="utf-8"))
    dp["agent"]["history"].append({
        "tool": "xor_string_search",
        "result": {"candidates": [{"text": "DecodedXorCampaignTag"}]},
    })
    (pack_root / "deep" / "deep.json").write_text(json.dumps(dp), encoding="utf-8")

    section_dir = tmp_path / SHA / "dynamic"
    section_dir.mkdir(parents=True, exist_ok=True)
    import shutil
    for sub in ("intake", "quick", "deep", "dynamic", "yara", "report"):
        if (pack_root / sub).exists():
            shutil.copytree(pack_root / sub, section_dir / sub, dirs_exist_ok=True)
    shutil.copy2(pack_root / "META.json", section_dir / "META.json")

    yrep = yara_gen.generate_rules(section_dir, section_dir / "yara")
    assert yrep["rule_id"] == f"CADRE_{SHA[:8]}"
    assert yrep["sha256"] == SHA
    yar_txt = Path(yrep["yara"]).read_text(encoding="utf-8")
    assert "CorExitProcess" not in yar_txt
    assert "mscoree.dll" not in yar_txt
    assert "evil.c2.example" in yar_txt
    assert "DecodedXorCampaignTag" in yar_txt
    assert "UniquePayloadMutexName_XYZ" in yar_txt

    (section_dir / "composite.json").write_text(json.dumps({
        "level": "suspicious", "confidence": "medium", "deciding_mode": "static",
        "sources": {"static": {"level": "suspicious"}},
        "conflicts": [{"kind": "downgrade", "from": "agentic", "to": "static", "levels": ["malicious", "suspicious"]}],
    }), encoding="utf-8")
    (section_dir / "findings.json").write_text(json.dumps({
        "schema": "winre-findings/v1", "mode": "dynamic", "sha256": SHA, "ok": True,
        "findings": {
            "memory": {
                "dumps": 1, "bytes": 1024,
                "pe_sieve_findings": {
                    "pids_scanned": [5804], "modified_total": 8,
                    "patched": 3, "implanted_pe": 0, "implanted_shc": 5,
                    "frida_present": True,
                },
            },
        },
        "correlation": {"status": "partial", "counts": {"confirmed": 0, "unverifiable": 2}},
    }), encoding="utf-8")
    (section_dir / "artifact-manifest.json").write_text(json.dumps({
        "artifact_count": 42, "coverage_gaps": [],
    }), encoding="utf-8")

    reporting.build_report_v3(section_dir, review_claims=False)
    md = (section_dir / "report" / "REPORT-TECHNICAL-v3.md").read_text(encoding="utf-8")
    sec9 = md.split("## 9. Quality and interpretation", 1)[1].split("## Evidence locator keys", 1)[0]
    assert "Analysis mode `dynamic`" in sec9
    assert "Composite selection: deciding mode `static`" in sec9
    assert "Cross-mode conflict (downgrade)" in sec9
    assert "pe-sieve memory scan:" in md
    loc_manifest = json.loads((section_dir / "report" / "evidence-locators.json").read_text(encoding="utf-8"))
    targeted_sec9 = [
        c for c in loc_manifest["claims"]
        if any(tok in c["text"] for tok in (
            "Analysis mode", "Composite selection", "Cross-mode conflict",
            "Dynamic telemetry scope", "Pack inventory records", "pe-sieve memory scan",
        ))
    ]
    assert len(targeted_sec9) == 6
    assert all(c["locators"] for c in targeted_sec9)
