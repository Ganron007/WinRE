"""Calibration controls: what the verdict engine must REFUSE to condemn.

RevAI's 2026-10-08 review found two calibration failures by feeding benign
synthetic input and getting `malicious`:

  W1  one CreateFileW(..., GENERIC_READ) on a file in the analyst's own
      Downloads became `drop:` and malicious/high
  W2  one DNS answer for `example.org` became `c2:` and malicious/medium

Both were real and both were found only by negative testing. There were no
such tests here, which is why the suite was green.

Every "must not be X" case is PAIRED with a "must STILL be X" case using the
same input shape. A calibration fix that only lowers verdicts is easy to write
and useless: it would simply blind the product. These controls fail if the
engine stops detecting real C2 and real drops as well.
"""
import json
import pathlib

import pytest

from winre import findings as F

SHA = "w" * 64
HOST = "cdn.legit-vendor.net"
READ_ONLY = "C:\\Users\\analyst\\Downloads\\utility.exe"
PROVEN_DROP = "C:\\Users\\analyst\\AppData\\Local\\Temp\\payload.exe"


def pack(frida=None, ni=None, trace=None):
    root = pathlib.Path(__import__("tempfile").mkdtemp())
    d = root / "dynamic"
    d.mkdir(parents=True)
    (d / "META.job.json").write_text(
        json.dumps({"sample_pid": 4242, "window": {"effective_s": 30}}),
        encoding="utf-8")
    (d / "frida_summary.json").write_text(json.dumps(frida or {}),
                                          encoding="utf-8")
    (d / "procmon_summary.json").write_text("{}", encoding="utf-8")
    (d / "network_intel.json").write_text(json.dumps(ni or {}), encoding="utf-8")
    if trace is not None:
        (d / "frida_trace.jsonl").write_text(
            "\n".join(json.dumps(x) for x in trace), encoding="utf-8")
    return root                       # the MODE ROOT; dynamic_findings descends


def net(ni):
    return F.dynamic_findings(pack(ni=ni), sha=SHA)["findings"]["network"]


def createfile(path, access):
    return {"type": "call", "api": "CreateFileW",
            "args": ["0x1", access], "decoded": {"arg0": path}}


# ------------------------------------------------------------------ W1

def test_a_read_of_an_executable_is_not_a_drop():
    """The W1 defect, verbatim: a GENERIC_READ open of a file in Downloads."""
    f = F.dynamic_findings(pack({"decoded_paths": [READ_ONLY]},
                                trace=[createfile(READ_ONLY, "0x80000000")]),
                           sha=SHA)
    assert f["findings"]["drops"] == [], "a READ was claimed as a drop"
    assert f["verdict"]["level"] != F.MALICIOUS, (
        f"a read produced {f['verdict']['level']}")
    # the observation is still recorded - visible, just not counted as intent
    assert f["findings"]["unverified_opens"], "the read vanished entirely"


def test_a_successful_write_is_still_a_drop_but_not_intent_alone():
    """A successful file effect is retained, while intent remains separate."""
    f = F.dynamic_findings(pack({
        "decoded_paths": [PROVEN_DROP],
        "file_events": [{"path": PROVEN_DROP, "api": "WriteFile",
                         "write_intent": True, "write_succeeded": True,
                         "bytes_written": 128, "event_ref": "write-1"}],
    }), sha=SHA)
    assert f["findings"]["drops"], "a PROVEN write was lost"
    assert f["verdict"]["level"] == F.SUSPICIOUS
    assert any(b.startswith("file-write:") for b in f["verdict"]["basis"])


def test_an_unprovable_open_fails_closed_and_says_so():
    """Shape alone is not proof, and the gap must be disclosed, not hidden."""
    f = F.dynamic_findings(pack({"decoded_paths": [READ_ONLY]}), sha=SHA)
    assert f["findings"]["drops"] == [], (
        "an open with no write provenance was claimed as a drop")
    assert f["verdict"]["level"] != F.MALICIOUS
    assert any("predates file-access provenance" in x for x in f["limitations"]), (
        "the provenance gap was not disclosed to the reader")


def test_an_unparseable_access_mask_is_not_guessed():
    f = F.dynamic_findings(pack({"decoded_paths": [PROVEN_DROP]},
                                trace=[createfile(PROVEN_DROP, "not-a-number")]),
                           sha=SHA)
    assert f["findings"]["drops"] == [], (
        "an unparseable access mask was treated as a write")


def test_provenance_recovers_from_the_raw_trace():
    """A pack summarised before provenance existed still has the proof, in its
    raw trace. Reading shape alone would throw away real evidence because of a
    lossy intermediate summary."""
    f = F.dynamic_findings(pack(trace=[createfile(PROVEN_DROP, "0x40000000")]),
                           sha=SHA)
    assert f["findings"]["file_provenance"]["available"] is True


def test_the_access_bits_match_the_tracer_exactly():
    """findings.py restates the tracer's bits (it is host-side and may not
    import a VM-side tool), so a test must hold the two copies together."""
    import importlib.util
    tr = pathlib.Path(__file__).resolve().parents[1] / "tools" / "frida_api_trace.py"
    spec = importlib.util.spec_from_file_location("frida_api_trace_probe", tr)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert F._WRITE_BITS == mod.WRITE_ACCESS_BITS, (
        "the host-side and VM-side write-access bits have diverged")
    assert F._READ_BITS == mod.READ_ACCESS_BITS if hasattr(mod, "READ_ACCESS_BITS") \
        else True


def test_the_tracer_actually_records_the_access_mask():
    """The provenance has to be produced, or nothing downstream can use it."""
    src = pathlib.Path(
        __file__).resolve().parents[1] / "tools" / "frida_api_trace.py"
    text = src.read_text(encoding="utf-8")
    assert "decoded['access']" in text
    assert "decoded['writes']" in text
    # and the summary must carry it into the pack
    summ = (pathlib.Path(__file__).resolve().parents[1]
            / "winre" / "summarize_dynamic.py").read_text(encoding="utf-8")
    assert "file_events" in summ


# ------------------------------------------------------------------ W2

def test_dns_resolution_alone_is_a_lead_not_c2():
    n = net({"captures": [{"dns_queries": [HOST], "tls_sni": [],
                           "http_requests": []}]})
    assert not [c for c in n["c2"] if c["host"] == HOST]
    assert [l["host"] for l in n["leads"]] == [HOST], (
        "the resolved host must remain visible as a lead")


def test_an_http_request_from_vm_wide_capture_remains_an_unattributed_lead():
    """A VM-wide request does not establish which process sent it."""
    n = net({"captures": [{"dns_queries": [HOST], "tls_sni": [],
                           "http_requests": [f"{HOST}\tGET\t/index"]}]})
    assert n["c2"] == []
    assert [l["host"] for l in n["leads"]] == [HOST]


def test_vm_wide_beacon_candidate_does_not_promote_to_c2():
    n = net({"captures": [{"dns_queries": [HOST], "tls_sni": [],
                           "http_requests": []}],
             "beacon_analysis": {"ok": True,
                                 "beacons": [{"host": HOST, "period_s": 60}]}})
    assert n["c2"] == []
    assert [b["host"] for b in n["beacons"]] == [HOST]


@pytest.mark.parametrize("host", ["example.org", "example.com", "example.net"])
def test_reserved_documentation_names_are_never_c2(host):
    n = net({"captures": [{"dns_queries": [host], "tls_sni": [],
                           "http_requests": []}]})
    assert not n["c2"], f"{host} was reported as C2"
    assert not n["leads"]


def test_a_reserved_name_is_excluded_even_with_an_http_request():
    n = net({"captures": [{"dns_queries": ["example.org"],
                           "http_requests": ["example.org\tGET\t/"],
                           "tls_sni": []}]})
    assert not n["c2"]


@pytest.mark.parametrize("host", ["ctldl.windowsupdate.com", "ecs.office.com",
                                  "g.live.com"])
def test_os_telemetry_is_not_c2(host):
    n = net({"captures": [{"dns_queries": [host], "tls_sni": [],
                           "http_requests": []}]})
    assert not n["c2"]


def test_a_lead_alone_cannot_make_the_sample_malicious():
    f = F.dynamic_findings(pack(ni={"captures": [
        {"dns_queries": [HOST, "api.bank.example-svc.net"], "tls_sni": [],
         "http_requests": []}]}), sha=SHA)
    assert f["findings"]["network"]["c2"] == []
    assert f["verdict"]["level"] != F.MALICIOUS, (
        "resolved names alone produced a malicious verdict")


def test_virtualalloc_alone_is_not_process_injection_or_a_verdict():
    """Ordinary same-process heap allocation is not proof of injection."""
    f = F.dynamic_findings(pack({"top_apis": [["VirtualAlloc", 1]]}),
                           sha=SHA)
    assert f["findings"]["memory_activity"]["apis"] == ["virtualalloc"]
    assert f["findings"]["injection"] == []
    assert f["verdict"]["level"] == F.UNKNOWN
    assert not any(item.startswith("injection:")
                   for item in f["verdict"]["basis"])


def test_vm_wide_procmon_spawn_count_does_not_raise_the_sample_verdict():
    """Procmon sees analyst and helper processes as well as the sample."""
    root = pack()
    (root / "dynamic" / "procmon_summary.json").write_text(
        json.dumps({"process_spawns": 27}), encoding="utf-8")
    f = F.dynamic_findings(root, sha=SHA)
    assert f["findings"]["process_spawns"] == 27
    assert "system-wide" in f["findings"]["process_spawns_scope"]
    assert f["verdict"]["level"] == F.UNKNOWN


def test_remote_write_and_execution_remain_a_positive_injection_signal():
    """The stricter negative control must preserve a real injection pattern."""
    f = F.dynamic_findings(pack({"top_apis": [
        ["VirtualAllocEx", 1], ["WriteProcessMemory", 1],
        ["CreateRemoteThread", 1],
    ]}), sha=SHA)
    assert f["findings"]["injection"]
    assert f["verdict"]["level"] == F.SUSPICIOUS
    assert any(item.startswith("injection:")
               for item in f["verdict"]["basis"])


def test_the_lead_note_states_the_rule():
    n = net({"captures": [{"dns_queries": [HOST], "tls_sni": [],
                           "http_requests": []}]})
    assert "not sample contacts or C2" in n["lead_note"]


# ------------------------------------------------------------------ W5

def test_the_pcap_status_is_not_derived_from_a_binary_being_installed():
    """W5: `pcap_deep_dive` read the status of the ANALYSIS off the PRESENCE OF
    A BINARY. A host with tshark installed reported "done" over a pcap that was
    never analysed."""
    n = net({})                       # no enrichment record at all
    assert n["pcap_deep_dive"].startswith("not-run"), (
        f"absence of any record was reported as {n['pcap_deep_dive']!r}")


def test_a_failed_enrichment_is_reported_as_skipped_with_the_reason():
    n = net({"ok": False, "error": "tshark not installed"})
    assert n["pcap_deep_dive"].startswith("skipped")
    assert "tshark not installed" in n["pcap_deep_dive"]


def test_a_recorded_analysis_reports_what_it_actually_found():
    """The status must carry the operation's real output, not a boast."""
    n = net({"ok": True, "captures": [
        {"dns_queries": ["a.com", "b.com"], "http_requests": ["a.com\tGET\t/"],
         "tls_sni": ["a.com"]}]})
    s = n["pcap_deep_dive"]
    assert s.startswith("done")
    assert "1 capture" in s and "2 dns" in s and "1 http" in s


def test_an_empty_capture_list_is_not_completion():
    n = net({"ok": True, "captures": []})
    assert n["pcap_deep_dive"].startswith("not-run"), (
        "enrichment recorded nothing and was reported as done")


# ------------------------------------------------------------------ W4

def _pack_with(static_ok=True, dynamic_ok=True):
    import tempfile
    root = pathlib.Path(tempfile.mkdtemp()) / "pack"
    for st in ("intake", "quick", "deep", "yara", "report"):
        (root / st).mkdir(parents=True)
        (root / st / "META.json").write_text(
            json.dumps({"ok": True, "verdict": "benign"}), encoding="utf-8")
    (root / "dynamic").mkdir(parents=True)
    (root / "dynamic" / "STAGE.json").write_text(
        json.dumps({"ok": dynamic_ok,
                    "error": None if dynamic_ok else "detonation did not run"}),
        encoding="utf-8")
    return root


def test_require_dynamic_is_honoured_when_the_dynamic_stage_failed():
    """W4: the parameter was accepted, documented, and never read. A caller who
    explicitly required the dynamic stage got the same green as one who did not."""
    from winre import audit
    root = _pack_with(dynamic_ok=False)
    assert audit.audit(root, require_dynamic=False)["all_green"] is True, (
        "static-only green is a deliberate product decision and must not move")
    assert audit.audit(root, require_dynamic=True)["all_green"] is False, (
        "require_dynamic=True was ignored - successful static stages plus a "
        "FAILED dynamic stage still returned green")


def test_require_dynamic_still_greens_when_dynamic_succeeded():
    from winre import audit
    root = _pack_with(dynamic_ok=True)
    assert audit.audit(root, require_dynamic=True)["all_green"] is True


def test_the_default_never_silently_started_requiring_dynamic():
    """Guard against 'fixing' W4 by making dynamic mandatory for everyone: that
    would break the deliberate static-first design."""
    from winre import audit
    import inspect
    assert inspect.signature(audit.audit).parameters["require_dynamic"].default \
        is False

# ------------------------------------------------- audit trail is complete

def test_the_injection_chain_names_itself_in_the_basis():
    """The specific fix: the injection evidence must appear in the basis.

    `findings["injection"]` raised the dynamic verdict to suspicious/medium
    without appending a basis tag, so the pack showed a verdict and no trail for
    it. The existing guard only checked MALICIOUS levels; this widens it to every
    level above unknown, because a suspicious verdict is still a verdict.
    """
    import inspect
    from winre import findings as F
    src = inspect.getsource(F.dynamic_findings)
    assert 'basis.append("injection:"' in src, (
        "the injection chain raises the verdict but is not cited in the basis")


def test_no_pack_on_disk_reports_a_verdict_without_a_basis():
    """Machine-checked over every pack in logs/, not just the synthetic ones.

    Reads the packs that already exist so a regression on real evidence is
    caught here rather than in a report someone has to read carefully.
    """
    from winre import findings as F
    from winre.evidence import MODES
    import os
    repo = pathlib.Path(__file__).resolve().parents[1]
    env_logs = os.environ.get("WINRE_PIPELINE_LOGS", "").strip()
    if env_logs:
        logs = pathlib.Path(env_logs)
    elif (repo / "logs").is_dir() and any((repo / "logs").iterdir()):
        logs = repo / "logs"
    else:
        logs = repo / "tests" / "fixtures" / "sample_pack"
    if not logs.is_dir():
        pytest.skip("no packs in logs/")
    checked = 0
    gaps = []
    for sample in sorted(p for p in logs.iterdir() if p.is_dir()):
        for mode in MODES:
            root = sample / mode
            if not root.is_dir():
                continue
            checked += 1
            v = F.build(mode, root, sha=sample.name)["verdict"]
            if not v["basis"] and v["level"] not in ("unknown", "benign"):
                gaps.append((sample.name[:10], mode, v["level"]))
    assert checked > 0, "no packs were found to check"
    assert not gaps, f"{len(gaps)} pack(s) report a verdict with no basis tag: {gaps[:5]}"
