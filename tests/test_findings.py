"""The findings module: evidence -> findings, off the VM.

The producer that was never written. Before this, a dynamic run produced ~27
artefacts and `audit.dynamic_verdict` stayed null because nothing produced
one; the report's dynamic section read "see dynamic/ artifacts".

These tests use the real packs from the batch, because the failure mode being
fixed was "looks fine in a summary, empty in practice".
"""
import json
import pathlib
import sys

import pytest

from winre import findings

B108 = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
B106 = "a1b468e9550f9960c5e60f7c52ca3c058de19d42eafa760b9d5282eb24b7c55f"
B109 = "55504677f82981962d85495231695d3a92aa0b31ec35a957bd9cbbef618658e3"
B101 = "bfc63b30624332f4fc2e510f95b69d18dd0241eb0d2fcd33ed2e81b7275ab488"
LOGS = pathlib.Path(__file__).resolve().parents[1] / "logs"

_real = [m for m in (B108, B106, B109, B101) if (LOGS / m).is_dir()]
needs_real = pytest.mark.skipif(not _real,
                               reason="no campaign packs present (CI)")


# ------------------------------------------------------------- classification

def test_a_payload_drop_is_a_drop():
    assert findings._classify_path(r"C:\samples\taskdl.exe") == "drop"
    assert findings._classify_path(r"C:\WINDOWS\mssecsvc.exe") == "drop"
    assert findings._classify_path(
        r"C:\Users\X\AppData\Roaming\a.dll") == "drop"


def test_system_subdirs_are_loads_not_drops():
    """Calling mswsock.dll a drop would manufacture evidence."""
    assert findings._classify_path(r"C:\Windows\System32\mswsock.dll") == "system-load"
    assert findings._classify_path(r"C:\Windows\SysWOW64\kernel32.dll") == "system-load"
    assert findings._classify_path(r"C:\Windows\Microsoft.NET\Framework\x.dll") == "system-load"


def test_the_samples_own_file_is_not_a_self_infection():
    own = r"c:\samples\b106_x64_ghostsec.exe"
    assert findings._classify_path(r"C:\samples\b106_x64_ghostsec.exe", own) is None


def test_a_named_pipe_is_not_a_raw_device_write():
    assert findings._classify_path(r"\\.\pipe\GmdAslLogger") == "device"
    assert findings._classify_path(r"\\.\PhysicalDrive0") == "device"
    # and the caller filters pipes out of device_writes
    assert findings._norm(r"\\.\pipe\x").startswith("\\\\.\\pipe")


def test_non_executable_traffic_is_not_a_drop():
    assert findings._classify_path(r"C:\Users\X\AppData\local\temp\notes.txt") == "other"
    assert findings._classify_path(r"C:\programdata\vmware\tools.conf") == "other"


# ------------------------------------------------------------------- schema

def test_findings_have_a_machine_readable_basis():
    """basis is the audit trail; an empty basis on a malicious level is a bug."""
    @pytest.mark.parametrize("sha", _real)
    def _check(sha):
        f = findings.dynamic_findings(LOGS / sha / "agentic", sha=sha)
        assert f["schema"] == findings.SCHEMA
        v = f["verdict"]
        if v["level"] == findings.MALICIOUS:
            assert v["basis"], f"{sha}: malicious with no basis"
        for b in v["basis"]:
            assert ":" in b, f"basis tag {b!r} is not machine-readable"

    if _real:
        _check(_real[0])


def test_limitations_are_always_present():
    f = findings.dynamic_findings(pathlib.Path("nope"), sha="x" * 64)
    assert "limitations" in f and f["limitations"]
    assert f["ok"] is False


def test_a_missing_pack_is_not_silent(tmp_path):
    f = findings.build("dynamic", tmp_path / "nope", sha="y" * 64)
    assert f["ok"] is False and f["verdict"]["level"] == findings.UNKNOWN
    assert f["limitations"]


def test_unknown_mode_is_reported_not_crashed():
    f = findings.build("nonsense", pathlib.Path("."), sha="z" * 64)
    assert f["ok"] is False
    assert "no findings extractor" in f["limitations"][0]


# --------------------------------------------------------- the real evidence

def _is_link_local(host: str) -> bool:
    from winre import findings as F
    return F._is_link_local_or_multicast(host)


@needs_real
def test_the_real_packs_now_carry_the_evidence_they_always_had():
    """Legacy write intents remain visible, without claiming completed drops."""
    f = findings.dynamic_findings(LOGS / B108 / "agentic", sha=B108)
    assert f["ok"] is True
    assert f["verdict"]["level"] != findings.MALICIOUS
    observed = [d["path"].lower() for d in f["findings"]["unverified_opens"]]
    assert any("taskdl" in p or "taskse" in p for p in observed)
    assert not any("taskdl" in d["path"].lower() or "taskse" in d["path"].lower()
                   for d in f["findings"]["drops"])


@needs_real
def test_persistence_in_the_startup_folder_is_named():
    f = findings.dynamic_findings(LOGS / B106 / "agentic", sha=B106)
    startup = "\\startup\\"
    observed = [d["path"].lower() for d in f["findings"]["unverified_opens"]]
    assert any(startup in p for p in observed)
    assert "persistence:startup-path" not in f["verdict"]["basis"]
    assert not any(d.get("persistence_location") for d in f["findings"]["drops"])


@needs_real
def test_c2_hosts_are_found_and_os_noise_is_not():
    f = findings.dynamic_findings(LOGS / B101 / "agentic", sha=B101)
    hosts = {c["host"] for c in f["findings"]["network"]["c2"]}
    # B101's capture contains ONLY OS and CA infrastructure: ctldl.windowsupdate.com
    # and four Let's Encrypt CDN hosts. There is no C2 in it. This test used to
    # assert the opposite - `x1.c.lencr.org` was demanded as C2 because the sample
    # completed a TLS handshake, and OCSP validation contacts Let's Encrypt on
    # every TLS session on the box. That false positive only became visible once
    # the host-side tshark enrichment actually ran; before that this pack carried
    # no captures and the assertion passed over a set that was empty for the
    # wrong reason.
    for ca in ("x1.c.lencr.org", "x2.c.lencr.org", "ye.c.lencr.org",
               "yr.c.lencr.org", "lencr.org", "e1.o.lencr.org"):
        assert ca not in hosts, f"{ca} is Let's Encrypt CDN, not C2"
    assert "ctldl.windowsupdate.com" not in hosts, "Windows Update is not C2"
    assert not hosts, (
        f"B101 has no C2 - every host in its capture is OS or CA "
        f"infrastructure, but these were reported: {hosts}")
    # and nothing link-local is ever a candidate
    for h in (f["findings"]["network"]["leads"] or []):
        assert not _is_link_local(h), f"{h} is link-local/multicast"


@needs_real
def test_real_dga_from_vm_wide_capture_stays_an_unattributed_lead():
    """A suspicious domain still needs process/flow attribution to become C2."""
    f = findings.dynamic_findings(LOGS / B109 / "agentic", sha=B109)
    hosts = {c["host"] for c in f["findings"]["network"]["c2"]}
    leads = {c["host"] for c in f["findings"]["network"]["leads"]}
    assert not hosts
    assert any("iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea" in h for h in leads), (
        f"a DGA lead was lost: {leads}")


@needs_real
def test_procmon_counts_are_labelled_system_wide():
    """`drop_file: 3886` is a window total for the whole VM, not sample
    behaviour. Labelling it as sample evidence would be inventing facts."""
    f = findings.dynamic_findings(LOGS / B108 / "agentic", sha=B108)
    for p in f["findings"]["persistence"]:
        assert "system-wide" in p["scope"]
    assert "Procmon counts are window-wide" in f["findings"]["persistence_note"]


@needs_real
def test_a_dead_detonation_does_not_claim_behaviour():
    f = findings.dynamic_findings(LOGS / B108 / "agentic", sha=B108)
    assert f["ok"] is True
    assert f["findings"]["window"]["gate_fired"] is True


# ---------------------------------------------------------------- the writer

def test_build_writes_findings_json(tmp_path):
    d = tmp_path / "dyn"
    d.mkdir(parents=True)
    out = findings.build("dynamic", d, sha="q" * 64)
    assert (d / "findings.json").is_file()
    got = json.loads((d / "findings.json").read_text("utf-8"))
    assert got["schema"] == findings.SCHEMA and got["mode"] == "dynamic"


def test_build_for_sample_returns_one_entry_per_mode(tmp_path):
    sha = "s" * 64
    for m in ("static", "agentic", "dbg", "dynamic"):
        (tmp_path / sha / m / "dynamic").mkdir(parents=True)
    out = findings.build_for_sample(sha, tmp_path)
    assert [f["mode"] for f in out] == ["static", "agentic", "dbg", "dynamic"]
    # the findings file must land at the MODE root, where compose reads it
    for m in ("static", "agentic", "dbg", "dynamic"):
        assert (tmp_path / sha / m / "findings.json").is_file(), m


def test_compose_reads_the_mode_root():
    """compose must read <mode>/findings.json, not the stage subdir."""
    src = pathlib.Path("winre/compose.py").read_text(encoding="utf-8")
    assert "root = Path(logs_dir) / sha / m" in src
    assert 'f = root / "findings.json"' in src


def test_host_tools_are_consulted_and_absent_ones_become_limitations():
    tools = findings._host_tools()
    assert set(tools) >= {"tshark", "yara", "floss", "strings"}
    if not tools["yara"]:
        f = findings.dynamic_findings(pathlib.Path("x"), sha="w" * 64)
        assert any("yara" in l for l in f["limitations"])


# ------------------------------------------------------- no VM dependencies

def test_the_module_imports_no_vm_only_tool():
    """It runs on the analysis host. A VM import here would defeat the design."""
    src = pathlib.Path(findings.__file__).read_text(encoding="utf-8")
    for bad in ("import procmon_post", "import windbg_post",
                "from winre import orchestrator", "device.spawn"):
        assert bad not in src, f"{bad} would run on the VM, not the host"


def test_a_findings_rebuild_inherits_the_pack_run_id(tmp_path):
    """findings.json must never be rewritten with run_id=None.

    run_id is the composite's mode-identity record and part of the report's
    source digests. A rebuild that omits it silently deselects the mode and
    makes the report review unverifiable against the evidence (2026-10-24: the
    dbg pack's findings were re-derived without a run_id).
    """
    from winre import findings

    pack_root = tmp_path / ("a" * 64) / "dbg"
    pack_root.mkdir(parents=True)
    (pack_root / "META.json").write_text(json.dumps({
        "run_id": "d" * 32, "mode": "dbg", "pack_mode": "dbg",
        "sha256": "a" * 64}), encoding="utf-8")
    out = findings.build("dbg", pack_root, sha="a" * 64)   # no run_id passed
    assert out.get("run_id") == "d" * 32, out.get("run_id")
    written = json.loads((pack_root / "findings.json").read_text(encoding="utf-8"))
    assert written.get("run_id") == "d" * 32


def test_static_basis_clips_long_evidence_at_a_word_boundary(tmp_path):
    """2026-10-27 s09 static control: key_evidence strings were chopped at 60
    chars MID-WORD into the composite basis ("...strings sparse — ca"), the
    report echoed the garbled strings, and the claim reviewer refused the
    composite-basis claim as contradicted. The clip must respect word
    boundaries and mark the cut."""
    d = tmp_path / "static"
    (d / "quick").mkdir(parents=True)
    (d / "deep").mkdir(parents=True)
    (d / "quick" / "quick.json").write_text(
        json.dumps({"evidence": {}}), encoding="utf-8")
    long_evidence = ("decrypt-gate: none packing — imports=222 strings sparse "
                     "— capa/string evidence unreliable")
    (d / "deep" / "deep.json").write_text(json.dumps({
        "verdict": "unknown", "confidence": "low",
        "source": "static_deterministic", "engine": "static_deterministic",
        "key_evidence": [long_evidence],
        "agent": {"source": "static_deterministic",
                  "verdict": {"verdict": "unknown", "confidence": "low"}},
        "history": [],
    }), encoding="utf-8")
    out = findings.build("static", d, sha="s" * 64)
    basis = (out.get("verdict") or {}).get("basis") or []
    entry = [b for b in basis if b.startswith("evidence:decrypt-gate")]
    assert entry, f"the long key_evidence never reached the basis: {basis}"
    assert entry[0] == ("evidence:decrypt-gate: none packing "
                        "— imports=222 strings sparse…"), entry[0]


def test_findings_surfaces_pe_sieve_scan_report_with_frida_context(tmp_path):
    d = tmp_path / "dynamic"
    dyn = d / "dynamic"
    mem = dyn / "memory" / "process_5804"
    mem.mkdir(parents=True)
    (d / "quick").mkdir(parents=True)
    (d / "quick" / "quick.json").write_text(json.dumps({"evidence": {}}), encoding="utf-8")
    (dyn / "META.json").write_text(json.dumps({"ok": True, "detonation_ran": True, "sample_pid": 5804}), encoding="utf-8")
    (mem / "rundll32.exe.dmp").write_bytes(b"MDMP" + b"\x00" * 32)
    (mem / "714b0000.frida-agent.dll").write_bytes(b"MZ" + b"\x00" * 16)
    (mem / "scan_report.json").write_text(json.dumps({
        "pid": 5804,
        "scanned": {"modified": {"total": 8, "patched": 3, "iat_hooked": 0, "implanted_pe": 0, "implanted_shc": 5}},
    }), encoding="utf-8")

    out = findings.build("dynamic", d, sha="d" * 64)
    psf = out["findings"]["memory"]["pe_sieve_findings"]
    assert psf["pids_scanned"] == [5804]
    assert psf["modified_total"] == 8
    assert psf["patched"] == 3
    assert psf["implanted_shc"] == 5
    assert psf["frida_present"] is True
