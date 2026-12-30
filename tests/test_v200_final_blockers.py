"""Regression tests for the v2.0.0 Final 5 Audit Blockers (WinRE)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import flare_static_tools as fst  # noqa: E402
from winre import correlation, yara_gen  # noqa: E402
from winre.finding_parts import dynamic as dyn_mod  # noqa: E402


def test_blocker1_xor_rejects_all_key_shifted_dos_stub_and_catches_real_xor_c5(tmp_path):
    dos_stub = b"!This program cannot be run in DOS mode."
    # Plaintext DOS stub must produce zero hits across keys 1, 2, 3, 4, 7.
    raw = bytearray(b"\x00" * 64 + dos_stub + b"\x00" * 64)
    # Append real XOR-0xC5-encoded PE stub (MZ + "This program cannot be run in DOS mode.")
    real_pe = b"MZ\x90\x00" + b"\x00" * 60 + b"This program cannot be run in DOS mode."
    enc = bytes(b ^ 0xC5 for b in real_pe)
    raw.extend(b"\x00" * 16 + enc + b"\x00" * 16)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(bytes(raw))

    res = fst.xor_string_search(str(sample), max_results=50)
    assert res["ok"] is True
    # Zero hits from the plaintext DOS stub region (offset 64..104) for ANY key/mode
    stub_hits = [c for c in res["candidates"] if 60 <= c["offset"] <= 110]
    assert stub_hits == [], f"Unexpected shifted-plaintext hits: {stub_hits}"
    # Real XOR-0xC5 encoded string MUST be detected
    real_hits = [
        c for c in res["candidates"]
        if c["mode"] == "xor" and c["key"] == 0xC5 and "This program" in c["string"]
    ]
    assert real_hits, f"Missed XOR-0xC5 payload: {res['candidates'][:10]}"


def test_blocker2_yara_gen_rejects_mode_family_cleans_stale_and_filters_pki_noise(tmp_path):
    assert yara_gen._safe_rule_id("a" * 64, "dynamic") == "CADRE_aaaaaaaa"
    assert yara_gen._safe_rule_id("b" * 64, "static") == "CADRE_bbbbbbbb"
    assert yara_gen._is_crt_or_noise_string("http://ocsp.digicert.com") is True
    assert yara_gen._is_crt_or_noise_string("x2.c.lencr.org") is True
    assert yara_gen._is_crt_or_noise_string("This program must be run under Win32") is True
    assert yara_gen._is_crt_or_noise_string("slscr.update.microsoft.com") is True
    assert yara_gen._is_crt_or_noise_string("libgcj_s.dll") is True
    assert yara_gen._is_background_host("x1.c.lencr.org") is True
    assert yara_gen._is_background_host("ocsp.digicert.com") is True
    assert yara_gen._is_background_host("wecan.hasthe.technology") is False

    ev = tmp_path / "pack"
    out = tmp_path / "yara_out"
    (ev / "quick").mkdir(parents=True)
    out.mkdir(parents=True)
    (out / "CADRE_dynamic.yar").write_text("rule stale {}", encoding="utf-8")
    (ev / "META.json").write_text(json.dumps({"sha256": "c" * 64, "verdict": "malicious"}), encoding="utf-8")
    (ev / "quick" / "quick.json").write_text(json.dumps({"evidence": {"family": "dynamic", "strings": {"strings": ["rifaien2-%s.exe"]}}}), encoding="utf-8")
    rep = yara_gen.generate_rules(ev, out)
    assert rep["rule_id"] == "CADRE_cccccccc"
    assert not (out / "CADRE_dynamic.yar").exists()


def test_blocker2_correlation_filters_crl_and_frida_symsrv_and_wires_x64dbg_unpack(tmp_path):
    root = tmp_path / ("e" * 64) / "dynamic"
    dyn = root / "dynamic"
    dbg = root / "dbg"
    dyn.mkdir(parents=True)
    dbg.mkdir(parents=True)
    (dyn / "META.json").write_text(json.dumps({"sha256": "e" * 64, "run_id": "r1"}), encoding="utf-8")
    (dbg / "x64_sample_1234_unpacked.exe").write_bytes(b"MZ" + b"\x00" * 64)
    fr = {
        "decoded_paths": [
            r"C:\Users\Flare-VM\AppData\Local\Temp\frida-abc\symsrv.dll",
            r"C:\Windows\System32\tzres.dll",
            r"C:\Windows\System32\lcss.exe",
        ],
        "sockaddrs": ["x2.c.lencr.org", "ocsp.digicert.com", "slscr.update.microsoft.com", "192.0.2.123:80"],
    }
    obs = [{"kind": "path", "value": r"C:\Users\Flare-VM\AppData\Local\Temp\frida-abc\symsrv.dll"}]
    leads = correlation._build_revai_leads(root, dyn, fr, obs, run_id="r1")
    assert leads["c2_endpoints"] == ["192.0.2.123:80"]
    assert leads["frida_decoded_strings"] == [r"C:\Windows\System32\lcss.exe"]
    assert leads["dropped_files"] == []
    assert any(d["source_tool"] == "x64dbg_unpack" for d in leads["unpacked_dumps"])


def test_blocker3_dynamic_preserves_deep_malicious_when_frida_incomplete(tmp_path):
    root = tmp_path / "pack"
    dyn = root / "dynamic"
    deep = root / "deep"
    dyn.mkdir(parents=True)
    deep.mkdir(parents=True)
    (deep / "deep.json").write_text(json.dumps({"verdict": "malicious"}), encoding="utf-8")
    (dyn / "META.job.json").write_text(json.dumps({"detonation_ran": True, "sample_pid": 999}), encoding="utf-8")
    (dyn / "STAGE.json").write_text(json.dumps({"ok": False, "detonation_ran": True, "sample_pid": 999}), encoding="utf-8")
    res = dyn_mod.dynamic_findings(root, sha="f" * 64)
    assert res["verdict"]["level"] == "malicious"


def test_blocker3_dynamic_preserves_deep_malicious_after_complete_detonation(tmp_path):
    """A complete detonation that only observed unknown must not erase the
    dynamic pack's own deep malicious verdict (composite downgrade bug)."""
    for deep_verdict, expected in (("malicious", "malicious"), ("benign", "unknown")):
        root = tmp_path / deep_verdict
        dyn = root / "dynamic"
        deep = root / "deep"
        dyn.mkdir(parents=True)
        deep.mkdir(parents=True)
        (deep / "deep.json").write_text(json.dumps({"verdict": deep_verdict}), encoding="utf-8")
        (dyn / "META.job.json").write_text(json.dumps({"detonation_ran": True, "sample_pid": 1234}), encoding="utf-8")
        (dyn / "STAGE.json").write_text(json.dumps({"ok": True, "detonation_ran": True, "sample_pid": 1234}), encoding="utf-8")
        (dyn / "frida_summary.json").write_text(json.dumps({"status": "ok"}), encoding="utf-8")
        res = dyn_mod.dynamic_findings(root, sha="f" * 64)
        assert res["verdict"]["level"] == expected, (deep_verdict, res["verdict"])
        if expected == "malicious":
            assert any(b.startswith("deep:malicious") for b in res["verdict"]["basis"])


def test_blocker3_proven_write_into_program_files_is_a_drop_not_a_system_load(tmp_path):
    """A completed write to C:\\Program Files\\...\\symsrv.dll is a drop, and the
    file-write-only cap stays at suspicious without a deep malicious verdict."""
    root = tmp_path / "pack"
    dyn = root / "dynamic"
    dyn.mkdir(parents=True)
    drop = r"C:\Program Files\Common Files\System\symsrv.dll"
    (dyn / "META.job.json").write_text(json.dumps({"detonation_ran": True, "sample_pid": 4242}), encoding="utf-8")
    (dyn / "STAGE.json").write_text(json.dumps({"ok": True, "detonation_ran": True, "sample_pid": 4242}), encoding="utf-8")
    (dyn / "frida_summary.json").write_text(json.dumps({
        "decoded_paths": [drop],
        "file_effects": {drop: {
            "path": drop, "write_attempts": 2, "successful_writes": 2,
            "bytes_written": 138674, "created_or_truncated": 2,
            "apis": ["CreateFileW", "WriteFile"], "event_refs": ["4242:1:2"],
        }},
    }), encoding="utf-8")
    res = dyn_mod.dynamic_findings(root, sha="g" * 64)
    assert [d["path"] for d in res["findings"]["drops"]] == [drop]
    assert res["findings"]["system_loads"] == 0
    assert res["verdict"]["level"] == "suspicious"
    assert "file-write:symsrv" in res["verdict"]["basis"]

    (root / "deep").mkdir()
    (root / "deep" / "deep.json").write_text(json.dumps({"verdict": "malicious"}), encoding="utf-8")
    res2 = dyn_mod.dynamic_findings(root, sha="g" * 64)
    assert res2["verdict"]["level"] == "malicious"
    assert "file-write:symsrv" in res2["verdict"]["basis"]
    assert "deep:malicious (preserved from deep analysis)" in res2["verdict"]["basis"]


def test_blocker3_implanted_pe_raises_dynamic_verdict_to_malicious(tmp_path):
    """A non-Frida PE loaded in the sample process (pe-sieve implanted_pe) is
    code execution, not file-write-only evidence capped at suspicious."""
    root = tmp_path / "pack"
    dyn = root / "dynamic"
    mem = dyn / "memory" / "process_4242"
    mem.mkdir(parents=True)
    drop = r"C:\Program Files\Common Files\System\symsrv.dll"
    (dyn / "META.job.json").write_text(json.dumps({"detonation_ran": True, "sample_pid": 4242}), encoding="utf-8")
    (dyn / "STAGE.json").write_text(json.dumps({"ok": True, "detonation_ran": True, "sample_pid": 4242}), encoding="utf-8")
    (dyn / "frida_summary.json").write_text(json.dumps({
        "decoded_paths": [drop],
        "file_effects": {drop: {
            "path": drop, "write_attempts": 2, "successful_writes": 2,
            "bytes_written": 138674, "created_or_truncated": 2,
            "apis": ["CreateFileW", "WriteFile"], "event_refs": ["4242:1:2"],
        }},
    }), encoding="utf-8")
    (mem / "scan_report.json").write_text(json.dumps({
        "pid": 4242,
        "scanned": {"modified": {
            "total": 17, "patched": 8, "iat_hooked": 0,
            "implanted_pe": 1, "implanted_shc": 7,
        }},
    }), encoding="utf-8")
    res = dyn_mod.dynamic_findings(root, sha="h" * 64)
    assert [d["path"] for d in res["findings"]["drops"]] == [drop]
    assert res["findings"]["memory"]["pe_sieve_findings"]["implanted_pe"] == 1
    assert res["verdict"]["level"] == "malicious"
    assert "pe-sieve:implanted_pe=1" in res["verdict"]["basis"]


def test_blocker2_yara_and_revai_leads_drop_microsoft_os_hosts(tmp_path):
    assert yara_gen._is_background_host("mobile.events.data.microsoft.com") is True
    assert yara_gen._is_background_host("fe3cr.delivery.mp.microsoft.com") is True
    assert yara_gen._is_background_host("wecan.hasthe.technology") is False

    strings = yara_gen._strings_from_evidence(
        {"strings": {"strings": [
            "mobile.events.data.microsoft.com",
            "fe3cr.delivery.mp.microsoft.com",
            "unique_marker_xyz",
        ]}},
        {"network_intel": {"captures": [{
            "dns_queries": ["mobile.events.data.microsoft.com",
                              "fe3cr.delivery.mp.microsoft.com"],
            "tls_sni": [], "http_requests": [],
        }]}},
        deep=None,
    )
    assert "unique_marker_xyz" in strings
    assert not any("microsoft.com" in s for s in strings), strings

    sha = "9" * 64
    root = tmp_path / sha / "dynamic"
    dyn = root / "dynamic"
    dyn.mkdir(parents=True)
    (dyn / "META.json").write_text(json.dumps({"sha256": sha, "run_id": "r9"}), encoding="utf-8")
    fr = {"sockaddrs": ["fe3cr.delivery.mp.microsoft.com",
                          "mobile.events.data.microsoft.com",
                          "192.0.2.123:80"]}
    obs = [
        {"kind": "host", "value": "fe3cr.delivery.mp.microsoft.com"},
        {"kind": "host", "value": "mobile.events.data.microsoft.com"},
    ]
    leads = correlation._build_revai_leads(root, dyn, fr, obs, run_id="r9")
    assert leads["c2_endpoints"] == ["192.0.2.123:80"]


class _FakeFridaDevice:
    def __init__(self, spawn_pids, attach_errors=None):
        self.spawn_pids = list(spawn_pids)
        self.attach_errors = list(attach_errors or [])
        self.spawned: list[int] = []
        self.attached: list[int] = []
        self.killed: list[int] = []

    def spawn(self, argv):
        pid = self.spawn_pids.pop(0)
        self.spawned.append(pid)
        return pid

    def attach(self, pid):
        self.attached.append(pid)
        err = self.attach_errors.pop(0) if self.attach_errors else None
        if err is not None:
            raise err
        return {"session_pid": pid}

    def kill(self, pid):
        self.killed.append(pid)


def test_blocker3_frida_attach_retries_with_a_fresh_spawn(capsys):
    from tools import frida_api_trace as fat

    class ProcessNotRespondingError(Exception):
        pass

    dev = _FakeFridaDevice([111, 222], [ProcessNotRespondingError("refused")])
    sleeps: list[float] = []
    pid, session = fat._spawn_with_attach(dev, ["sample.vir"], attempts=3,
                                          sleep=sleeps.append)
    assert pid == 222 and session == {"session_pid": 222}
    assert dev.spawned == [111, 222]
    assert dev.attached == [111, 222]
    assert dev.killed == [111]
    assert sleeps == [0.5]
    err = capsys.readouterr().err
    assert "spawned_pid=222" in err
    assert "spawned_pid=111" not in err
    assert "frida attach attempt 1/3 failed after ProcessNotRespondingError" in err


def test_blocker3_frida_attach_gives_up_after_bounded_attempts(capsys):
    from tools import frida_api_trace as fat

    class ProcessNotRespondingError(Exception):
        pass

    dev = _FakeFridaDevice([1, 2, 3], [ProcessNotRespondingError("refused")] * 3)
    try:
        fat._spawn_with_attach(dev, ["sample.vir"], attempts=3,
                                sleep=lambda _s: None)
        raise AssertionError("expected attach failure to propagate")
    except ProcessNotRespondingError:
        pass
    assert dev.spawned == [1, 2, 3]
    assert dev.killed == [1, 2, 3]
    assert "spawned_pid=" not in capsys.readouterr().err


def test_blocker3_frida_attach_does_not_retry_unexpected_errors():
    from tools import frida_api_trace as fat

    class InvalidArgumentError(Exception):
        pass

    dev = _FakeFridaDevice([7], [InvalidArgumentError("bad target")])
    try:
        fat._spawn_with_attach(dev, ["sample.vir"], attempts=3,
                                sleep=lambda _s: None)
        raise AssertionError("expected unexpected error to propagate")
    except InvalidArgumentError:
        pass
    assert dev.spawned == [7]
    assert dev.attached == [7]
    assert dev.killed == []


def test_blocker5_job_launches_pesieve_before_resume_and_retries_fast_exit():
    """s03.exe (8263fcdd) writes its payloads within ~0.1s and exits; pe-sieve
    returned -1 with no report when started after Frida resumed the sample.
    The job must poll the pid fast enough to scan the suspended process, not
    let the monitor scan the same root pid concurrently, and retry once."""
    job = (ROOT / "winre" / "flare_dynamic_job.ps1").read_text(encoding="utf-8")
    # fast pid polling in the capture loop (was 500ms, which consumed the
    # ~0.3-0.5s suspended window before Frida resumes the sample)
    assert "Start-Sleep -Milliseconds 50\n  }" in job
    assert "Start-Sleep -Milliseconds 500" not in job
    # the suspended-process monitor skips the root sample pid (main block scans it)
    assert "$SkipPid" in job
    assert "`$isRoot = (`$SkipPid -ne \"\") -and (`$procId -eq [int]`$SkipPid)" in job
    assert '"$SampleProcName", $PeSieveExe, $memDir, "$MaxSeconds", "$samplePid"' in job
    # retry once when pe-sieve returns -1 while the pid is still alive
    assert "pe-sieve retry after exit=-1 while pid={0} still alive" in job
    assert "($peSieveRc -eq -1) -and (Get-Process -Id $peSievePid" in job


def test_blocker5_resume_gate_waits_for_the_suspended_pesieve_scan(tmp_path):
    """Frida resumes only after the job's pe-sieve finished scanning the
    suspended sample (resuming mid-scan hung s03.exe at startup)."""
    from tools import frida_api_trace as fat

    # no gate -> immediate no-op
    assert fat._wait_for_resume_gate(None) == 0.0

    gate = tmp_path / "pesieve_resume_go"
    ticks = {"n": 0}

    def fake_sleep(_s):
        ticks["n"] += 1
        if ticks["n"] == 3:
            gate.write_text("go", encoding="utf-8")

    waited = fat._wait_for_resume_gate(str(gate), timeout=10, sleep=fake_sleep)
    assert ticks["n"] == 3
    assert waited >= 0.0

    # never-created gate respects the timeout bound
    ticks2 = {"n": 0}

    def count_sleep(_s):
        ticks2["n"] += 1

    fat._wait_for_resume_gate(str(tmp_path / "missing"), timeout=0.0,
                              sleep=count_sleep)
    assert ticks2["n"] == 0

    fat_src = (ROOT / "tools" / "frida_api_trace.py").read_text(encoding="utf-8")
    assert '"--resume-gate"' in fat_src
    assert "_wait_for_resume_gate(_gate)" in fat_src
    before_resume = fat_src.split("_wait_for_resume_gate(_gate)", 1)[1]
    assert before_resume.index("device.resume(spawned_pid)") < \
        before_resume.index("tracing for up to")

    job = (ROOT / "winre" / "flare_dynamic_job.ps1").read_text(encoding="utf-8")
    assert '$resumeGate = Join-Path $OutDir "pesieve_resume_go"' in job
    assert '$fridaArgs += @("--resume-gate", $resumeGate)' in job
    assert "New-Item -ItemType File -Path $resumeGate" in job
    # released right after the main scan (before the late pass sleep), in the
    # skipped branch, and in the finally block so the tracer can never hang.
    assert job.count("New-Item -ItemType File -Path $resumeGate") >= 3
    assert "} finally {" in job


def test_blocker4_t1055_removed_from_bare_virtualalloc_and_floss_falls_back(tmp_path):
    sig_map = {api: attacks for api, _label, attacks in fst._PE_IMPORT_SIGNALS}
    assert sig_map["VirtualAlloc"] == []
    assert sig_map["VirtualProtect"] == []
    assert "T1055" in sig_map["VirtualAllocEx"]
    assert "T1055" in sig_map["WriteProcessMemory"]

    sample = tmp_path / "whale.bin"
    sample.write_bytes(b"MZ" + b"\x00" * 32 + b"WHALE_UPDATER_MARKER_12345" + b"\x00" * 32)
    with patch.object(fst, "_run", return_value=(1, "", "TypeError: 'NoneType' object is not subscriptable")):
        res = fst.floss(str(sample))
    assert res["ok"] is True
    assert res.get("fallback") == "static_only"
    assert res["decoded_strings"] == []
    assert any("WHALE_UPDATER_MARKER_12345" in s for s in res["static_fallback_strings"])
