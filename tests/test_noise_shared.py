"""Shared noise filters across YARA/IOC/correlation/behavior context (P1-4)."""
from __future__ import annotations

import json
from pathlib import Path

from winre import correlation, noise, yara_gen
from winre import reporting
report_iocs = reporting
publish = reporting


NOISE_DOMAINS = [
    "ocsp.digicert.com", "x.c.lencr.org", "crl.sectigo.com",
    "ecs.office.com", "mobile.events.data.microsoft.com",
]
NOISE_PATHS = [
    r"C:\Users\Flare-VM\AppData\Local\Temp\frida-abc\symsrv.dll",
    r"C:\Users\Flare-VM\AppData\Local\Temp\frida-abc\other.dll",
    r"C:\Windows\System32\tzres.dll",
]


def test_shared_filters_cover_all_section_4_3_tokens():
    for host in NOISE_DOMAINS:
        assert noise.is_background_host(host) is True, host
        assert yara_gen._is_background_host(host) is True
    for path in NOISE_PATHS:
        assert noise.is_os_or_frida_path(path) is True, path
    for api in ("GetProcAddress", "WriteProcessMemory", "GetLastError"):
        assert noise.is_generic_api_or_crt_string(api) is True, api
        assert yara_gen._is_crt_or_noise_string(api) is True, api
    assert noise.is_generic_api_or_crt_string("text/plain") is True
    assert noise.is_generic_api_or_crt_string("No error") is True
    assert noise.is_generic_api_or_crt_string("DecodedXorCampaignTag") is False


def test_iocs_and_behavior_context_drop_noise_and_keep_signal():
    quick = {"evidence": {
        "malcat": {"strings": NOISE_DOMAINS + NOISE_PATHS + [
            "https://ocsp.digicert.com/x",
            "https://evil-c2.xyz/gate",
            "DecodedXorCampaignTag",
            r"C:\drop\cfg.dat",
        ]},
        "strings_tool": {"strings": [
            "https://ecs.office.com/ping",
            "-silent",
            "GetProcAddress",
            r"C:\Users\Flare-VM\AppData\Local\Temp\frida-abc\other.dll",
        ]},
    }}
    iocs = report_iocs.extract_iocs(quick, {}, None)
    assert not any(d in iocs["domains"] for d in NOISE_DOMAINS)
    assert "evil-c2.xyz" in iocs["domains"]
    assert "https://evil-c2.xyz/gate" in iocs["urls"]
    assert not any("frida-" in p or "tzres.dll" in p
                   for p in iocs["file_paths"])
    assert r"C:\drop\cfg.dat" in iocs["file_paths"]

    ctx = publish._behavior_context({
        "strings_tool": {"strings": [
            "https://ocsp.digicert.com/x", "https://ecs.office.com/ping",
            "-silent", "GetProcAddress",
            r"C:\Windows\System32\tzres.dll",
        ]},
    })
    assert not ctx["domains"]
    assert "ecs.office.com" not in json.dumps(ctx)
    assert "-silent" in ctx["cli"]
    assert "GetProcAddress" not in ctx["cli"]
    assert not any("tzres.dll" in p for p in ctx["artifacts"]["paths"])


def test_correlation_filters_frida_paths_and_attributed_writes(tmp_path):
    sha = "f" * 64
    root = tmp_path / sha / "dynamic"
    dyn = root / "dynamic"
    dyn.mkdir(parents=True)
    (dyn / "META.json").write_text(
        json.dumps({"sha256": sha, "run_id": "r1"}), encoding="utf-8")
    fr = {
        "decoded_paths": NOISE_PATHS + [r"C:\drop\cfg.dat"],
        "file_events": [
            {"path": NOISE_PATHS[0], "write_succeeded": True},
            {"path": NOISE_PATHS[1], "write_succeeded": True},
            {"path": NOISE_PATHS[2], "write_succeeded": True},
            {"path": r"C:\drop\cfg.dat", "write_succeeded": True},
        ],
        "sockaddrs": NOISE_DOMAINS + ["192.0.2.55:443"],
    }
    obs = [{"kind": "path", "value": NOISE_PATHS[1]},
           {"kind": "path", "value": r"C:\drop\cfg.dat"}]
    leads = correlation._build_revai_leads(root, dyn, fr, obs, run_id="r1")
    assert leads["frida_decoded_strings"] == [r"C:\drop\cfg.dat"]
    assert leads["dropped_files"] == [r"C:\drop\cfg.dat"]
    assert leads["attributed_writes"] == [r"C:\drop\cfg.dat"]
    assert leads["c2_endpoints"] == ["192.0.2.55:443"]


def test_generated_yara_never_emits_noise_tokens(tmp_path):
    ev = tmp_path / "pack"
    (ev / "quick").mkdir(parents=True)
    (ev / "META.json").write_text(json.dumps({"sha256": "a" * 64}),
                                  encoding="utf-8")
    (ev / "quick" / "quick.json").write_text(json.dumps({
        "evidence": {
            "strings": {"strings": [
                "GetProcAddress", *NOISE_PATHS, *NOISE_DOMAINS,
                "UniqueMarkerAlpha_123", "UniqueMarkerBeta_456",
            ]},
            "malcat": {"strings": ["GetProcAddress", *NOISE_PATHS]},
            "floss": {"decoded_strings": ["GetProcAddress", *NOISE_PATHS]},
        }
    }), encoding="utf-8")
    rep = yara_gen.generate_rules(ev, tmp_path / "out")
    body = Path(rep["yara"]).read_text(encoding="utf-8")
    for token in ("GetProcAddress", "symsrv.dll", "tzres.dll",
                  "frida-abc", "ocsp.digicert.com", "ecs.office.com"):
        assert token not in body, token
    assert rep["compiled"] is True, rep["compile_error"]
    assert rep["empty_rule"] is False
    assert "unique" in body.lower() or "UniqueMarker" in body
