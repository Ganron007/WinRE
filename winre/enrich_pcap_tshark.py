#!/usr/bin/env python3
"""Light tshark enrichment over guest and off-box dynamic pcaps.

Does not replace analyst Wireshark deep-dive (see ANALYST-NEXT).

Usage:
  python3 enrich_pcap_tshark.py /opt/samples/logs/<sha>/dynamic
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from .process_util import run_bounded
except ImportError:
    import sys as _sys
    _sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from winre.process_util import run_bounded


def tshark_available() -> str | None:
    return shutil.which("tshark")


def run_fields(pcap: Path, display_filter: str,
               fields: list[str]) -> dict[str, Any]:
    argv = ["tshark", "-r", str(pcap), "-Y", display_filter, "-T", "fields"]
    for f in fields:
        argv.extend(["-e", f])
    try:
        cp = run_bounded(argv, timeout=120)
        if getattr(cp, "timed_out", False):
            return {"ok": False, "values": [], "returncode": None,
                    "error": "timeout after 120s"}
    except subprocess.TimeoutExpired as e:
        return {"ok": False, "values": [], "returncode": None,
                "error": f"timeout after {e.timeout}s"}
    except OSError as e:
        return {"ok": False, "values": [], "returncode": None,
                "error": f"could not start tshark: {e}"}
    lines = []
    for line in (cp.stdout or "").splitlines():
        line = line.strip()
        if line:
            lines.append(line)
    return {"ok": cp.returncode == 0, "values": lines,
            "returncode": cp.returncode,
            "error": None if cp.returncode == 0 else
                     ((cp.stderr or cp.stdout or "tshark failed")[-500:])}


_OS_PCAP_EXACT = frozenset({
    "ctldl.windowsupdate.com",
    "mobile.events.data.microsoft.com",
    "msedge.api.cdp.microsoft.com",
    "ecs.office.com",
    "officeclient.microsoft.com",
    "g.live.com",
    "crl3.digicert.com",
    "dns.msftncsi.com",
    "www.msftconnecttest.com",
    "wpad",
    "isatap",
    "localhost",
})
_OS_PCAP_SUFFIXES = (
    ".in-addr.arpa",
    ".ip6.arpa",
    ".local",
    ".lan",
    ".events.data.microsoft.com",
    ".api.cdp.microsoft.com",
    ".windowsupdate.com",
)


def _is_os_noise_host(value: str) -> bool:
    host = str(value or "").strip().split("\t", 1)[0].lower().rstrip(".")
    if not host:
        return True
    if host in _OS_PCAP_EXACT or host.endswith(_OS_PCAP_SUFFIXES):
        return True
    return False


def enrich_one(pcap: Path) -> dict[str, Any]:
    queries = {
        "dns": run_fields(pcap, "dns.qry.name", ["dns.qry.name"]),
        "http": run_fields(pcap, "http.request", ["http.host", "http.request.method", "http.request.uri"]),
        "tls_sni": run_fields(pcap, "tls.handshake.type == 1", ["tls.handshake.extensions_server_name"]),
    }
    raw_dns = sorted(set(queries["dns"]["values"]))
    raw_http = list(queries["http"]["values"])
    raw_sni = sorted(set(queries["tls_sni"]["values"]))
    dns = [h for h in raw_dns if not _is_os_noise_host(h)]
    http = [h for h in raw_http if not _is_os_noise_host(h)]
    sni = [h for h in raw_sni if not _is_os_noise_host(h)]
    filtered_noise = (len(raw_dns) - len(dns)) + (len(raw_http) - len(http)) + (len(raw_sni) - len(sni))
    return {
        "pcap": pcap.name,
        "ok": all(result["ok"] for result in queries.values()),
        "filter_results": queries,
        "dns_queries": dns[:200],
        "http_requests": http[:200],
        "tls_sni": sni[:200],
        "filtered_os_noise_count": filtered_noise,
        "counts": {"dns": len(dns), "http": len(http), "sni": len(sni),
                   "filtered_os_noise": filtered_noise},
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("dynamic_dir", type=Path)
    args = ap.parse_args()
    dyn = args.dynamic_dir.resolve()
    raw_dirs = [dyn / "network_raw", dyn / "off_box" / "network_raw"]
    if not tshark_available():
        out = {
            "schema": "v6.2.1-network-intel",
            "status": "unavailable",
            "reason_code": "tool_unavailable",
            "ok": False,
            "error": "tshark not installed",
            "analyst_hint": "apt install tshark  # or use Wireshark GUI on the pcap",
        }
        (dyn / "network_intel.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        print("tshark missing - wrote stub network_intel.json")
        return 1
    present_dirs = [raw for raw in raw_dirs if raw.is_dir()]
    if not present_dirs:
        out = {"schema": "v6.2.1-network-intel", "status": "failed",
               "reason_code": "capture_directory_missing", "ok": False,
               "error": "missing guest and off-box capture directories"}
        (dyn / "network_intel.json").write_text(
            json.dumps(out, indent=2) + "\n", encoding="utf-8")
        return 1
    pcaps = sorted(p for raw in present_dirs for p in raw.rglob("*")
                   if p.suffix.lower() in (".pcap", ".pcapng"))
    if not pcaps:
        out = {"schema": "v6.2.1-network-intel", "status": "failed",
               "reason_code": "capture_file_missing", "ok": False,
               "error": "no pcap in guest or off-box capture directories"}
        (dyn / "network_intel.json").write_text(
            json.dumps(out, indent=2) + "\n", encoding="utf-8")
        return 1
    captures = [enrich_one(p) | {"path": p.relative_to(dyn).as_posix()} for p in pcaps]
    failures = [f"{capture['pcap']}:{name}:{result.get('error')}"
                for capture in captures
                for name, result in capture["filter_results"].items()
                if not result.get("ok")]
    ok = not failures
    out = {
        "schema": "v6.2.1-network-intel",
        "status": "completed" if ok else "failed",
        "ok": ok,
        "error": None if ok else "one or more tshark filters failed",
        "filter_failures": failures,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "captures": captures,
        "analyst_next": [
            "Deep stream analysis is analyst-driven - see ANALYST-NEXT.md network section",
            "tcpdump capture (ELF path): already in network_raw if elf job ran",
        ],
    }
    (dyn / "network_intel.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    # merge tip into network.json if present
    nj = dyn / "network.json"
    if nj.is_file():
        try:
            base = json.loads(nj.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            base = {}
        base["network_intel_ref"] = "network_intel.json"
        base["tshark_enrich"] = True
        nj.write_text(json.dumps(base, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {dyn / 'network_intel.json'} ({len(pcaps)} pcap; ok={ok})")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
