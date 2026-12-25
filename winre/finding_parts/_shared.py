"""winre.finding_parts._shared — shared imports & constants for findings (v2.0.0)."""
from __future__ import annotations

import json

import os

import re

from pathlib import Path

SCHEMA = "winre-findings/v1"

_ENTROPY_SCALE = 32.0

_PACKED_SECTION_BPB = 6.5

MALICIOUS = "malicious"

SUSPICIOUS = "suspicious"

BENIGN = "benign"

UNKNOWN = "unknown"

_EXE_STEMS = (".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".drv",
              ".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd", ".lnk", ".pif")

_PERSIST_DIRS = ("\\appdata\\", "\\roaming\\", "\\local\\", "\\temp\\",
                 "\\programdata\\", "\\startup\\", "\\start menu\\",
                 "\\system32\\", "\\syswow64\\", "\\program files\\")

_SYSTEM_DIRS = ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\",
                "c:\\windows\\winsxs\\", "c:\\windows\\assembly\\",
                "c:\\windows\\microsoft.net\\", "c:\\windows\\globalization\\",
                "c:\\windows\\registration\\",
                "c:\\program files\\", "c:\\program files (x86)\\")

_RESERVED_NAMES = frozenset({
    "example.com", "example.net", "example.org", "example", "localhost",
})

_RESERVED_SUFFIXES = (".example", ".test", ".invalid", ".localhost",
                      ".arpa", ".local", ".lan", ".onion.test")

_CA_CDN_INFRA = frozenset({
    "lencr.org", "letsencrypt.org", "digicert.com", "sectigo.com",
    "comodoca.com", "usertrust.com", "globalsign.com", "godaddy.com",
    "verisign.com", "symantec.com", "thawte.com", "entrust.net",
    "startcom.org", "buypass.com", "actalis.com", "quotemedia.com",
    "akamai.net", "akamaihd.net", "akamaized.net", "fastly.net",
    "cloudfront.net", "azureedge.net", "windows.net", "msedge.net",
    "googleusercontent.com", "gvt1.com", "gvt2.com", "1e100.net",
    "doubleverify.com", "scorecardresearch.com", "quantserve.com",
})

_OS_NOISE = frozenset({
    "microsoft.com", "windowsupdate.com", "msftncsi.com", "windows.com",
    "aka.ms", "go.microsoft.com", "support.microsoft.com", "learn.microsoft.com",
    "office.com", "officeapps.live.com", "live.com", "msn.com", "bing.com",
    "adnxs.com", "doubleclick.net", "gstatic.com", "akamaitechnologies.com",
    "akamaiedge.net", "cloudflare.com", "cloudflare-dns.com", "verisign.com",
})

_WRITE_BITS = 0x40000000 | 0x00000002 | 0x00000004 | 0x00000100

_READ_BITS = 0x80000000 | 0x00000001 | 0x00000008 | 0x00000080

_CURATED_PACKER_MARKERS = (
    "nspack", "upack", "aspack", "mpress", "fsg", "pecompact", "petite",
    "upx", "themida", "enigm", "vmprotect", "packman", "kkrunchy", "mew",
    "packed", "packer", "compressor",
)


def curated_yara_floor_from_evidence(evidence: dict | None) -> dict:
    """Curated family-distinctive high_signal rules -> malicious floor.

    Accepts both the current string hit shape (``"Rule path"``) and older
    dict hit shapes, and excludes auto-generated/packer rules.
    """
    ev = evidence if isinstance(evidence, dict) else {}
    yara_scan = ev.get("yarascan") or {}
    if not isinstance(yara_scan, dict):
        yara_scan = {}
    raw_high = yara_scan.get("high_signal") or []
    if isinstance(raw_high, dict):
        raw_high = (raw_high.get("matches") or raw_high.get("hits")
                    or raw_high.get("rules") or [])
    auto_names = {str(x).split()[0].lower()
                  for x in (yara_scan.get("auto_generated") or [])
                  if str(x).strip()}
    curated_hits: list[str] = []
    for item in raw_high if isinstance(raw_high, (list, tuple)) else []:
        if isinstance(item, dict):
            name = str(item.get("rule") or item.get("id")
                       or item.get("name") or "").strip()
        else:
            name = str(item or "").strip()
        if not name:
            continue
        rule = name.split()[0]
        low = rule.lower()
        if low in auto_names or low.startswith("cadre_v2_"):
            continue
        if any(marker in low for marker in _CURATED_PACKER_MARKERS):
            continue
        if name not in curated_hits:
            curated_hits.append(name)
    return {
        "applied": bool(curated_hits),
        "level": "malicious" if curated_hits else None,
        "rules": curated_hits[:10],
        "policy": ("family-distinctive curated YARA cannot be cleared by "
                   "dynamic evidence"),
    }



