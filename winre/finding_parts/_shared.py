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



