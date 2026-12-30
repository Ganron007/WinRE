"""winre.report._shared — shared imports & constants for reporting (v2.0.0)."""
from __future__ import annotations

import json

import hashlib

import re

import time

from pathlib import Path

from typing import Any

from ..evidence import sha_of

URL_RE = re.compile(
    r"(?:(?:https?|ftp)://|www\.)[^\s\"'<>`]{4,200}", re.IGNORECASE)

IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
                   r"(?::\d{1,5})?")

SHA_RE = re.compile(r"\b(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})\b", re.IGNORECASE)

PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\s\"'<>|*:?\[\]]{2,160}|/opt/[^\s\"'<>]{2,160}|"
    r"%[A-Z_]+%\\[^\s\"'<>]{2,160})")

MUTEX_RE = re.compile(r"(?:Global|Local)\\\\?[^\s\"'<>]{2,120}")

REGISTRY_RE = re.compile(r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[^\s\"'<>]{2,160}")

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9-]{1,63}\.){1,}(?:com|net|org|io|ru|cn|xyz|top|info|biz|su|cc|pw|me|tk|online|site|club|link|co\.za)\b",
                       re.IGNORECASE)

REVIEW_EXCERPT_LIMIT = 6000

_PUB_FILES = (
    ("report", "REPORT-TECHNICAL-v3.md"),
    ("report", "evidence-locators.json"),
    ("report", "claim-review.json"),
    ("report", "iocs.json"),
    ("report", "AUDIT-REPORT.md"),
    ("report", "EVIDENCE-BUNDLE.md"),
    ("report", "report.json"),
    ("yara", None),  # rule_report.json + generated rules, handled below
    ("", "audit.json"),
    ("", "stage_trace.json"),
    ("", "META.json"),
)

