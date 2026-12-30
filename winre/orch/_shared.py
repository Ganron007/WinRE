"""winre.orch._shared — shared imports & constants for orchestrator (v2.0.0)."""
from __future__ import annotations

import argparse

import json

import os

import re

import shutil

import subprocess

import sys

import tempfile

import time

import zipfile

from datetime import datetime, timezone

from pathlib import Path

sys.path.insert(0, "/opt/scripts")

try:
    from v2_lib import LOGS_DIR, SESSIONS_DIR, high_signal_yara_matches
except Exception:
    _default_logs = r"C:\WinRE\logs" if os.name == "nt" else "/opt/samples/logs"
    _default_sessions = r"C:\WinRE\sessions" if os.name == "nt" else "/opt/samples/sessions"
    LOGS_DIR = Path(os.environ.get("WINRE_PIPELINE_LOGS", _default_logs))
    SESSIONS_DIR = Path(os.environ.get("WINRE_SESSIONS_DIR", _default_sessions))

    def high_signal_yara_matches(yara: dict | None) -> list:
        return []

DEFAULT_APIS = (
    "CreateFileW,CreateFileA,NtCreateFile,WriteFile,ReadFile,DeleteFileW,"
    "RegOpenKeyExW,RegCreateKeyExW,RegSetValueExW,RegSetValueExA,"
    "OpenSCManagerW,CreateServiceW,CreateServiceA,StartServiceW,"
    "VirtualAlloc,VirtualProtect,NtAllocateVirtualMemory,"
    "WriteProcessMemory,CreateRemoteThread,NtCreateUserProcess,"
    "WinHttpOpen,InternetOpenW,connect,send,recv,"
    "LoadLibraryW,GetProcAddress,CreateProcessW,CreateProcessA,"
    "ShellExecuteW,ShellExecuteExW,WinExec"
)

SCHEMA_VERSION = "v6.2.4"

_REPO_SCRIPTS = Path(__file__).resolve().parents[1]

RESTORE_NOTICE = ("RESTORE REQUIRED: this run detonated the sample, so "
                  "the VM is dirty. Everything has been pulled and "
                  "written locally. Restore your clean snapshot "
                  "BEFORE the next run, verify the marker, then attest "
                  "verified_clean from the separate control plane. WinRE "
                  "will not revert the VM or clear its ledger for you.")

LOCAL_JOB_PS1 = Path(__file__).resolve().parents[1] / "flare_dynamic_job.ps1"

LOCK_PATH = Path(os.environ.get("WINRE_ORCH_LOCK", r"C:\WinRE\lock\orchestrator.lock"))

STALE_IMAGES = (
    "sample.exe", "frida-helper-64.exe", "frida-helper-32.exe",
    "fakenet.exe", "Procmon64.exe", "Procmon.exe", "Procdump64.exe",
    "hollows_hunter.exe", "pe-sieve.exe",
    "idasql.exe", "ghidrasql.exe", "java.exe",
    "windbg.exe", "x64dbg.exe", "x32dbg.exe",
)

