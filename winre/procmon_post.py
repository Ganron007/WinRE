#!/usr/bin/env python3
"""procmon_post.py — post-detonation Procmon correlation.

Curated persistence patterns turn the raw Procmon CSV into per-family
persistence reports, a high-signal behavior timeline, and an argument/PPID-
spoofing diff (the Procmon command line can differ from the real PEB command
line when the process spoofs its arguments).

Inputs (dynamic/ dir):
  procmon.csv            raw Sysinternals capture
  frida_summary.json     decoded strings/sockaddrs (for cross-correlation)
Outputs (written into the same dir):
  procmon_summary.json   (extended: persistence + timeline + spoof suspects)
  behavior_timeline.csv  ordered high-signal events (incident-style)

CLI: python procmon_post.py <dynamic_dir> [--baseline-ok]
"""
from __future__ import annotations

import csv
import json
import re
import sys
import time
from pathlib import Path

try:
    from winre.procmon_approvelists import (
        iter_procmon_csv,
        is_global_noise,
        is_cmd_noise,
        is_file_noise,
        is_reg_noise,
        is_dll_noise,
        generalize_path,
    )
except ImportError:
    try:
        from procmon_approvelists import (  # type: ignore
            iter_procmon_csv,
            is_global_noise,
            is_cmd_noise,
            is_file_noise,
            is_reg_noise,
            is_dll_noise,
            generalize_path,
        )
    except ImportError:
        def iter_procmon_csv(csv_path: Path, max_rows: int = 3_000_000):  # type: ignore
            with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
                reader = csv.DictReader(f)
                for i, row in enumerate(reader):
                    if i >= max_rows:
                        break
                    yield {k.strip(): (v or "").strip() for k, v in row.items() if k}
        def is_global_noise(p: str) -> bool: return False  # type: ignore
        def is_cmd_noise(c: str, p: str = "") -> bool: return False  # type: ignore
        def is_file_noise(p: str, op: str = "", d: str = "", pn: str = "") -> bool: return False  # type: ignore
        def is_reg_noise(p: str, op: str = "", pn: str = "") -> bool: return False  # type: ignore
        def is_dll_noise(p: str, pn: str = "") -> bool: return False  # type: ignore
        def generalize_path(p: str) -> str: return p  # type: ignore

_RUNKEY_RE = re.compile(r"\\currentversion\\run(?:once)?\\?", re.I)
_SERVICES_RE = re.compile(r"system\\currentcontrolset\\services\\", re.I)
_TASKS_RE = re.compile(r"\\windows\\tasks\\|\\system32\\tasks\\", re.I)
_STARTUP_RE = re.compile(r"\\startup\\", re.I)
_WMI_RE = re.compile(r"wbem\\|wmi\b", re.I)
_APPDATA_RE = re.compile(r"\\appdata\\|\\programdata\\", re.I)
_NON_SYS_DLL = re.compile(r"\\windows\\system32\\.+\.dll$", re.I)
_IMAGE_LOAD = re.compile(r"^Load Image$", re.I)
_CREATE_SUSPENDED = re.compile(r"CREATE_SUSPENDED", re.I)

PERSISTENCE_FAMILIES = {
    "run_key": ("Run-key write", lambda r, p: r == "RegSetValue"
                and _RUNKEY_RE.search(p or "")),
    "service": ("Service create/start", lambda r, p: r in ("CreateFile", "RegSetValue")
                and _SERVICES_RE.search(p or "") and not is_reg_noise(p or "")),
    "scheduled_task": ("Scheduled task", lambda r, p: r in ("CreateFile", "WriteFile")
                       and _TASKS_RE.search(p or "")),
    "startup_folder": ("Startup-folder write", lambda r, p: r in ("CreateFile", "WriteFile")
                       and _STARTUP_RE.search(p or "")),
    "wmi": ("WMI usage", lambda r, p: r == "RegSetValue"
            and _WMI_RE.search(p or "")),
    "drop_file": ("Payload drop (appdata/programdata)", lambda r, p:
                  r in ("CreateFile", "WriteFile") and _APPDATA_RE.search(p or "")
                  and not is_file_noise(p or "")),
    "dll_sideload": ("DLL load from non-system path", lambda r, p:
                     r == "Load Image" and p and ".dll" in p.lower()
                     and not _NON_SYS_DLL.search(p) and not is_dll_noise(p or "")),
}


def _parse_csv(path: Path, max_rows: int = 3_000_000) -> list[dict]:
    rows = []
    try:
        for row in iter_procmon_csv(path, max_rows=max_rows):
            rows.append({
                "time": (row.get("Time of Day") or row.get("Time") or "").strip(),
                "process": (row.get("Process Name") or "").strip(),
                "pid": (row.get("PID") or "").strip(),
                "operation": (row.get("Operation") or "").strip(),
                "path": (row.get("Path") or "").strip(),
                "detail": (row.get("Detail") or "").strip(),
                "result": (row.get("Result") or "").strip(),
            })
    except Exception as e:
        print(f"procmon_post: csv open failed: {e}", file=sys.stderr)
    return rows


_HARNESS_CMD_MARKERS = (
    "c:\\winre\\local-runs",
    "frida_api_trace",
    "_delayed_procdump",
    "taskkill.exe /f /im rundll32.exe",
)


def _seed_sample_pids(dyn_dir: Path, spawns: list[dict]) -> set[str]:
    pids: set[str] = set()
    for fname, keys in (
        ("META.json", ("sample_pid", "pe_sieve_pid")),
        ("frida_summary.json", ("hook_coverage", "coverage_tree")),
    ):
        p = dyn_dir / fname
        if not p.is_file():
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8")) or {}
        except Exception:
            continue
        if fname == "META.json":
            for k in keys:
                if d.get(k):
                    pids.add(str(d[k]))
        else:
            hc = d.get("hook_coverage") or {}
            ct = hc.get("coverage_tree") or d.get("coverage_tree") or {}
            for pid in (ct.get("instrumented_pids") or []):
                pids.add(str(pid))
            if hc.get("pid"):
                pids.add(str(hc["pid"]))
    # Propagate Process Create descendant PIDs whose parent is already in sample_pids
    changed = True
    while changed and pids:
        changed = False
        for r in spawns:
            if str(r.get("pid") or "") in pids:
                m = re.search(r"\bPID:\s*(\d+)\b", r.get("detail") or "")
                if m and m.group(1) not in pids:
                    pids.add(m.group(1))
                    changed = True
    return pids


def _row_from_csv(row: dict) -> dict:
    return {
        "time": (row.get("Time of Day") or row.get("Time") or "").strip(),
        "process": (row.get("Process Name") or "").strip(),
        "pid": (row.get("PID") or "").strip(),
        "operation": (row.get("Operation") or "").strip(),
        "path": (row.get("Path") or "").strip(),
        "detail": (row.get("Detail") or "").strip(),
        "result": (row.get("Result") or "").strip(),
    }


def build_procmon_report(dyn_dir: Path, *, budget=None) -> dict:
    from .budget import BudgetExceeded
    csv_path = dyn_dir / "procmon.csv"
    if not csv_path.is_file():
        return {"status": "missing", "ok": False, "error": "no procmon.csv"}

    # Pass 1: stream spawn rows only (small) to seed the PID tree.
    spawns: list[dict] = []
    rows_total = 0
    budget_exhausted = False
    budget_error = None
    try:
        for index, raw in enumerate(iter_procmon_csv(csv_path)):
            if budget is not None and (index & 0x3FFF) == 0:
                try:
                    budget.check("procmon_post")
                except BudgetExceeded as exc:
                    budget_exhausted = True
                    budget_error = str(exc)
                    break
            rows_total += 1
            r = _row_from_csv(raw)
            if r["operation"] == "Process Create":
                spawns.append(r)
    except Exception as e:
        return {"status": "error", "ok": False,
                "error": f"procmon.csv unreadable: {e}"}
    if rows_total == 0 and not budget_exhausted:
        return {"status": "error", "ok": False, "error": "procmon.csv empty"}

    sample_pids = _seed_sample_pids(dyn_dir, spawns)
    persistence: dict[str, dict] = {}
    sample_persistence: dict[str, dict] = {}
    drops: list[str] = []
    cmdlines: dict[str, str] = {}
    sample_creates: list[dict] = []
    timeline: list[dict] = []
    timeline_total = 0

    # Pass 2: stream every row once; no list[dict] of 3M rows in memory.
    try:
        for index, raw in enumerate(iter_procmon_csv(csv_path)):
            if budget is not None and (index & 0x3FFF) == 0:
                try:
                    budget.check("procmon_post")
                except BudgetExceeded as exc:
                    budget_exhausted = True
                    budget_error = str(exc)
                    break
            r = _row_from_csv(raw)
            path = r["path"]
            op = r["operation"]
            pname = r["process"]
            detail = r["detail"]
            is_sample_pid = str(r.get("pid") or "") in sample_pids
            for fam, (label, fn) in PERSISTENCE_FAMILIES.items():
                try:
                    if fn(op, path):
                        p = persistence.setdefault(
                            fam, {"label": label, "count": 0, "samples": []})
                        p["count"] += 1
                        if len(p["samples"]) < 6 and path:
                            p["samples"].append(path[:160])
                        if is_sample_pid:
                            sp = sample_persistence.setdefault(
                                fam, {"label": label, "count": 0, "samples": []})
                            sp["count"] += 1
                            if len(sp["samples"]) < 6 and path:
                                sp["samples"].append(path[:160])
                except Exception:
                    continue
            if op == "Process Create":
                if detail:
                    cmdlines.setdefault(r["pid"], detail[:300])
                if is_sample_pid:
                    sample_creates.append({
                        "pid": r["pid"], "process": pname,
                        "detail": (detail or "")[:160],
                    })
            if (op in ("WriteFile", "CreateFile")
                    and _APPDATA_RE.search(path or "")
                    and not is_file_noise(path or "")):
                if path not in drops:
                    drops.append(path[:160])

            # behavior timeline: high-signal operations (bounded storage)
            if not is_global_noise(pname):
                skip = False
                if op.lower().startswith("reg") and is_reg_noise(path, op, pname):
                    skip = True
                elif op == "Load Image" and is_dll_noise(path, pname):
                    skip = True
                elif op in ("WriteFile", "CreateFile") and is_file_noise(
                        path, op, detail, pname):
                    skip = True
                elif op == "Process Create" and is_cmd_noise(detail, pname):
                    skip = True
                if (not skip and op in (
                        "Process Create", "RegSetValue", "CreateService",
                        "StartService", "Load Image", "WriteFile", "CreateFile",
                        "NetworkConnect", "TCP Connect", "UDP Send",
                        "UDP Receive")
                        and pname and r["result"] not in ("NAME NOT FOUND",)):
                    timeline_total += 1
                    if len(timeline) < 100_000:
                        timeline.append({
                            "time": r["time"], "process": pname,
                            "pid": r["pid"], "operation": op,
                            "path": (path or detail or "")[:160],
                        })
    except Exception as e:
        return {"status": "error", "ok": False,
                "error": f"procmon.csv stream failed: {e}"}

    # argument-spoofing suspects: processes created with a suspicious cmdline
    # — exclude WinRE's own runner harness invocations AND benign inbox OS
    # AppXDeployment rundll32 ShellRefresh tasks so they never false-positive.
    # Fix field labels: Procmon's Process Create row has `process`/`pid` as the
    # creator (parent) and `detail` contains `PID: <child>, Command line: ...`.
    _BENIGN_RUNDLL32_RE = re.compile(
        r"appxdeploymentextensions\.onecore\.dll\s*,\s*shellrefresh", re.I)
    _HARNESS_SPOOF_RE = re.compile(
        r"(?:\\idund\.exe\b|\\frida-helper-[^\\]*\.exe\b|\\framework(?:64)?\\v\d+\.\d+\.\d+\\(?:csc|cvtres)\.exe\b)",
        re.I,
    )
    spoof_suspects = []
    for r in spawns:
        parent_pid, parent_proc, parent_path = r["pid"], r["process"], r["path"]
        detail = r["detail"] or ""
        m_child_pid = re.search(r"\bPID:\s*(\d+)\b", detail)
        m_child_cmd = re.search(r"Command line:\s*(.*)$", detail, re.I)
        child_pid = m_child_pid.group(1) if m_child_pid else "?"
        child_cmd = (m_child_cmd.group(1) if m_child_cmd else detail).strip()
        low = child_cmd.lower()
        if any(m in low for m in _HARNESS_CMD_MARKERS):
            continue
        if _HARNESS_SPOOF_RE.search(child_cmd):
            continue
        if "rundll32" in low and _BENIGN_RUNDLL32_RE.search(low):
            continue
        suspicious_ps = (
            (low.startswith("powershell") or "powershell.exe" in low)
            and any(fl in low for fl in (" -enc ", " -encodedcommand ", " -e ", "downloadstring", "iex ", "hidden"))
        )
        suspicious_temp = "%temp%" in low or "\\appdata\\local\\temp\\" in low
        suspicious_rundll = (
            "rundll32" in low
            and parent_proc.lower() != "services.exe"
            and any(tok in low for tok in ("http://", "https://", "javascript:", "\\temp\\", "\\appdata\\", "\\programdata\\"))
        )
        if child_cmd and (suspicious_ps or suspicious_temp or suspicious_rundll):
            spoof_suspects.append({
                "pid": child_pid,
                "process": child_cmd.split()[0] if child_cmd else "?",
                "parent": f"{parent_proc} (pid={parent_pid})" if parent_proc else parent_path,
                "parent_path": parent_path or "?",
                "cmdline_head": child_cmd[:160],
                "why": "suspicious spawn pattern (PS -enc / temp / rundll32)",
            })

    timeline.sort(key=lambda e: e["time"])
    tl_path = dyn_dir / "behavior_timeline.csv"
    with tl_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["time", "process", "pid",
                                          "operation", "path"])
        w.writeheader()
        for e in timeline[:50_000]:
            w.writerow(e)

    # Read existing summary (if present from guest summary) to preserve
    # guest-computed metrics (rows_total, top_operations, notable_files, etc.)
    existing_summary: dict = {}
    summary_path = dyn_dir / "procmon_summary.json"
    if summary_path.is_file():
        try:
            loaded = json.loads(summary_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing_summary = loaded
        except Exception:
            existing_summary = {}

    report = {
        **existing_summary,
        # Keep the shared summary contract intact: the guest summary uses
        # `status=ok`, and UI/manifest consumers gate on this field.
        "status": "budget_exhausted" if budget_exhausted else "ok",
        "ok": not budget_exhausted,
        **({"error": budget_error or "wall-clock budget exhausted during procmon_post",
            "reason_code": "wall_clock_budget",
            "budget_exhausted": True} if budget_exhausted else {"budget_exhausted": False}),
        "rows_scanned": rows_total,
        "sample_pids": sorted(sample_pids),
        # Preserve `persistence` (filtered VM-wide totals) and
        # `sample_persistence` (PID-scoped sample totals) for full backwards
        # compatibility while keeping VM-wide churn explicit in `vm_wide_background`.
        "persistence": persistence,
        "sample_persistence": sample_persistence,
        "vm_wide_background": {
            "persistence": persistence,
            "process_spawns": len(spawns),
            "scope": "VM-wide background context (not sample-attributable)",
        },
        "dropped_files_appdata": drops[:20],
        "process_spawns": len(spawns),
        "sample_process_spawns": len(sample_creates),
        "sample_process_creates": sample_creates[:20],
        "spoofing_suspects": spoof_suspects[:10],
        "behavior_timeline_csv": tl_path.name,
        "behavior_timeline_events": timeline_total,
        "note": ("Per-family persistence catalog (Maldev/Mandiant cheat sheet); "
                 "spoof suspects need memory-cmdline confirmation (post_mortem)"),
    }
    (dyn_dir / "procmon_summary.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("dynamic_dir")
    args = ap.parse_args()
    print(json.dumps(build_procmon_report(Path(args.dynamic_dir)), indent=2))
