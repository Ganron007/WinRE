#!/usr/bin/env python3
"""app.py — WinRE UI console (control plane).

Serves the WinRE dashboard + pipeline runner + evidence browser + MCP probe.
Runs on the OPERATOR HOST (where the LLM/network lives) and drives the
FlareVM execution plane through winre/remote_driver (SSH + HTTP MCP).

Runs WITHOUT an LLM too: the deterministic spine works; deep/report show
`source: deterministic_fallback` and the audit gate stays honest.

Run:
    python winre/ui/app.py --port 5001
    # env: FLARE_HOST/FLARE_USER/FLARE_SSH_KEY (SSH to VM)
    #      WINRE_LLM_BASE_URL / WINRE_LLM_API_KEY (LLM, optional)
    #      WINRE_PIPELINE_LOGS (local evidence root)
"""
from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

try:
    from flask import Flask, render_template, request, jsonify, redirect
except ImportError:
    print("ERROR: flask not installed (pip install flask)", file=sys.stderr)
    sys.exit(1)

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from winre import remote_driver  # noqa: E402
from winre.remote_driver import flare_cfg  # noqa: E402
from winre.evidence import MODES, pack_sections  # noqa: E402

# Evidence packs live on the control plane (pulled by remote driver)
LOGS_DIR = Path(remote_driver.LOCAL_LOGS)   # one authority: winre.paths

# Per-file cap for the analyst export zip. Files over this are NOT embedded,
# but they ARE listed in the archive's EXPORT-NOT-EMBEDDED.txt with their
# sizes and reasons, and the response reports the counts in headers. A
# successful-looking archive that is quietly missing its largest evidence is
# the defect this replaces (see pack_export).
EXPORT_SIZE_CAP = int(os.environ.get("WINRE_EXPORT_SIZE_CAP",
                                      str(64 * 1024 * 1024)))

# A single run at a time (deterministic; avoid VM stampede)
_run_lock = threading.Lock()
_run_state: dict = {"running": False, "last": None, "pid": None,
                    "sha": None, "log": [], "mode": "agentic"}


def _ring_emit(line: str):
    """Append one line to the run-page ring log (bounded)."""
    _run_state["log"].append(line.rstrip())
    if len(_run_state["log"]) > 400:
        _run_state["log"] = _run_state["log"][-400:]


class _Tee(io.TextIOBase):
    """Captures into the run-page ring log AND forwards to the real
    stdout — never swallow other threads' output, and never leave a dead
    stream behind if a handler binds stderr. Shared by the pipeline run,
    the manual stage runs, and the single-tool fires (2026-11-07 review:
    stage/tool output used to bypass the ring log entirely)."""

    def __init__(self, real):
        self._real = real

    def write(self, s):
        txt = str(s)
        if txt != "\n":
            for ln in txt.splitlines():
                if ln.strip():
                    _ring_emit(ln)
        try:
            self._real.write(txt)
            self._real.flush()
        except Exception:
            pass
        return len(txt)

    def flush(self):
        try:
            self._real.flush()
        except Exception:
            pass

    def isatty(self):
        return False


def _section_root(sha: str, mode: str | None) -> Path:
    """Mode-keyed pack section root: logs/<sha>/<mode>/ (v2.0.0; flat fallback retired)."""
    if mode in MODES:
        return LOGS_DIR / sha / mode
    base = LOGS_DIR / sha
    for sec in MODES:
        if (base / sec).is_dir():
            return base / sec
    raise FileNotFoundError(f"no mode-keyed section (agentic|static) under {base}")


def _run_log_tail(n: int = 60) -> list[str]:
    return list(_run_state.get("log") or [])[-n:]


def _read_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _pack_verdicts(root: Path) -> dict:
    """quick/deep verdicts + deep source/engine/mode for a pack row (tolerant)."""
    out: dict = {"quick": None, "deep": None, "source": None, "engine": None,
                 "mode": None}
    quick = _read_json(root / "quick" / "quick.json") or {}
    if isinstance(quick.get("verdict"), str):
        out["quick"] = quick["verdict"]
    deep = _read_json(root / "deep" / "deep.json") or {}
    if isinstance(deep.get("engine"), str):
        out["engine"] = deep["engine"]
    # mode: pack-level META (pipeline) → deep META → engine inference
    pm = _read_json(root / "META.json") or {}
    dm = _read_json(root / "deep" / "META.json") or {}
    for src in (pm.get("mode"), dm.get("mode")):
        if src in MODES:
            out["mode"] = src
            break
    else:
        eng = str(deep.get("engine") or "")
        if "static" in eng:
            out["mode"] = "static"
        elif eng:
            out["mode"] = "agentic"
    agent = deep.get("agent") if isinstance(deep.get("agent"), dict) else None
    if agent:
        v = agent.get("verdict")
        out["deep"] = v.get("verdict") if isinstance(v, dict) else (v if isinstance(v, str) else None)
        if isinstance(agent.get("source"), str):
            out["source"] = agent["source"]
    # the analysis plane's verdict for this mode, which is what the composite
    # consumes and what the report now renders (was: nothing produced it)
    f = _findings(root)
    if f:
        v = f.get("verdict") or {}
        out["findings"] = {
            "level": v.get("level"), "confidence": v.get("confidence"),
            "basis": (v.get("basis") or [])[:10],
            "limitations": f.get("limitations") or [],
            "drops": (f.get("findings") or {}).get("drops") or [],
            "persistence": (f.get("findings") or {}).get("persistence") or [],
        }
    return out


def _findings(root: Path) -> dict | None:
    """A mode's findings.json - the analysis plane's output (DESIGN.md 2)."""
    return _read_json(root / "findings.json")


def _mode_composite(sha: str) -> dict | None:
    """The dynamic-weighted verdict over whichever modes produced findings.

    Execution modes carry more weight and only they can escalate; when no
    execution mode produced a definite level, a static/agentic mode IS the
    deciding voice (compose.py) — the composite labels it static-derived.
    """
    try:
        from winre.compose import compose_for_sample
        return compose_for_sample(sha, LOGS_DIR)
    except Exception:
        return None


def _packs() -> list[dict]:
    """List evidence packs (newest first) with audit summaries + verdicts.

    One row per (sha, mode section): logs/<sha>/<static|agentic>/. Legacy
    flat packs (pre-sectioning) appear as a single mode-inferred row.
    """
    out = []
    if not LOGS_DIR.is_dir():
        return out
    for d in sorted(LOGS_DIR.iterdir(), key=lambda p: p.stat().st_mtime,
                    reverse=True):
        if not d.is_dir():
            continue
        for sec in pack_sections(d):
            root = sec["root"]
            audit = None
            a = root / "audit.json"
            if a.is_file():
                audit = _read_json(a)
            out.append({
                "sha": d.name,
                "short": d.name[:16],
                "mtime": root.stat().st_mtime,
                "mode": sec["mode"],
                "audit": audit,
                "verdicts": _pack_verdicts(root),
            })
    return out


def _newest_section_mode(sha: str) -> str | None:
    """The mode section that ran most recently for a case (or None).

    A case has one section per mode; "the newest run" is what an operator
    means by "this case" unless they pick a section explicitly.
    """
    sections = pack_sections(LOGS_DIR / sha)
    if not sections:
        return None

    def _stamp(sec: dict) -> float:
        meta = sec["root"] / "META.json"
        return (meta.stat().st_mtime if meta.is_file()
                else sec["root"].stat().st_mtime)

    return max(sections, key=_stamp)["mode"]


def _section_root_or_none(sha: str, mode: str | None) -> Path | None:
    try:
        return _section_root(sha, mode)
    except FileNotFoundError:
        return None


def _pack_detail(sha: str, mode: str | None = None) -> dict | None:
    if not _valid_sha(sha):
        return None
    sha_dir = LOGS_DIR / sha
    sections = pack_sections(sha_dir)
    # A case with several mode sections must not silently show "the first
    # mode in MODES order" - that is how a dynamic run's page rendered the
    # agentic section and looked empty of Procmon/Frida evidence
    # (2026-10-24). Default to the section that ran most recently; the page
    # offers an explicit switcher for the rest.
    if mode not in MODES:
        mode = _newest_section_mode(sha)
    d = _section_root_or_none(sha, mode)
    if d is None or not d.is_dir():
        return None
    detail = {"sha": sha, "short": sha[:16], "mode": mode,
              "sections": [{"mode": sec["mode"],
                            "root": sec["root"]} for sec in sections],
              "stages": {}}
    for stage in ("intake", "quick", "dynamic", "deep", "yara", "report"):
        sd = d / stage
        files = {}
        if sd.is_dir():
            for f in sorted(sd.iterdir()):
                if f.is_file() and f.suffix in (".json", ".md", ".yar", ".yml", ".csv"):
                    try:
                        if f.suffix == ".json":
                            files[f.name] = json.loads(f.read_text(
                                encoding="utf-8", errors="replace"))
                        elif f.suffix == ".md":
                            files[f.name] = f.read_text(encoding="utf-8",
                                                        errors="replace")[:4000]
                        else:
                            files[f.name] = f.read_text(
                                encoding="utf-8", errors="replace")[:2000]
                    except Exception:
                        files[f.name] = {"error": "unreadable"}
        detail["stages"][stage] = files
    # root-level pack artifacts (audit.json, composite.json, execution_plan.json,
    # artifact-manifest.json, stage_trace.json) — 2026-11-07 review F6: these
    # had no inline view at all; served under the pseudo-stage "_pack"
    root_files = {}
    for f in sorted(d.iterdir()):
        if f.is_file() and f.suffix in (".json", ".md", ".txt"):
            try:
                if f.suffix == ".json":
                    root_files[f.name] = json.loads(f.read_text(
                        encoding="utf-8", errors="replace"))
                else:
                    root_files[f.name] = f.read_text(
                        encoding="utf-8", errors="replace")[:4000]
            except Exception:
                root_files[f.name] = {"error": "unreadable"}
    detail["stages"]["_pack"] = root_files
    previous_runs = []
    pr_dir = d / "previous_runs"
    if pr_dir.is_dir():
        for arc in sorted(pr_dir.iterdir(), reverse=True):
            if not arc.is_dir():
                continue
            arc_files = []
            for f in sorted(arc.iterdir()):
                if f.is_file():
                    arc_files.append({"name": f.name, "size": f.stat().st_size})
            previous_runs.append({
                "name": arc.name,
                "files": arc_files,
            })
    detail["previous_runs"] = previous_runs
    detail["views"] = _pack_views(d, detail["stages"])
    pm = _read_json(d / "META.json") or {}
    detail["mode"] = (pm.get("mode") if pm.get("mode") in MODES
                      else mode)
    return detail


def _analyst_next_html(md_path: Path) -> str:
    """ANALYST-NEXT.md may be JSON {"md": ...} or raw markdown. Render HTML.

    XSS-safe: the source text derives from LLM output and sample-controlled
    strings (mutexes, URLs, file names from malware). HTML-escape FIRST so
    raw markup can never survive into the rendered page, then markdown it.
    """
    import html as _html
    try:
        raw = md_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    text = raw
    try:
        data = json.loads(raw)
        if isinstance(data, dict) and isinstance(data.get("md"), str):
            text = data["md"]
    except json.JSONDecodeError:
        pass
    text = _html.escape(text)
    try:
        import markdown as _md
        return _md.markdown(text)
    except Exception:
        return "<pre>" + text + "</pre>"


def _pack_views(root: Path, files: dict) -> dict:
    """Designed per-stage view models (parsed data, not raw dumps)."""
    v: dict = {}
    get = lambda st, fn: (files.get(st) or {}).get(fn)

    # intake — fact chips
    intake = get("intake", "intake.json") or {}
    v["intake"] = {
        "chips": [(k, intake.get(k)) for k in
                  ("sha256", "size", "format", "magic", "elapsed_s")
                  if intake.get(k) not in (None, "")] or None,
        "file": intake.get("file"),
        "meta": get("intake", "META.json"),
    }

    # quick — verdict card + evidence
    quick = get("quick", "quick.json") or {}
    ev = quick.get("evidence") if isinstance(quick, dict) else None
    v["quick"] = {
        "verdict": quick.get("verdict") if isinstance(quick, dict) else None,
        "evidence": ev if isinstance(ev, dict) else None,
        "failures": (quick.get("tool_failures") if isinstance(quick, dict) else None) or [],
        "meta": get("quick", "META.json"),
        "missing": not bool(quick),
    }

    # dynamic — detonation summary
    dyn_meta = get("dynamic", "META.json")
    stg = get("dynamic", "STAGE.json")
    dynamic_manifest = _read_json(root / "dynamic" / "manifest.json") or {}
    pack_manifest = _read_json(root / "artifact-manifest.json") or {}
    fr = get("dynamic", "frida_summary.json") or {}
    pm = get("dynamic", "procmon_summary.json") or {}
    net = get("dynamic", "network.json") or {}
    ni = get("dynamic", "network_intel.json") or {}
    wb = get("dynamic", "windbg_analysis.json") or {}
    pmx = get("dynamic", "post_mortem.json") or {}
    ed = get("dynamic", "emu_diff.json") or {}
    pa = get("dynamic", "post_analysis.json") or {}
    off_ntd = (get("dynamic", "ntdll_integrity.json")
               or (pa.get("ntdll_integrity") if isinstance(pa, dict) else None)
               or {})
    wb_view = None
    if isinstance(wb, dict) and wb:
        cmds = wb.get("commands") or {}
        wb_view = {
            "ok": wb.get("ok"),
            "skipped": wb.get("skipped"),
            "note": wb.get("note"),
            "dump": (str(wb.get("dump") or "").replace("\\", "/").split("/")[-1]
                     or None),
            "dump_size": wb.get("dump_size"),
            "highlights": wb.get("highlights") or {},
            "vertarget": (cmds.get("vertarget") or "").strip()[:400],
            "analyze": (cmds.get("!analyze -v") or "").strip()[:2000],
        }
    pm_view = None
    if (isinstance(pmx, dict) and pmx) or (isinstance(off_ntd, dict) and off_ntd):
        pmx_d = pmx if isinstance(pmx, dict) else {}
        ntd = pmx_d.get("ntdll_integrity") or {}
        har = pmx_d.get("memory_harvest") or {}
        snap = pmx_d.get("process_snapshot") or {}
        off_d = off_ntd if isinstance(off_ntd, dict) else {}
        pm_view = {
            "checked": off_d.get("checked") if off_d else ntd.get("checked"),
            "readable": off_d.get("readable") if off_d else ntd.get("readable"),
            "status": off_d.get("status") or ntd.get("status"),
            "tampered": off_d.get("tampered") if off_d else None,
            "dumps": har.get("count"),
            "processes": snap.get("process_count"),
            "note": off_d.get("note") or pmx_d.get("note") or har.get("note") or snap.get("note"),
        }
    ed_view = None
    if isinstance(ed, dict) and ed:
        ed_view = {
            "ok": ed.get("ok"),
            "predicted": ed.get("predicted"),
            "observed": ed.get("observed"),
            "overlap": ed.get("overlap_count"),
            "only_predicted": ed.get("only_predicted_count"),
            "only_observed": ed.get("only_observed_count"),
            "divergence": ed.get("divergence_score"),
            "anti_emulation": ed.get("anti_emulation_suspect"),
            "note": ed.get("note"),
        }
    pers = pm.get("persistence") if isinstance(pm, dict) else None
    pers_hits = {k: v for k, v in (pers or {}).items()
                 if v} if isinstance(pers, dict) else {}
    caps = []
    if isinstance(ni, dict):
        for cap in (ni.get("captures") or [])[:4]:
            caps.append({
                "pcap": cap.get("pcap"),
                "counts": cap.get("counts") or {},
                "dns": (cap.get("dns_queries") or [])[:15],
                "http": (cap.get("http_requests") or [])[:10],
                "sni": (cap.get("tls_sni") or [])[:10],
            })
    arts = []
    ddir = root / "dynamic"
    if ddir.is_dir():
        for f in sorted(ddir.iterdir()):
            if f.is_file():
                arts.append({"name": f.name, "size": f.stat().st_size,
                             "big": f.stat().st_size > 65536})
    v["dynamic"] = {
        "ran": bool(dyn_meta),
        "meta": dyn_meta, "stage": stg,
        "artifact_coverage": (dynamic_manifest.get("coverage") or {}),
        "pack_artifact_count": pack_manifest.get("artifact_count"),
        "pack_coverage": (pack_manifest.get("coverage") or {}),
        "frida": {"calls": fr.get("calls"),
                  "top_apis": (fr.get("top_apis") or [])[:12],
                  "decoded_paths": (fr.get("decoded_paths") or [])[:10],
                  "sockaddrs": (fr.get("sockaddrs") or [])[:10],
                  "network_endpoints": (fr.get("network_endpoints") or [])[:20],
                  "network_endpoint_count": fr.get("network_endpoint_count"),
                  "network_endpoints_truncated": fr.get("network_endpoints_truncated"),
                  "hook_coverage": fr.get("hook_coverage"),
                  "file_effects_truncated": fr.get("file_effects_truncated"),
                  "unmatched_calls": fr.get("unmatched_calls")} if fr.get("status") == "ok" else None,
        "procmon": {"rows_total": pm.get("rows_total") if pm.get("rows_total") is not None else pm.get("rows_scanned"),
                    "rows_scanned": pm.get("rows_scanned"),
                    "rows_sample": pm.get("rows_sample"),
                    "process_spawns": pm.get("process_spawns"),
                    "sample_process_spawns": pm.get("sample_process_spawns"),
                    "sample_pids": pm.get("sample_pids") or [],
                    "top_operations": (pm.get("top_operations") or [])[:12],
                    "top_paths": (pm.get("top_paths") or [])[:10],
                    "top_registry": (pm.get("top_registry") or [])[:10],
                    "process_creates": (pm.get("process_creates") or [])[:10]} if pm.get("status") == "ok" else None,
        "network": {"pcaps": net.get("pcaps") or [],
                    "domains": (net.get("domains_guess") or [])[:20],
                    "captures": caps} if net else None,
        "beacon": (ni.get("beacon_analysis") if isinstance(ni, dict)
                   else None),
        "persistence": pers_hits,
        "spoofing_suspects": (pm.get("spoofing_suspects") or [])[:10]
        if isinstance(pm, dict) else [],
        "timeline_events": (pm.get("behavior_timeline_events")
                            if isinstance(pm, dict) else None),
        "windbg": wb_view,
        "post_mortem": pm_view,
        "emu_diff": ed_view,
        "artifacts": arts,
        "sha": root.name,
    }

    # deep — agent card + timeline + mcp (reuses existing agent block;
    # deep.json already carries agent {source, verdict, llm_analysis,
    # tool_calls, history})
    dj = get("deep", "deep.json") or {}
    agent = dj.get("agent") if isinstance(dj, dict) else None
    hist = (agent.get("history") or []) if isinstance(agent, dict) else []
    v["deep"] = {
        "agent": agent if isinstance(agent, dict) else None,
        "history": hist[:60],
        "mcp": dj.get("mcp") if isinstance(dj, dict) else None,
        "engine": dj.get("engine") if isinstance(dj, dict) else None,
        "meta": get("deep", "META.json"),
    }
    # verdict-floor provenance (2026-11-07 review F7): a floored verdict
    # (VT heavy-detection, curated-YARA) used to be invisible — the card
    # showed only the label, never the reason it was floored.
    if isinstance(agent, dict):
        av = agent.get("verdict")
        if isinstance(av, dict) and av.get("verdict_floored"):
            v["deep"]["verdict_floor"] = {
                "floor_source": av.get("floor_source"),
                "floor_vt": av.get("floor_vt"),
                "floor_rules": av.get("floor_rules"),
                "original_verdict": av.get("original_verdict"),
                "original_confidence": av.get("original_confidence"),
            }
    findings = _read_json(root / "findings.json") or {}
    v["correlation"] = findings.get("correlation")

    # yara — rules + lineage
    rr = get("yara", "rule_report.json") or {}
    yar_files = []
    ydir = root / "yara"
    if ydir.is_dir():
        for f in sorted(ydir.iterdir()):
            if f.is_file() and f.suffix in (".yar", ".yml"):
                try:
                    yar_files.append({
                        "name": f.name, "size": f.stat().st_size,
                        "head": f.read_text(encoding="utf-8",
                                            errors="replace")[:1500],
                    })
                except OSError:
                    continue
    v["yara"] = {"report": rr if isinstance(rr, dict) else None,
                 "rules": yar_files, "sha": root.name}

    # debugger-assisted observation (dbg section): the observation and unpack
    # record live in findings.json, not in dynamic/META.json, so the dynamic
    # panel used to render an empty box for a dbg run.
    findings_doc = _read_json(root / "findings.json") or {}
    dbf = findings_doc.get("findings") or {}
    obs = dbf.get("debug_observation") or {}
    unp = dbf.get("unpack") or {}
    if obs or unp:
        v["debug"] = {
            "observation": {k: obs.get(k) for k in (
                "requested", "attempted", "window_completed", "observed_seconds",
                "requested_seconds", "exit_observed", "monitor_status",
                "target_observed", "process_starts", "process_stops", "scope",
                "completion_reason", "unique_images")},
            "unpack": {k: unp.get(k) for k in (
                "ok", "oep", "parses", "imports", "method", "debugger_probe")},
            "debugger": dbf.get("debugger"),
        }
    else:
        v["debug"] = None

    # report — analyst-next markdown + summary
    rep = get("report", "report.json") or {}
    md_html = _analyst_next_html(root / "report" / "ANALYST-NEXT.md")
    v["report"] = {"report": rep if isinstance(rep, dict) else None,
                   "analyst_next_html": md_html}

    # composite / revai_leads_v2 / hollows_hunter summaries for UI parity
    comp_doc = _read_json(root / "composite.json") or _mode_composite(root.parent.name) or {}
    v["composite"] = {
        "level": comp_doc.get("level"),
        "confidence": comp_doc.get("confidence"),
        "deciding_mode": comp_doc.get("deciding_mode"),
    } if comp_doc else None
    leads_doc = (_read_json(root / "dynamic" / "revai_leads.json")
                 or _read_json(root / "revai_leads.json")
                 or (findings_doc.get("revai_leads") if isinstance(findings_doc, dict) else None)
                 or {})
    if isinstance(leads_doc, dict) and leads_doc:
        v["revai_leads"] = {
            "schema": leads_doc.get("schema"),
            "unpacked_pe_dumps": len(leads_doc.get("unpacked_pe_dumps") or []),
            "shellcode_blobs": len(leads_doc.get("shellcode_blobs") or []),
            "dropped_files": len(leads_doc.get("dropped_files") or []),
            "registry_persistence": len(leads_doc.get("registry_persistence") or []),
            "c2_endpoints": len(leads_doc.get("c2_endpoints") or []),
            "frida_decoded_strings_count": leads_doc.get("frida_decoded_strings_count", 0),
        }
    else:
        v["revai_leads"] = None
    hh_doc = _read_json(root / "dynamic" / "memory" / "hollows_hunter_report.json") or {}
    v["hollows_hunter"] = {
        "scanned_count": hh_doc.get("scanned_count", hh_doc.get("total_scanned")),
        "suspicious_count": hh_doc.get("suspicious_count", hh_doc.get("total_suspicious")),
        "failed_count": hh_doc.get("failed_count", 0),
    } if hh_doc else None

    # audit — gate checklist
    audit = _read_json(root / "audit.json") or {}
    rcr = audit.get("report_claim_review") or {}
    if not rcr:
        rcr = _read_json(root / "report" / "claim-review.json") or {}
    from winre.evidence import read_verdict_contract
    vc = read_verdict_contract(audit)
    v["verdict_contract"] = vc
    v["audit"] = {
        "truly_green": audit.get("truly_green"),
        "all_green": audit.get("all_green"),
        "quality_green": audit.get("quality_green"),
        "checks": audit.get("checks") or [],
        "fallback_stages": audit.get("fallback_stages") or [],
        "failed_tools": audit.get("failed_tools") or [],
        # named gaps that block green (e.g. a deep dive with no verdict)
        "unmet_expectations": audit.get("unmet_expectations") or [],
        "deep_verdict": vc["mode_verdict"],
        "composite_verdict": vc["composite_verdict"],
        "deep_verdict_source": vc["source"],
        # how many VM executions the run intended vs what the gate allowed
        "execution_plan": audit.get("execution_plan"),
        "dynamic_conflict": audit.get("dynamic_conflict"),
        "dynamic_blocked": audit.get("dynamic_blocked"),
        "snapshot_gate": audit.get("snapshot_gate"),
        # the audit's actual value, not a fixed caption (2026-11-07 review F15)
        "static_yara_wins": audit.get("static_yara_wins"),
        # claim-level evidence review (independent only when WINRE_LLM_REVIEWER_*
        # differs from the judgment model/endpoint)
        "claim_review": {
            "status": rcr.get("status"),
            "ok": rcr.get("ok"),
            "claims_total": rcr.get("claims_total"),
            "by_status": rcr.get("by_status") or {},
            "reviewer_model": rcr.get("reviewer_model"),
            "reviewer_is_independent": bool(rcr.get("reviewer_is_independent")),
            "independence_note": rcr.get("independence_note"),
        },
    }
    return v


_vm_health_cache: dict = {"t": 0.0, "data": None}
_VM_HEALTH_TTL = 20.0  # seconds — reloads are instant; health refreshes slowly
_llm_cache: dict = {"t": 0.0, "value": False}
_LLM_TTL = 120.0  # LLM endpoint rarely changes mid-session; avoid a chat call per refresh

# MCP endpoint probes: x64dbg binds 0.0.0.0 (direct); Malcat :9009 and
# mcp-windbg :9097 bind 127.0.0.1 on the VM, so those go over SSH (a direct
# HTTP probe from the UI host can never reach a loopback bind).


def _llm_cached() -> bool:
    now = time.time()
    if now - _llm_cache["t"] < _LLM_TTL:
        return _llm_cache["value"]
    try:
        from winre import llm_client
        v = bool(llm_client.available())
    except Exception:
        v = False
    _llm_cache.update({"t": now, "value": v})
    return v


def _vm_health_cached() -> dict:
    """Last known health, or neutral defaults — never probes, never blocks.

    Used for instant page renders; the browser then fetches /health (which
    probes + warms the cache) and updates badges via JS.
    """
    if _vm_health_cache["data"]:
        return _vm_health_cache["data"]
    return {"ssh": False, "error": None, "mcp": {}, "llm": False,
            "logs_dir": str(LOGS_DIR), "stale": True}


def _vm_health() -> dict:
    """Fast health probe: parallel SSH + MCP checks, cached for a few seconds.

    A page load must never block on a slow/unreachable VM — the probes run in
    threads with short timeouts and the result is cached (5s TTL).
    """
    now = time.time()
    if _vm_health_cache["data"] and now - _vm_health_cache["t"] < _VM_HEALTH_TTL:
        return _vm_health_cache["data"]

    out: dict = {"ssh": False, "error": None, "mcp": {}, "llm": False,
                 "logs_dir": str(LOGS_DIR)}
    results: dict = {}

    def _probe_vm_single_ssh():
        """Probe SSH reachability, VM UTC clock, and loopback MCP ports in ONE
        SSH invocation so concurrent OpenSSH+PowerShell spawns never starve."""
        cfg = flare_cfg()
        ps = (
            "powershell -NoProfile -Command \""
            "$u=[datetime]::UtcNow.ToString('o');"
            "$p=@(Get-NetTCPConnection -LocalPort 9009,9097 -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty LocalPort);"
            "Write-Output ('OK|' + $u + '|' + ($p -join ','))\""
        )
        t_req = time.time()
        try:
            r = remote_driver.ssh_run(cfg, ps, timeout=12)
            out_txt = (r.stdout or "").strip()
            line = next((ln for ln in reversed(out_txt.splitlines())
                         if ln.startswith("OK|")), "")
            if r.returncode == 0 and line:
                parts = line.split("|", 2)
                results["ssh"] = True
                ports = {p.strip() for p in (parts[2] if len(parts) > 2 else "").split(",") if p.strip()}
                results["vm_ports"] = ports
                try:
                    import datetime as _dt
                    vm_t = _dt.datetime.fromisoformat(parts[1].replace("Z", "+00:00"))
                    cp_t = _dt.datetime.now(_dt.timezone.utc)
                    results["clock"] = {
                        "clock_skew_s": round((vm_t - cp_t).total_seconds(), 1),
                        "vm_time": parts[1],
                        "control_plane_utc": cp_t.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "rtt_s": round(time.time() - t_req, 2),
                    }
                except Exception as ce:
                    results["clock"] = {"clock_skew_s": None, "error": str(ce)[:120]}
            else:
                results["ssh"] = False
                results["ssh_error"] = (r.stderr or out_txt or f"rc={r.returncode}")[:200]
        except Exception as e:
            results["ssh"] = False
            results["ssh_error"] = str(e)[:200]

    def _probe_x64dbg():
        cfg = flare_cfg()
        status = {"x64dbg": False, "x32dbg": False}
        for key, port in (("x64dbg", 9094), ("x32dbg", 9095)):
            try:
                req = urllib.request.Request(f"http://{cfg['host']}:{port}/",
                                             data=b"{}", method="POST")
                with urllib.request.urlopen(req, timeout=1.5) as resp:
                    if resp.status == 200:
                        status[key] = True
            except Exception:
                continue
        results["x64dbg"] = status["x64dbg"]
        results["x32dbg"] = status["x32dbg"]

    def _probe_llm():
        results["llm"] = _llm_cached()

    threads = [threading.Thread(target=f, daemon=True) for f in
               (_probe_vm_single_ssh, _probe_x64dbg, _probe_llm)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=14)

    vm_ports = results.pop("vm_ports", set())
    results["mcp"] = {
        "x64dbg": bool(results.pop("x64dbg", False)),
        "x32dbg": bool(results.pop("x32dbg", False)),
        "malcat": "9009" in vm_ports,
        "windbg": "9097" in vm_ports,
    }
    out.update(results)
    _vm_health_cache.update({"t": now, "data": out})
    return out


# Actual execution order in run_remote_pipeline: static first, dynamic LAST
# (opt-in; absent in static-only runs). Used for run-page stage display.
# audit is last: after the report lands the board used to say "report" while
# the audit was still the thing running (2026-11-07 review F20). audit has
# no stage dir, so once report is the newest landed stage the board shows
# audit until the run flips to complete.
STAGE_ORDER = ("intake", "quick", "deep", "dynamic", "yara", "report", "audit")


def _valid_sha(sha: str) -> bool:
    """64-hex only - every sha-taking route joins paths with it."""
    import re as _re
    return bool(_re.fullmatch(r"[0-9a-fA-F]{64}", sha or ""))


def _current_stage(sha: str | None, mode: str | None = None) -> str | None:
    """Which stage is the running pipeline currently in (from landed META)."""
    if not sha:
        return None
    root = _section_root_or_none(sha, mode)
    if root is None or not root.is_dir():
        return "intake"
    landed = {s for s in STAGE_ORDER
              if (root / s / "META.json").is_file()
              or (root / s / "STAGE.json").is_file()}
    for s in STAGE_ORDER:
        if s not in landed:
            # dynamic is optional: skip it for static-only runs
            if s == "dynamic" and "deep" in landed and \
                    not (root / "dynamic" / "STAGE.json").is_file() and \
                    (root / "deep" / "META.json").is_file():
                continue
            return s
    return STAGE_ORDER[-1]


def _stage_timings(sha: str | None, mode: str | None = None) -> dict:
    """elapsed_s per landed stage (from META.json) for the run timeline."""
    if not sha or not _valid_sha(sha):
        return {}
    root = _section_root(sha, mode)
    out = {}
    for stage in STAGE_ORDER:
        for name in ("META.json", "STAGE.json"):
            m = _read_json(root / stage / name) or {}
            if m.get("elapsed_s") is not None:
                out[stage] = m["elapsed_s"]
                break
    return out


def _run_pipeline_in_thread(sample_path: str, max_seconds: int,
                            pesieve: bool, dry_llm: bool, dynamic: bool,
                            agentic_dbg: bool = False,
                            mode: str = "agentic",
                            adaptive: bool = False,
                            idle_stop_seconds: int = 10,
                            stop_on: str = "network,file",
                            stop_on_settle: int = 20,
                            dll_entry: str | None = None,
                            require_external_capture: bool = False,
                            publish: bool = False) -> None:
    """Run the remote pipeline in a background thread; store the result."""
    import contextlib
    import datetime
    import io
    import traceback

    def _do():
        with _run_lock:
            _run_state["running"] = True
            _run_state["log"] = []
            run_mode = _run_state.get("mode") or "agentic"
        # set sha up-front so /run/status can report live stage progress
        try:
            from winre.evidence import sha256_file
            sha0 = sha256_file(Path(sample_path))
            with _run_lock:
                _run_state["sha"] = sha0
        except Exception:
            pass

        # capture pipeline stdout into the in-memory ring log
        # (module-level _Tee — shared with stage/tool runs)
        real_out, real_err = sys.stdout, sys.stderr
        sys.stdout = sys.stderr = _Tee(real_out)
        try:
            started = datetime.datetime.now(datetime.timezone.utc).isoformat()
            res = remote_driver.run_remote_pipeline(
                Path(sample_path), max_seconds=max_seconds,
                enable_pesieve=pesieve, enable_dynamic=dynamic,
                dry_llm=dry_llm, enable_agentic_dbg=agentic_dbg,
                mode=mode,
                adaptive=adaptive,
                idle_stop_seconds=idle_stop_seconds,
                stop_on=stop_on,
                stop_on_settle=stop_on_settle,
                dll_entry=dll_entry,
                require_external_capture=require_external_capture)
            if res.get("aborted"):
                # The driver refused BEFORE any stage ran (snapshot gate /
                # execution budget). The board must say so: it used to set
                # ok=True with a red audit, so the operator saw "success"
                # for a run that executed nothing.
                last_payload = {
                    "ok": False,
                    "error": res.get("error") or "aborted before any stage",
                    "sha": res.get("sha"), "mode": run_mode, "started": started,
                    "aborted": True,
                    "audit": res["results"].get("audit")}
            else:
                published_dest = None
                if publish and res.get("sha"):
                    try:
                        from winre.evidence import EvidencePack
                        from winre.reporting import publish_case
                        pub_mode = res.get("pack_mode") or run_mode
                        pub = publish_case(
                            EvidencePack(LOGS_DIR, res["sha"], mode=pub_mode).root,
                            mode=pub_mode)
                        published_dest = str(pub.get("dest") or "")
                    except Exception as pub_err:
                        print(f"[winre-ui] publish failed: {pub_err}", flush=True)
                last_payload = {"ok": True, "sha": res["sha"],
                                "mode": run_mode, "started": started,
                                "audit": res["results"].get("audit"),
                                **({"published": published_dest} if published_dest else {})}
            with _run_lock:
                _run_state["sha"] = res["sha"]
                _run_state["last"] = last_payload
        except Exception as e:
            print("[winre-ui] run failed:", traceback.format_exc(), flush=True)
            with _run_lock:
                _run_state["last"] = {"ok": False, "mode": run_mode, "error": str(e)}
        finally:
            sys.stdout, sys.stderr = real_out, real_err
            with _run_lock:
                _run_state["running"] = False

    t = threading.Thread(target=_do, daemon=True)
    _run_state["pid"] = t
    t.start()


def _llm_default_model() -> str:
    """The resolved default model name, or "" if the resolver is broken.

    The console used to read WINRE_LLM_MODEL itself, which disagreed with
    the routing table whenever the variable was blank.
    """
    try:
        from winre import llm_client
        return str((llm_client.roles() or {}).get("default") or "")
    except Exception:
        return ""


def _llm_roles_view(probe: bool = True) -> dict:
    """Resolved per-role LLM routing for the settings page (RevAI item 7).

    Shows what each role resolved to and whether the pinned model actually
    answers — a pin to a model the provider does not serve must be visible
    here, not discovered later as a silent deterministic fallback.
    """
    try:
        from winre import llm_client
        view = dict(llm_client.resolved())
        view["raw"] = llm_client.pins()   # what the operator typed, verbatim
        if probe:
            try:
                view["reachable"] = llm_client.available_roles()
            except Exception as e:
                view["reachable_error"] = str(e)[:120]
        return view
    except Exception as e:
        return {"error": str(e)[:150]}


def create_app() -> "Flask":
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False

    @app.context_processor
    def _inject_health():
        """Instant health for every template (cached, never probes).

        The browser fetches /health after paint and updates badges via JS,
        so navigation is never blocked by probe latency.
        """
        return {"health": _vm_health_cached()}

    @app.route("/")
    def index():
        pk = _packs()
        greens = sum(1 for p in pk if p.get("audit") and p["audit"].get("truly_green"))
        return render_template("index.html", packs=pk, greens=greens,
                               health=_vm_health_cached(),
                               state={k: _run_state[k] for k in
                                      ("running", "last")})

    @app.route("/health")
    def health():
        return jsonify(_vm_health())

    # --- Snapshot gate (guest marker + independent control-plane ledger) ---

    @app.route("/api/gate")
    def api_gate():
        """Live gate picture: mode, marker probe, ledger, blocked?."""
        from winre import snapshot_gate
        try:
            return jsonify(snapshot_gate.gate_status())
        except Exception as e:
            try:
                _mode = snapshot_gate.mode()
            except Exception:  # noqa: BLE001
                _mode = "unknown"
            return jsonify({"mode": _mode, "marker": None,
                            "vm_state": {}, "ledger_clean": False,
                            "hypervisor": None, "blocked": True,
                            "reason": f"probe error: {e}"}), 200

    @app.route("/api/gate/attest", methods=["POST"])
    def api_gate_attest():
        """HITL attestation: {"action": "restored"|"verified_clean", "sha"?}.

        `verified_clean` checks the guest marker and writes the separate
        control-plane ledger. The next requested execution marks it dirty.
        """
        from winre import snapshot_gate
        body = request.get_json(force=True, silent=True) or {}
        r = snapshot_gate.attest((body.get("action") or "").strip(),
                                 sha=(body.get("sha") or "").strip())
        return jsonify(r), (200 if r.get("ok") else 400)

    @app.route("/run", methods=["GET", "POST"])
    def run():
        if request.method == "POST":
            # Validate BEFORE reserving: the sample-not-found early return
            # used to leak the reservation (running=True forever — every
            # later POST 409'd until the console restarted; 2026-11-07
            # review F1).
            sample = request.form.get("sample", "").strip()
            if not sample or not Path(sample).is_file():
                return jsonify({"ok": False,
                                "error": f"sample not found: {sample}"}), 400
            # CLI parity (2026-11-07 review F11): 150 s cap and idle-stop
            # OFF by default, matching python -m winre.pipeline. A UI run
            # and a CLI run of the same command must use the same window.
            try:
                max_seconds = max(10, min(600,
                                          int(request.form.get("max_seconds", 150))))
            except ValueError:
                max_seconds = 150
            pesieve = request.form.get("pesieve") == "on"
            dry_llm = request.form.get("dry_llm") == "on"
            dynamic = request.form.get("dynamic") == "on"
            agentic_dbg = request.form.get("agentic_dbg") == "on"
            adaptive = dynamic and request.form.get("adaptive") == "on"
            try:
                # 0 = OFF (the CLI default; a sleeping sample looks idle)
                idle_stop_seconds = max(0, min(120, int(
                    request.form.get("idle_stop_seconds", 0))))
            except ValueError:
                idle_stop_seconds = 0
            mode = request.form.get("mode", "agentic")
            if mode not in MODES:
                mode = "agentic"
            stop_on = (request.form.get("stop_on", "network,file") or "").strip()
            try:
                stop_on_settle = max(0, min(120, int(
                    request.form.get("stop_on_settle", 20))))
            except ValueError:
                stop_on_settle = 20
            dll_entry = (request.form.get("dll_entry") or "").strip() or None
            require_external_capture = bool(
                dynamic and request.form.get("require_external_capture") == "on")
            publish = request.form.get("publish") == "on"
            # The live board tracks the PACK section, not the engine mode:
            # dbg/dynamic runs write under dbg//dynamic/ and the board used
            # to read the agentic/ section (2026-11-07 review F2). Resolve
            # with the driver's own authority so the section is right from
            # intake onward.
            from winre.evidence import resolve_pack_mode
            try:
                pack_mode = resolve_pack_mode(mode, agentic_dbg=agentic_dbg,
                                              dynamic=dynamic)
            except ValueError as e:
                return jsonify({"ok": False, "error": str(e)}), 400

            # Option A (2026-11-08): Bind UI admission directly to snapshot gate ledger
            if dynamic or agentic_dbg:
                from winre import snapshot_gate
                gate_st = snapshot_gate.gate_status()
                if snapshot_gate.mode() == "enforce" and gate_st.get("blocked"):
                    snap = snapshot_gate.snapshot_name()
                    return jsonify({
                        "ok": False,
                        "blocked": True,
                        "error": (
                            f"VM snapshot gate blocked: {gate_st.get('reason')}. "
                            f"Restore snapshot {snap} and reapply before running dynamic or agentic-dbg stage."
                        ),
                        "gate": gate_st,
                    }), 412

            # admission is atomic: check+reserve under the lock so two rapid
            # POSTs can't both spawn pipelines (execution still serializes)
            with _run_lock:
                if _run_state["running"]:
                    return jsonify({"ok": False,
                                    "error": "pipeline already running"}), 409
                _run_state["running"] = True  # reserved; thread keeps it true
            thread_started = False
            try:
                _run_state["sha"] = None
                _run_state["log"] = []
                _run_state["last"] = None
                _run_state["mode"] = pack_mode
                _run_pipeline_in_thread(
                    sample, max_seconds, pesieve, dry_llm,
                    dynamic, agentic_dbg, mode,
                    adaptive=adaptive,
                    idle_stop_seconds=idle_stop_seconds,
                    stop_on=stop_on,
                    stop_on_settle=stop_on_settle,
                    dll_entry=dll_entry,
                    require_external_capture=require_external_capture,
                    publish=publish)
                thread_started = True
                # form POST: redirect back so the browser lands on the live
                # progress board instead of a raw JSON body
                return redirect("/run", 303)
            finally:
                if not thread_started:
                    with _run_lock:
                        _run_state["running"] = False  # release the reservation
        return render_template("run.html", running=_run_state["running"],
                               mode=_run_state.get("mode"),
                               last=_run_state["last"])

    @app.route("/run/status")
    def run_status():
        sha = _run_state.get("sha")
        mode = _run_state.get("mode") or "agentic"
        return jsonify({"running": _run_state["running"],
                        "last": _run_state["last"],
                        "sha": sha,
                        "mode": mode,
                        "current_stage": _current_stage(sha, mode) if _run_state["running"] else None,
                        "stage_timings": _stage_timings(sha, mode) if sha else {}})

    @app.route("/api/run/log")
    def run_log():
        """Capped tail of the running (or last) pipeline log."""
        try:
            n = max(10, min(200, int(request.args.get("n", "60"))))
        except ValueError:
            n = 60
        return jsonify({"running": _run_state["running"],
                        "sha": _run_state.get("sha"),
                        "lines": _run_log_tail(n)})

    # --- Manual stage control (RevAI ManualStages equivalent) --------------

    MANUAL_STAGES = ("quick", "dynamic", "deep", "yara", "report", "audit")

    def _stage_sample(pack_root: Path) -> str | None:
        """Sample name on the VM for a pack (basename of intake file)."""
        intake = _read_json(pack_root / "intake" / "intake.json") or {}
        f = intake.get("file") or ""
        name = f.replace("\\", "/").rstrip("/").split("/")[-1]
        return name or None

    def _stage_remote_sample(pack_root: Path) -> str | None:
        """Verified remote staging path for a pack, if recorded."""
        st = _read_json(pack_root / "intake" / "REMOTE-STAGING.json") or {}
        rp = st.get("remote_path")
        return str(rp).strip() if isinstance(rp, str) and rp.strip() else None

    @app.route("/api/hitl/snapshot", methods=["POST"])
    def hitl_snapshot():
        """HITL snapshot attestation: {"sha","action":"verified_clean"|"restored"}.

        Writes BOTH the real control-plane ledger (snapshot_gate.attest, which
        probes the guest marker) and the pack-local audit copy. The pack-local
        file is never written when the real attestation fails, so it cannot
        claim a verified state the gate says is blocked.
        """
        from winre import snapshot_gate
        body = request.get_json(force=True, silent=True) or {}
        sha = (body.get("sha") or "").strip()
        action = (body.get("action") or "").strip()
        if action not in ("verified_clean", "restored") or not _valid_sha(sha):
            return jsonify({"ok": False, "error": "need sha + action"}), 400
        root = LOGS_DIR / sha
        if not root.is_dir():
            return jsonify({"ok": False, "error": "pack not found"}), 404
        gate = snapshot_gate.attest(action, sha=sha)
        if not gate.get("ok"):
            return jsonify({"ok": False, "error": gate.get("error") or
                            "snapshot attestation failed",
                            "gate": gate}), 409
        import datetime
        p = root / "snapshot.json"
        cur = _read_json(p) or {}
        cur[action] = True
        cur[action + "_at"] = datetime.datetime.now(
            datetime.timezone.utc).isoformat()
        cur["gate_attested"] = True
        cur["gate_state"] = gate.get("state")
        p.write_text(json.dumps(cur, indent=2), encoding="utf-8")
        return jsonify({"ok": True, "snapshot": cur, "gate": gate})

    @app.route("/stages/<sha>/<stage>", methods=["POST"])
    def run_stage(sha: str, stage: str):
        """Run ONE stage against an existing pack (manual control).

        Dynamic requires the HITL checkpoint: {"confirm_snapshot": true} in
        the body, meaning the operator verified a clean VM snapshot.
        """
        from winre.evidence import EvidencePack
        if stage not in MANUAL_STAGES:
            return jsonify({"ok": False, "error": f"unknown stage {stage}"}), 400
        if not _valid_sha(sha):
            return jsonify({"ok": False, "error": "invalid sha"}), 400
        if _run_state["running"]:
            return jsonify({"ok": False, "error": "pipeline already running"}), 409
        root = LOGS_DIR / sha
        if not root.is_dir():
            return jsonify({"ok": False, "error": "pack not found"}), 404
        body = request.get_json(force=True, silent=True) or {}
        mode = (body.get("mode") or request.args.get("mode")
                or _newest_section_mode(sha) or "agentic")
        if mode not in MODES:
            mode = "agentic"
        from winre import snapshot_gate
        gate_st = snapshot_gate.gate_status()
        if snapshot_gate.mode() == "enforce" and gate_st.get("blocked"):
            snap = snapshot_gate.snapshot_name()
            return jsonify({
                "ok": False,
                "blocked": True,
                "error": (
                    f"VM snapshot gate blocked: {gate_st.get('reason')}. "
                    f"Restore snapshot {snap} and reapply before running {stage} stage."
                ),
                "gate": gate_st,
            }), 412
        if stage == "dynamic":
            if not body.get("confirm_snapshot") and not (gate_st.get("marker") and gate_st.get("ledger_clean")):
                return jsonify({
                    "ok": False,
                    "error": ("dynamic refused: confirm a clean VM snapshot first "
                              "(POST /api/gate/attest or /api/hitl/snapshot "
                              "verified_clean, then retry with confirm_snapshot=true)"),
                }), 403

        from winre import remote_driver as _rd

        def _run_one():
            cfg = _rd.flare_cfg()
            sect = _section_root(sha, mode)
            name = _stage_sample(sect)
            if not name:
                return {"ok": False,
                        "error": f"no intake in section {mode or 'legacy'} — "
                                 "run the pipeline for this mode first"}
            pack = EvidencePack(LOGS_DIR, sha, mode=mode).ensure()
            remote_sample = _stage_remote_sample(sect)
            pack_meta = _read_json(sect / "META.json") or {}
            run_id = (body.get("run_id") or pack_meta.get("run_id") or None)
            if not name:
                return {"ok": False, "error": "intake sample unknown"}
            try:
                if stage == "quick":
                    out = _rd.remote_quick(name, pack, cfg,
                                           remote_sample=remote_sample)
                    return {"ok": True, "result": out}
                if stage == "dynamic":
                    out = _rd.remote_dynamic(
                        name, sha, pack, cfg,
                        int(body.get("max_seconds", 150)),
                        bool(body.get("pesieve", False)),
                        adaptive=bool(body.get("adaptive", False)),
                        idle_stop_seconds=int(body.get("idle_stop_seconds", 0)),
                        stop_on=str(body.get("stop_on", "network,file")),
                        stop_on_settle=int(body.get("stop_on_settle", 20)),
                        remote_sample=remote_sample,
                        run_id=run_id,
                        require_external_capture=bool(
                            body.get("require_external_capture", False)),
                        dll_entry=(body.get("dll_entry") or None))
                    if (not body.get("skip_rebuild")
                            and (pack.stages["quick"] / "quick.json").is_file()
                            and (pack.stages["deep"] / "deep.json").is_file()):
                        from winre.pipeline import rebuild_report
                        rebuild_report(pack, sha)
                    return {"ok": True, "result": out}
                if stage == "deep":
                    engine_mode = ("agentic" if mode in ("dbg", "dynamic")
                                   else mode)
                    out = _rd.remote_deep(
                        name, pack, cfg,
                        bool(body.get("dry_llm", False)),
                        sha=sha,
                        dynamic=(mode == "dbg"),
                        mode=engine_mode,
                        remote_sample=remote_sample,
                        run_id=run_id or "")
                    return {"ok": True, "result": out}
                if stage == "yara":
                    from winre import yara_gen
                    from winre.evidence import stage_result
                    rep = yara_gen.generate_rules(pack.root, pack.stages["yara"])
                    compile_failed = (rep.get("compiled") is False
                                      or rep.get("sigma_valid") is False)
                    yara_ok = not compile_failed
                    yara_err = (("YARA/Sigma validation failed: "
                                 + str(rep.get("compile_error")
                                       or rep.get("sigma_error"))[:200])
                                if compile_failed else None)
                    pack.write("yara", "META.json", stage_result(
                        "yara", yara_ok, summary=f"rule={rep.get('rule_id')}",
                        rule_id=rep.get("rule_id"),
                        fallback=bool(rep.get("empty_rule")),
                        compiled=rep.get("compiled"),
                        compile_error=rep.get("compile_error"),
                        sigma_valid=rep.get("sigma_valid"),
                        sigma_error=rep.get("sigma_error"),
                        match_condition=rep.get("match_condition"),
                        rule_sha256=rep.get("rule_sha256"),
                        evidence_items=len(rep.get("evidence_used") or []),
                        sigma_status=rep.get("sigma_status"),
                        sigma_selection_count=rep.get("sigma_selection_count"),
                        error=yara_err))
                    return {"ok": yara_ok, "error": yara_err,
                            "result": rep}
                if stage == "report":
                    # Full re-derivation, not _report alone: a bare _report
                    # updated report.json while the rendered markdown and
                    # the claim review kept describing the previous report,
                    # and the composite selection was dropped.
                    from winre.pipeline import rebuild_report
                    out = rebuild_report(pack, sha)
                    return {"ok": True, "result": out}
                if stage == "audit":
                    from winre import audit as audit_mod
                    res = audit_mod.audit(
                        pack.root, require_dynamic=(mode == "dynamic"))
                    (pack.root / "audit.json").write_text(
                        json.dumps(res, indent=2) + "\n", encoding="utf-8")
                    return {"ok": True, "result": res}
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)[:300]}

        # Reserve at POST under the lock (2026-11-07 review F3: the old
        # check ran outside the lock, so two rapid POSTs both passed it and
        # both stages executed back-to-back). The thread holds the
        # reservation; no re-acquire here (the lock is not reentrant).
        with _run_lock:
            if _run_state["running"]:
                return jsonify({"ok": False,
                                "error": "pipeline already running"}), 409
            _run_state["running"] = True

        def _do():
            _run_state["sha"] = sha
            _run_state["mode"] = mode
            _run_state["log"] = []
            # tee stage output into the ring log like pipeline runs do
            # (2026-11-07 review F19: the live board used to show an empty
            # log while a manual stage ran)
            real_out, real_err = sys.stdout, sys.stderr
            sys.stdout = sys.stderr = _Tee(real_out)
            try:
                _run_state["last"] = _run_one()
                if not isinstance(_run_state["last"], dict):
                    _run_state["last"] = {"ok": False, "error": "no result"}
            except Exception as e:  # noqa: BLE001
                _run_state["last"] = {"ok": False, "error": str(e)}
            finally:
                sys.stdout, sys.stderr = real_out, real_err
                _run_state["running"] = False

        threading.Thread(target=_do, daemon=True).start()
        return jsonify({"ok": True, "msg": f"stage {stage} started",
                        "sha": sha, "mode": mode})

    # Default args for single-tool fire (tools needing inputs get a sane
    # default; the UI lets the analyst override with raw JSON).
    _TOOL_DEFAULT_ARGS = {
        "ghidra_query": {"sql": "SELECT name, addr AS address, size FROM funcs "
                                "ORDER BY size DESC LIMIT 20",
                         "max_rows": 20},
        "ida_query": {"sql": "SELECT name, addr AS address, size FROM funcs LIMIT 20"},
        "malcat_functions": {"count": 10},
    }

    @app.route("/stages/<sha>/tool", methods=["POST"])
    def run_tool(sha: str):
        """Fire ONE static tool against an existing pack section (manual).

        Body: {"mode": ..., "tool": ..., "args"?: {...}}. x64dbg_* tools are
        excluded — they need a live debugger session (use the deep stage with
        agentic-dbg instead). The result lands in deep/01-manual-<tool>.json
        and is appended to deep/manual_runs.json (audit trail, in-pack).
        """
        from winre.evidence import EvidencePack, utcnow
        from winre.agentic import TOOL_NAMES, ToolRegistry
        if not _valid_sha(sha):
            return jsonify({"ok": False, "error": "invalid sha"}), 400
        if _run_state["running"]:
            return jsonify({"ok": False, "error": "pipeline already running"}), 409
        root = LOGS_DIR / sha
        if not root.is_dir():
            return jsonify({"ok": False, "error": "pack not found"}), 404
        body = request.get_json(force=True, silent=True) or {}
        mode = body.get("mode") or request.args.get("mode") or "agentic"
        if mode not in MODES:
            mode = "agentic"
        from winre import snapshot_gate
        gate_st = snapshot_gate.gate_status()
        if snapshot_gate.mode() == "enforce" and gate_st.get("blocked"):
            return jsonify({
                "ok": False, "blocked": True,
                "error": (
                    f"VM snapshot gate blocked: {gate_st.get('reason')}. "
                    f"Restore snapshot {snapshot_gate.snapshot_name()} and "
                    "reapply before running manual tools."),
                "gate": gate_st,
            }), 412
        tool = (body.get("tool") or "").strip()
        if tool not in TOOL_NAMES:
            return jsonify({"ok": False,
                            "error": f"unknown tool {tool!r}; "
                                     f"pick one of {len(TOOL_NAMES)} static tools"}), 400
        args = body.get("args")
        if args is None:
            args = dict(_TOOL_DEFAULT_ARGS.get(tool, {}))
        if not isinstance(args, dict):
            return jsonify({"ok": False,
                            "error": "args must be a JSON object"}), 400

        from winre import remote_driver as _rd

        def _run_one():
            cfg = _rd.flare_cfg()
            sect = _section_root(sha, mode)
            name = _stage_sample(sect)
            if not name:
                return {"ok": False,
                        "error": f"no intake in section {mode or 'legacy'} — "
                                 "run the pipeline for this mode first"}
            pack = EvidencePack(LOGS_DIR, sha, mode=mode).ensure()
            reg = ToolRegistry(name, sha, cfg, mode="remote")
            try:
                res = reg.call(tool, args)
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": str(e)[:300]}
            ok = not (isinstance(res, dict) and res.get("error"))
            skipped = isinstance(res, dict) and bool(res.get("skipped"))
            at = utcnow()
            rec = {"tool": tool, "at": at, "ok": ok, "skipped": skipped,
                   "error": (res.get("error") if isinstance(res, dict)
                             else None),
                   "file": f"deep/01-manual-{tool}.json"}
            pack.write("deep", f"01-manual-{tool}.json",
                       {"tool": tool, "args": args, "at": at, "result": res})
            mr = pack.read("deep", "manual_runs.json") or {}
            _runs = mr.get("runs")
            runs = _runs if isinstance(_runs, list) else []
            runs.append(rec)
            mr["runs"] = runs
            pack.write("deep", "manual_runs.json", mr)
            preview = json.dumps(res, default=str)[:1500]
            return {"ok": True,
                    "result": {"tool": tool, "ok": ok, "skipped": skipped,
                               "file": rec["file"], "error": rec["error"],
                               "preview": preview}}

        # Same atomic reservation as the stage route (2026-11-07 review F3).
        with _run_lock:
            if _run_state["running"]:
                return jsonify({"ok": False,
                                "error": "pipeline already running"}), 409
            _run_state["running"] = True

        def _do():
            _run_state["sha"] = sha
            _run_state["mode"] = mode
            _run_state["log"] = []
            real_out, real_err = sys.stdout, sys.stderr
            sys.stdout = sys.stderr = _Tee(real_out)
            try:
                _run_state["last"] = _run_one()
                if not isinstance(_run_state["last"], dict):
                    _run_state["last"] = {"ok": False, "error": "no result"}
            except Exception as e:  # noqa: BLE001
                _run_state["last"] = {"ok": False, "error": str(e)}
            finally:
                sys.stdout, sys.stderr = real_out, real_err
                _run_state["running"] = False

        threading.Thread(target=_do, daemon=True).start()
        return jsonify({"ok": True, "msg": f"tool {tool} started",
                        "sha": sha, "mode": mode})

    @app.route("/packs")
    def packs():
        return render_template("packs.html", packs=_packs())

    @app.route("/api/packs")
    def api_packs():
        """Slim JSON summary list for each pack (full detail lives on /packs/<sha>)."""
        out = []
        for p in _packs():
            sha = p["sha"]
            mode = p.get("mode")
            sect = _section_root_or_none(sha, mode)
            rep = None
            meta = None
            if sect is not None:
                rep = _read_json(sect / "report" / "report.json")
                meta = _read_json(sect / "META.json")
            audit = p.get("audit") or {}
            verdicts = p.get("verdicts") or {}
            findings_v = verdicts.get("findings") or {}
            stage_counts = {}
            if sect is not None and sect.is_dir():
                for st in ("intake", "quick", "deep", "dynamic", "yara", "report"):
                    sd = sect / st
                    if sd.is_dir():
                        stage_counts[st] = sum(1 for x in sd.iterdir() if x.is_file())
            out.append({
                "sha": sha,
                "short": p["short"],
                "mode": mode,
                "sample_name": (meta or {}).get("sample_name") or (rep or {}).get("sample_name"),
                "verdict": findings_v.get("level") or verdicts.get("deep"),
                "confidence": findings_v.get("confidence"),
                "truly_green": audit.get("truly_green"),
                "all_green": audit.get("all_green"),
                "quality_green": audit.get("quality_green"),
                "mtime": p.get("mtime"),
                "phase": (rep or {}).get("phase", "static"),
                "source": (rep or {}).get("source", "?"),
                "stage_counts": stage_counts,
            })
        return jsonify(out)

    @app.route("/packs/<sha>")
    def pack(sha: str):
        mode = request.args.get("mode")
        detail = _pack_detail(sha, mode)
        if detail is None:
            return render_template("packs.html", packs=_packs(),
                                   error=f"pack not found: {sha}"), 404
        from winre.agentic import TOOL_NAMES
        from winre import snapshot_gate
        return render_template("pack.html", pack=detail,
                               tools=sorted(TOOL_NAMES),
                               tool_defaults=_TOOL_DEFAULT_ARGS,
                               snapshot_name=snapshot_gate.snapshot_name())

    @app.route("/packs/<sha>/export")
    def pack_export(sha: str):
        """Zip the whole evidence pack (analyst export).

        Files over EXPORT_SIZE_CAP are not embedded - a 500 MB download of
        procmon.pml and two 150 MB memory dumps is not what an analyst wants
        from an "export the pack" button - but they are no longer dropped in
        SILENCE.

        This used to `continue` past them with no record. Driven against the
        fc75410 pack, that produced a 143-entry archive that was quietly
        missing 534 MB of primary evidence (memory/sample_early.dmp,
        memory/sample_late.dmp, procmon.pml) and said nothing about it. The
        archive still carried manifest.json, so a reader who cross-checked
        every hash would eventually notice - but nothing in the export itself
        admitted the gap, which is the same dishonesty the rest of this
        architecture exists to remove.

        So the skipped files are written into the zip as
        EXPORT-NOT-EMBEDDED.txt, with sizes and reasons, and the response
        carries the count in a header so the UI can say it too.
        """
        import io
        import zipfile
        from flask import Response, abort
        if not _valid_sha(sha):
            abort(400, "invalid sha")
        mode = request.args.get("mode")
        if mode:
            root = (_section_root_or_none(sha, mode) or (LOGS_DIR / sha / mode)).resolve()
        else:
            root = (LOGS_DIR / sha).resolve()
        if not root.is_dir():
            return jsonify({"error": "not found"}), 404
        if request.args.get("format", "").strip().lower() == "json":
            target_sec = _section_root_or_none(sha, mode) or root
            manifest = _read_json(target_sec / "artifact-manifest.json") or {}
            audit_doc = _read_json(target_sec / "audit.json") or {}
            findings_doc = _read_json(target_sec / "findings.json") or {}
            comp_doc = _read_json(target_sec / "composite.json") or {}
            return jsonify({
                "sha": sha,
                "mode": mode or (target_sec.name if target_sec.name in MODES else None),
                "artifact_count": manifest.get("artifact_count"),
                "verdict": comp_doc.get("level") or (findings_doc.get("verdict") or {}).get("level"),
                "confidence": comp_doc.get("confidence") or (findings_doc.get("verdict") or {}).get("confidence"),
                "truly_green": audit_doc.get("truly_green"),
                "all_green": audit_doc.get("all_green"),
                "quality_green": audit_doc.get("quality_green"),
                "manifest": manifest,
            })
        cap = EXPORT_SIZE_CAP
        buf = io.BytesIO()
        skipped: list[tuple[str, int]] = []
        n_embedded = 0
        previous_skipped: list[tuple[str, int]] = []
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for f in sorted(root.rglob("*")):
                if not f.is_file():
                    continue
                rel = str(f.relative_to(root))
                rel_parts = set(f.relative_to(root).parts)
                if "previous_runs" in rel_parts:
                    # Historical runs are untrusted archived evidence, never
                    # part of the current pack export.
                    try:
                        previous_skipped.append((rel, f.stat().st_size))
                    except OSError:
                        previous_skipped.append((rel, -1))
                    continue
                try:
                    size = f.stat().st_size
                except OSError:
                    skipped.append((rel, -1))
                    continue
                if size > cap:
                    skipped.append((rel, size))
                    continue
                try:
                    zf.write(f, rel)
                    n_embedded += 1
                except OSError as e:
                    skipped.append((f"{rel} (read failed: {e})", size))
            all_skipped = skipped + previous_skipped
            if all_skipped:
                # The record of the gap, inside the archive itself.
                lines = [
                    "WinRE evidence export — NOT EMBEDDED",
                    "",
                    f"pack   : {sha}",
                    f"root   : {root}",
                    f"cap    : {cap:,} bytes per file",
                    f"count  : {len(all_skipped)} file(s) are NOT in this archive",
                    "",
                    "Files over the per-file cap exist in the evidence pack on",
                    "the control plane. They were left out only because of their size -",
                    "NOT because they are absent, empty, or unimportant.",
                ]
                if previous_skipped:
                    lines += [
                        "",
                        f"Archived previous_runs files ({len(previous_skipped)}) are "
                        "excluded by export policy: they are historical, untrusted",
                        "evidence and are not part of the current pack.",
                    ]
                lines += ["", f"{'size':>15}  path"]
                for rel, size in sorted(all_skipped, key=lambda x: -x[1]):
                    lines.append(f"{size:>15,}  {rel}")
                lines += [
                    "",
                    "To obtain over-cap files, copy them from the pack",
                    "directory above directly, or raise WINRE_EXPORT_SIZE_CAP",
                    "and re-export. previous_runs are intentionally omitted.",
                ]
                zf.writestr("EXPORT-NOT-EMBEDDED.txt", "\n".join(lines) + "\n")
        buf.seek(0)
        skipped = skipped + previous_skipped
        tag = (mode or (root.name if root.name in MODES else "pack"))
        resp = Response(buf.getvalue(), mimetype="application/zip",
                        headers={"Content-Disposition":
                                 f"attachment; filename=winre-{sha[:16]}-{tag}.zip"})
        resp.headers["X-WinRE-Export-Embedded"] = str(n_embedded)
        resp.headers["X-WinRE-Export-Skipped"] = str(len(skipped))
        resp.headers["X-WinRE-Export-Skipped-Bytes"] = str(
            sum(s for _, s in skipped if s > 0))
        return resp

    @app.route("/packs/<sha>/<stage>/<fname>")
    def pack_file(sha: str, stage: str, fname: str):
        from flask import Response, abort
        # Path-traversal guard: all segments must be plain names, and the
        # resolved path must stay inside the pack's stage directory.
        for seg in (sha, stage, fname):
            if not seg or seg in (".", "..") or "/" in seg or "\\" in seg:
                abort(400, "invalid path segment")
        if not _valid_sha(sha):
            abort(400, "invalid sha")
        section = _section_root_or_none(sha, request.args.get("mode"))
        if stage in MODES and (LOGS_DIR / sha / stage).is_dir():
            # Allow direct mode-root reads like /packs/<sha>/dynamic/findings.json
            # or /packs/<sha>/agentic/findings.json while keeping traversal airtight.
            base = (LOGS_DIR / sha / stage).resolve()
            if section is not None and stage == section.name and (section / stage / fname).is_file():
                base = (section / stage).resolve()
        else:
            if section is None:
                return jsonify({"error": "not found"}), 404
            section = section.resolve()
            # "_pack" = the section root itself (root-level artifacts:
            # audit.json, composite.json, execution_plan.json — 2026-11-07
            # review F6). The containment check below still applies.
            base = section if stage == "_pack" else (section / stage).resolve()
        d = (base / fname).resolve()
        try:
            d.relative_to(base)
        except ValueError:
            abort(400, "path escapes pack directory")
        if not d.is_file():
            return jsonify({"error": "not found"}), 404
        # ?download=1 streams the whole file as an attachment (large CSV/pcap
        # logs). Inline view is capped at 64KB with ?offset= for paging.
        if request.args.get("download") == "1":
            def _stream():
                with d.open("rb") as fh:
                    while True:
                        chunk = fh.read(65536)
                        if not chunk:
                            break
                        yield chunk
            return Response(_stream(), mimetype="application/octet-stream",
                            headers={"Content-Disposition":
                                     f"attachment; filename={fname}"})
        try:
            offset = max(0, int(request.args.get("offset", "0")))
        except ValueError:
            offset = 0
        size = d.stat().st_size
        cap = 65536
        with d.open("rb") as fh:
            fh.seek(offset)
            chunk = fh.read(cap + 1)
        truncated = len(chunk) > cap
        text = chunk[:cap].decode("utf-8", errors="replace")
        return jsonify({"sha": sha, "stage": stage, "file": fname,
                        "size": size, "offset": offset,
                        "truncated": truncated,
                        "next_offset": offset + cap if truncated else None,
                        "text": text})

    @app.route("/packs/<sha>/previous_runs/<archive>/<path:fname>")
    def pack_previous_run_file(sha: str, archive: str, fname: str):
        from flask import Response, abort
        if not _valid_sha(sha):
            abort(400, "invalid sha")
        for seg in (sha, archive):
            if not seg or seg in (".", "..") or "/" in seg or "\\" in seg:
                abort(400, "invalid path segment")
        if not fname or fname in (".", "..") or ".." in fname.replace("\\", "/").split("/"):
            abort(400, "invalid path segment")
        section_raw = _section_root_or_none(sha, request.args.get("mode"))
        if section_raw is None:
            return jsonify({"error": "not found"}), 404
        section = section_raw.resolve()
        base = (section / "previous_runs" / archive).resolve()
        d = (base / fname).resolve()
        try:
            d.relative_to(base)
        except ValueError:
            abort(400, "path escapes pack directory")
        if not d.is_file():
            return jsonify({"error": "not found"}), 404
        if request.args.get("download") == "1":
            def _stream():
                with d.open("rb") as fh:
                    while True:
                        chunk = fh.read(65536)
                        if not chunk:
                            break
                        yield chunk
            return Response(_stream(), mimetype="application/octet-stream",
                            headers={"Content-Disposition":
                                     f"attachment; filename={Path(fname).name}"})
        try:
            offset = max(0, int(request.args.get("offset", "0")))
        except ValueError:
            offset = 0
        size = d.stat().st_size
        cap = 65536
        with d.open("rb") as fh:
            fh.seek(offset)
            chunk = fh.read(cap + 1)
        truncated = len(chunk) > cap
        text = chunk[:cap].decode("utf-8", errors="replace")
        return jsonify({"sha": sha, "archive": archive, "file": fname,
                        "size": size, "offset": offset,
                        "truncated": truncated,
                        "next_offset": offset + cap if truncated else None,
                        "text": text})

    @app.route("/mcp")
    def mcp():
        return render_template("mcp.html", health=_vm_health_cached())

    @app.route("/settings")
    def settings():
        """Config state (read-only; secrets masked, never shown)."""
        import os as _os
        from winre import envfile as _env  # noqa: F401  (ensures .env loaded)
        from winre import llm_client as _llm
        from winre import snapshot_gate as _sg
        active_files = _env.active_env_files()
        env_path = active_files[0] if active_files else (REPO / "config" / "llm.env")
        cfg = {
            "flare": {
                "host": _os.environ.get("FLARE_HOST", "(set FLARE_HOST)"),
                "port": _os.environ.get("FLARE_SSH_PORT", "22"),
                "user": _os.environ.get("FLARE_USER", "FLARE-VM"),
                "key": _os.environ.get("FLARE_SSH_KEY", "~/.ssh/<your-key>"),
            },
            "llm": {
                "base_url": _os.environ.get("WINRE_LLM_BASE_URL", ""),
                # the RESOLVED default, via the one resolver: reading
                # WINRE_LLM_MODEL here rendered "-" whenever the shipped
                # .env left it blank while the routing table twenty lines
                # below correctly said "local" - the page contradicted
                # itself and the resolver (code audit 2026-09-28).
                "model": _llm_default_model(),
                "roles": _llm_roles_view(),
                "reasoning": _os.environ.get("WINRE_LLM_REASONING", ""),
                "context_tokens": _llm.context_window_tokens(),
                "max_output_tokens": _llm.default_max_output_tokens(),
                "key_set": bool(_os.environ.get("WINRE_LLM_API_KEY")),
            },
            "reviewer": _llm.reviewer_config(),
            "gate": {
                "mode": _sg.mode(),
                "marker_path": _sg.MARKER,
                "hypervisor": _sg.hypervisor_cfg(),
            },
            "env_file": {"path": str(env_path), "present": env_path.is_file()},
            "logs_dir": str(LOGS_DIR),
            "ghidra_heap": _os.environ.get("GHIDRA_HEADLESS_MAXMEM", "(ghidra default 2G)"),
        }
        cfg["reviewer"] = {
            "model": cfg["reviewer"]["model"],
            "base_url": cfg["reviewer"]["base_url"],
            "key_set": bool(cfg["reviewer"]["key_set"]),
            "is_independent": bool(cfg["reviewer"]["is_independent"]),
            "independence_note": cfg["reviewer"]["independence_note"],
            "configured_override": bool(cfg["reviewer"]["configured_override"]),
        }
        llm_ok = False
        try:
            from winre import llm_client
            llm_ok = llm_client.available()
        except Exception:
            pass
        return render_template("settings.html", cfg=cfg, llm_ok=llm_ok)

    @app.route("/api/settings/reviewer/test", methods=["POST"])
    def test_reviewer():
        """Non-destructive 1-token ping to the configured claim reviewer."""
        from winre import llm_client as _llm
        rc = _llm.reviewer_config()
        try:
            _llm._post("/chat/completions", {
                "model": rc["model"],
                "messages": [{"role": "user", "content": "ping"}],
                "max_tokens": 1,
                **_llm._reasoning_field(rc["base_url"]),
            }, timeout=15, base_url=rc["base_url"], api_key=rc["api_key"])
            return jsonify({
                "ok": True,
                "model": rc["model"],
                "is_independent": bool(rc["is_independent"]),
                "independence_note": rc["independence_note"],
            })
        except Exception as exc:
            return jsonify({
                "ok": False,
                "model": rc["model"],
                "is_independent": bool(rc["is_independent"]),
                "error": f"{type(exc).__name__}: {str(exc)[:180]}",
            }), 502

    @app.route("/help")
    def help_page():
        """Render the pipeline doc as HTML with a stdlib fallback."""
        src_path = REPO / "docs" / "PIPELINE.md"
        try:
            src = src_path.read_text(encoding="utf-8")
        except Exception as e:  # noqa: BLE001
            return render_template("help.html", body=f"<p class='muted'>docs unavailable: {e}</p>")
        try:
            import markdown as _md
            html = _md.markdown(src, extensions=["tables", "fenced_code"])
        except ImportError:
            html = _render_markdown_fallback(src)
        return render_template("help.html", body=html)

    @app.context_processor
    def _inject_globals():
        return {"winre_version": _winre_version()}

    # ── Error pages (no stack traces, no raw paths) ─────────────────────
    @app.errorhandler(404)
    def nf(e):
        return render_template("error.html", code=404,
                               title="Not found",
                               hint="The page or pack does not exist. "
                                    "It may have been removed."), 404

    @app.errorhandler(500)
    def ise(e):
        return render_template("error.html", code=500,
                               title="Internal error",
                               hint="The console hit an unexpected error. "
                                    "Check the console log on the host."), 500

    return app


def _render_markdown_fallback(src: str) -> str:
    """Safe HTML renderer for docs/PIPELINE.md when python-markdown is absent.

    Handles headings, paragraphs (joining single-newline wraps), blockquotes,
    unordered lists, fenced code blocks (no leading blank line), pipe tables,
    inline code, bold, and safe links.
    """
    import html as _html
    import re as _re

    def _inline(text: str) -> str:
        s = _html.escape(text)
        # Protect inline code first so markdown inside backticks stays literal.
        codes: list[str] = []

        def _save_code(m: _re.Match) -> str:
            codes.append(f"<code>{m.group(1)}</code>")
            return f"\x00CODE{len(codes) - 1}\x00"

        s = _re.sub(r"`([^`]+)`", _save_code, s)
        s = _re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)

        def _mk_link(m: _re.Match) -> str:
            label, href = m.group(1), m.group(2).strip()
            if href.startswith(("http://", "https://", "/")):
                return f'<a href="{href}" target="_blank" rel="noopener">{label}</a>'
            return f'<span class="tx1">{label}</span>'

        s = _re.sub(r"\[([^\]]+)\]\(([^)]+)\)", _mk_link, s)
        for idx, tag in enumerate(codes):
            s = s.replace(f"\x00CODE{idx}\x00", tag)
        return s

    def _split_table_row(row: str) -> list[str]:
        return [c.strip() for c in row.strip().strip("|").split("|")]

    lines = src.splitlines()
    out: list[str] = []
    para_buf: list[str] = []
    quote_buf: list[str] = []
    code_buf: list[str] = []
    in_code = False
    in_ul = False
    i = 0

    def _flush_para() -> None:
        if para_buf:
            out.append(f"<p>{_inline(' '.join(para_buf))}</p>")
            para_buf.clear()

    def _flush_quote() -> None:
        if quote_buf:
            out.append(f"<blockquote><p>{_inline(' '.join(quote_buf))}</p></blockquote>")
            quote_buf.clear()

    def _flush_ul() -> None:
        nonlocal in_ul
        if in_ul:
            out.append("</ul>")
            in_ul = False

    while i < len(lines):
        raw = lines[i]
        line = raw.rstrip()
        stripped = line.strip()
        if stripped.startswith("```"):
            _flush_para()
            _flush_quote()
            _flush_ul()
            if in_code:
                # Strip leading blank line inside code fences
                while code_buf and not code_buf[0].strip():
                    code_buf.pop(0)
                out.append("<pre><code>" + "\n".join(code_buf) + "</code></pre>")
                code_buf.clear()
                in_code = False
            else:
                in_code = True
            i += 1
            continue
        if in_code:
            code_buf.append(_html.escape(line))
            i += 1
            continue
        if not stripped:
            _flush_para()
            _flush_quote()
            _flush_ul()
            i += 1
            continue
        # Pipe table detection (header row + separator row)
        if (stripped.startswith("|") and i + 1 < len(lines)
                and _re.match(r"^\s*\|[\s:\-|]+\|\s*$", lines[i + 1])):
            _flush_para()
            _flush_quote()
            _flush_ul()
            headers = _split_table_row(stripped)
            i += 2
            rows: list[list[str]] = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append(_split_table_row(lines[i]))
                i += 1
            thtml = ['<div class="table-wrap"><table><thead><tr>']
            thtml.extend(f"<th>{_inline(h)}</th>" for h in headers)
            thtml.append("</tr></thead><tbody>")
            for r in rows:
                thtml.append("<tr>")
                for c in r:
                    thtml.append(f"<td>{_inline(c)}</td>")
                thtml.append("</tr>")
            thtml.append("</tbody></table></div>")
            out.append("".join(thtml))
            continue
        if stripped.startswith(">"):
            _flush_para()
            _flush_ul()
            quote_buf.append(stripped.lstrip(">").strip())
            i += 1
            continue
        if stripped.startswith("#"):
            _flush_para()
            _flush_quote()
            _flush_ul()
            lvl = min(4, len(stripped) - len(stripped.lstrip("#")))
            txt = _inline(stripped[lvl:].strip())
            out.append(f"<h{lvl}>{txt}</h{lvl}>")
            i += 1
            continue
        if stripped.startswith(("- ", "* ")):
            _flush_para()
            _flush_quote()
            if not in_ul:
                out.append("<ul>")
                in_ul = True
            out.append(f"<li>{_inline(stripped[2:].strip())}</li>")
            i += 1
            continue
        _flush_quote()
        _flush_ul()
        para_buf.append(stripped)
        i += 1

    _flush_para()
    _flush_quote()
    _flush_ul()
    if in_code:
        while code_buf and not code_buf[0].strip():
            code_buf.pop(0)
        out.append("<pre><code>" + "\n".join(code_buf) + "</code></pre>")
    return "\n".join(out)


def _winre_version() -> str:
    try:
        from .. import __version__
        return __version__
    except ImportError:
        try:
            from winre import __version__
            return __version__
        except ImportError:
            return "4.0.0"


def main() -> int:
    ap = argparse.ArgumentParser(description="WinRE UI console (control plane)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {_winre_version()}")
    ap.add_argument("--port", type=int, default=5001)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    app = create_app()
    print(f"[winre-ui] serving on http://{args.host}:{args.port} "
          f"(evidence: {LOGS_DIR})", flush=True)
    app.run(host=args.host, port=args.port, debug=False, use_reloader=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
