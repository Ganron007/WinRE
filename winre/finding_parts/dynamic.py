"""winre.finding_parts.dynamic — submodule of winre.findings (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403

def _read(path: Path) -> dict | list | None:
    """utf-8-sig: the VM writes these with a BOM and json.loads then fails,
    which silently turned every read into None."""
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text("utf-8-sig", errors="replace"))
    except Exception:
        return None


def _norm(p: str) -> str:
    return (p or "").replace("/", "\\").lower()


def _bpb(v) -> float | None:
    """Malcat entropy -> bits per byte. The VM reports it x 32 in a 0-255 int."""
    return round(v / _ENTROPY_SCALE, 3) if isinstance(v, (int, float)) else None


def _sample_path(dyn_dir: Path) -> str | None:
    """The sample's own path, from the job log the VM wrote.

    Without this the sample's own file in C:\\samples\\ counts as a drop and
    every run reports a self-infection.
    """
    log = dyn_dir / "job.log"
    if not log.is_file():
        return None
    try:
        txt = log.read_text("utf-8", errors="replace")
    except Exception:
        return None
    # the job log prefixes every line with a timestamp, so the name is not
    # at the start of the line
    m = re.search(r"(?m)sample=(\S.*)$", txt)
    return _norm(m.group(1).strip()) if m else None


def _classify_path(p: str, sample: str | None = None) -> str | None:
    """drop | device | system-load | other, for a path Frida saw in the SAMPLE.

    Only Frida's decoded_paths are sample-attributable: Frida hooks the sample
    process. Procmon's counts are window-wide totals for every process on the
    VM, so `drop_file: 3886` means 3886 write events happened on the box - not
    that this sample dropped 3886 files. Presenting those as sample behaviour
    would be inventing evidence.
    """
    low = _norm(p)
    if not low or low == sample:
        return None
    if low.startswith("\\\\.\\") or low.startswith("\\device\\"):
        return "device"
    if low.startswith(_SYSTEM_DIRS):
        return "system-load"
    if low.endswith(_EXE_STEMS):
        return "drop"
    return "other"


def _host_tools() -> dict:
    """Which tools the analysis plane can actually use on THIS box.

    W2/host-provisioning: this used to be `shutil.which(name)` for four names,
    which is wrong in both directions and sent a reviewer down the wrong path:

      * yara is normally a LIBRARY on the analysis host (yara-python, imported
        as `yara`), not an executable on PATH. `which("yara")` therefore reports
        "not installed" while yara-python is present and working.
      * floss is likewise usually the pip package. And capa - which the static
        findings weight heavily - was never checked at all.
      * It says nothing about WHERE it looked, so a limitation reads as "this
        tool does not exist" rather than "this tool is not on the box that runs
        the analysis". The FlareVM has yara-x at C:/Tools/yara-x\\yr.exe and 57
        curated rules at C:/Tools/yara-rules; the analysis plane cannot use them
        because the VM is dirty after a detonation.

    So: probe by IMPORT for the Python tools, by PATH for the binaries, and
    record the rules directory separately - `ops/provision_host.ps1` is what
    fills these in.
    """
    import importlib
    import shutil

    out: dict = {}
    for t in ("tshark", "strings", "7z"):
        out[t] = bool(shutil.which(t) or shutil.which(t + ".exe"))
    # python modules: importability is the real test
    for mod in ("yara", "floss", "capa"):
        try:
            importlib.import_module(mod)
            out[mod] = True
        except Exception:
            out[mod] = False
    rules = _yara_rules_dir()
    out["yara_rules"] = bool(rules)
    out["yara_rules_dir"] = str(rules) if rules else None
    return out


def _yara_rules_dir() -> "Path | None":
    """The curated rule set on this box, if any.

    `ops/provision_host.ps1` stages it from the FlareVM (which holds the
    authority copy at C:/Tools/yara-rules). An env override wins so a host that
    keeps rules elsewhere does not need a code change.
    """
    import os
    from pathlib import Path as _P
    env = os.environ.get("WINRE_YARA_RULES")
    for cand in ([_P(env)] if env else []) + [
            _P("C:/Tools/yara-rules"), _P("C:/yara-rules"),
            _P(__file__).resolve().parents[2] / "yara-rules"]:
        try:
            if cand.is_dir() and any(cand.rglob("*.yar*")):
                return cand
        except OSError:
            continue
    return None


def _frame(mode: str, sha: str, **kw) -> dict:
    return {"schema": SCHEMA, "mode": mode, "sha256": sha, **kw}


def _verdict(level: str, confidence: str, basis: list[str],
             source: str = "deterministic") -> dict:
    # basis is deduped and order-preserved: it is the audit trail
    seen, out = set(), []
    for b in basis:
        if b and b not in seen:
            seen.add(b)
            out.append(b)
    return {"level": level, "confidence": confidence, "basis": out,
            "source": source}


def dynamic_findings(dyn_dir: Path, *, sha: str = "",
                     run_meta: dict | None = None) -> dict:
    """Findings from a detonation's PULLED evidence.

    Reads what the VM collected (frida summary, procmon summary, network
    intel, the job's window/gate record, the memory inventory) and derives
    facts. Does not execute procdump or cdb - those are VM-side and belong to
    the evidence plane.
    """
    basis: list[str] = []
    limitations: list[str] = []
    used: list[str] = []
    findings: dict = {}

    # the stage dir for every mode: <mode_root>/dynamic/
    dyn_dir = Path(dyn_dir) / "dynamic"
    job = _read(dyn_dir / "META.job.json") or {}
    if job:
        used.append("META.job.json")
    else:
        # A timeout can kill the PowerShell job before it writes its terminal
        # META.job.json, while the host orchestrator still writes META.json
        # with the observed sample PID and detonation status. This is a
        # run-scoped fallback, not a substitute for the required collectors.
        job = _read(dyn_dir / "META.json") or {}
        if job:
            used.append("META.json")
    stage_status = run_meta or _read(dyn_dir / "STAGE.json") or {}
    fs = _read(dyn_dir / "frida_summary.json") or {}
    ps = _read(dyn_dir / "procmon_summary.json") or {}
    ni = _read(dyn_dir / "network_intel.json") or {}
    ed = _read(dyn_dir / "emu_diff.json") or {}
    pm = _read(dyn_dir / "post_mortem.json") or {}
    ntdll = pm.get("ntdll_integrity") or {}
    pa = _read(dyn_dir / "post_analysis.json") or {}
    off_ntdll = (_read(dyn_dir / "ntdll_integrity.json")
                 or (pa.get("ntdll_integrity") if isinstance(pa, dict) else None)
                 or {})
    windbg = _read(dyn_dir / "windbg_analysis.json") or {}
    if windbg:
        used.append("windbg_analysis.json")
    if isinstance(off_ntdll, dict) and off_ntdll:
        used.append("ntdll_integrity.json"
                    if (dyn_dir / "ntdll_integrity.json").is_file()
                    else "post_analysis.json")
        findings["ntdll_integrity"] = off_ntdll
        st = off_ntdll.get("status")
        if st == "tampered":
            limitations.append(
                off_ntdll.get("note")
                or "off-box dump comparison detected tampered ntdll image bytes")
        elif st != "intact" and ntdll.get("status") == "deferred_to_control_plane":
            limitations.append(
                off_ntdll.get("note")
                or "off-box ntdll integrity check did not complete")
    elif ntdll.get("status") == "deferred_to_control_plane":
        limitations.append(
            "loaded ntdll integrity comparison was deferred because the VM is "
            "not a trusted analysis host; no off-box comparison is available yet")

    # --- did it even run? ------------------------------------------------
    # Also recognize short-lived binaries that exited normally under Frida or
    # Procmon (e.g. whoami.exe exiting before Frida's attach completed) so we
    # never falsely claim "the detonation never spawned the sample process".
    _frida_attempted_spawn = bool(
        fs.get("status") in ("ok", "completed")
        or fs.get("calls")
        or (isinstance(job.get("window"), dict) and job["window"].get("effective_s"))
        or "ProcessNotFoundError" in str(stage_status.get("error") or "")
        or "ProcessNotFoundError" in str(job.get("error") or "")
    )
    ran = bool(job.get("sample_pid") or job.get("detonation_ran")
               or stage_status.get("sample_pid")
               or stage_status.get("detonation_ran")
               or (isinstance(ps, dict) and ps.get("sample_pids")))
    short_lived_exit = bool(not ran and _frida_attempted_spawn and (
        "ProcessNotFoundError" in str(stage_status.get("error") or "")
        or "ProcessNotFoundError" in str(job.get("error") or "")
    ))
    if short_lived_exit:
        ran = True
        limitations.append(
            "short-lived sample exited before Frida finished attaching; "
            "process lifecycle completed rapidly with no observed persistence or drops")
    transfer = stage_status.get("transfer")
    transfer_incomplete = (
        (isinstance(transfer, dict) and transfer.get("complete") is False)
        or job.get("job_timeout") is True
        or stage_status.get("job_timeout") is True
        or (ran and not short_lived_exit and stage_status.get("ok") is False))
    if not ran:
        limitations.append(
            "the detonation never spawned the sample process - the findings "
            "below are instrumentation-only and cannot speak to behaviour")
    elif transfer_incomplete:
        limitations.append(
            "the sample process was observed, but current-run collection or "
            "evidence transfer was incomplete; behavior findings are not "
            "promoted")
    loader = job.get("loader") or "direct"
    if loader == "rundll32":
        basis.append(f"loader:rundll32:{job.get('loader_entry')}")

    # --- sample-attributable paths (Frida hooks the sample process) -------
    #
    # W1 (RevAI review 2026-10-08): AN OPEN IS NOT A DROP.
    #
    # decoded_paths is a flat list of strings, so this loop could not tell a
    # CreateFileW(..., GENERIC_READ) from one opened GENERIC_WRITE. Every
    # observed open of an .exe therefore became `drop:` and, alone, a
    # malicious/high verdict - including a plain read of a file in the
    # analyst's own Downloads folder. Reading is not an intent to plant.
    #
    # The tracer records the access mask now (tools/frida_api_trace.py) and the
    # summary keeps it (summarize_dynamic.py -> file_events), so a drop needs
    # POSITIVE write evidence. Where a pack predates that recording there is no
    # proof, and an unproven path is reported as an OBSERVATION under
    # unverified_opens - visible, citable, and never counted as a drop.
    own = _sample_path(dyn_dir)
    paths = [p for p in (fs.get("decoded_paths") or []) if isinstance(p, str)]

    # path -> {"writes": bool, "reads": bool, "api": str, "access": str}
    prov: dict[str, dict] = {}
    has_provenance = False
    _effects = fs.get("file_effects")
    if isinstance(_effects, dict):
        for ep, ev in _effects.items():
            if not isinstance(ev, dict) or not isinstance(ep, str) or not ep:
                continue
            has_provenance = has_provenance or bool(
                ev.get("write_attempts") or ev.get("read_attempts")
                or ev.get("successful_writes") or ev.get("created_or_truncated")
                or ev.get("open_or_create_ambiguous"))
            prov[ep] = {
                "writes": int(ev.get("successful_writes") or 0) > 0,
                "reads": int(ev.get("read_attempts") or 0) > 0,
                "write_attempts": int(ev.get("write_attempts") or 0),
                "successful_writes": int(ev.get("successful_writes") or 0),
                "created_or_truncated": int(ev.get("created_or_truncated") or 0),
                "open_or_create_ambiguous": int(
                    ev.get("open_or_create_ambiguous") or 0),
                "bytes_written": int(ev.get("bytes_written") or 0),
                "api": (ev.get("apis") or [None])[0],
                "access": None,
                "event_refs": ev.get("event_refs") or [],
            }
    _events = fs.get("file_events") or []
    if not isinstance(_effects, dict) and not _events:
        # Only invocation-paired raw events can establish a completed effect.
        # Older traces remain observations because they lack return linkage.
        _events = _backfill_provenance(dyn_dir)
    for ev in _events:
        if not isinstance(ev, dict):
            continue
        ep = ev.get("path")
        if not isinstance(ep, str) or not ep:
            continue
        if (ev.get("access") is not None or ev.get("write_intent") is not None
                or ev.get("write_succeeded") is not None):
            has_provenance = True
        rec = prov.setdefault(ep, {"writes": False, "reads": False,
                                   "write_attempts": 0,
                                   "successful_writes": 0,
                                   "created_or_truncated": 0,
                                   "open_or_create_ambiguous": 0,
                                   "bytes_written": 0,
                                   "api": None, "access": None,
                                   "event_refs": []})
        if ev.get("write_intent", ev.get("writes")):
            rec["write_attempts"] += 1
        if ev.get("write_succeeded") is True:
            rec["writes"] = True
            rec["successful_writes"] += 1
            try:
                rec["bytes_written"] += max(0, int(ev.get("bytes_written") or 0))
            except (TypeError, ValueError):
                pass
        if ev.get("effect") == "created_or_truncated":
            rec["created_or_truncated"] += 1
        elif ev.get("effect") == "created_if_absent_or_opened":
            rec["open_or_create_ambiguous"] += 1
        if ev.get("reads"):
            rec["reads"] = True
        rec["api"] = rec["api"] or ev.get("api")
        rec["access"] = rec["access"] or ev.get("access")
        if ev.get("event_ref") and len(rec["event_refs"]) < 50:
            rec["event_refs"].append(ev.get("event_ref"))

    # The evidence is the UNION of both sources, not one of them. A path can be
    # present in file_events and absent from decoded_paths - the summary keeps
    # only 80 sorted unique strings, and the write-family proof can attribute a
    # path the flat list lost. Iterating decoded_paths alone silently deleted
    # any drop whose only proof was a WriteFile to an attributed handle, which
    # is how a strict fix becomes a blind fix.
    seen_paths = set(paths)
    for _p in prov:
        if _p not in seen_paths:
            paths.append(_p)

    drops, created_files, device_writes, system_loads = [], [], [], []
    unverified: list[dict] = []
    for p in paths:
        kind = _classify_path(p, own)
        pv = prov.get(p)
        proven = bool(pv and pv.get("writes"))
        # A path under a system directory is normally a DLL LOAD, but a
        # PROVEN write/create into one (e.g. C:\Program Files\Common
        # Files\System\symsrv.dll) is a drop, not a load. Keeping it under
        # system_loads made a completed payload write invisible to
        # drops/created_files and left the verdict at unknown.
        if kind == "system-load" and pv and (
                pv.get("writes") or pv.get("created_or_truncated")
                or pv.get("write_attempts")):
            kind = "drop"
        if kind == "drop":
            if pv and pv.get("created_or_truncated"):
                created_files.append({
                    "path": p,
                    "successful_create_or_truncate": pv["created_or_truncated"],
                    "successful_writes": pv.get("successful_writes", 0),
                    "bytes_written": pv.get("bytes_written", 0),
                    "event_refs": pv.get("event_refs", []),
                })
            if proven:
                rec = {"path": p, "proven": True,
                       "api": pv.get("api"), "access": pv.get("access"),
                       "successful_writes": pv.get("successful_writes", 0),
                       "bytes_written": pv.get("bytes_written", 0),
                       "event_refs": pv.get("event_refs", [])}
                if any(d in _norm(p) for d in ("\\startup\\", "\\start menu\\")):
                    rec["persistence_location"] = True
                drops.append(rec)
            else:
                # observed, not attributed: recorded, never a drop
                unverified.append({
                    "path": p,
                    "reason": ("created-or-truncated-but-no-successful-write"
                               if (pv or {}).get("created_or_truncated") else
                               "open-or-create-outcome-does-not-prove-creation"
                               if (pv or {}).get("open_or_create_ambiguous") else
                               "opened-for-read" if (pv or {}).get("reads") else
                               "write-attempted-but-completion-unproven"
                               if (pv or {}).get("write_attempts") else
                               "no completed-write evidence recorded"),
                    "api": (pv or {}).get("api"),
                })
        elif kind == "device":
            # \\.\pipe\... is a named pipe, not a raw-device write
            if not _norm(p).startswith("\\\\.\\pipe"):
                if proven:
                    device_writes.append(p)
                else:
                    unverified.append({
                        "path": p,
                        "reason": ("write-attempted-but-completion-unproven"
                                   if (pv or {}).get("write_attempts") else
                                   "no completed-write evidence recorded"),
                        "api": (pv or {}).get("api"),
                    })
        elif kind == "system-load":
            system_loads.append(p)

    # --- Frida registry persistence (RegSetValueExW/A / RegCreateKeyExW) --
    _persist_reg_re = re.compile(
        r"(?i)(?:\\services\\[^\\]+|\\winlogon\\notify|\\shellexecutehooks|"
        r"\\currentversion\\run(?:once)?|\\image file execution options|"
        r"pendingfilerenameoperations)")
    frida_reg_persistence: list[dict] = []
    seen_reg_p: set[str] = set()
    _benign_reg_noise = ("\\services\\clipsvc", "\\services\\sharedaccess\\epoch",
                         "\\services\\w32time", "\\services\\eventlog",
                         "\\services\\netbt", "\\services\\tcpip",
                         "\\policies\\microsoft\\windows nt\\rpc")
    for _rp, _pv in prov.items():
        _rlow = _norm(_rp)
        if not _persist_reg_re.search(_rp):
            continue
        if any(bn in _rlow for bn in _benign_reg_noise):
            continue
        _api_nm = str(_pv.get("api") or "").lower()
        # Treat any registry path captured in file_effects via Reg* APIs OR
        # matching an explicit persistence hive key written by the sample.
        if (_pv.get("writes") or _pv.get("write_attempts")
                or _pv.get("created_or_truncated")
                or _api_nm.startswith("reg")
                or ("\\services\\" in _rlow or "\\winlogon\\notify" in _rlow
                    or "\\shellexecutehooks" in _rlow)):
            if _rlow not in seen_reg_p:
                seen_reg_p.add(_rlow)
                frida_reg_persistence.append({
                    "key": _rp,
                    "api": _pv.get("api"),
                    "write_attempts": _pv.get("write_attempts", 0),
                    "successful_writes": _pv.get("successful_writes", 0),
                    "event_refs": _pv.get("event_refs", []),
                })
    findings["frida_registry_persistence"] = frida_reg_persistence
    for _frp in frida_reg_persistence[:10]:
        _kstem = _frp["key"].replace("/", "\\").rsplit("\\", 1)[-1][:32]
        basis.append(f"reg-persistence:{_kstem}")

    # Completed file effects are cited, but do not independently establish
    # malicious intent. File-write-only evidence is capped at suspicious.
    for d in drops:
        basis.append("file-write:" + Path(d["path"].replace("\\", "/")).stem[:24])
        if d.get("persistence_location"):
            basis.append("persistence-location-write:startup-path")

    if unverified:
        limitations.append(
            f"{len(unverified)} path(s) looked like a drop by shape but carry "
            "no completed-write proof: they are reported as observations, not "
            "as completed drops. A read or failed write is not evidence of "
            "planting a file.")
    if not has_provenance and paths:
        limitations.append(
            "this pack predates file-access provenance (frida file_events), so "
            "NO path in it can be attributed to a write. Path shape alone is "
            "not sufficient to claim a drop.")
    if fs.get("unmatched_calls"):
        limitations.append(
            f"{fs.get('unmatched_calls')} Frida invocation(s) have no paired "
            "return record; their effects remain unverified.")
    if fs.get("malformed_lines"):
        limitations.append(
            f"{fs.get('malformed_lines')} malformed Frida trace line(s) were "
            "ignored during summary generation.")
    if fs.get("file_events_truncated"):
        limitations.append(
            "the bounded file-event detail list is truncated; full per-path "
            "effect counts are in file_effects and raw invocation records remain "
            "in frida_trace.jsonl.")
    findings["drops"] = drops
    findings["created_files"] = created_files
    findings["file_effect_intent"] = {
        "status": "not_assessed",
        "note": ("A successful file creation/write is an observed effect, not "
                 "by itself proof of malicious intent. Correlate with execution, "
                 "persistence, payload content and sample-attributable context."),
        "completed_write_paths": len(drops),
        "created_or_truncated_paths": len(created_files),
    }
    findings["unverified_opens"] = unverified[:60]
    findings["device_writes"] = device_writes
    findings["system_loads"] = len(system_loads)
    findings["file_provenance"] = {
        "available": has_provenance,
        "events": len(prov),
        "proven_writes": sum(1 for v in prov.values() if v.get("writes")),
        "write_attempts": sum(v.get("write_attempts", 0) for v in prov.values()),
        "successful_writes": sum(v.get("successful_writes", 0)
                                  for v in prov.values()),
        "created_or_truncated": sum(v.get("created_or_truncated", 0)
                                     for v in prov.values()),
    }
    hook_coverage = fs.get("hook_coverage") or {"status": "unreported"}
    findings["frida_coverage"] = hook_coverage
    if hook_coverage.get("status") != "reported":
        limitations.append(
            "Frida hook installation coverage is unreported; observed-call "
            "counts alone cannot distinguish no behavior from no active hooks.")
    else:
        if hook_coverage.get("unavailable") or hook_coverage.get("failures"):
            limitations.append(
                "one or more requested Frida hooks were unavailable or failed "
                "to install; see frida_coverage for the exact exports/errors.")
        if (hook_coverage.get("installed")
                and not hook_coverage.get("apis_fired")):
            limitations.append(
                "Frida installed the requested hooks but observed no calls in "
                "the capture window; this does not prove the behavior is absent.")
        if hook_coverage.get("call_limit_reached"):
            limitations.append(
                "the Frida call limit was reached; later behavior may be absent "
                "from the trace.")

    # --- system-wide context (NOT sample-attributable) --------------------
    cat = (ps.get("persistence") or {}) if isinstance(ps, dict) else {}
    persistence = []
    for kind, rec in (cat.items() if isinstance(cat, dict) else []):
        try:
            n = int((rec or {}).get("count") or 0)
        except (TypeError, ValueError):
            n = 0
        persistence.append({"kind": kind, "label": (rec or {}).get("label"),
                            "count": n,
                            "scope": "system-wide (Procmon sees every "
                                     "process in the window, not just the "
                                     "sample)"})
    findings["persistence"] = persistence
    findings["persistence_note"] = (
        "Procmon counts are window-wide event totals for the whole VM. They "
        "are context, not sample behaviour; only Frida's decoded_paths are "
        "sample-attributable.")
    findings["process_spawns"] = ps.get("process_spawns") if isinstance(ps, dict) else None
    findings["process_spawns_scope"] = (
        "system-wide Procmon count; no sample process attribution")
    if isinstance(ps, dict) and ps.get("sample_pids"):
        findings["sample_process_spawns"] = ps.get("sample_process_spawns")
        findings["sample_persistence"] = [
            {"kind": k, "label": (rec or {}).get("label"),
             "count": int((rec or {}).get("count") or 0)}
            for k, rec in (ps.get("sample_persistence") or {}).items()
            if isinstance(rec, dict)
        ]

    # --- network ---------------------------------------------------------
    net = {"c2": [], "leads": [], "beacons": [], "pcaps": [],
           "pcap_deep_dive": "not-run"}
    raw_endpoints = fs.get("network_endpoints") or []
    if isinstance(raw_endpoints, list):
        endpoints = [e for e in raw_endpoints if isinstance(e, dict)]
    else:
        endpoints = []
    # Compatibility with both the old singular key and the tracer's emitted
    # sockaddrN keys. Keep these as endpoint observations; they do not, alone,
    # establish process attribution or command-and-control intent.
    if not endpoints:
        for address in (fs.get("sockaddrs") or []):
            if isinstance(address, str) and address:
                endpoints.append({"address": address, "api": None,
                                  "pid": None, "tid": None,
                                  "event_ref": None,
                                  "scope": "legacy-frida-endpoint"})
    net["frida_endpoints"] = endpoints[:500]
    net["frida_endpoint_count"] = int(
        fs.get("network_endpoint_count") or len(endpoints))
    net["frida_endpoints_truncated"] = bool(
        fs.get("network_endpoints_truncated") or len(endpoints) > 500)
    net["frida_endpoint_scope"] = (
        "sample-process API observation; caller/module attribution and complete "
        "network-instrumentation coverage are not established by this field")
    ba = (ni.get("beacon_analysis") or {}) if isinstance(ni, dict) else {}
    # Beacon candidates are currently derived from VM-wide capture. Keep the
    # observations, but do not attribute them to the sample or let them vote
    # on the verdict until the flow-to-process contract exists (A2/A3).
    net["beacons"] = ba.get("beacons") or []
    net["beacon_scope"] = "vm-wide capture; sample process/flow ownership unresolved"

    # Preserve exact source fields for VM-wide packet-capture leads. A host
    # observed in a whole-guest capture is not proof that the sample resolved
    # or contacted it.
    seen: dict[str, dict[str, set[str]]] = {}
    captures = ni.get("captures") or []
    for capture_index, cap in enumerate(captures):
        if not isinstance(cap, dict):
            continue
        for observation_index, q in enumerate(cap.get("dns_queries") or []):
            if isinstance(q, str) and q.strip():
                row = seen.setdefault(q.strip().lower(), {
                    "observed_as": set(), "evidence_refs": set()})
                row["observed_as"].add("dns")
                row["evidence_refs"].add(
                    f"dynamic/network_intel.json#$.captures[{capture_index}].dns_queries[{observation_index}]")
        for observation_index, h in enumerate(cap.get("tls_sni") or []):
            if isinstance(h, str) and h.strip():
                row = seen.setdefault(h.strip().lower(), {
                    "observed_as": set(), "evidence_refs": set()})
                row["observed_as"].add("tls-sni")
                row["evidence_refs"].add(
                    f"dynamic/network_intel.json#$.captures[{capture_index}].tls_sni[{observation_index}]")
        for observation_index, line in enumerate(cap.get("http_requests") or []):
            # tshark -T fields: host, method, uri
            host = str(line).split("\t")[0].strip().lower()
            if host:
                row = seen.setdefault(host, {
                    "observed_as": set(), "evidence_refs": set()})
                row["observed_as"].add("http")
                row["evidence_refs"].add(
                    f"dynamic/network_intel.json#$.captures[{capture_index}].http_requests[{observation_index}]")
        net["pcaps"].extend(cap.get("pcap") and [cap["pcap"]] or [])

    for host, observation in sorted(seen.items()):
        if not _looks_like_c2(host):
            continue
        # network_intel is tshark over the whole guest. DNS/HTTP/SNI/beacon
        # presence has no process association, so communication semantics do
        # not justify the phrase "the sample sent" or a C2 verdict.
        net["leads"].append({
            "host": host, "observed_as": sorted(observation["observed_as"]),
            "scope": "vm-wide-pcap", "attribution": "unresolved",
            "status": "unattributed network observation; not promoted to C2",
            "evidence_refs": sorted(observation["evidence_refs"]),
        })
    net["leads"] = net["leads"][:80]
    net["lead_note"] = (
        "The current pcap is VM-wide. These are network observations with no "
        "process/flow owner; they are leads, not sample contacts or C2. "
        "Promotion requires attributable process/flow evidence and intent.")
    net["pcap_deep_dive"] = _pcap_status(ni)
    findings["network"] = net
    for c in net["c2"]:
        basis.append(f"c2:{c['host']}")
    if net["beacons"]:
        limitations.append(
            "beacon candidates are derived from VM-wide pcap and are not "
            "attributed to this sample; they do not raise the verdict")

    # --- injection / memory ops ------------------------------------------
    apis = {str(a).casefold(): n for a, n in (fs.get("top_apis") or [])}
    remote_alloc_api = bool(apis.get("virtualallocex"))
    wrote_remote = any(apis.get(name) for name in
                       ("writeprocessmemory", "ntwritevirtualmemory"))
    executed_remote = any(apis.get(name) for name in
                          ("createremotethread", "ntcreatethreadex",
                           "queueuserapc"))
    # A plain VirtualAlloc is routine heap allocation in the current process.
    # It is useful behavioral evidence, but does not establish process
    # injection. Keep all memory APIs visible and require remote-write plus
    # remote-execution evidence before calling the behavior an injection chain.
    memory_apis = [name for name in (
        "virtualalloc", "virtualallocex", "ntallocatememory",
        "writeprocessmemory", "ntwritevirtualmemory",
        "createremotethread", "ntcreatethreadex", "queueuserapc")
        if apis.get(name)]
    findings["memory_activity"] = {
        "apis": memory_apis,
        "remote_allocation_api_observed": remote_alloc_api,
        "remote_write_api_observed": wrote_remote,
        "remote_execution_api_observed": executed_remote,
        "scope": "API presence in sample-attributed Frida summary; targets not resolved",
    }
    chain = []
    if remote_alloc_api:
        chain.append("VirtualAllocEx")
    if wrote_remote:
        chain.append("WriteProcessMemory/NtWriteVirtualMemory")
    if executed_remote:
        chain.append("CreateRemoteThread/NtCreateThreadEx/QueueUserAPC")
    injection_confirmed = wrote_remote and executed_remote
    findings["injection"] = (
        [{"chain": chain, "evidence": "frida top_apis",
          "confidence": "medium",
          "limitation": "target process and call success are unresolved"}]
        if injection_confirmed else [])
    # A verdict-driving injection claim requires cross-process write and
    # execution primitives; a generic allocation or one API remains a lead.
    if injection_confirmed:
        basis.append("injection:" + "+".join(chain))

    # --- device writes (a wiper) ------------------------------------------
    # sample-attributable only: Frida hooks the sample, so a raw-device open
    # here is the sample reaching past the filesystem. Named pipes
    # (\\.\pipe\...) are IPC, not raw devices, and are excluded above.
    findings["device_writes"] = device_writes
    for d in device_writes[:3]:
        basis.append("device:" + d)

    # --- classified memory inventory + bounded triage ---------------------
    mem_dir = dyn_dir / "memory"
    root_mode = Path(dyn_dir).parent
    try:
        from ..memory_classifier import discover_artifacts, load_memory_manifest
        memory_manifest = load_memory_manifest(dyn_dir)
        if not isinstance(memory_manifest, dict):
            deep_doc = _read(root_mode / "deep" / "deep.json") or {}
            memory_manifest = discover_artifacts(
                root_mode, dyn_dir, deep=deep_doc if isinstance(deep_doc, dict) else {})
        mem_minidumps = memory_manifest.get("memory_minidumps") or []
        unpacked_pes = memory_manifest.get("unpacked_pe_dumps") or []
        shellcode_blobs = memory_manifest.get("shellcode_blobs") or []
        excluded_mem = memory_manifest.get("excluded_artifacts") or []
    except Exception:
        memory_manifest = {}
        mem_minidumps = unpacked_pes = shellcode_blobs = excluded_mem = []
        if mem_dir.is_dir():
            all_dmp = list(mem_dir.rglob("*.dmp"))
            mem_minidumps = [{"path": str(f), "size_bytes": f.stat().st_size}
                             for f in all_dmp]
    dumps = [Path(str(r.get("path") or "")) for r in mem_minidumps
             if str(r.get("path") or "")]
    mh = (pm.get("memory_harvest") or {}) if isinstance(pm, dict) else {}
    pe_sieve_findings = None
    if mem_dir.is_dir():
        # Prefer the classified manifest's summary; fall back to direct scan
        # reports when an old pack has no manifest.
        pss = memory_manifest.get("pe_sieve_summary") if isinstance(
            memory_manifest, dict) else None
        if isinstance(pss, dict) and int(pss.get("scan_reports_count") or 0) > 0:
            _raw_imp = int(pss.get("raw_implanted_pe")
                           if pss.get("raw_implanted_pe") is not None
                           else (pss.get("implanted_pe") or 0))
            _eff_imp = int(pss.get("effective_implanted_pe")
                           if pss.get("effective_implanted_pe") is not None
                           else _raw_imp)
            _frida_excl = int(pss.get("frida_excluded_pe_count") or 0)
            pe_sieve_findings = {
                "pids_scanned": list(pss.get("pids_scanned") or []),
                "modified_total": int(pss.get("modified") or 0),
                "patched": int(pss.get("patched") or 0),
                "iat_hooked": int(pss.get("iat_hooked") or 0),
                "implanted_pe": _eff_imp,
                "raw_implanted_pe": _raw_imp,
                "effective_implanted_pe": _eff_imp,
                "frida_excluded_pe_count": _frida_excl,
                "implanted_shc": int(pss.get("implanted_shc") or 0),
                "frida_present": bool(pss.get("frida_present")),
                "scan_reports_count": int(pss.get("scan_reports_count") or 0),
                "sources": pss.get("sources") or [],
                "note": ("classified pe-sieve/hollows_hunter summary"
                         if not pss.get("frida_present") else
                         "frida-agent detected in scanned process; Frida agent/symbolizer "
                         f"modules excluded ({_frida_excl} PE(s)) and API hook trampolines "
                         "account for patched/shellcode artifacts unless correlated"),
            }
        else:
            scan_reports = sorted(mem_dir.rglob("scan_report.json"))
            root_report = mem_dir / "pe_sieve_report.json"
            if root_report.is_file():
                scan_reports.append(root_report)
            if scan_reports:
                patched = iat_hooked = implanted_pe = implanted_shc = modified_total = 0
                pids_scanned: list[int] = []
                for sr_path in scan_reports:
                    raw = _read(sr_path)
                    if not isinstance(raw, dict):
                        continue
                    sr = raw.get("scan_report") if isinstance(
                        raw.get("scan_report"), dict) else raw
                    if sr.get("pid") is not None:
                        try:
                            pids_scanned.append(int(sr["pid"]))
                        except (TypeError, ValueError):
                            pass
                    mod = ((sr.get("scanned") or {}).get("modified") or {})
                    modified_total += int(mod.get("total") or 0)
                    patched += int(mod.get("patched") or 0)
                    iat_hooked += int(mod.get("iat_hooked") or 0)
                    implanted_pe += int(mod.get("implanted_pe") or 0)
                    implanted_shc += int(mod.get("implanted_shc") or 0)
                frida_present = any("frida-agent" in f.name.lower()
                                    for f in mem_dir.rglob("*.dll"))
                pe_sieve_findings = {
                    "pids_scanned": pids_scanned,
                    "modified_total": modified_total,
                    "patched": patched,
                    "iat_hooked": iat_hooked,
                    "implanted_pe": implanted_pe,
                    "raw_implanted_pe": implanted_pe,
                    "effective_implanted_pe": implanted_pe,
                    "frida_excluded_pe_count": 0,
                    "implanted_shc": implanted_shc,
                    "frida_present": frida_present,
                    "note": ("frida-agent.dll detected in scanned process; API hook "
                             "trampolines account for patched/shellcode artifacts unless correlated"
                             if frida_present else "scanned process memory anomalies"),
                }
    triage = _triage_dumps(dyn_dir, dumps,
                           memory_manifest=memory_manifest,
                           run_id=(stage_status.get("run_id")
                                   if isinstance(stage_status, dict) else None),
                           sha=sha)
    findings["memory"] = {
        "dumps": len(mem_minidumps),
        "bytes": sum(int(r.get("size_bytes") or 0) for r in mem_minidumps),
        "memory_minidumps": len(mem_minidumps),
        "unpacked_pe_dumps": len(unpacked_pes),
        "shellcode_blobs": len(shellcode_blobs),
        "excluded_artifacts": len(excluded_mem),
        "artifact_counts": {
            "memory_minidumps": len(mem_minidumps),
            "unpacked_pe_dumps": len(unpacked_pes),
            "shellcode_blobs": len(shellcode_blobs),
            "excluded_artifacts": len(excluded_mem),
        },
        "harvest_ok": mh.get("ok"),
        "harvest_reason": mh.get("reason"),
        "windbg_analysis": {
            "status": ("completed" if windbg.get("ok") is True else
                       "not_applicable" if "no dump" in str(
                           windbg.get("skipped") or "").lower() else
                       "unavailable" if windbg.get("skipped") else
                       "failed" if windbg.get("error") else "not_run"),
            "highlights": windbg.get("highlights") or {},
            "analyzer": windbg.get("analyzer"),
            "dump": (Path(str(windbg.get("dump"))).name
                     if windbg.get("dump") else None),
            "reason": windbg.get("skipped") or windbg.get("error"),
        },
        "triage": triage,
        **({"pe_sieve_findings": pe_sieve_findings} if pe_sieve_findings is not None else {}),
    }
    if triage.get("timed_out"):
        limitations.append(
            "memory-dump YARA triage hit its wall/time budget; unscanned dump "
            "contents remain unknown, not clean")
    if (mem_minidumps and windbg.get("skipped")
            and "cdb" in str(windbg.get("skipped")).lower()):
        limitations.append(
            "WinDbg host analysis unavailable (local cdb.exe missing); "
            f"{len(mem_minidumps)} full minidump(s) were not interpreted")
    _floor_rules: list[str] = []
    _floor_sources: list[str] = []
    _floor_candidates: list[tuple[str, dict]] = []
    _qdoc = _read(root_mode / "quick" / "quick.json") or {}
    if isinstance(_qdoc, dict):
        _floor_candidates.append(("quick", _qdoc.get("evidence") or {}))
    _ddoc = _read(root_mode / "deep" / "deep.json") or {}
    if isinstance(_ddoc, dict):
        _floor_candidates.append(("deep", _ddoc.get("evidence") or _ddoc))
    # Union evidence across sibling mode sections when a full pack exists.
    _sha_root = root_mode.parent
    for _sib in ("static", "agentic", "dbg"):
        if _sib == root_mode.name:
            continue
        _sdoc = _read(_sha_root / _sib / "quick" / "quick.json") or {}
        if isinstance(_sdoc, dict) and _sdoc.get("evidence"):
            _floor_candidates.append((_sib, _sdoc.get("evidence") or {}))
    for _source, _ev in _floor_candidates:
        _f = curated_yara_floor_from_evidence(_ev if isinstance(_ev, dict) else {})
        if _f.get("applied"):
            _floor_sources.append(_source)
            for _r in _f.get("rules") or []:
                if _r not in _floor_rules:
                    _floor_rules.append(_r)
    findings["curated_yara_floor"] = {
        "applied": bool(_floor_rules),
        "level": "malicious" if _floor_rules else None,
        "rules": _floor_rules[:10],
        "sources": _floor_sources,
        "policy": ("family-distinctive curated YARA cannot be cleared by "
                   "dynamic evidence"),
    }
    # A non-Frida PE that pe-sieve found loaded in the sample process without
    # a backing file (effective_implanted_pe) is in-memory code execution, not
    # a mere file write. Frida's own agent + Gum symbolizer DLLs (dbghelp /
    # symsrv / dbgcore) are excluded by memory_classifier while raw_implanted_pe
    # stays preserved for audit telemetry.
    _psf = pe_sieve_findings or {}
    implanted_pe_total = int(
        _psf.get("effective_implanted_pe")
        if _psf.get("effective_implanted_pe") is not None
        else (_psf.get("implanted_pe") or 0)
    )
    if implanted_pe_total > 0:
        basis.append(f"pe-sieve:implanted_pe={implanted_pe_total}")
    if not dumps:
        if transfer_incomplete:
            limitations.append(
                "no memory dumps were available for off-host triage; "
                "incomplete collection or transfer does not show whether the "
                "guest produced a dump")
        else:
            limitations.append(
                "no memory dumps were produced: nothing to triage off-VM. A "
                "short-lived sample plus a gate that fired first is the usual "
                "cause")

    # --- window / gate ----------------------------------------------------
    w = job.get("window") or {}
    g = (w or {}).get("gate") or {}
    findings["window"] = {
        "effective_s": (w or {}).get("effective_s"),
        "requested_s": (w or {}).get("requested_s"),
        "stop_reason": (w or {}).get("stop_reason"),
        "gate_fired": bool(g.get("fired")),
        "gate_kind": g.get("kind"),
        "gate_api": g.get("api"),
        "gate_path": g.get("path"),
        "gate_arg0": g.get("arg0"),
        "gate_invocation_id": g.get("invocation_id"),
        "gate_at_s": g.get("at_s"),
    }
    if g.get("fired"):
        basis.append(f"gate:{g.get('kind')}:{g.get('api')}")

    # --- emulation divergence (a coverage signal, not a verdict) ----------
    findings["anti_emulation"] = {
        "divergence": ed.get("divergence_score"),
        "suspect": bool(ed.get("anti_emulation_suspect")),
        "only_observed": (ed.get("only_observed") or [])[:10],
    }
    if ed.get("divergence_score") == 1.0 and not ran:
        limitations.append(
            "emulation-vs-detonation divergence is 1.0 because the "
            "detonation produced no API observations; it is not evidence of "
            "anti-emulation")

    # ---- what this run did NOT capture ------------------------------------
    # The manifest is the authority on coverage. Before it, "no file" and "empty
    # file" were the same thing, so a capture that never happened read as a
    # sample that did nothing. Consult it and say so.
    try:
        from .. import manifest as _manifest
        gaps = _manifest.incomplete_sources(dyn_dir)
        if gaps:
            limitations.append(
                "incomplete evidence collection: "
                + "; ".join(f"{s} {r}" for s, r in gaps[:6])
                + ". Absence of a signal below may mean the sensor never ran.")
    except Exception:
        pass

    # --- verdict ----------------------------------------------------------
    level, conf = UNKNOWN, "low"
    _deep_verdict = None
    _deep_conf = "medium"
    _deep_conf_explicit = False
    _has_post_cert_pe = False
    _vt_clean = False
    try:
        _dp = Path(dyn_dir).parent / "deep" / "deep.json"
        if _dp.is_file():
            _dd = json.loads(_dp.read_text(encoding="utf-8", errors="replace"))
            _dv = str((_dd or {}).get("verdict") or "").strip().lower()
            if _dv in (MALICIOUS, SUSPICIOUS, BENIGN):
                _deep_verdict = _dv
            _dc = str((_dd or {}).get("confidence") or "").strip().lower()
            if _dc in ("high", "medium", "low"):
                _deep_conf = _dc
                _deep_conf_explicit = True
    except Exception:
        pass
    try:
        _qev = (_qdoc.get("evidence") or {}) if isinstance(_qdoc, dict) else {}
        _pe_q = _qev.get("pe") or {}
        if isinstance(_pe_q, dict) and isinstance(_pe_q.get("post_cert_overlay_pe"), dict):
            _has_post_cert_pe = bool(_pe_q["post_cert_overlay_pe"].get("detected"))
        _vt_q = _qev.get("vt") or {}
        if isinstance(_vt_q, dict) and _vt_q.get("found"):
            _vtr = str(_vt_q.get("detection_ratio") or "")
            if "/" in _vtr:
                _va, _, _vb = _vtr.partition("/")
                if _va.strip().isdigit() and _vb.strip().isdigit() and int(_va) == 0 and int(_vb) >= 10:
                    _vt_clean = True
            elif int(_vt_q.get("malicious") or 0) == 0 and (
                int(_vt_q.get("undetected") or 0) + int(_vt_q.get("harmless") or 0)
            ) >= 10:
                _vt_clean = True
    except Exception:
        pass
    # --- anti-VM static indicator hint -----------------------------------
    _anti_vm_detected = False
    try:
        _q_for_avm = (_qdoc.get("evidence") or {}) if isinstance(_qdoc, dict) else {}
        _capa_names = " ".join(
            str(c.get("name") or "")
            for c in ((_q_for_avm.get("capa") or {}).get("capabilities") or [])
            if isinstance(c, dict)
        ).lower()
        _go_fns = " ".join(
            str(f) for f in ((_q_for_avm.get("goresym_analyze") or {}).get("user_functions") or [])
        ).lower()
        if any(tok in _capa_names for tok in ("anti-vm", "anti-sandbox", "virtual machine", "detect debug")) \
                or any(tok in _go_fns for tok in ("issandbox", "isvm", "antivm", "detectvm")):
            _anti_vm_detected = True
    except Exception:
        pass
    findings["anti_vm_detected"] = _anti_vm_detected

    # --- signed/trusted clean-binary check -------------------------------
    _is_trusted_signed = False
    try:
        _q_ti = ((_qdoc.get("evidence") or {}).get("threat_intel") or {}) if isinstance(_qdoc, dict) else {}
        _q_pe = ((_qdoc.get("evidence") or {}).get("pe") or {}) if isinstance(_qdoc, dict) else {}
        _signer = str(_q_ti.get("signer") or _q_pe.get("signer") or "").lower()
        _is_trusted_signed = bool(
            (_q_pe.get("signed") or _q_ti.get("signed"))
            and any(v in _signer for v in ("microsoft", "google", "mozilla", "apple", "adobe", "oracle"))
        )
    except Exception:
        pass

    _fr_calls_observed = int((fs or {}).get("calls") or 0) if isinstance(fs, dict) else 0
    if _has_post_cert_pe:
        basis.append("post-cert-overlay-pe")
    if not ran or transfer_incomplete:
        if _deep_verdict == MALICIOUS or _has_post_cert_pe:
            level, conf = MALICIOUS, "high" if _has_post_cert_pe else _deep_conf
            basis.append("deep:malicious (preserved despite incomplete dynamic capture)")
        else:
            level, conf = UNKNOWN, "low"
    elif device_writes:
        level, conf = MALICIOUS, "high"
    elif net["c2"]:
        level, conf = MALICIOUS, "medium"
    elif implanted_pe_total > 0:
        level, conf = MALICIOUS, "high"
    elif _has_post_cert_pe:
        level, conf = MALICIOUS, "high"
    elif drops and frida_reg_persistence:
        level, conf = MALICIOUS, "high"
    elif drops or frida_reg_persistence:
        level, conf = SUSPICIOUS, "medium"
    elif findings["injection"]:
        level, conf = SUSPICIOUS, "medium"
    elif (not _floor_rules and not drops and not frida_reg_persistence
          and not net["c2"] and implanted_pe_total == 0
          and ((_deep_verdict == BENIGN and (
                    _vt_clean or _deep_conf == "high"
                    or (_deep_conf_explicit and _deep_conf == "medium" and _fr_calls_observed > 0)))
               or (_is_trusted_signed and _deep_verdict != MALICIOUS))):
        # Clean detonation with zero malicious behavior + benign deep verdict
        # (even when zero-target hollows_hunter or non-Windows cdb_unavailable
        # notes appear) OR trusted vendor-signed binary with zero malicious
        # indicators emits benign cleanly rather than getting stuck at unknown/low.
        level, conf = BENIGN, (_deep_conf if _deep_verdict == BENIGN else "medium")
        basis.append("clean-dynamic:no-malicious-behavior")
    else:
        level, conf = UNKNOWN, "low"
        if not transfer_incomplete:
            limitations.append(
                "No confirmed drops, C2 candidates, or injection chains were "
                "recorded in the collected evidence. This describes the current "
                "run record only and does not establish that those behaviors "
                "never occurred.")
    # Preserve definite deep `malicious` or post-cert overlay PE as a floor.
    if (_deep_verdict == MALICIOUS or _has_post_cert_pe) and level != MALICIOUS:
        level, conf = MALICIOUS, "high" if _has_post_cert_pe else _deep_conf
        basis.append("deep:malicious (preserved from deep analysis)")

    tools = _host_tools()
    if not tools["tshark"]:
        limitations.append("pcap deep-dive skipped: tshark absent on this host")
    if not tools["yara"]:
        limitations.append(
            "memory-dump YARA triage skipped: yara is not installed on the "
            "analysis host (it lives on the VM, which is not a trusted "
            "analyst after detonation)")

    evidence_complete = bool(ran and not transfer_incomplete)
    _frame_ok = (ran and evidence_complete) or (
        (_deep_verdict == MALICIOUS or _has_post_cert_pe) and level == MALICIOUS
    )
    return _frame("dynamic", sha, ok=_frame_ok,
                  run_observed=ran, evidence_complete=evidence_complete,
                  verdict=_verdict(level, conf, basis),
                  findings=findings, evidence_used=used, limitations=limitations)

