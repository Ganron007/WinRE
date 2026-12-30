#!/usr/bin/env python3
"""Summarize Flare dynamic artifacts into network/procmon/frida JSON summaries."""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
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
            with csv_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
                reader = csv.DictReader(fh)
                for i, row in enumerate(reader):
                    if i >= max_rows:
                        break
                    yield {k.strip(): (v or "").strip() for k, v in row.items() if k}

        def is_global_noise(p: str) -> bool: return False  # type: ignore
        def is_cmd_noise(c: str, p: str = "") -> bool: return False  # type: ignore
        def is_file_noise(p: str, op: str = "", d: str = "", pn: str = "") -> bool: return False  # type: ignore
        def is_reg_noise(p: str, op: str = "", pn: str = "") -> bool: return False  # type: ignore

try:
    from winre.noise import is_background_host
except ImportError:
    try:
        from noise import is_background_host  # type: ignore
    except ImportError:
        def is_background_host(value: str) -> bool:  # type: ignore
            low = str(value or "").lower()
            return any(x in low for x in (
                "microsoft.", "windows.", "wpad.", "localhost",
                "digicert.", "sectigo.", "globalsign.", "verisign.",
                "lencr.org", "letsencrypt.org", "ecs.office.com",
                "g.live.com", "w3.org",
            ))
        def is_dll_noise(p: str, pn: str = "") -> bool: return False  # type: ignore
        def generalize_path(p: str) -> str: return p  # type: ignore



def summarize_frida(trace: Path) -> dict:
    apis: Counter = Counter()
    paths: list[str] = []
    sockaddrs: list[str] = []
    endpoints: list[dict] = []
    # Keep a bounded event view for consumers, but aggregate every attributed
    # file event by path. This means a late successful write remains visible
    # even after thousands of earlier reads, while the raw JSONL stays the
    # authoritative event-level record.
    file_events: list[dict] = []
    successful_file_events: list[dict] = []
    file_effects: dict[str, dict] = {}
    pending: dict[str, dict] = {}
    hook_records: dict[str, dict] = {}
    coverage_tree: dict | None = None
    process_events: list[dict] = []
    calls = 0
    returns = 0
    malformed_lines = 0
    endpoint_count = 0
    if not trace.is_file():
        return {"status": "missing", "path": str(trace)}
    with trace.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except Exception:
                malformed_lines += 1
                continue
            if not isinstance(ev, dict):
                malformed_lines += 1
                continue
            typ = ev.get("type")
            if typ == "coverage":
                hook_records[str(ev.get("pid") or "unknown")] = ev
                continue
            if typ == "coverage_tree":
                coverage_tree = ev
                continue
            if typ == "process":
                if len(process_events) < 100:
                    process_events.append(ev)
                continue
            if typ == "endpoint":
                endpoint_count += 1
                if len(endpoints) < 500:
                    endpoints.append({
                        "event_ref": ev.get("invocation_id"),
                        "api": ev.get("api"), "pid": ev.get("pid"),
                        "tid": ev.get("tid"), "decoded_key": ev.get("decoded_key"),
                        "address": ev.get("address"), "role": ev.get("role"),
                        "address_family": ev.get("address_family"),
                        "family_number": ev.get("family_number"),
                        "ip": ev.get("ip"), "port": ev.get("port"),
                        "scope_id": ev.get("scope_id"),
                        "caller": ev.get("caller"),
                        "scope": "sample-process-api-observation",
                    })
                    sockaddrs.append(str(ev.get("address") or ""))
                continue
            if typ == "ret":
                returns += 1
                inv = ev.get("invocation_id")
                call = pending.pop(str(inv), None) if inv else None
                if call is None:
                    continue
                call["return_ref"] = inv
                call["success"] = ev.get("success")
                call["bytes_written"] = ev.get("bytes_written")
                call["write_succeeded"] = bool(ev.get("write_succeeded"))
                call["effect"] = ev.get("effect") or "unknown"
                _aggregate_file_event(call, file_effects)
                if call["write_succeeded"]:
                    successful_file_events.append(call)
                continue
            if typ != "call":
                continue
            calls += 1
            api = ev.get("api") or "?"
            apis[api] += 1
            dec = ev.get("decoded") or {}
            if not isinstance(dec, dict):
                dec = {}
            for k, v in dec.items():
                if not isinstance(v, str) or not v:
                    continue
                if k == "sockaddr" or re.fullmatch(r"sockaddr\d+", str(k)):
                    sockaddrs.append(v)
                    endpoint_count += 1
                    if len(endpoints) < 500:
                        meta = dec.get(str(k).replace("sockaddr", "sockaddr_meta", 1))
                        meta = meta if isinstance(meta, dict) else {}
                        endpoints.append({
                            "event_ref": ev.get("invocation_id"),
                            "api": api, "pid": ev.get("pid"),
                            "tid": ev.get("tid"), "decoded_key": k,
                            "address": v,
                            "address_family": meta.get("family"),
                            "family_number": meta.get("family_number"),
                            "ip": meta.get("ip"),
                            "port": meta.get("port"),
                            "scope_id": meta.get("scope_id"),
                            "role": ("outbound" if str(api).lower() in
                                     {"connect", "connectex", "wsaconnect", "sendto"}
                                     else "inbound" if str(api).lower() in
                                     {"recvfrom", "accept", "acceptex"}
                                     else "unknown"),
                            "caller": ev.get("caller"),
                            "scope": "sample-process-api-observation",
                        })
                elif "\\" in v or "/" in v or v.endswith(".exe") or v.startswith("Software"):
                    paths.append(v)

            p = (dec.get("path") or dec.get("arg0") or dec.get("arg5")
                 or dec.get("arg1"))
            if not isinstance(p, str) or not p or ("\\" not in p and "/" not in p):
                continue
            inv = ev.get("invocation_id")
            record = {
                "path": p, "api": api,
                "event_ref": inv,
                "pid": ev.get("pid"), "tid": ev.get("tid"),
                "access": dec.get("access"),
                # `writes` is legacy intent only. Successful effects are
                # recorded separately after the invocation's return arrives.
                "writes": bool(dec.get("writes")),
                "write_intent": bool(dec.get("write_intent", dec.get("writes"))),
                "reads": bool(dec.get("reads")),
                "creation_disposition": dec.get("creation_disposition"),
                "provenance": dec.get("provenance") or
                    ("access-mask" if dec.get("access") is not None else "none"),
                "success": None, "write_succeeded": False,
                "bytes_written": None, "effect": "attempted",
            }
            if inv:
                pending[str(inv)] = record
            else:
                # Older traces lack invocation IDs and return records. Their
                # access mask still proves intent, never a completed effect.
                _aggregate_file_event(record, file_effects)
            if len(file_events) < 200:
                file_events.append(record)

    # A trace may stop between onEnter and onLeave (process exit, cap, or
    # Frida shutdown). Preserve the attempt and leave its effect unknown.
    for record in pending.values():
        _aggregate_file_event(record, file_effects)

    # Successful effects have priority in the bounded event view. Within
    # remaining slots, prioritize sample-PID attributed writes ahead of noise.
    selected = successful_file_events[:200]
    selected_refs = {e.get("event_ref") for e in selected}
    if len(selected) < 200:
        remaining = [e for e in file_events
                     if e.get("event_ref") not in selected_refs]
        remaining.sort(key=lambda e: (
            0 if (e.get("write_intent") or e.get("writes")) else 1,
            0 if e.get("pid") else 1,
        ))
        selected.extend(remaining[:200 - len(selected)])

    max_unmatched = len(pending)
    unique_paths = sorted(set(paths))
    total_paths = len(unique_paths)
    total_file_events = sum(int(v.get("event_count", 0))
                            for v in file_effects.values())
    dropped_events_count = max(0, total_file_events - len(selected))
    paths_truncated = total_paths > 80
    file_events_truncated = total_file_events > len(selected)
    endpoints_truncated = endpoint_count > len(endpoints)
    return {
        "status": "ok",
        "calls": calls,
        "returns": returns,
        "unmatched_calls": max_unmatched,
        "malformed_lines": malformed_lines,
        "top_apis": apis.most_common(25),
        "decoded_paths": unique_paths[:80],
        "decoded_strings": unique_paths[:80],
        "decoded_strings_count": len(unique_paths[:80]),
        "raw_decoded_strings_count": total_paths,
        "sockaddrs": sorted(set(sockaddrs))[:40],
        "network_endpoints": endpoints,
        "network_endpoint_count": endpoint_count,
        "network_endpoints_truncated": endpoints_truncated,
        "decoded_paths_total": total_paths,
        "decoded_paths_truncated": paths_truncated,
        "total_paths": total_paths,
        "total_file_events": total_file_events,
        "dropped_events_count": dropped_events_count,
        "truncated": bool(paths_truncated or file_events_truncated or endpoints_truncated),
        "file_events": selected,
        "file_events_total": total_file_events,
        "file_events_truncated": file_events_truncated,
        "file_effects": file_effects,
        "file_effects_truncated": False,
        "hook_coverage": _hook_coverage(
            list(hook_records.values()), apis, calls, coverage_tree),
        "coverage_tree": coverage_tree,
        "process_events": process_events,
    }


def _aggregate_file_event(event: dict, aggregates: dict[str, dict]) -> None:
    """Accumulate full-trace effects by path without treating intent as effect."""
    path = event.get("path")
    if not isinstance(path, str) or not path:
        return
    rec = aggregates.setdefault(path, {
        "path": path, "event_count": 0, "write_attempts": 0,
        "successful_writes": 0, "bytes_written": 0,
        "successful_opens": 0, "created_or_truncated": 0,
        "open_or_create_ambiguous": 0,
        "failed_calls": 0, "read_attempts": 0, "apis": [],
        "event_refs": [], "event_refs_truncated": False,
    })
    rec["event_count"] += 1
    if event.get("write_intent"):
        rec["write_attempts"] += 1
    if event.get("reads"):
        rec["read_attempts"] += 1
    if event.get("write_succeeded"):
        rec["successful_writes"] += 1
        try:
            rec["bytes_written"] += max(0, int(event.get("bytes_written") or 0))
        except (TypeError, ValueError):
            pass
    if event.get("effect") == "opened":
        rec["successful_opens"] += 1
    elif event.get("effect") == "created_or_truncated":
        rec["created_or_truncated"] += 1
    elif event.get("effect") == "created_if_absent_or_opened":
        # OPEN_ALWAYS / FILE_OPEN_IF can either create or reuse an existing
        # file. Preserve the successful call without claiming a drop.
        rec["open_or_create_ambiguous"] += 1
    if event.get("success") is False:
        rec["failed_calls"] += 1
    api = event.get("api")
    if api and api not in rec["apis"]:
        rec["apis"].append(api)
    ref = event.get("event_ref")
    if ref:
        if len(rec["event_refs"]) < 50:
            rec["event_refs"].append(ref)
        else:
            rec["event_refs_truncated"] = True


def _hook_coverage(records: list[dict], apis: Counter, calls: int,
                   tree: dict | None = None) -> dict:
    """Report requested-hook installation separately from observed calls."""
    if not records:
        return {"status": "unreported", "requested": [], "installed": [],
                "unavailable": [], "failures": [], "calls_observed": calls,
                "apis_fired": sorted(apis),
                "process_coverage_complete": (tree or {}).get("process_coverage_complete"),
                "coverage_tree": tree,
                "note": "trace predates structured Frida hook-coverage records"}
    requested = sorted({str(a) for r in records for a in (r.get("requested") or [])})
    installed = sorted({str(a) for r in records for a in (r.get("installed") or [])})
    unavailable = [{"pid": r.get("pid"), "api": a}
                   for r in records for a in (r.get("unavailable") or [])]
    failures = [{"pid": r.get("pid"), **(f if isinstance(f, dict) else {"error": str(f)})}
                for r in records for f in (r.get("failures") or [])]
    exports = []
    seen_exports = set()
    for r in records:
        for item in r.get("installed_exports") or []:
            if not isinstance(item, dict):
                continue
            key = (r.get("pid"), item.get("api"), item.get("module"), item.get("address"))
            if key not in seen_exports:
                seen_exports.add(key)
                exports.append({"pid": r.get("pid"), **item})
    fired = sorted(apis)
    limits = [int(r["max_calls"]) for r in records
              if str(r.get("max_calls", "")).isdigit()]
    max_calls = ((tree or {}).get("max_calls_total")
                 if tree else (sum(limits) if limits else None))
    processes = [{
        "pid": r.get("pid"), "installed": r.get("installed") or [],
        "unavailable": r.get("unavailable") or [],
        "failures": r.get("failures") or [],
        "modules_seen": r.get("modules_seen"),
        "module_observer": r.get("module_observer"),
    } for r in records]
    return {
        "status": "reported",
        "pid": records[0].get("pid") if len(records) == 1 else None,
        "requested": requested,
        "installed": installed,
        "hooked": len(installed),
        "installed_exports": exports[:1000],
        "unavailable": unavailable,
        "failures": failures,
        "not_fired": [api for api in installed if api not in fired],
        "calls_observed": calls,
        "apis_fired": fired,
        "max_calls": max_calls,
        "call_limit_reached": max_calls is not None and calls >= max_calls,
        "installation_ratio": (round(len(installed) / len(requested), 3)
                               if requested else None),
        "process_count": len(records), "processes": processes,
        "module_observer": ("active" if all(r.get("module_observer") == "active"
                                             for r in records) else "partial"),
        "process_coverage_complete": (tree or {}).get("process_coverage_complete"),
        "coverage_tree": tree,
        "scope": "requested exports across recorded processes; process-tree completeness is explicit",
    }


def _load_seed_sample_pids(out_dir: Path | None, explicit_pids: set[str] | None) -> set[str]:
    pids: set[str] = {str(p).strip() for p in (explicit_pids or set()) if str(p).strip().isdigit()}
    if not out_dir or not out_dir.is_dir():
        return pids
    meta_job = out_dir / "META.job.json"
    if meta_job.is_file():
        try:
            mj = json.loads(meta_job.read_text(encoding="utf-8", errors="replace"))
            for k in ("sample_pid", "pid"):
                if str(mj.get(k) or "").isdigit():
                    pids.add(str(mj[k]))
            for cp in (mj.get("sample_pids") or mj.get("child_pids") or []):
                if str(cp).isdigit():
                    pids.add(str(cp))
        except Exception:
            pass
    frida_sum = out_dir / "frida_summary.json"
    if frida_sum.is_file():
        try:
            fs = json.loads(frida_sum.read_text(encoding="utf-8", errors="replace"))
            for pr in (fs.get("processes") or []):
                if isinstance(pr, dict) and str(pr.get("pid") or "").isdigit():
                    pids.add(str(pr["pid"]))
            for ev in (fs.get("network_endpoints") or []):
                if isinstance(ev, dict) and str(ev.get("pid") or "").isdigit():
                    pids.add(str(ev["pid"]))
        except Exception:
            pass
    return pids


def summarize_procmon(csv_path: Path, sample_name: str,
                      sample_pids: set[str] | None = None) -> dict:
    if not csv_path.is_file() or csv_path.stat().st_size == 0:
        return {"status": "missing", "path": str(csv_path)}
    tracked_pids = _load_seed_sample_pids(csv_path.parent, sample_pids)
    ops: Counter = Counter()
    paths: Counter = Counter()
    regs: Counter = Counter()
    procs: Counter = Counter()
    rows_total = 0
    rows_sample = 0
    filtered_events_count = 0
    filtered_by_category = {
        "global_process": 0,
        "command_line": 0,
        "file": 0,
        "registry": 0,
        "dll": 0,
    }
    notable_processes: list[dict] = []
    notable_files: list[dict] = []
    notable_registry: list[dict] = []
    seen_files: set[str] = set()
    seen_regs: set[str] = set()
    seen_procs: set[tuple[str, str]] = set()

    try:
        for row in iter_procmon_csv(csv_path):
            rows_total += 1
            pname = (row.get("Process Name") or row.get("Process") or "").strip()
            op = (row.get("Operation") or "").strip()
            path = (row.get("Path") or "").strip()
            detail = (row.get("Detail") or "").strip()
            pid = (row.get("PID") or "").strip()

            # Filter known global background processes early
            if is_global_noise(pname) and pid not in tracked_pids:
                filtered_events_count += 1
                filtered_by_category["global_process"] += 1
                continue

            _name_match = bool(sample_name and sample_name.lower() in pname.lower())
            _pid_match = bool(pid and pid in tracked_pids)
            _stem = Path(sample_name).stem.lower() if sample_name else ""
            _stem_match = bool(_stem and len(_stem) >= 4 and pname.lower().startswith(_stem + "."))
            is_sample = _pid_match or _name_match or _stem_match or not (sample_name or tracked_pids)
            if is_sample and pid.isdigit():
                tracked_pids.add(pid)
            if not is_sample:
                # Capture notable non-sample process creations (e.g. child spawns)
                if op == "Process Create":
                    if is_cmd_noise(detail, pname):
                        filtered_events_count += 1
                        filtered_by_category["command_line"] += 1
                        continue
                    procs[pname] += 1
                continue

            rows_sample += 1
            if op == "Process Create":
                m_pid = re.search(r"\bPID:\s*(\d+)", detail)
                if m_pid:
                    tracked_pids.add(m_pid.group(1))

            # Registry operations
            if op.lower().startswith("reg") or "\\Registry\\" in path or path.startswith("HK"):
                if is_reg_noise(path, op, pname):
                    filtered_events_count += 1
                    filtered_by_category["registry"] += 1
                    continue
                regs[path] += 1
                if op in ("RegSetValue", "RegCreateKey", "RegDeleteKey", "RegDeleteValue") and len(notable_registry) < 50:
                    gen_path = generalize_path(path)
                    if gen_path not in seen_regs:
                        seen_regs.add(gen_path)
                        notable_registry.append({
                            "operation": op,
                            "path": path,
                            "generalized_path": gen_path,
                            "process": pname,
                            "pid": pid,
                            "detail": detail[:160],
                        })
            elif op == "Process Create":
                if is_cmd_noise(detail, path or pname):
                    filtered_events_count += 1
                    filtered_by_category["command_line"] += 1
                    continue
                procs[path or pname] += 1
                key = (pname, path or detail)
                if key not in seen_procs and len(notable_processes) < 50:
                    seen_procs.add(key)
                    notable_processes.append({
                        "process": pname,
                        "target": path,
                        "cmdline": generalize_path(detail),
                        "pid": pid,
                    })
            elif op == "Load Image":
                if is_dll_noise(path, pname):
                    filtered_events_count += 1
                    filtered_by_category["dll"] += 1
                    continue
                paths[path] += 1
            elif path:
                if is_file_noise(path, op, detail, pname):
                    filtered_events_count += 1
                    filtered_by_category["file"] += 1
                    continue
                paths[path] += 1
                if op in ("WriteFile", "CreateFile", "SetDispositionInformationFile", "SetRenameInformationFile") and len(notable_files) < 50:
                    gen_path = generalize_path(path)
                    if gen_path not in seen_files:
                        seen_files.add(gen_path)
                        notable_files.append({
                            "operation": op,
                            "path": path,
                            "generalized_path": gen_path,
                            "process": pname,
                            "pid": pid,
                        })

            ops[op] += 1

    except Exception as e:
        return {"status": "error", "error": str(e)}

    filter_mismatch = bool(rows_total > 1000 and rows_sample == 0)
    return {
        "status": "filter_mismatch" if filter_mismatch else "ok",
        "filter_mismatch_suspected": filter_mismatch,
        "sample_pids": sorted(tracked_pids),
        "rows_total": rows_total,
        "rows_sample": rows_sample,
        "top_operations": ops.most_common(20),
        "top_paths": paths.most_common(40),
        "top_registry": regs.most_common(40),
        "process_creates": procs.most_common(20),
        "filtered_events_count": filtered_events_count,
        "filtered_by_category": filtered_by_category,
        "notable_processes": notable_processes[:30],
        "notable_files": notable_files[:40],
        "notable_registry": notable_registry[:40],
    }


def summarize_network(network_raw: Path) -> dict:
    if not network_raw.is_dir():
        return {"status": "missing", "reason": "network_raw absent"}
    all_files = [p for p in network_raw.rglob("*") if p.is_file()]
    files = [p.name for p in all_files]
    pcaps = [p.name for p in all_files
             if p.suffix.lower() in (".pcap", ".pcapng")]
    domains: list[str] = []
    # FakeNet HTML/txt logs sometimes embed hostnames
    host_re = re.compile(r"\b([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+)\b")
    _non_domain_suffixes = (
        ".inl", ".cpp", ".hpp", ".cxx", ".h", ".c", ".cs", ".rc", ".pdb",
        ".obj", ".lib", ".exe", ".dll", ".sys", ".txt", ".log", ".json",
        ".xml", ".ini", ".cfg", ".conf", ".png", ".jpg", ".jpeg", ".gif",
        ".bmp", ".ico", ".svg", ".dat", ".tmp", ".bin", ".vir",
    )
    for p in all_files:
        if p.suffix.lower() not in (".txt", ".log", ".html", ".json"):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")[:200_000]
        except Exception:
            continue
        for m in host_re.finditer(text):
            h = m.group(1).lower().strip(".")
            if not h or h.count(".") < 1:
                continue
            if any(x in h for x in ("microsoft.", "windows.", "wpad.", "localhost")):
                continue
            if is_background_host(h):
                continue
            if h.endswith(_non_domain_suffixes):
                continue
            # Reject version-like/numeric-only tokens (e.g. 1.0.0.0, 2.3)
            parts = h.split(".")
            if all(part.isdigit() for part in parts):
                continue
            # Require a valid alphabetic TLD >= 2 letters (reject '1.j', '8.u', 'i.8', 'v1.0').
            tld = parts[-1]
            if not re.fullmatch(r"[a-z]{2,15}", tld):
                continue
            # Reject 2-label garbage tokens with single-char labels or short random stems
            # (e.g. 'b.n', 'm.w', 'f.ow', 'j.r', 'x.cd', 'tm.x', 's.exe-gy').
            if len(parts) == 2 and (len(parts[0]) < 3 or len(h) < 7 or tld == "se" and len(parts[0]) <= 4):
                continue
            if any(not part or len(part) == 1 and part.isdigit() for part in parts):
                continue
            if any(tok in h for tok in ("exe-", "-gy", "zcqdocu", "t2pj")):
                continue
            domains.append(h)
    uniq_domains = sorted(set(domains))
    # Drop truncated domain prefixes when a longer matching domain exists
    # (e.g. drop 'wecan.hasthe.techno' when 'wecan.hasthe.technology' exists).
    deduped_domains = [
        d for d in uniq_domains
        if not any(other != d and other.startswith(d) for other in uniq_domains)
    ]
    return {
        "status": "ok" if files else "empty",
        "policy": "lab_sink_only_no_open_internet",
        "sink": "FakeNet-NG on Flare",
        "files": files[:50],
        "pcaps": pcaps,
        "domains_guess": deduped_domains[:50],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--sample-name", default="sample.exe")
    ap.add_argument("--sample-pids", default="", help="comma-separated sample root+child PIDs")
    ap.add_argument(
        "--skip-network", action="store_true",
        help="leave network.json untouched when capture is delegated off-host",
    )
    args = ap.parse_args()
    out = Path(args.out_dir)
    explicit_pids = {p.strip() for p in args.sample_pids.split(",") if p.strip().isdigit()}
    fr = summarize_frida(out / "frida_trace.jsonl")
    if fr.get("status") == "missing":
        fr = summarize_frida(out / "frida_trace.json")
    (out / "frida_summary.json").write_text(json.dumps(fr, indent=2), encoding="utf-8")
    pm = summarize_procmon(out / "procmon.csv", args.sample_name, sample_pids=explicit_pids)
    (out / "procmon_summary.json").write_text(json.dumps(pm, indent=2), encoding="utf-8")
    result = {"frida": fr.get("status"), "procmon": pm.get("status")}
    if args.skip_network:
        # A caller that explicitly delegates network parsing may already have
        # written network.json. Preserve that record; Frida and Procmon remain
        # local summaries regardless of the network collector.
        result["network"] = "preserved"
    else:
        net = summarize_network(out / "network_raw")
        (out / "network.json").write_text(
            json.dumps(net, indent=2), encoding="utf-8")
        result["network"] = net.get("status")
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
