"""Conservative static-hypothesis to dynamic-observation correlation.

This module creates cited candidate links only. It never changes a verdict,
and it does not call an exact match "confirmed" while packet-flow/caller
attribution and complete instrumentation lifetime are unavailable.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

_FILELIKE_HOST_SUFFIXES = frozenset({
    "dll", "exe", "sys", "ocx", "cpl", "drv", "efi", "scr",
    "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
    "bat", "cmd", "msi", "msp", "jar", "lnk", "pif", "reg",
    "inf", "pdb", "nls", "mui", "pyd", "pyc", "json", "xml",
    "log", "txt", "tmp", "dat", "bin", "evtx", "map", "ilk",
    "exp", "lib", "res", "cache", "ini", "cfg",
})


_HOST_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
    r"[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![A-Za-z0-9_-])")
_IP_RE = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")
_PATH_RE = re.compile(r"(?i)(?:[A-Z]:\\[^\s\"'<>|]{3,240}|%[A-Z_]+%\\[^\s\"'<>|]{3,240})")
_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>]{4,500}")


def _read(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _canonical(kind: str, value: str) -> str:
    value = str(value or "").strip().strip(".,;:()[]{}<>")
    if kind == "host":
        if "://" in value:
            value = urlsplit(value).hostname or ""
        value = value.rstrip(".").lower()
        # Generic PE/import strings such as KERNEL32.dll and
        # api-ms-win-crt-runtime-l1-1-0.dll are filenames, not DNS hosts.
        if value.rsplit(".", 1)[-1] in _FILELIKE_HOST_SUFFIXES:
            return ""
        return value
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return ""
    if kind == "path":
        return value.replace("/", "\\").rstrip("\\").casefold()
    return value.casefold()


def _id(prefix: str, source: str, value: str) -> str:
    digest = hashlib.sha256(f"{source}\0{value}".encode()).hexdigest()[:12]
    return f"{prefix}-{digest}"


def _strings(value, path: str, out: list[dict], *, limit: int = 4000) -> None:
    """Collect bounded literal strings with their exact source locations."""
    if len(out) >= limit:
        return
    if isinstance(value, str):
        if value:
            out.append({"text": value[:2000], "source_ref": path})
    elif isinstance(value, list):
        for i, item in enumerate(value):
            if len(out) >= limit:
                break
            _strings(item, f"{path}[{i}]", out, limit=limit)
    elif isinstance(value, dict):
        # Ignore metadata and retain only known string-bearing evidence keys.
        for key, item in value.items():
            if key in {"decoded_strings", "strings", "candidates", "string",
                       "urls", "domains", "value", "text"}:
                _strings(item, f"{path}.{key}", out, limit=limit)
            elif key in {"malcat", "floss", "strings_tool", "strings",
                         "xor_string_search", "ioc_extract", "pe"}:
                _strings(item, f"{path}.{key}", out, limit=limit)


def _hypotheses(quick: dict, deep: dict) -> list[dict]:
    raw: list[dict] = []
    evidence = quick.get("evidence") if isinstance(quick, dict) else {}
    _strings(evidence or {}, "quick/quick.json#$.evidence", raw)
    # Agent history may add strings discovered by deterministic tools. Keep
    # only outputs from string/IOC tools and cite the exact history step.
    agent = deep.get("agent") if isinstance(deep, dict) else {}
    for history_index, h in enumerate((agent or {}).get("history") or []):
        if not isinstance(h, dict) or h.get("tool") not in {
                "strings_tool", "floss", "ioc_extract", "xor_string_search"}:
            continue
        _strings(h.get("result"),
                 f"deep/deep.json#$.agent.history[{history_index}].result", raw)

    hypotheses: dict[tuple[str, str], dict] = {}
    for record in raw:
        text = record["text"]
        ref = record["source_ref"]
        candidates: list[tuple[str, str]] = []
        for match in _URL_RE.finditer(text):
            value = match.group(0).rstrip(".,;:)]}")
            host = urlsplit(value).hostname or ""
            if host:
                candidates.append(("host", host))
        candidates.extend(("host", m.group(0)) for m in _HOST_RE.finditer(text))
        candidates.extend(("ip", m.group(0)) for m in _IP_RE.finditer(text))
        candidates.extend(("path", m.group(0)) for m in _PATH_RE.finditer(text))
        for kind, value in candidates:
            normalized = _canonical(kind, value)
            if not normalized:
                continue
            # Avoid low-value host fragments and single-label domains.
            if kind == "host" and ("." not in normalized or normalized.endswith(
                    (".example", ".test", ".invalid", ".localhost"))):
                continue
            key = (kind, normalized)
            row = hypotheses.setdefault(key, {
                "id": _id("hyp", kind, normalized), "kind": kind,
                "value": value, "normalized": normalized,
                "hypothesis": ("static network-contact candidate" if kind in
                               {"host", "ip"} else "static file-path candidate"),
                "source_refs": [],
            })
            if ref not in row["source_refs"] and len(row["source_refs"]) < 12:
                row["source_refs"].append(ref)
            if len(hypotheses) >= 500:
                break
        if len(hypotheses) >= 500:
            break
    return list(hypotheses.values())


def _observations(dyn: Path, fr: dict, ni: dict) -> list[dict]:
    observations: list[dict] = []

    def add(kind: str, value: str, source_ref: str, scope: str,
            event_ref=None, **extra) -> None:
        normalized = _canonical(kind, value)
        if not normalized or len(observations) >= 1500:
            return
        observations.append({
            "id": _id("obs", source_ref, normalized), "kind": kind,
            "value": value, "normalized": normalized,
            "source_ref": source_ref, "event_ref": event_ref,
            "scope": scope, **extra,
        })

    for i, endpoint in enumerate(fr.get("network_endpoints") or []):
        if not isinstance(endpoint, dict):
            continue
        value = str(endpoint.get("address") or "")
        direct_ip = endpoint.get("ip")
        if (isinstance(direct_ip, str) and direct_ip
                and endpoint.get("address_family") == "ipv6"):
            add("ip", direct_ip,
                f"dynamic/frida_summary.json#$.network_endpoints[{i}]",
                "sample-process-api-observation", endpoint.get("event_ref"),
                api=endpoint.get("api"), pid=endpoint.get("pid"),
                tid=endpoint.get("tid"),
                address_family=endpoint.get("address_family"),
                port=endpoint.get("port"), caller=endpoint.get("caller"),
                attribution="process API only; flow/caller unresolved")
        for ip_match in _IP_RE.finditer(value):
            add("ip", ip_match.group(0),
                f"dynamic/frida_summary.json#$.network_endpoints[{i}]",
                "sample-process-api-observation", endpoint.get("event_ref"),
                api=endpoint.get("api"), pid=endpoint.get("pid"),
                tid=endpoint.get("tid"), attribution="process API only; flow/caller unresolved")
        for host_match in _HOST_RE.finditer(value):
            add("host", host_match.group(0),
                f"dynamic/frida_summary.json#$.network_endpoints[{i}]",
                "sample-process-api-observation", endpoint.get("event_ref"),
                api=endpoint.get("api"), pid=endpoint.get("pid"),
                tid=endpoint.get("tid"), attribution="process API only; flow/caller unresolved")

    for ci, capture in enumerate(ni.get("captures") or []):
        if not isinstance(capture, dict):
            continue
        pcap = str(capture.get("pcap") or ci)
        for field in ("dns_queries", "tls_sni"):
            for j, value in enumerate(capture.get(field) or []):
                add("host", str(value),
                    f"dynamic/network_intel.json#$.captures[{ci}].{field}[{j}]",
                    "vm-wide-pcap", None, capture=pcap,
                    attribution="VM-wide capture; process/flow ownership unresolved")
        for j, line in enumerate(capture.get("http_requests") or []):
            host = str(line).split("\t", 1)[0].strip()
            if host:
                add("host", host,
                    f"dynamic/network_intel.json#$.captures[{ci}].http_requests[{j}]",
                    "vm-wide-pcap", None, capture=pcap,
                    attribution="VM-wide capture; process/flow ownership unresolved")

    file_events = fr.get("file_events") or []
    for path, effect in (fr.get("file_effects") or {}).items():
        if not isinstance(effect, dict) or not int(effect.get("successful_writes") or 0):
            continue
        raw_event_refs = effect.get("event_refs")
        if not isinstance(raw_event_refs, (list, tuple)):
            raw_event_refs = []
        event_ref = None
        for value in raw_event_refs:
            if not isinstance(value, (str, int)):
                continue
            candidate = str(value).strip()
            if candidate and len(candidate) <= 256 and "#" not in candidate:
                event_ref = candidate
                break
        if event_ref:
            source_ref = "dynamic/frida_trace.jsonl#@invocation_id=" + event_ref
        else:
            event_row = next(((i, row) for i, row in enumerate(file_events)
                              if isinstance(row, dict)
                              and str(row.get("path") or "") == str(path)), None)
            if event_row is None:
                continue
            event_index, summary_event = event_row
            source_ref = f"dynamic/frida_summary.json#$.file_events[{event_index}]"
            summary_ref = summary_event.get("event_ref")
            if isinstance(summary_ref, (str, int)):
                candidate = str(summary_ref).strip()
                if candidate and len(candidate) <= 256 and "#" not in candidate:
                    event_ref = candidate
        add("path", str(path), source_ref,
            "sample-process-api-observation", event_ref,
            attribution="sample-process API only; caller/control-flow unresolved",
            successful_writes=effect.get("successful_writes"))
    return observations


def _build_revai_leads(
    root: Path,
    dyn: Path,
    fr: dict,
    observations: list[dict],
    *,
    run_id: str | None = None,
) -> dict:
    """Build the versioned `revai_leads` block consumed by RevAI RE-4."""
    meta = _read(dyn / "META.json")
    deep = _read(root / "deep" / "deep.json")
    unpacked_dumps: list[dict] = []
    seen_dumps: set[str] = set()

    def _add_dump(rel_path: str | None, source_tool: str, va: str | None = None, sha_val: str | None = None) -> None:
        if not rel_path:
            return
        norm = str(rel_path).replace("\\", "/")
        if norm in seen_dumps:
            return
        seen_dumps.add(norm)
        full = root / norm if (root / norm).is_file() else (dyn / norm)
        digest = sha_val or (sha256_file(full) if full.is_file() else "")
        unpacked_dumps.append({
            "path": norm,
            "sha256": digest,
            "va": str(va) if va else None,
            "source_tool": source_tool,
        })

    unpack_meta = meta.get("unpack_artifact") if isinstance(meta.get("unpack_artifact"), dict) else {}
    if unpack_meta.get("path"):
        _add_dump(unpack_meta.get("path"), "unpack_artifact", unpack_meta.get("oep") or unpack_meta.get("va"), unpack_meta.get("sha256"))
    for key in ("x64dbg_oep", "x64dbg_wpm_dump", "x64dbg_crypt_dump"):
        blk = meta.get(key) if isinstance(meta.get(key), dict) else {}
        if blk.get("dump_path") or blk.get("path"):
            _add_dump(blk.get("dump_path") or blk.get("path"), key, blk.get("oep") or blk.get("va") or blk.get("address"), blk.get("sha256"))
    dbg_run = deep.get("debug_run") if isinstance(deep.get("debug_run"), dict) else {}
    for key in ("x64dbg_oep", "x64dbg_wpm_dump", "x64dbg_crypt_dump"):
        blk = dbg_run.get(key) if isinstance(dbg_run.get(key), dict) else {}
        if blk.get("dump_path") or blk.get("path"):
            _add_dump(blk.get("dump_path") or blk.get("path"), key, blk.get("oep") or blk.get("va") or blk.get("address"), blk.get("sha256"))

    # Harvest pe-sieve process_<pid>/ scan & dump reports (plus root pe_sieve_report.json
    # fallback when the process exited before a process_<pid> dump dir was emitted).
    pe_sieve_summary: dict = {"scanned": 0, "modified": 0, "patched": 0, "implanted_shc": 0, "scan_reports_count": 0}
    dyn_mem_root = dyn / "memory"
    if dyn_mem_root.is_dir():
        report_paths = list(sorted(dyn_mem_root.rglob("scan_report.json")))
        root_pe_sieve = dyn_mem_root / "pe_sieve_report.json"
        if root_pe_sieve.is_file():
            report_paths.append(root_pe_sieve)
        for sr_path in report_paths:
            sr_raw = _read(sr_path)
            if not isinstance(sr_raw, dict) or not sr_raw:
                continue
            sr = sr_raw.get("scan_report") if isinstance(sr_raw.get("scan_report"), dict) else sr_raw
            scanned_blk = sr.get("scanned") if isinstance(sr.get("scanned"), dict) else {}
            if not scanned_blk and not isinstance(sr.get("modified"), dict):
                continue
            pe_sieve_summary["scan_reports_count"] += 1
            pe_sieve_summary["scanned"] = max(
                int(pe_sieve_summary.get("scanned") or 0),
                int(scanned_blk.get("total") or 0),
            )
            mod = scanned_blk.get("modified") or {}
            if isinstance(mod, dict):
                pe_sieve_summary["modified"] = max(pe_sieve_summary["modified"], int(mod.get("total") or 0))
                pe_sieve_summary["patched"] = max(pe_sieve_summary["patched"], int(mod.get("patched") or 0))
                pe_sieve_summary["implanted_shc"] = max(pe_sieve_summary["implanted_shc"], int(mod.get("implanted_shc") or 0))
        for dr_path in sorted(dyn_mem_root.rglob("dump_report.json")):
            dr = _read(dr_path)
            if not isinstance(dr, dict):
                continue
            for item in (dr.get("dumps") or []):
                if not isinstance(item, dict):
                    continue
                fname = str(item.get("dump_file") or "").strip()
                if not fname or "frida-agent" in fname.lower():
                    continue
                fpath = dr_path.parent / fname
                if not fpath.is_file():
                    continue
                rel = fpath.relative_to(root).as_posix()
                _add_dump(rel, "pe_sieve", item.get("module"))
        for dmp_path in sorted(dyn_mem_root.rglob("*.dmp")):
            if dmp_path.is_file():
                _add_dump(dmp_path.relative_to(root).as_posix(), "pe_sieve", None)
    for _unp_root in (root / "dbg", root / "dynamic", dyn):
        if _unp_root.is_dir():
            for _up in sorted(_unp_root.rglob("x64_sample_*_unpacked.exe")):
                if _up.is_file():
                    _add_dump(_up.relative_to(root).as_posix(), "x64dbg_unpack", None)

    def _is_frida_or_os_noise_path(val: str) -> bool:
        low = str(val or "").strip().lower()
        return (
            not low
            or ("\\temp\\frida-" in low and "symsrv.dll" in low)
            or low.endswith("\\tzres.dll")
            or "winsock2\\parameters" in low
            or "frida-agent" in low
        )

    decoded_strings = sorted({
        str(s).strip()
        for s in (fr.get("decoded_paths") or []) + (fr.get("decoded_strings") or [])
        if str(s).strip() and not _is_frida_or_os_noise_path(str(s))
    })[:120]

    _noise_hosts = {
        "ecs.office.com", "ctldl.windowsupdate.com", "dns.msftncsi.com",
        "g.live.com", "mobile.events.data.microsoft.com",
        "clients.config.office.net", "officeclient.microsoft.com",
        "slscr.update.microsoft.com",
    }
    _noise_suffixes = (
        ".in-addr.arpa", ".ip6.arpa", ".local",
        ".c.lencr.org", ".lencr.org", ".digicert.com",
        ".sectigo.com", ".globalsign.com", ".verisign.com", ".letsencrypt.org",
        ".microsoft.com", ".windowsupdate.com", ".windows.com",
        ".msftncsi.com", ".office.com", ".office.net", ".live.com",
    )
    def _is_noise_c2(val: str) -> bool:
        low = str(val or "").strip().lower()
        if not low:
            return True
        host = low.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        if host in _noise_hosts:
            return True
        if host.startswith(("ocsp.", "crl.", "224.", "239.", "ff02::", "127.")):
            return True
        if host.endswith(_noise_suffixes):
            return True
        return False

    c2_endpoints = sorted({
        val
        for val in (
            *(str(o.get("value") or "").strip()
              for o in observations
              if o.get("kind") in ("ip", "host", "domain", "url", "endpoint", "sockaddr") and o.get("value")),
            *(str(s).strip() for s in (fr.get("sockaddrs") or []) if str(s).strip()),
            *(str(e.get("endpoint") or e.get("address") or e.get("addr") or e).strip()
              for e in (fr.get("network_endpoints") or [])
              if (e.get("endpoint") or e.get("address") or e.get("addr") if isinstance(e, dict) else e)),
        )
        if not _is_noise_c2(val)
    })[:80]
    network_callers = []
    for e in (fr.get("network_endpoints") or []):
        if isinstance(e, dict) and e.get("caller"):
            caller = e.get("caller") or {}
            network_callers.append({
                "address": e.get("address") or e.get("endpoint"),
                "api": e.get("api"),
                "caller_address": caller.get("address"),
                "caller_symbol": caller.get("symbol"),
            })
    top_apis = fr.get("top_apis") or []
    runtime_apis: list[str] = []
    for item in top_apis:
        if isinstance(item, (list, tuple)) and item:
            runtime_apis.append(str(item[0]))
        elif isinstance(item, dict) and item.get("api"):
            runtime_apis.append(str(item["api"]))
        elif isinstance(item, str):
            runtime_apis.append(item)
    runtime_apis = sorted(set(runtime_apis))[:100]
    dropped_files = sorted({
        str(o.get("value") or "")
        for o in observations
        if o.get("kind") == "path" and o.get("value") and not _is_frida_or_os_noise_path(str(o.get("value")))
    })[:80]
    attributed_writes = sorted({
        str(e.get("path") or "")
        for e in (fr.get("file_events") or [])
        if isinstance(e, dict) and e.get("write_succeeded") and e.get("path")
    })[:80]

    sha_val = str(meta.get("sha256") or _read(root / "META.json").get("sha256") or root.parent.name if len(root.parent.name) == 64 else "")
    return {
        "schema": "winre-revai-leads/v1",
        "run_id": run_id or meta.get("run_id"),
        "sha256": sha_val,
        "unpacked_dumps": unpacked_dumps,
        "pe_sieve_summary": pe_sieve_summary,
        "frida_decoded_strings": decoded_strings,
        "c2_endpoints": c2_endpoints,
        "network_callers": network_callers[:40],
        "runtime_apis": runtime_apis,
        "dropped_files": dropped_files,
        "attributed_writes": attributed_writes,
    }


def sha256_file(path: Path) -> str:
    """Thin delegate to evidence.sha256_file."""
    from winre.evidence import sha256_file as _sha
    return _sha(path)


def build(pack_root: Path, *, run_id: str | None = None) -> dict:
    """Build exact-indicator relationships; all claims remain non-verdict."""
    root = Path(pack_root)
    quick = _read(root / "quick" / "quick.json")
    deep = _read(root / "deep" / "deep.json")
    hypotheses = _hypotheses(quick, deep)
    stage = _read(root / "dynamic" / "STAGE.json")
    if not stage:
        return {"schema": "winre-correlation/v1", "run_id": run_id,
                "status": "unverifiable", "hypotheses": hypotheses,
                "observations": [], "relationships": [],
                "limitations": ["no current-run dynamic terminal record"]}
    if stage.get("ran") is False:
        return {"schema": "winre-correlation/v1", "run_id": run_id,
                "status": "not_requested" if stage.get("skipped") == "not requested"
                else "unverifiable", "hypotheses": hypotheses,
                "observations": [], "relationships": [],
                "limitations": [stage.get("summary") or stage.get("skipped") or
                                "dynamic stage did not run"]}
    if run_id and stage.get("run_id") != run_id:
        return {"schema": "winre-correlation/v1", "run_id": run_id,
                "status": "unverifiable", "hypotheses": hypotheses,
                "observations": [], "relationships": [],
                "limitations": ["dynamic terminal record is missing or belongs to another run"]}

    dyn = root / "dynamic"
    fr = _read(dyn / "frida_summary.json")
    ni = _read(dyn / "network_intel.json")
    observations = _observations(dyn, fr, ni)
    coverage = _read(dyn / "manifest.json").get("coverage") or {}
    fr_cov = fr.get("hook_coverage") or {}
    lifecycle_complete = bool(fr_cov.get("process_coverage_complete"))
    network_complete = ((coverage.get("network") or {}).get("status") == "complete"
                        or (coverage.get("external_capture") or {}).get("status") == "complete")
    frida_complete = (coverage.get("frida") or {}).get("status") == "complete"
    coverage_adequate = bool(lifecycle_complete and network_complete and frida_complete
                             and not fr_cov.get("unavailable")
                             and not fr_cov.get("failures")
                             and not fr_cov.get("call_limit_reached"))

    by_key: dict[tuple[str, str], list[dict]] = {}
    for obs in observations:
        by_key.setdefault((obs["kind"], obs["normalized"]), []).append(obs)
    relationships: list[dict] = []
    for hyp in hypotheses:
        matches = by_key.get((hyp["kind"], hyp["normalized"])) or []
        if matches:
            status = "unverifiable"
            reason = ("exact indicator match exists, but its sample execution/caller "
                      "relationship is not established by current capture attribution")
        elif coverage_adequate:
            status = "predicted_not_observed"
            reason = "not present in the recorded sensor window; this is not proof of absence"
        else:
            status = "unverifiable"
            reason = "no exact match, and instrumentation/capture coverage is insufficient to call it absent"
        relationships.append({
            "id": _id("rel", hyp["id"], status),
            "status": status, "hypothesis_id": hyp["id"],
            "hypothesis_refs": hyp["source_refs"],
            "observation_ids": [m["id"] for m in matches[:20]],
            "observation_refs": [m["source_ref"] for m in matches[:20]],
            "reason": reason,
        })

    hyp_keys = {(h["kind"], h["normalized"]) for h in hypotheses}
    for obs in observations:
        if (obs["kind"], obs["normalized"]) in hyp_keys:
            continue
        status = ("observed_not_predicted"
                  if obs["scope"] == "sample-process-api-observation"
                  else "unverifiable")
        relationships.append({
            "id": _id("rel", obs["id"], status), "status": status,
            "hypothesis_id": None, "hypothesis_refs": [],
            "observation_ids": [obs["id"]],
            "observation_refs": [obs["source_ref"]],
            "reason": ("dynamic sample-process API indicator has no exact static "
                       "counterpart" if status == "observed_not_predicted" else
                       "dynamic observation is not attributable to the sample"),
        })

    limitations = []
    if not lifecycle_complete:
        limitations.append("Frida coverage does not yet prove late-module/child-process instrumentation lifetime")
    if not network_complete:
        limitations.append("network capture coverage is incomplete or not current-run validated")
    if not frida_complete:
        limitations.append("Frida primary artifact coverage is incomplete")
    if any(o["scope"] == "vm-wide-pcap" for o in observations):
        limitations.append("pcap observations are VM-wide; matching a static host does not prove the sample made the flow")
    if any(r["status"] == "unverifiable" for r in relationships):
        limitations.append("no relationship is promoted to confirmed without process/flow/caller attribution")
    from winre.evidence import read_verdict_contract
    verdict_contract = read_verdict_contract(root)
    revai_leads = _build_revai_leads(root, dyn, fr, observations, run_id=run_id)
    return {
        "schema": "winre-correlation/v1", "run_id": run_id,
        "status": "complete" if coverage_adequate else "partial",
        "coverage": {"adequate_for_negative_claim": coverage_adequate,
                     "frida": (coverage.get("frida") or {}).get("status"),
                     "network": (coverage.get("network") or {}).get("status"),
                     "process_lifecycle": "complete" if lifecycle_complete else "unproven"},
        "hypotheses": hypotheses, "observations": observations,
        "relationships": relationships,
        "counts": {s: sum(1 for r in relationships if r.get("status") == s)
                   for s in ("confirmed", "predicted_not_observed",
                             "observed_not_predicted", "unverifiable")},
        "limitations": limitations,
        "verdict_contract": verdict_contract,
        "revai_leads": revai_leads,
        "policy": "candidate links only; this artifact never changes the verdict",
    }
