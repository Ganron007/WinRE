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

from .memory_classifier import (
    discover_artifacts,
    load_memory_manifest,
    write_memory_manifest,
)
from .noise import (
    is_background_host,
    is_generic_api_or_crt_string,
    is_os_or_frida_path,
)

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
                sval = str(value).strip()
                if not sval or _is_os_pcap_noise(sval):
                    continue
                add("host", sval,
                    f"dynamic/network_intel.json#$.captures[{ci}].{field}[{j}]",
                    "vm-wide-pcap", None, capture=pcap,
                    attribution="VM-wide capture; process/flow ownership unresolved")
        for j, line in enumerate(capture.get("http_requests") or []):
            host = str(line).split("\t", 1)[0].strip()
            if host and not _is_os_pcap_noise(host):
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


def _is_os_pcap_noise(val: str) -> bool:
    """Filter Windows Update / Telemetry / Edge / reverse PTR noise from VM-wide PCAP."""
    low = str(val or "").strip().lower().rstrip(".")
    if not low:
        return True
    if is_background_host(low):
        return True
    if low in ("wpad", "isatap", "localhost"):
        return True
    if low.endswith((".in-addr.arpa", ".ip6.arpa", ".local", ".lan",
                     ".events.data.microsoft.com", ".api.cdp.microsoft.com",
                     ".windowsupdate.com")):
        return True
    return False


def _should_persist_manifest(dyn: Path) -> bool:
    """Never mutate shipped test fixtures while still caching real packs."""
    try:
        repo = Path(__file__).resolve().parents[1]
        d = Path(dyn).resolve()
        fixtures = (repo / "tests" / "fixtures").resolve()
        if d == fixtures or fixtures in d.parents:
            return False
    except Exception:
        pass
    return True


def _compact_windbg_summary(dyn: Path) -> dict:
    wb = _read(dyn / "windbg_analysis.json")
    nt = _read(dyn / "ntdll_integrity.json")
    if not wb and not nt:
        return {"status": "not_run"}
    status = "not_run"
    if wb.get("ok") is True:
        status = "completed"
    elif wb.get("timed_out"):
        status = "failed"
    elif wb.get("skipped"):
        reason = str(wb.get("skipped") or "")
        status = "not_applicable" if "no dump" in reason.lower() else "unavailable"
    elif wb.get("error"):
        status = "failed"
    return {
        "status": status,
        "ok": wb.get("ok") is True,
        "analyzer": wb.get("analyzer"),
        "dump": (Path(str(wb.get("dump"))).name if wb.get("dump") else None),
        "dump_size": wb.get("dump_size"),
        "highlights": wb.get("highlights") or {},
        "error": wb.get("error") or wb.get("skipped"),
        "ntdll_integrity": (
            {"status": nt.get("status"), "ok": nt.get("ok"),
             "checked": nt.get("checked"), "tampered": nt.get("tampered")}
            if isinstance(nt, dict) and nt else None),
    }


def _revai_dump_record(rec: dict) -> dict:
    return {
        "path": str(rec.get("path") or "").replace("\\", "/"),
        "sha256": str(rec.get("sha256") or ""),
        "size_bytes": int(rec.get("size_bytes") or 0),
        "producer": rec.get("producer"),
        "source_tool": rec.get("source_tool"),
        "source_class": rec.get("source_class"),
        "va": str(rec.get("va")) if rec.get("va") is not None else None,
        "module": rec.get("module") or rec.get("module_file"),
        "dump_kind": rec.get("dump_kind"),
        "artifact_class": rec.get("artifact_class"),
        "is_pe": rec.get("is_pe"),
        "pe_valid": rec.get("pe_valid"),
        "imports_count": rec.get("imports_count"),
        "machine": rec.get("machine"),
        "is_shellcode": rec.get("is_shellcode"),
        "pid": rec.get("pid"),
        "kind": rec.get("dump_kind") or rec.get("artifact_class"),
        "dup_of": rec.get("dup_of"),
        "excluded_reason": rec.get("excluded_reason"),
        **({k: rec[k] for k in ("tier", "triage_score", "triage_reasons", "entropy")
            if k in rec and rec[k] is not None}),
    }


def _build_revai_leads(
    root: Path,
    dyn: Path,
    fr: dict,
    observations: list[dict],
    *,
    run_id: str | None = None,
) -> dict:
    """Build the versioned v2 `revai_leads` block (strict 4-bucket split)."""
    meta = _read(dyn / "META.json")
    deep = _read(root / "deep" / "deep.json")
    memory_manifest = load_memory_manifest(dyn)
    if not isinstance(memory_manifest, dict):
        memory_manifest = discover_artifacts(root, dyn, deep=deep)
        if _should_persist_manifest(dyn):
            try:
                write_memory_manifest(dyn, memory_manifest)
            except Exception:
                pass
    unpacked_pe_records = list(memory_manifest.get("unpacked_pe_dumps") or [])
    shellcode_records = list(memory_manifest.get("shellcode_blobs") or [])
    minidump_records = list(memory_manifest.get("memory_minidumps") or [])
    excluded_records = list(memory_manifest.get("excluded_artifacts") or [])
    unpacked_pe_dumps = [_revai_dump_record(r) for r in unpacked_pe_records]
    shellcode_blobs = [_revai_dump_record(r) for r in shellcode_records]
    memory_minidumps = [_revai_dump_record(r) for r in minidump_records]
    excluded_artifacts = [
        {**_revai_dump_record(r),
         "reason": r.get("excluded_reason"),
         "excluded_reason": r.get("excluded_reason"),
         "dup_of": r.get("dup_of")}
        for r in excluded_records
    ]
    pe_sieve_summary = dict(memory_manifest.get("pe_sieve_summary") or {})
    pe_sieve_summary.setdefault("scanned", 0)
    pe_sieve_summary.setdefault("modified", 0)
    pe_sieve_summary.setdefault("patched", 0)
    pe_sieve_summary.setdefault("iat_hooked", 0)
    pe_sieve_summary.setdefault("implanted_pe", 0)
    pe_sieve_summary.setdefault("implanted_shc", 0)
    pe_sieve_summary.setdefault("scan_reports_count", 0)
    pe_sieve_summary.setdefault("sources", [])
    pe_sieve_summary.setdefault("frida_present", False)

    def _is_frida_or_os_noise_path(val: str) -> bool:
        return (not str(val or "").strip()
                or is_os_or_frida_path(str(val))
                or is_generic_api_or_crt_string(str(val)))

    decoded_strings = sorted({
        str(s).strip()
        for s in (fr.get("decoded_paths") or []) + (fr.get("decoded_strings") or [])
        if str(s).strip() and not _is_frida_or_os_noise_path(str(s))
    })[:120]

    def _is_noise_c2(val: str) -> bool:
        low = str(val or "").strip().lower()
        if not low:
            return True
        if is_background_host(low):
            return True
        host = low.split("://", 1)[-1].split("/", 1)[0]
        if host.startswith("["):
            host = host.split("]", 1)[0].lstrip("[")
        elif host.count(":") == 1:
            host = host.split(":", 1)[0]
        if host in ("", "localhost", "0.0.0.0"):
            return True
        if host.startswith(("ocsp.", "crl.", "224.", "239.", "ff02::", "127.")):
            return True
        if host.endswith((".in-addr.arpa", ".ip6.arpa", ".local", ".arpa")):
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
    # Include ALL sample-attributed non-OS file drops/writes from BOTH
    # observations AND fr.file_effects (fixes dyn_A2 dropping writes like
    # wlogon.dll / crypto.dll into system32 where is_os_or_frida_path blanket-
    # rejected the entire c:\windows\system32\ prefix even on sample writes!).
    from .noise import OS_MODULE_NAMES as _OS_MODS
    _drop_exts = (".exe", ".dll", ".cpl", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr")
    _effect_writes: set[str] = set()
    _registry_persistence: set[str] = set()
    _persist_reg_re = re.compile(
        r"(?i)(?:\\services\\|\\winlogon\\notify|\\shellexecutehooks|"
        r"\\currentversion\\run|\\image file execution options|"
        r"pendingfilerenameoperations|\\currentversion\\explorer\\shell folders)")

    def _is_write_target_noise(pstr: str) -> bool:
        low = pstr.lower().replace("/", "\\")
        if "frida-" in low or "\\temp\\frida" in low or "self-identity.plist" in low:
            return True
        base = low.rsplit("\\", 1)[-1]
        if base in _OS_MODS:
            return True
        return False

    for _fp, _eff in (fr.get("file_effects") or {}).items():
        if not isinstance(_eff, dict):
            continue
        _pstr = str(_fp or "").strip()
        if not _pstr:
            continue
        _wrote = (int(_eff.get("successful_writes") or 0) > 0
                  or int(_eff.get("created_or_truncated") or 0) > 0)
        if _persist_reg_re.search(_pstr):
            _registry_persistence.add(_pstr)
            continue
        if _wrote and not _is_write_target_noise(_pstr):
            _effect_writes.add(_pstr)
        elif (int(_eff.get("write_attempts") or 0) > 0
              and _pstr.lower().endswith(_drop_exts)
              and not _is_write_target_noise(_pstr)):
            _effect_writes.add(_pstr)

    def _norm_dos_path(val: str) -> str:
        s = str(val or "").strip()
        if s.startswith("\\??\\"):
            s = s[4:]
        return s

    dropped_files = sorted({
        *(_norm_dos_path(str(o.get("value") or ""))
          for o in observations
          if o.get("kind") == "path" and o.get("value")
          and not _is_frida_or_os_noise_path(_norm_dos_path(str(o.get("value"))))),
        *(_norm_dos_path(p) for p in _effect_writes),
    })[:80]
    attributed_writes = sorted({
        *(_norm_dos_path(str(e.get("path") or ""))
          for e in (fr.get("file_events") or [])
          if isinstance(e, dict) and e.get("write_succeeded") and e.get("path")
          and not _is_frida_or_os_noise_path(_norm_dos_path(str(e.get("path"))))),
        *(_norm_dos_path(p) for p in _effect_writes),
    })[:80]

    raw_sha = str(meta.get("sha256")
                  or _read(root / "META.json").get("sha256") or "").strip().lower()
    if not raw_sha:
        for cand in (root.parent.name, root.name):
            if len(cand) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", cand):
                raw_sha = cand.lower()
                break
    return {
        "schema": "winre-revai-leads/v2",
        "run_id": run_id or meta.get("run_id"),
        "sha256": raw_sha,
        # Strictly equal to genuinely exported PE dumps only.
        "unpacked_dumps": list(unpacked_pe_dumps),
        "unpacked_pe_dumps": unpacked_pe_dumps,
        "shellcode_blobs": shellcode_blobs,
        "memory_minidumps": memory_minidumps,
        "excluded_artifacts": excluded_artifacts,
        "memory_manifest": {
            "schema": memory_manifest.get("schema"),
            "counts": memory_manifest.get("counts"),
        },
        "pe_sieve_summary": pe_sieve_summary,
        "windbg_summary": _compact_windbg_summary(dyn),
        "frida_decoded_strings": decoded_strings,
        "c2_endpoints": c2_endpoints,
        "network_callers": network_callers[:40],
        "runtime_apis": runtime_apis,
        "dropped_files": dropped_files,
        "attributed_writes": attributed_writes,
        "registry_persistence": sorted(_registry_persistence)[:40],
        "frida_decoded_strings_count": len(decoded_strings),
        "frida_raw_decoded_strings_count": int(
            fr.get("raw_decoded_strings_count")
            or fr.get("decoded_paths_total")
            or len(fr.get("decoded_paths") or decoded_strings)
        ),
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
