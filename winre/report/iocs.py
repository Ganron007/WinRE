"""winre.report.iocs — submodule of winre.reporting (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403
from ..noise import (is_background_host, is_generic_api_or_crt_string,
                     is_os_or_frida_path)

def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def write_tools_raw(pack_root: Path) -> dict:
    """01-tools-raw.json — full untruncated tool outputs (quick + deep)."""
    out: dict = {"schema": "winre-tools-raw/v1", "generated_at": _utc()}
    q = _load(pack_root / "quick" / "quick.json") or {}
    out["quick"] = {"evidence": q.get("evidence") or {},
                    "tool_failures": q.get("tool_failures") or []}
    d = _load(pack_root / "deep" / "deep.json") or {}
    agent = d.get("agent") or {}
    history = []
    for h in (agent.get("history") or []):
        history.append({"step": h.get("step"), "tool": h.get("tool"),
                        "args": h.get("args"),
                        "result": h.get("result"),  # FULL, untruncated
                        "error": h.get("error"),
                        "reason": h.get("reason")})
    out["deep"] = {"source": agent.get("source"),
                   "verdict": agent.get("verdict"),
                   "verdict_judged_by": agent.get("verdict_judged_by"),
                   "judgment_pass_error": agent.get("judgment_pass_error"),
                   "planner_draft": agent.get("planner_draft"),
                   "debug_run": agent.get("debug_run"),
                   "llm_roles": agent.get("llm_roles"),
                   "llm_analysis": agent.get("llm_analysis"),
                   "tool_calls": agent.get("tool_calls"),
                   "history": history,
                   "mcp": d.get("mcp"), "engine": d.get("engine")}
    (pack_root / "deep" / "01-tools-raw.json").write_text(
        json.dumps(out, indent=2, default=str) + "\n", encoding="utf-8")
    return {"ok": True, "path": str(pack_root / "deep" / "01-tools-raw.json"),
            "deep_history_len": len(history)}


def write_stage_trace(pack_root: Path) -> dict:
    """stage_trace.json — per-stage wrapper trace with all stage metadata."""
    stages = {}
    for stage in ("intake", "quick", "deep", "dynamic", "yara", "report"):
        for name in ("STAGE.json", "META.json"):
            m = _load(pack_root / stage / name)
            if m is not None:
                stages[stage] = {"file": name, **m}
                break
    out = {"schema": "winre-stage-trace/v1", "generated_at": _utc(),
           "stages": stages}
    (pack_root / "stage_trace.json").write_text(
        json.dumps(out, indent=2, default=str) + "\n", encoding="utf-8")
    return {"ok": True, "stages": list(stages.keys())}


def extract_iocs(quick: dict, deep: dict, dynamic: dict | None) -> dict:
    """Extract static indicator candidates with exact source provenance.

    LLM-written analysis is never an IOC source. VM-wide packet captures are
    retained separately as unattributed observations; they are not promoted
    into sample IOC lists without process-level attribution.
    """
    categories = {
        "urls": set(), "ips": set(), "domains": set(), "emails": set(),
        "file_paths": set(), "mutexes": set(), "registry_keys": set(),
        "hashes": set(),
    }
    provenance: dict[tuple[str, str], set[str]] = {}

    def add(category: str, value: str, source_ref: str) -> None:
        value = str(value).strip()
        if not value:
            return
        if category in ("urls", "domains"):
            if is_background_host(value):
                return
        if category == "file_paths" and is_os_or_frida_path(value):
            return
        if category == "hashes" and is_generic_api_or_crt_string(value):
            return
        categories[category].add(value)
        provenance.setdefault((category, value), set()).add(source_ref)

    def _is_plausible_ipv4(ip: str, *, context_text: str = "") -> bool:
        raw_ip = str(ip or "").strip()
        host = raw_ip.split(":", 1)[0]
        parts = host.split(".")
        if len(parts) != 4:
            return False
        # Reject leading-zero octets (e.g. '4.01.1.1' — version/float tuple, never IPv4)
        if any(len(p) > 1 and p.startswith("0") for p in parts):
            return False
        try:
            a, b, c, d = (int(p) for p in parts)
        except ValueError:
            return False
        if not all(0 <= n <= 255 for n in (a, b, c, d)):
            return False
        if a in (0, 10, 127) or a >= 224:
            return False
        if a == 169 and b == 254:
            return False
        if (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31):
            return False
        if c == 0 and d == 0:
            return False
        # Check explicit network context (scheme, port, or C2/DNS hint)
        has_net_ctx = bool(
            re.search(rf"(?i)(?:https?://|hxxps?://|tcp://|udp://){re.escape(host)}\b", context_text)
            or re.search(rf"\b{re.escape(host)}:\d{{1,5}}\b", context_text)
        )
        if not has_net_ctx:
            # Reject version/build tuples common in Go/PE/CRT binaries
            # (e.g. '1.0.9.0', '1.1.3.5', '6.6.7.0', '83.0.1.0', '16.6.0.0').
            if d == 0 and (c == 0 or c <= 20):
                return False
            if a <= 20 and b <= 30 and (c <= 20 or d == 0):
                return False
            if re.search(rf"(?i)(?:version|ver|build|v|schema|asn|oid)\s*[:=]?\s*{re.escape(host)}\b", context_text):
                return False
        return True

    def scan_text(text: str, source_ref: str) -> None:
        # Preserve conventional digest indicators found in sample-derived
        # static text. Accept only common digest lengths; arbitrary 33–63
        # character hex runs are not a recognized file-hash format.
        for value in SHA_RE.findall(text):
            add("hashes", value.lower(), source_ref)
        for value in URL_RE.findall(text):
            url = value.rstrip(".,;)")
            if not is_background_host(url):
                add("urls", url, source_ref)
        for value in IP_RE.findall(text):
            if _is_plausible_ipv4(value, context_text=text):
                add("ips", value, source_ref)
        for value in EMAIL_RE.findall(text):
            email = value.lower()
            domain = email.split("@")[-1]
            if is_background_host(domain):
                continue
            add("emails", email, source_ref)
            add("domains", domain, source_ref)
        for value in PATH_RE.findall(text):
            value = value.rstrip("\\/")
            if not is_os_or_frida_path(value):
                add("file_paths", value, source_ref)
        for value in MUTEX_RE.findall(text):
            add("mutexes", value, source_ref)
        for value in REGISTRY_RE.findall(text):
            add("registry_keys", value.rstrip("\\/"), source_ref)
        for value in DOMAIN_RE.findall(text):
            domain = value.lower()
            if not is_background_host(domain):
                add("domains", domain, source_ref)

    q = (quick or {}).get("evidence") or {}
    # Also merge deep-stage history outputs for ioc_extract / script_decode /
    # peepdf_analyze / olevba_analyze so URLs recovered during deep triage
    # survive cleanly into iocs.json.
    deep_by_tool: dict[str, tuple[dict, str]] = {}
    for h_idx, h in enumerate(((deep or {}).get("agent") or {}).get("history") or []):
        res = h.get("result")
        tname = h.get("tool")
        if isinstance(res, dict) and tname:
            deep_by_tool[str(tname)] = (res, f"deep/deep.json#$.agent.history[{h_idx}].result")

    # OSS/schema/code-identifier filter matching kb_gap_tools.ioc_extract
    _extra_benign_doms = {
        "ns.adobe.com", "adobe.com", "purl.org", "gnu.org", "www.gnu.org",
        "xiph.org", "wiki.xiph.org", "translationproject.org", "openssl.org",
        "crates.io", "index.crates.io", "system.io",
    }
    _garbage_dom_re = re.compile(
        r"(?:^inf-inf\.|\.bat\.cmd\.com$|\.exe\.dll$|^eq\.io$)", re.I)

    def _ioc_host_ok(val: str) -> bool:
        low = str(val or "").strip().lower()
        m_h = re.match(r"https?://([^/:?#]+)", low)
        host = m_h.group(1) if m_h else low
        if host in _extra_benign_doms or any(host.endswith("." + d) for d in _extra_benign_doms):
            return False
        if _garbage_dom_re.search(host):
            return False
        if is_background_host(val):
            return False
        return True

    def _ioc_ip_ok(ip: str) -> bool:
        return _is_plausible_ipv4(ip)

    mal = q.get("malcat") or {}
    for index, value in enumerate(mal.get("strings") or []):
        if isinstance(value, str):
            scan_text(value, f"quick/quick.json#$.evidence.malcat.strings[{index}]")
    for tool_name, field in (("floss", "decoded_strings"),
                             ("strings", "strings")):
        values = (q.get(tool_name) or {}).get(field) or []
        for index, value in enumerate(values):
            if isinstance(value, str):
                scan_text(value, f"quick/quick.json#$.evidence.{tool_name}.{field}[{index}]")
    for index, candidate in enumerate(
            (q.get("xor_string_search") or {}).get("candidates") or []):
        if isinstance(candidate, dict) and isinstance(candidate.get("string"), str):
            _cand_s = candidate["string"]
            _cand_mode = str(candidate.get("mode") or "xor").lower()
            # `sub`/`add` brute force over dense Go/PE numeric tables routinely
            # yields false dotted tuples like '3C2453435:4.3.207.6-3--?6' or '-109.0.4.4'.
            # Skip IP-only extraction on `sub`/`add` candidates lacking network context.
            if _cand_mode in ("sub", "add") and not re.search(
                r"(?i)(?:https?://|hxxps?://|\b\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}\b)",
                _cand_s,
            ):
                continue
            scan_text(_cand_s,
                      f"quick/quick.json#$.evidence.xor_string_search.candidates[{index}].string")
    version_info = (q.get("pe") or {}).get("version_info") or {}
    if isinstance(version_info, dict):
        source_ref = "quick/quick.json#$.evidence.pe.version_info"
        for key, value in version_info.items():
            scan_text(f"{key}={value}", source_ref)

    # Wire filtered ioc_extract, script_decode, peepdf_analyze, and olevba_analyze
    # (from quick evidence OR deep history) directly into iocs.json.
    def _ingest_tool_iocs(tkey: str) -> None:
        obj = q.get(tkey)
        ref_base = f"quick/quick.json#$.evidence.{tkey}"
        if not isinstance(obj, dict) and tkey in deep_by_tool:
            obj, ref_base = deep_by_tool[tkey]
        if not isinstance(obj, dict):
            return
        if tkey == "ioc_extract":
            for i_u, u in enumerate(obj.get("urls") or []):
                if isinstance(u, str) and _ioc_host_ok(u):
                    add("urls", u, f"{ref_base}.urls[{i_u}]")
            for i_d, dom in enumerate(obj.get("domains") or []):
                if isinstance(dom, str) and _ioc_host_ok(dom):
                    add("domains", dom.lower(), f"{ref_base}.domains[{i_d}]")
            for i_ip, ip in enumerate(obj.get("ips") or []):
                if isinstance(ip, str) and _ioc_ip_ok(ip):
                    add("ips", ip, f"{ref_base}.ips[{i_ip}]")
            for i_e, em in enumerate(obj.get("emails") or []):
                if isinstance(em, str) and "@" in em and _ioc_host_ok(em.split("@")[-1]):
                    add("emails", em.lower(), f"{ref_base}.emails[{i_e}]")
        elif tkey == "script_decode":
            emb = obj.get("embedded") or {}
            for i_u, u in enumerate(emb.get("urls") or []):
                if isinstance(u, str) and _ioc_host_ok(u):
                    add("urls", u, f"{ref_base}.embedded.urls[{i_u}]")
        elif tkey == "peepdf_analyze":
            for i_u, u in enumerate(obj.get("urls") or []):
                if isinstance(u, str) and _ioc_host_ok(u):
                    add("urls", u, f"{ref_base}.urls[{i_u}]")
        elif tkey == "olevba_analyze":
            for i_u, u in enumerate(obj.get("iocs") or []):
                if isinstance(u, str):
                    if u.lower().startswith(("http://", "https://")) and _ioc_host_ok(u):
                        add("urls", u, f"{ref_base}.iocs[{i_u}]")

    for _tk in ("ioc_extract", "script_decode", "peepdf_analyze", "olevba_analyze"):
        _ingest_tool_iocs(_tk)

    limits = {"urls": 80, "ips": 80, "domains": 80, "emails": 40,
              "file_paths": 60, "mutexes": 40, "registry_keys": 40,
              "hashes": 20}
    indicators = []
    for category in sorted(categories):
        for value in sorted(categories[category])[:limits[category]]:
            indicators.append({
                "category": category,
                "value": value,
                "attribution": "sample-embedded-static-data",
                "evidence_refs": sorted(provenance.get((category, value), set())),
            })

    network_observations = []
    network_intel = (dynamic or {}).get("network_intel") or {}
    captures = network_intel.get("captures") or []
    for capture_index, capture in enumerate(captures):
        if not isinstance(capture, dict):
            continue
        for field, kind in (("dns_queries", "dns"), ("http_requests", "http"),
                            ("tls_sni", "tls_sni")):
            for observation_index, value in enumerate(capture.get(field) or []):
                if value in (None, ""):
                    continue
                network_observations.append({
                    "kind": kind,
                    "value": str(value),
                    "capture_index": capture_index,
                    "capture": str(capture.get("name") or capture.get("interface") or ""),
                    "scope": str(capture.get("scope") or capture.get("capture_scope")
                                  or "vm-wide-pcap"),
                    "attribution": "unresolved",
                    "eligible_as_sample_ioc": False,
                    "evidence_ref": (
                        f"dynamic/network_intel.json#$.captures[{capture_index}]."
                        f"{field}[{observation_index}]"),
                })

    result = {
        "schema": "winre-iocs/v2",
        "generated_at": _utc(),
        **{name: sorted(values)[:limits[name]]
           for name, values in categories.items()},
        "indicator_count": len(indicators),
        "network_observation_count": len(network_observations),
        "indicators": indicators,
        "network_observations": network_observations,
        "sources": ["malcat_strings", "floss_decoded_strings", "strings_tool",
                    "xor_string_search", "pe_version_info", "ioc_extract",
                    "script_decode", "peepdf_analyze", "olevba_analyze"],
        "excluded_sources": ["agent_llm_narrative", "vm_wide_packet_capture"],
    }
    return result


def _cite(raw_path: str, note: str) -> str:
    return f"{note} — raw: `{raw_path}`"


def _raw_frida_refs(*, event_refs: list | tuple | None = None,
                    apis: list | tuple | None = None) -> list[str]:
    """Locators into the raw Frida trace for observed events / APIs.

    An @api selector only resolves for an actual API name. The dynamic verdict
    basis mixes API names with non-API labels ("gate:drop:CreateFileW",
    "unpack:oep:0x8b2003", "packed-section:overlay"); building
    "@api=gate:drop:CreateFileW" produced a locator that resolves to no rows,
    which the audit refuses (2026-10-24 dynamic run, claim C0053).
    """
    refs = []
    for event_ref in event_refs or []:
        value = str(event_ref).strip()
        if value and len(value) <= 256 and "#" not in value:
            refs.append(f"dynamic/frida_trace.jsonl#@invocation_id={value}")
    for api in apis or []:
        value = str(api).strip()
        if (value and len(value) <= 128 and "#" not in value
                and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value)):
            refs.append(f"dynamic/frida_trace.jsonl#@api={value}")
    return list(dict.fromkeys(refs))

