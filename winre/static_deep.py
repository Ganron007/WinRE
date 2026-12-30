#!/usr/bin/env python3
"""static_deep.py — deterministic deep dive (RevAI `scripted` equivalent).

Runs the SAME 24-tool surface as the LangGraph agent, but with a FIXED
checklist instead of LLM-chosen calls, and a RULES-BASED verdict instead
of an LLM judge. Zero LLM calls. Same output contract as
run_langgraph_deep_dive (source/verdict/history/llm_analysis) so all
downstream reporting works unchanged.

Mode plumbing: mode="local" (VM-side subprocess) or "remote" (SSH-exec),
via ToolRegistry — same as the agent.

Verdict rules (conservative, evidence-cited):
  malicious/high   — high-signal YARA hit (family-distinctive strings) OR
                     malcat yara_hits; generic/common-string YARA matches
                     are evidence-only and never drive the verdict
  malicious/medium — ransomware-family capa cluster OR
                     (packed + XOR-encoded strings + forged metadata)
  suspicious       — packed/high-entropy, or forged metadata, or RARE
                     high-signal imports (strong set); generic Win32 imports
                     and Malcat's generic anomalies (UnsignedMicrosoft,
                     UnparsedVersionInfo, SpaghettiFunction, DelayImports...)
                     are evidence-only and never drive the verdict alone
  unknown          — nothing fires (honest)
"""
from __future__ import annotations

import json
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

# capa capabilities that, as a CLUSTER, indicate ransomware-family behavior.
# Single capabilities never decide alone — see _rules_verdict.
RANSOMWARE_CAPA = {
    "encrypt data", "encrypt files", "delete shadow copies",
    "disable recovery", "ransom note", "payment",
    "enumerate files", "spread via network shares",
}
EXFIL_CAPA = {
    "steal credentials", "keylogging", "screenshot", "clipboard",
    "exfiltrate", "upload data",
}
# UI conveniences (screenshot/clipboard) exist in every GUI utility; an exfil
# cluster must include at least one STRONG indicator (credentials/keylogging/
# exfiltrate/upload) to fire. Observed FP: MS-signed procexp.exe.
EXFIL_STRONG = {
    "steal credentials", "keylogging", "exfiltrate", "upload data",
}


def _norm(s: str) -> str:
    return (s or "").strip().lower()


def _as_hit_names(v) -> list:
    """YARA hit payloads arrive list- OR dict-shaped (MCP envelopes,
    malcat views, quick helpers). Normalize to a list of names — never
    slice a dict (py3.14 raises KeyError: slice(None, 3, None))."""
    if isinstance(v, dict):
        for k in ("hits", "matches", "rules", "results", "names"):
            inner = v.get(k)
            if isinstance(inner, list):
                return inner
        return []
    if isinstance(v, (list, tuple)):
        return list(v)
    if isinstance(v, str) and v.strip():
        return [v]
    return []


def _dict_of(v) -> dict:
    """Evidence values may be a dict, a list, or an error string."""
    return v if isinstance(v, dict) else {}


def _rules_verdict(ev: dict) -> dict:
    """Deterministic verdict from collected evidence. Returns verdict dict."""
    reasons: list[str] = []

    # 0. decrypt gate (AMAT Track 7): when the sample is gated, capa and
    # string-derived clusters are UNRELIABLE — do not lean verdicts on them.
    dg = _dict_of(ev.get("decrypt_gate"))
    gated = (dg.get("gate_decision") == "gate" or dg.get("status") == "gate")
    if gated:
        reasons.append(
            f"decrypt-gate: {dg.get('taxonomy', 'unknown')} packing — "
            f"imports={dg.get('import_count')} strings sparse — "
            f"capa/string evidence unreliable")

    # 0b. Tampered post-certificate PE overlay (e.g. XOR/raw PE appended after
    #     IMAGE_DIRECTORY_ENTRY_SECURITY — never excused by a vendor signature).
    _ovl_pe = _dict_of(_dict_of(ev.get("pe_parse")).get("post_cert_overlay_pe"))
    if not _ovl_pe:
        _ovl_pe = _dict_of(_dict_of(ev.get("pe")).get("post_cert_overlay_pe"))
    if _ovl_pe.get("detected"):
        reasons.append(
            f"post-cert-overlay-pe: offset={_ovl_pe.get('offset')} "
            f"bytes={_ovl_pe.get('overlay_bytes')} key=0x{_ovl_pe.get('xor_key_hex') or '00'}"
        )
        return {"verdict": "malicious", "confidence": "high",
                "summary": "Embedded PE detected in post-certificate overlay (tampered signed binary).",
                "key_evidence": reasons, "rules_fired": ["post-cert-overlay-pe"]}

    # 1. YARA — only FAMILY-DISTINCTIVE matches are decisive. Auto-generated
    #    rules often fire on generic features (DOS stub, KERNEL32.DLL, common
    #    APIs) — those stay as evidence but never drive the verdict.
    yh = _dict_of(ev.get("yarascan"))
    hits = _as_hit_names(yh.get("hits"))
    if "high_signal" in yh:
        high = _as_hit_names(yh.get("high_signal"))
    else:
        high = hits  # legacy output (no specificity classifier)
    pk = _as_hit_names(yh.get("packer_signal"))
    if pk:
        reasons.append("packer-family yara (info): "
                       + ", ".join(str(h).split()[0][:45] for h in pk[:3]))
    my = _as_hit_names(ev.get("malcat_yara"))
    _ti_known = bool(_dict_of(ev.get("threat_intel")).get("known_tool"))
    _yara_suppressed = False
    if _ti_known and (high or my):
        # Auto-generated CADRE_v2 rules (packers/installers/compilers) match
        # legitimately on packed security tools. Without an independent
        # decisive hit, keep them as evidence only.
        _decisive = list(my) + [h for h in high
                                if not str(h).startswith("CADRE_v2_")]
        if not _decisive:
            if high:
                reasons.append("yara (auto-gen; known tool): "
                               + ", ".join(str(h).split()[0][:50] for h in high[:3]))
            _yara_suppressed = True
    if (high or my) and not _yara_suppressed:
        names = [str(h).split()[0][:60] for h in (high[:3] + my[:3])]
        reasons.append("yara hits: " + ", ".join(names))
        return {"verdict": "malicious", "confidence": "high",
                "summary": "High-signal YARA rule match on the sample.",
                "key_evidence": reasons, "rules_fired": ["yara-hit"]}
    # generic matches (hits on common strings) stay evidence-only: no verdict
    # impact, no suspicion — the tool output carries them for transparency

    # 2. ransomware/exfil capa clusters — SUPPRESSED when the decrypt gate
    #    says the code we analyzed isn't the real (decrypted) code
    capa = _dict_of(ev.get("capa"))
    caps = {(c.get("name") or "").lower() for c in (capa.get("capabilities") or [])
            if isinstance(c, dict)}
    if not gated:
        ransom_hits = {c for c in caps if any(k in c for k in RANSOMWARE_CAPA)}
        exfil_hits = {c for c in caps if any(k in c for k in EXFIL_CAPA)}
        if len(ransom_hits) >= 2:
            reasons.append("capa ransomware cluster: " + ", ".join(sorted(ransom_hits)[:5]))
            return {"verdict": "malicious", "confidence": "medium",
                    "summary": "Ransomware-family capability cluster (capa).",
                    "key_evidence": reasons, "rules_fired": ["capa-ransomware-cluster"]}
        exfil_strong = {c for c in caps if any(k in c for k in EXFIL_STRONG)}
        if len(exfil_hits) >= 2 and exfil_strong:
            reasons.append("capa exfil cluster: " + ", ".join(sorted(exfil_hits)[:5]))
            return {"verdict": "malicious", "confidence": "medium",
                    "summary": "Exfiltration capability cluster (capa).",
                    "key_evidence": reasons, "rules_fired": ["capa-exfil-cluster"]}

    # 3. packed + XOR strings + forged metadata cluster
    pe = _dict_of(ev.get("pe_parse"))
    secs = pe.get("sections") or []
    high_ent = [s for s in secs if isinstance(s, dict)
                and (s.get("entropy") or 0) >= 7.0]
    packed = bool(high_ent) or "pack" in json.dumps(
        ev.get("diec") or {}).lower()
    # managed assemblies: high-entropy metadata sections and API-hash-shaped
    # 4-byte constants are normal - do not let those generic signals fire
    is_dotnet = bool(pe.get("is_dotnet")) or bool(
        _dict_of(ev.get("pe")).get("is_dotnet")) or bool(
        _dict_of(ev.get("threat_intel")).get("is_dotnet"))
    xor_ev = _dict_of(ev.get("xor_string_search"))
    xors = xor_ev.get("candidates") or []
    forged = False
    vi = pe.get("version_info") or {}
    if isinstance(vi, dict):
        vals = " ".join(str(v) for v in vi.values())
        # forged = gibberish company/product names
        forged = bool(vals) and not any(
            w in vals.lower() for w in ("microsoft", "google", "mozilla",
                                        "apple", "adobe"))
    if packed and xors and forged:
        reasons.append(f"packed ({len(high_ent)} high-entropy sections)")
        reasons.append(f"XOR-encoded strings: {len(xors)} candidates")
        reasons.append("version metadata looks forged")
        return {"verdict": "malicious", "confidence": "medium",
                "summary": "Packed binary with encoded strings and forged "
                           "metadata (dropper/loader pattern).",
                "key_evidence": reasons,
                "rules_fired": ["packed+xor+forged-metadata"]}

    # 4. suspicious singles - only RARE imports may drive suspicion alone.
    # Generic Win32 plumbing (LoadLibrary/GetProcAddress/IsDebuggerPresent/
    # CreateProcess/VirtualAlloc...) is ubiquitous in benign binaries
    # (notepad flagged 'suspicious' from these alone) -> evidence-only.
    _STRONG_LABELS = {
        "create_remote_thread", "write_process_memory", "unmap_section_view",
        "queue_apc", "set_thread_context", "download_file", "create_service",
        "crypto_encrypt", "bcrypt_encrypt",
    }
    sig_ev = _dict_of(ev.get("pe_import_signals"))
    sigs = sig_ev.get("strong_signals")
    if sigs is None:  # legacy output without the strong classifier
        sigs = [s for s in (sig_ev.get("signals") or [])
                if isinstance(s, dict) and s.get("label") in _STRONG_LABELS]
    if sigs:
        reasons.append("high-signal imports: " + ", ".join(
            s.get("label", "?") for s in sigs[:5] if isinstance(s, dict)))
    ahr = _dict_of(ev.get("api_hash_resolver"))
    if ahr.get("signal") and not is_dotnet:
        reasons.append(
            f"api-hash resolver present: {ahr.get('unique_functions', 0)} "
            f"APIs resolved at runtime by hash "
            f"(e.g. {', '.join((ahr.get('functions') or [])[:3])})")
    if (packed or high_ent) and not is_dotnet:
        reasons.append(f"packed/high-entropy ({len(high_ent)} sections >= 7.0)")
    if forged:
        reasons.append("version metadata looks forged")
    # Malcat anomalies: the raw list is generic code/import noise on nearly
    # every binary (notepad: DelayImports x41, DynamicString, ManyHighValue-
    # Immediates...). Only high-level (level>=4) or explicitly notable names
    # may drive suspicion; everything else stays evidence-only.
    anoms_raw = ev.get("malcat_anomalies") or []
    if isinstance(anoms_raw, dict):
        anoms_raw = anoms_raw.get("result") or []
    _NOTABLE = ("packed", "high entropy", "virtualalloc", "inject", "hook",
                "anti-debug", "antidebug", "anti-vm", "shellcode", "ransom",
                "credential", "download", "persist", "obfus")
    notable = []
    for a in anoms_raw:
        if not isinstance(a, dict):
            continue
        lvl = int(a.get("level") or 0)
        text = (str(a.get("name") or "") + " " + str(a.get("desc") or "")).lower()
        if "timedatestamp" in text.replace(" ", ""):
            continue  # clock skew / reproducible builds: non-notable
        if lvl >= 4 or any(k in text for k in _NOTABLE):
            notable.append(a)
    # Malcat anomalies corroborate other signals but NEVER fire alone: stock
    # catalog-signed Windows binaries (notepad/calc) trigger generic anomalies
    # (UnsignedMicrosoft = no *embedded* signature, UnparsedVersionInfo,
    # SpaghettiFunction) that would otherwise flag every healthy OS binary.
    if notable and (packed or high_ent or forged or sigs or ahr.get("signal")):
        reasons.append("malcat notable anomalies: " + ", ".join(
            str(a.get("name")) for a in notable[:4]))
    # Signed known-vendor tool whose ONLY signal is dual-use imports
    # (CreateRemoteThread / WriteProcessMemory are core to Sysinternals-class
    # utilities). Honest downgrade with an explicit evidence note.
    _ti = _dict_of(ev.get("threat_intel"))
    _signer = str(_ti.get("signer") or "")
    for _k in ("pe_parse", "pe"):
        _signer = str(_dict_of(ev.get(_k)).get("signer") or "") or _signer
        if _signer:
            break
    _known = any(v in _signer.lower() for v in (
        "microsoft", "google", "mozilla", "apple", "adobe", "oracle",
        "vmware", "zimtech"))
    _known_tool = bool(_ti.get("known_tool")) or _known
    if reasons and _known_tool:
        # Threat intel: legitimate security/forensic tooling (Sysinternals,
        # Zimmerman tools, RE suites) uses dual-use APIs and packing. Decisive
        # signals already returned above; remaining suspicion-only reasons are
        # downgraded with the identification kept in evidence.
        note = ("threat-intel: known security tool"
                + (" (" + "; ".join(str(x) for x in (_ti.get("reasons") or [])[:2]) + ")"
                   if _ti.get("reasons") else "")
                + (f" | signer: {_signer[:60]}" if _signer else ""))
        return {"verdict": "unknown", "confidence": "low",
                "summary": ("Known security tool / vendor - dual-use indicators "
                            "only (no behavioral indicators)."),
                "key_evidence": reasons + [note],
                "rules_fired": ["known-tool" if _ti.get("known_tool") else "signed-dual-use"]}

    if reasons:
        return {"verdict": "suspicious", "confidence": "medium",
                "summary": "Suspicious static indicators, no decisive match.",
                "key_evidence": reasons, "rules_fired": ["suspicious-singles"]}

    if (packed or high_ent) and not is_dotnet:
        # Packed/encrypted with no decisive hit: static output is unreliable.
        # Keep that limitation explicit and require unpacking/dynamic validation.
        return {"verdict": "unknown", "confidence": "low",
                "summary": ("Packed/high-entropy binary with no decisive static "
                            "match — static evidence is unreliable here; "
                            "unpack + dynamic validation required."),
                "key_evidence": [
                    f"packed/high-entropy ({len(high_ent)} sections >= 7.0)"],
                "rules_fired": ["packed-unreliable"],
                "static_confidence": "low",
                "needs_dynamic": True}

    return {"verdict": "unknown", "confidence": "low",
            "summary": "No static indicator fired.",
            "key_evidence": [], "rules_fired": []}


# ── Calibration gates (RevAI calibrate_verdict port; keygenme/vidar fixes) ──
# CEILING: malicious claims need behavioral-intent evidence; protection/
# obfuscation alone caps to suspicious. FLOOR: not applicable — the ladder
# never emits benign/clean.

_BEHAVIORAL_INTENT = (
    "encrypt file", "ransomware", "cryptolocker", "delete file", "overwrite",
    "destroy file", "c2", "command and control", "beacon", "exfiltrat",
    "credential", "keylog", "password dump", "token theft", "persistence",
    "registry run", "startup", "scheduled task", "service install",
    "lateral", "wmi exec", "disable defender", "disable av", "kill process",
    "patch amsi", "etw", "network share", "data theft", "infosteal",
    "drop payload", "spyware", "escalate_priv", "screenshot", "anti_dbg",
    "anti-debug", "process injection", "inject", "keylogg", "getkeystate",
    "writeprocessmemory", "virtualallocex", "createremotethread",
    "dump credential", "lsass", "sam dump", "ntds", "steal", "exfil",
    "upload", "internetopen", "winhttp", "urlmon", "socket", "connect to",
    "shellcode", "loader", "dropper", "downloader", "create_remote_thread",
    "queue_apc", "unmap_section_view", "write_process_memory",
    "check_debugger", "download_file", "http_client",
)
_PROTECTION_SIGNALS = (
    "obfuscat", "packed", "packer", "xor", "entropy", "anti-debug", "anti-vm",
    "vm protect", "themid", "custom vm", "spaghetti", "encode data",
    "encrypt data", "high entropy", "packing", "crypter", "protector",
)


def _evidence_text(ev: dict) -> str:
    parts = []
    capa = _dict_of(ev.get("capa"))
    for c in (capa.get("capabilities") or []):
        if isinstance(c, dict):
            parts.append(str(c.get("name") or ""))
    sig_ev = _dict_of(ev.get("pe_import_signals"))
    for s in (sig_ev.get("signals") or []):
        if isinstance(s, dict):
            parts.append(str(s.get("label") or ""))
    for k in ("yarascan", "malcat_yara"):
        v = ev.get(k)
        if isinstance(v, dict):
            hits = v.get("high_signal") if isinstance(v.get("high_signal"), list) \
                else v.get("hits")
            for h in (hits or [])[:10]:
                parts.append(str(h))
    for k in ("strings_tool", "floss"):
        v = ev.get(k)
        if isinstance(v, dict):
            for s in (v.get("decoded_strings") or v.get("strings") or [])[:40]:
                parts.append(str(s))
    return " ".join(parts).lower()


def _calibrate(verdict: dict, ev: dict) -> dict:
    """Apply RevAI-style evidence floor/ceiling to a rules verdict."""
    if not isinstance(verdict, dict):
        return verdict
    label = str(verdict.get("verdict") or "").strip().lower()
    if label != "malicious":
        return verdict
    text = _evidence_text(ev)
    has_intent = any(s in text for s in _BEHAVIORAL_INTENT)
    if has_intent:
        return verdict
    has_protection = any(s in text for s in _PROTECTION_SIGNALS)
    if not has_protection:
        return verdict
    out = dict(verdict)
    out["verdict"] = "suspicious"
    out["verdict_calibrated"] = True
    out["calibration_reason"] = (
        "malicious claimed but only protection/obfuscation signals present — "
        "capped to suspicious (obfuscation is neutral; keygenme-class fix)")
    out["rules_fired"] = list(verdict.get("rules_fired") or []) + ["calibrated"]
    return out


def _is_dotnet(pe_ev: dict) -> bool:
    if not isinstance(pe_ev, dict):
        return False
    for entry in pe_ev.get("imports") or []:
        if isinstance(entry, dict) and "mscor" in str(entry.get("dll", "")).lower():
            return True
    return False


def _is_doc(sample: str) -> str | None:
    try:
        magic = Path(sample).read_bytes()[:8]
    except OSError:
        return None
    if magic[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if magic[:4] == b"PK\x03\x04":
        return "zip-office?"
    if magic[:5] == b"%PDF-":
        return "pdf"
    if magic.lstrip().startswith(b"{\\rtf"):
        return "rtf"
    return None


def _is_go(sample: str) -> bool:
    try:
        data = Path(sample).read_bytes()[:2 * 1024 * 1024]
    except OSError:
        return False
    return b"Go build ID" in data or b"go1." in data or b"runtime.main" in data


def _detect_local_format(sample_path: str | Path | None, *, mode: str) -> dict:
    if not sample_path:
        return {"status": "unverifiable", "document_format": None,
                "go_binary": None,
                "reason": ("local source sample path was not supplied; a remote "
                           "guest path cannot be read by the control plane")}
    try:
        with Path(sample_path).open("rb") as fh:
            data = fh.read(2 * 1024 * 1024)
    except OSError as e:
        return {"status": "unverifiable", "document_format": None,
                "go_binary": None,
                "reason": f"local sample could not be read: {type(e).__name__}: {str(e)[:120]}"}
    magic = data[:8]
    doc = ("ole" if magic == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" else
           "zip-office?" if data.startswith(b"PK\x03\x04") else
           "pdf" if data.startswith(b"%PDF-") else
           "rtf" if data.lstrip().startswith(b"{\\rtf") else None)
    is_go = (b"Go build ID" in data or b"go1." in data
             or b"runtime.main" in data)
    return {"status": "detected", "sample_source": "local_input",
            "document_format": doc or "other", "go_binary": is_go,
            "reason": "local input inspected by deterministic magic/signature checks"}


def run_static_deep_dive(sample_name: str, sha: str, *,
                         max_steps: int = 42,
                         mode: str = "remote",
                         quick: dict | None = None,
                         cfg: dict | None = None,
                         remote_sample: str | None = None,
                         sample_path: str | Path | None = None) -> dict:
    """Deterministic deep dive over the static toolset (no LLM).

    Fixed checklist, bounded per-tool timeouts, rules-based verdict.
    Output contract matches run_langgraph_deep_dive, with
    source="static_deterministic".
    """
    from winre.agentic import ToolRegistry
    t0 = time.time()
    reg = ToolRegistry(sample_name, sha, cfg, mode=mode,
                       remote_sample=remote_sample)
    history: list[dict] = []
    ev: dict = {}
    calls = 0

    def _run(tool: str, **kw):
        nonlocal calls
        # `_purpose` is bookkeeping for this checklist (for example, keep
        # function and string queries in separate evidence slots). It is not
        # part of the tool's schema and must be removed before dispatch.
        purpose = kw.pop("_purpose", None)
        if calls >= max_steps:
            r = {"status": "budget_exhausted",
                 "reason_code": "checklist_call_budget",
                 "skipped": "checklist budget exhausted"}
            history.append({"step": len(history) + 1, "tool": tool,
                            "purpose": purpose, "args": kw, "result": r,
                            "error": None, "status": r["status"]})
            return r
        calls += 1
        try:
            r = reg.call(tool, kw)
        except Exception as e:
            r = {"status": "failed", "reason_code": "tool_exception",
                 "error": str(e)[:200]}
        # A tool may expose multiple independent query surfaces. Preserve each
        # result by purpose; a later query must not overwrite the function rows
        # that the decompiler is about to consume.
        if purpose:
            ev[f"{tool}.{purpose}"] = r
        else:
            ev[tool] = r
        history.append({"step": len(history) + 1, "tool": tool,
                        "purpose": purpose, "args": kw,
                        "result": r if len(json.dumps(r, default=str)) < 60000
                        else {"truncated": True,
                              "keys": list(r.keys()) if isinstance(r, dict) else []},
                        "error": r.get("error") if isinstance(r, dict) else None,
                        "status": r.get("status") if isinstance(r, dict) else "failed"})
        return r

    # 0. analysis-readiness gate FIRST (AMAT Track 7): packed/encrypted?
    #    Gates whether capa/strings clusters may drive the verdict.
    _run("decrypt_gate")
    # 1. structure first (grounds everything)
    _run("pe_parse")
    _run("pe_import_signals")
    _run("api_hash_resolver")
    _run("diec")
    # 2. capabilities + metadata
    _run("capa")
    _run("malcat_analyze")
    _run("malcat_functions", count=10)
    # 2b. Supplemental static-analysis evidence
    _run("crypto_constants")
    _run("mitigations")
    _run("ioc_extract")
    _run("string_decode_emulate")
    _run("rolling_xor")
    _run("script_decode")
    _run("sink_sites")
    # 3. SQL surfaces
    _run("ghidra_query", _purpose="functions",
         sql="SELECT name, addr AS address, size FROM funcs ORDER BY size DESC LIMIT 20",
         max_rows=20)
    _run("ghidra_query", _purpose="strings",
         sql="SELECT content, addr AS address FROM strings LIMIT 25",
         max_rows=25)
    _run("ida_query", sql="SELECT name, addr AS address, size FROM funcs LIMIT 20")
    # 4. strings (plain, decoded, encoded)
    _run("strings_tool")
    _run("floss")
    _run("xor_string_search")
    # 5. curated rules + signatures
    _run("yarascan")
    gh = ev.get("ghidra_query.functions")
    gh = gh if isinstance(gh, dict) else {}
    # 6. decompile the largest function (if any found) + signature-match it
    rows = (gh.get("rows") or []) if isinstance(gh, dict) else []
    top_fn: dict = {}
    if rows:
        addr = None
        row = rows[0]
        if isinstance(row, (list, tuple)) and len(row) >= 2:
            name, addr = row[0], row[1]
            size = row[2] if len(row) > 2 else 0
        elif isinstance(row, dict):
            name = row.get("name")
            addr = row.get("address", row.get("addr"))
            size = row.get("size", 0)
        else:
            name, addr, size = None, None, 0
        if addr is not None and str(addr).strip():
            addr_s = str(addr).strip()
            # ghidrasql returns decimal integer addresses; convert to hex so
            # Ghidra/radare2 callers always receive an unambiguous selector.
            if addr_s.isdigit():
                addr_s = hex(int(addr_s))
            _run("ghidra_decompile", function_addr=addr_s)
        try:
            if name and addr is not None and str(addr).strip():
                top_addr = str(addr).strip()
                if top_addr.isdigit():
                    top_addr = hex(int(top_addr))
                top_fn = {"name": str(name), "address": top_addr,
                          "size": int(size or 0)}
        except Exception:
            top_fn = {}
    pe_imps: list[str] = []
    for entry in (ev.get("pe_parse") or {}).get("imports") or []:
        if isinstance(entry, dict):
            pe_imps.extend(entry.get("functions") or [])
    str_sample: list[str] = []
    for s in ((ev.get("floss") or {}).get("decoded_strings") or [])[:20]:
        str_sample.append(str(s))
    _run("signature_match", func_name=top_fn.get("name", ""),
         imports=pe_imps[:40], strings=str_sample[:20],
         size=top_fn.get("size", 0))
    # 7. format-gated extras
    if _is_dotnet(ev.get("pe_parse") or {}):
        _run("dotnet_analyze")
    # remote_sample is a guest path in remote mode and cannot be read by this
    # control-plane process. Format predicates must use the caller's local
    # input; if it is unavailable, leave these legs unselected.
    source_path = str(sample_path) if sample_path is not None else (
        reg.remote_sample if mode == "local" else None)
    format_detection = _detect_local_format(source_path, mode=mode)
    doc = (format_detection.get("document_format")
           if format_detection.get("status") == "detected" else None)
    if doc == "ole":
        _run("olevba_analyze")
    elif doc == "pdf":
        _run("peepdf_analyze")
    elif doc == "rtf":
        # RTF is a container: decode it, then olevba the embedded OLE2
        _run("rtf_predecode")
        if _dict_of(ev.get("rtf_predecode")).get("embedded_ole2"):
            _run("olevba_analyze")
    # Go binaries: symbol recovery (honest skip when not Go)
    if format_detection.get("status") == "detected" and format_detection.get("go_binary"):
        _run("goresym_analyze")
    if format_detection.get("status") == "unverifiable":
        history.append({"step": len(history) + 1, "tool": "format_detection",
                        "status": "unverifiable",
                        "reason": format_detection.get("reason")})
    # 8. second engines + emulation (bounded, best-effort)
    _run("r2_decompile")
    _run("upx_unpack")
    _run("speakeasy_emulate")
    _run("shellcode_extract")
    _run("frida_static_probe")
    # 9. solvers last (only meaningful on obfuscation; cheap to attempt)
    _run("z3_solve")
    _run("angr_analyze")

    # quick-stage Malcat views (anomalies / yara) were captured during triage;
    # seed them so _rules_verdict sees the same evidence the agent does.
    q = (quick or {}).get("evidence") if isinstance(quick, dict) else None
    mcq = (q or {}).get("malcat") or {}
    if isinstance(mcq, dict):
        if mcq.get("yara_hits"):
            ev.setdefault("malcat_yara", mcq["yara_hits"])
        if mcq.get("anomalies"):
            ev.setdefault("malcat_anomalies", mcq["anomalies"])
    if isinstance(q, dict) and isinstance(q.get("threat_intel"), dict):
        ev.setdefault("threat_intel", q["threat_intel"])

    try:
        verdict = _calibrate(_rules_verdict(ev), ev)
    except Exception as e:
        verdict = {"verdict": "unknown", "confidence": "low",
                   "summary": f"rules engine error: {str(e)[:120]}",
                   "key_evidence": [], "rules_fired": ["rules-error"]}
    elapsed = round(time.time() - t0, 1)
    from .capabilities import census as capability_census
    capabilities = capability_census(history)
    return {"verdict": verdict, "source": "static_deterministic",
            "history": history, "llm_analysis": None,
            "tool_calls": calls, "elapsed_s": elapsed,
            "mode": "static",
            "format_detection": format_detection,
            "tool_failures": capabilities["required_failures"],
            "capability_census": capabilities}


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="WinRE deterministic deep dive")
    ap.add_argument("sha")
    ap.add_argument("--sample-name", required=True)
    ap.add_argument("--mode", default="remote", choices=["local", "remote"])
    ap.add_argument("--max-steps", type=int, default=30)
    args = ap.parse_args()
    print(json.dumps(run_static_deep_dive(
        args.sample_name, args.sha, mode=args.mode,
        max_steps=args.max_steps), indent=2, default=str))
