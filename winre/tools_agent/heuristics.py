"""winre.tools_agent.heuristics — submodule of winre.agentic (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403

def _truncate(s: str, n: int) -> str:
    return s if len(s) <= n else s[:n] + f"... (truncated {len(s) - n} chars)"


def _ctx_budget_chars() -> int:
    """Chars we may feed the LLM, derived from the model context window.

    Use the configured window, capped by the provider's published limit.
    This is an estimate at ~3.6 chars/token, with 30% reserved for the
    system prompt, planner history and the final answer.
    """
    from winre.llm_client import context_window_tokens
    return max(1, int(context_window_tokens() * 3.6 * 0.7))


def _quick_brief(quick: dict | None) -> str:
    """Compact quick-evidence summary for the agent's opening message.

    The agent still verifies everything via tools (nothing is trusted
    blindly) — this just saves ~3 turns of re-discovery. Mirrors RevAI's
    session-context injection (source_decisions from intake).
    """
    if not isinstance(quick, dict):
        return ""
    ev = quick.get("evidence") or {}
    parts = []
    gh = ev.get("ghidra") or {}
    if gh.get("func_rows") is not None:
        parts.append(f"Ghidra funcs={gh.get('func_rows')}")
    ida = ev.get("ida") or {}
    if ida.get("func_count") is not None:
        parts.append(f"IDA funcs={ida.get('func_count')}")
    mc = ev.get("malcat") or {}
    f = mc.get("file") or {}
    if f.get("entropy") is not None:
        parts.append(f"Malcat entropy={f.get('entropy')}")
    if mc.get("anomalies"):
        an = mc["anomalies"]
        names = [a.get("name", "?") for a in an[:4]] if isinstance(an, list) else []
        parts.append(f"Malcat anomalies={len(an) if isinstance(an, list) else '?'}"
                     + (f" ({', '.join(names)})" if names else ""))
    if mc.get("yara_hits"):
        yh = mc["yara_hits"]
        parts.append(f"Malcat yara_hits={len(yh) if isinstance(yh, list) else yh}")
    capa = ev.get("capa") or {}
    caps = [c.get("name") for c in (capa.get("capabilities") or [])][:5]
    if caps:
        parts.append("capa: " + ", ".join(caps))
    pe = ev.get("pe") or {}
    if pe.get("signed") is not None:
        parts.append(f"signed={pe.get('signed')}")
    fl = ev.get("floss") or {}
    if fl.get("total_decoded") is not None:
        parts.append(f"floss decoded={fl.get('total_decoded')}")
    dc = ev.get("diec") or {}
    if dc.get("detects"):
        parts.append("diec: " + ", ".join(str(d) for d in dc["detects"][:3]))
    ys = ev.get("yarascan") or {}
    if isinstance(ys, dict):
        hs = [str(h).split()[0] for h in (ys.get("high_signal") or []) if str(h).strip()]
        if hs:
            parts.append("yarascan high-signal: " + ", ".join(hs[:3]))
    st = ev.get("strings") or ev.get("strings_tool") or {}
    raw_strs = [str(x).lower() for x in (st.get("strings") or [])[:40]]
    if any(tok in s for s in raw_strs for tok in ("corexitprocess", "mscoree.dll", "visual c++ runtime")):
        parts.append("strings appear CRT/compiler-heavy — run xor_string_search for encoded payloads")
    if not parts:
        return ""
    return "Quick triage already found: " + "; ".join(parts) + ". "


def _is_managed_quick(quick: dict | None) -> bool:
    """True when quick evidence says the sample is a .NET/managed assembly.

    Managed assemblies have no native entry-point pause: the x64dbg OEP/unpack
    prepass is meaningless for them (and CLI tools exit immediately), so the
    dynamic stage must route to dotnet_analyze / windbg instead.
    """
    ev = (quick or {}).get("evidence") or {}
    if not isinstance(ev, dict):
        return False
    for key in ("pe_parse", "pe", "threat_intel", "dotnet_analyze"):
        v = ev.get(key)
        if isinstance(v, dict) and v.get("is_dotnet"):
            return True
    dc = ev.get("diec") or {}
    det = " ".join(str(d) for d in (dc.get("detects") or [])).lower()
    return ".net" in det or "dotnet" in det or "msil" in det


def _max_section_bpb(f: dict) -> tuple[str, float] | None:
    """The highest-entropy PE section, converted to bits-per-byte.

    Malcat reports it as bits-per-byte x 32 in a 0-255 integer, so the raw
    value cannot be compared to a Shannon-scale threshold.
    """
    best: tuple[str, float] | None = None
    for s in (f.get("layout") or []):
        if not isinstance(s, dict):
            continue
        e = s.get("entropy")
        if not isinstance(e, (int, float)):
            continue
        b = e / _MALCAT_ENTROPY_SCALE
        if best is None or b > best[1]:
            best = (str(s.get("name") or "?"), b)
    return best


def _max_pe_section_bpb(pe: dict) -> tuple[str, float] | None:
    """Return the highest PE-section entropy in bits per byte.

    The PE parser reports Shannon entropy directly on the 0-8 scale. Keep
    that separate from Malcat's ``layout`` values, which are scaled by 32.
    Reject out-of-range values rather than guessing which unit a producer
    used.
    """
    best: tuple[str, float] | None = None
    for section in (pe.get("sections") or []):
        if not isinstance(section, dict):
            continue
        entropy = section.get("entropy")
        if (isinstance(entropy, bool)
                or not isinstance(entropy, (int, float))
                or not 0.0 <= entropy <= 8.0):
            continue
        if best is None or entropy > best[1]:
            best = (str(section.get("name") or "?"), float(entropy))
    return best


def _packer_signal(quick: dict | None) -> dict | None:
    """Deterministic packer indicators from quick evidence (no tool calls).

    Returns None when nothing fires, else a compact dict that (a) routes the
    agent to the debugger unpack primitive and (b) is recorded in deep.json.

    UNIT. Malcat reports entropy as bits-per-byte scaled by 32, as a 0-255
    integer: .text=132 is 4.125 b/B, .rsrc=226 is 7.06 b/B, 0 is 0. Comparing
    that raw integer against a bits-per-byte threshold is a unit bug: it makes
    essentially every file look packed (any integer >= 7 passes) while never
    actually measuring packing. Convert, then emit a thresholded verdict rather
    than a raw field - a route decision the agent has to re-derive from a
    number is how three samples in a row carried {"entropy": 71|107|224} with
    no unpacking work behind them.
    """
    ev = (quick or {}).get("evidence") or {}
    if not isinstance(ev, dict):
        return None
    sig: dict = {}
    dc = ev.get("diec") or {}
    detects = [str(d) for d in (dc.get("detects") or [])]
    hits = [d for d in detects
            if any(w in d.lower() for w in _PACKER_WORDS)]
    if hits:
        sig["diec"] = hits[:3]
    mc = ev.get("malcat") or {}
    f = mc.get("file") or {}
    ent = f.get("entropy")
    # Malcat's entropy field is bits-per-byte x 32 (see module constants)
    bpb = ent / _MALCAT_ENTROPY_SCALE if isinstance(ent, (int, float)) else None
    if bpb is not None and bpb >= _PACKED_ENTROPY_BPB:
        sig["entropy"] = round(bpb, 3)
    # A single packed section outranks a diluted file average. Both PE and
    # Malcat report section entropy, but their units differ: pefile is already
    # bits/byte while Malcat is x32. Normalize before comparing and retain the
    # producer so later analysis can explain the route decision.
    candidates: list[tuple[str, float, str]] = []
    malcat_sec = _max_section_bpb(f)
    if malcat_sec is not None:
        candidates.append((*malcat_sec, "malcat_layout"))
    pe_sec = _max_pe_section_bpb(ev.get("pe") or {})
    if pe_sec is not None:
        candidates.append((*pe_sec, "pe_sections"))
    if candidates:
        name, sb, source = max(candidates, key=lambda row: row[1])
        if sb >= _PACKED_SECTION_BPB:
            sig["packed_section"] = {
                "name": name, "bits_per_byte": round(sb, 3), "source": source,
            }
    an = mc.get("anomalies") or []
    if isinstance(an, list):
        ahits = [str(a.get("name")) for a in an if isinstance(a, dict)
                 and any(w in str(a.get("name", "")).lower()
                         for w in ("pack", "entrop", "overlay", "section"))]
        if ahits:
            sig["anomalies"] = ahits[:4]
    return sig or None


def _packer_note(sig: dict | None, prepass: dict | None,
                 dynamic: bool) -> str:
    if not sig:
        return ""
    # entropy is now bits-per-byte, so name the unit for the reader
    txt = ", ".join(
        f"{k}={v} bits/byte" if k == "entropy" else f"{k}={v}"
        for k, v in sig.items())
    if not dynamic:
        return (f"\nPACKER SIGNAL: {txt}. Static evidence on packed bytes is "
                "UNRELIABLE (see decrypt_gate) — do not lean malicious on "
                "packed-byte strings alone; say what still holds.")
    if prepass and prepass.get("ok"):
        return (
            f"\nPACKER SIGNAL: {txt}. A deterministic unpack prepass ALREADY "
            "ran x64dbg_unpack (do NOT repeat it): "
            f"OEP={prepass.get('oep')}, dump={prepass.get('dump_path')}, "
            f"compare={json.dumps(prepass.get('comparison'), default=str)[:200]}. "
            "The unpacked image is the real analysis target — use SQL/floss on "
            "the unpacked code; x64dbg_write_bp_trace can chase staged unpackers.")
    err = (prepass or {}).get("error") or (prepass or {}).get("note")
    if prepass and not prepass.get("ok") and err:
        trace = prepass.get("fallback_trace") or {}
        trace_note = ""
        if isinstance(trace, dict) and trace.get("rip"):
            trace_note = (f" A write-BP memory-source trace was captured instead: "
                          f"header written by {trace.get('module')} @ {trace.get('rip')}.")
        return (f"\nPACKER SIGNAL: {txt}. The deterministic x64dbg_unpack prepass "
                f"produced no usable dump ({str(err)[:160]}).{trace_note} "
                "Prefer x64dbg_oep or x64dbg_write_bp_trace early; packed-byte "
                "static evidence is unreliable.")
    return (f"\nPACKER SIGNAL: {txt}. Prefer the debugger pathway "
            "(x64dbg_unpack first) over static-only conclusions on packed bytes.")


def _yara_rule_names(payload) -> list[str]:
    """Rule names from a yarascan result: high_signal when the classifier is
    present, else all hits (legacy)."""
    if not isinstance(payload, dict):
        return []
    src = payload.get("high_signal")
    if not isinstance(src, list):
        src = payload.get("hits")
    out = []
    for x in (src or []):
        name = str(x).split()[0].strip()
        if name:
            out.append(name)
    return out


def _curated_yara_hits(quick: dict | None, findings: dict) -> list[str]:
    """Family-distinctive curated YARA rule names from quick evidence + the
    tools the agent itself ran. Deterministic; no extra tool calls."""
    names: list[str] = []
    ev = (quick or {}).get("evidence") or {}
    if isinstance(ev, dict):
        names += _yara_rule_names(ev.get("yarascan"))
    for k, v in (findings or {}).items():
        if str(k).startswith("yarascan"):
            names += _yara_rule_names(v)
    seen: set = set()
    out: list[str] = []
    for n in names:
        low = str(n).lower()
        # Auto-generated CADRE_v2_* rules and packer/compressor family rules
        # routinely match packed legitimate binaries - not floor-worthy.
        if low.startswith("cadre_v2_") or any(h in low for h in (
                "nspack", "upack", "aspack", "mpress", "fsg", "pecompact",
                "petite", "upx", "themida", "enigm", "vmprotect", "packman",
                "kkrunchy", "mew", "packed", "packer", "compressor")):
            continue
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def _vt_heavy_detection(quick: dict | None) -> dict | None:
    """The pack's VT block when it shows heavy detection, else None.

    'Heavy' is deliberately mechanical (2026-10-27 contract decision):
    detections >= 50% of the engines that voted AND a malware family label
    present. A ratio alone or a family alone does not fire."""
    ev = (quick or {}).get("evidence") or {}
    vt = ev.get("vt") or {}
    if not isinstance(vt, dict) or not vt.get("found"):
        return None
    detected = total = None
    ratio = str(vt.get("detection_ratio") or "")
    if "/" in ratio:
        a, _, b = ratio.partition("/")
        if a.strip().isdigit() and b.strip().isdigit():
            detected, total = int(a), int(b)
    if detected is None and isinstance(vt.get("malicious"), int):
        detected = vt["malicious"]
        total = (vt.get("malicious", 0) + vt.get("harmless", 0)
                 + vt.get("suspicious", 0) + vt.get("undetected", 0))
    if not total or detected is None:
        return None
    family = str(vt.get("family") or "").strip()
    if not family or detected * 2 < total:
        return None
    return {"detected": detected, "total": total, "family": family}


def _apply_vt_detection_floor(verdict: dict | None, vt_hit: dict | None) -> dict | None:
    """VT-detection floor (2026-10-27 contract decision, operator-delegated):
    an agent verdict of `benign` cannot stand beside heavy detection evidence
    in its own pack. On s09 the same binary was judged malicious/high by the
    agentic run and benign/medium by the dbg run; a flat benign ruling beside
    a 51/70 malware-family detection block is overconfidence, and the report
    claim review correctly refused it twice. Benign floors to `unknown` (the
    enum's non-committal level; the composite derives `suspicious` from its
    own basis), the original judgment stays recorded, and the summary states
    the floor. Malicious and unknown verdicts are untouched - VT alone never
    proves behavioral malice (calibration contract)."""
    if not isinstance(verdict, dict) or not vt_hit:
        return verdict
    label = str(verdict.get("verdict") or "").strip().lower()
    if label != "benign":
        return verdict
    out = dict(verdict)
    out["verdict"] = "unknown"
    out["confidence"] = "low"
    out["verdict_floored"] = True
    out["floor_source"] = "vt-detection"
    out["original_verdict"] = verdict.get("verdict")
    out["original_confidence"] = verdict.get("confidence")
    out["floor_vt"] = dict(vt_hit)
    summary = str(verdict.get("summary") or "").strip()
    prefix = (f"Floored to unknown by heavy AV detection "
              f"({vt_hit['detected']}/{vt_hit['total']}, family "
              f"{vt_hit['family']}): a benign ruling cannot stand beside this "
              "evidence; the dual-use/known-tool reading is retained as "
              "context.")
    out["summary"] = (prefix + (" " + summary if summary else ""))
    out["rules_fired"] = list(verdict.get("rules_fired") or []) + \
        ["verdict-floor:vt-detection"]
    return out


def _apply_verdict_floor(verdict: dict | None, rules: list[str]) -> dict | None:
    """Curated-YARA verdict floor: a below-malicious verdict cannot contradict
    a family-distinctive rule match (fixes malicious<->legit flapping across
    runs). Recorded, auditable — never silent."""
    if not isinstance(verdict, dict) or not rules:
        return verdict
    label = str(verdict.get("verdict") or "").strip().lower()
    if label == "malicious":
        return verdict
    out = dict(verdict)
    out["verdict"] = "malicious"
    out["confidence"] = "high"
    out["verdict_floored"] = True
    out["floor_source"] = "curated-yara"
    out["floor_rules"] = rules[:6]
    out["original_verdict"] = verdict.get("verdict")
    out["original_confidence"] = verdict.get("confidence")
    summary = str(verdict.get("summary") or "").strip()
    out["summary"] = ("Floored to malicious by high-signal curated YARA: "
                      + ", ".join(rules[:4])
                      + (". " + summary if summary else ""))
    out["rules_fired"] = list(verdict.get("rules_fired") or []) + \
        ["verdict-floor:curated-yara"]
    return out


def _normalize_verdict(verdict: dict) -> dict:
    """Map LLM verdict labels onto the pipeline enum (malicious/unknown/benign)."""
    if not isinstance(verdict, dict):
        return verdict
    raw = str(verdict.get("verdict") or "").strip().lower()
    mapping = {"tool/legit": "benign", "tool": "benign", "legit": "benign",
               "legitimate": "benign", "clean": "benign", "goodware": "benign",
               "benign-tool": "benign", "suspicious": "unknown",
               "malware": "malicious", "mal": "malicious"}
    mapped = mapping.get(raw, raw)
    if mapped not in ("malicious", "unknown", "benign"):
        # An off-enum label ("totally fine", "benign!!", true) is NOT a verdict.
        # It used to be silently rewritten to "unknown" and then recorded as a
        # judged, evidence-free verdict - indistinguishable from a real call
        # (code audit 2026-09-28, MEDIUM). Mark it invalid so the stage can
        # treat the verdict as missing.
        return {"verdict_invalid": True,
                "verdict_raw": verdict.get("verdict"),
                "verdict": None, "confidence": verdict.get("confidence"),
                "key_evidence": verdict.get("key_evidence") or [],
                "summary": verdict.get("summary")}
    if mapped != raw:
        out = dict(verdict)
        out["verdict_raw"] = verdict.get("verdict")
        out["verdict"] = mapped
        return out
    return verdict


def _llm_roles() -> dict:
    """Resolved per-role models for this run (llm_client is the only resolver).

    Recorded in deep.json so a consumer can verify WHICH model produced the
    tool loop and WHICH produced the verdict, per case, instead of trusting
    the environment (RevAI handoff 2026-09-27, item 7).
    """
    try:
        from winre.llm_client import resolved
        return resolved()
    except Exception as e:                      # never block a run on config
        return {"error": f"role resolution failed: {str(e)[:120]}"}

