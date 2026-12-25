"""winre.report.publish — submodule of winre.reporting (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403
from ..noise import (is_background_host, is_generic_api_or_crt_string,
                     is_os_or_frida_path)

def _behavior_context(ev: dict) -> dict:
    """Kill-switch / CLI-behavior / artifact-catalog from static evidence
    (MalTrak WannaCry/NotPetya/Emotet report structure; AMAT anti-sandbox)."""
    text_pool: list[str] = []
    for k in ("strings_tool", "floss", "ioc_extract"):
        v = ev.get(k)
        if isinstance(v, dict):
            for key in ("decoded_strings", "strings", "urls", "domains"):
                val = v.get(key)
                if isinstance(val, list):
                    text_pool.extend(str(x) for x in val)
    joined = " ".join(text_pool).lower()

    kill_switch: list[str] = []
    import re as _re
    domains = {d for d in _re.findall(
        r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"(?:com|net|org|onion|cc|top|ru|xyz)\b", joined)
        if not is_background_host(d)}
    caps = {str(c.get("name") or "").lower() for c in
            ((ev.get("capa") or {}).get("capabilities") or [])
            if isinstance(c, dict)}
    if any("anti-vm" in c or "anti-sandbox" in c for c in caps):
        kill_switch.append("anti-sandbox/anti-vm capability (capa)")

    cli: list[str] = []
    for s in text_pool:
        t = str(s).strip()
        if (t.startswith(("-", "/", "--")) and 2 <= len(t) <= 32
                and not t.lower().startswith(("https://", "http://", "hxxp"))
                and not t.startswith("---")
                and "%08x" not in t.lower()
                and not _re.search(r"^[/-]{3,}", t)
                and not is_generic_api_or_crt_string(t)):
            cli.append(t)
    cli = list(dict.fromkeys(cli))[:10]

    mutexes = [s for s in text_pool
               if ("global\\" in str(s).lower() or "local\\" in str(s).lower())]
    registry = [s for s in text_pool
                if "hkcu\\" in str(s).lower() or "hklm\\" in str(s).lower()
                or str(s).startswith("HKEY_")]
    svc = [s for s in text_pool if "create service" in str(s).lower()
           or "schtasks" in str(s).lower()]
    paths = [s for s in text_pool
             if ("\\appdata" in str(s).lower() or "\\programdata" in str(s).lower()
                 or "%temp%" in str(s).lower() or "\\windows\\" in str(s).lower())
             and not is_os_or_frida_path(str(s))]
    return {
        "kill_switch": kill_switch[:8],
        "domains": sorted(domains)[:10],
        "cli": cli,
        "artifacts": {
            "mutexes": list(dict.fromkeys(mutexes))[:5],
            "registry": list(dict.fromkeys(registry))[:5],
            "services": list(dict.fromkeys(svc))[:5],
            "paths": list(dict.fromkeys(paths))[:5],
        },
    }


def build_audit_report(pack_root: Path) -> dict:
    audit = _load(pack_root / "audit.json") or {}
    from winre.evidence import read_verdict_contract
    vc = read_verdict_contract(audit)
    L = [f"# WinRE Audit Report — {sha_of(pack_root)[:16]}…", "",
         f"Generated: {_utc()}", "",
         f"- truly_green: **{audit.get('truly_green')}**",
         f"- all_green: {audit.get('all_green')} | quality_green: "
         f"{audit.get('quality_green')}",
         f"- fallback stages: {audit.get('fallback_stages') or 'none'}",
         f"- failed tools: {audit.get('failed_tools') or 'none'}",
         f"- unmet expectations: "
         f"{', '.join(audit.get('unmet_expectations') or []) or 'none'}",
         f"- composite verdict: {vc['composite_verdict']} | mode verdict: {vc['mode_verdict']} "
         f"(source: {vc['source']})",
         f"- deep verdict: {audit.get('deep_verdict')} "
         f"(source: {audit.get('deep_verdict_source')})",
         f"- llm roles: {json.dumps(audit.get('llm_roles'))}",
         f"- dynamic conflict: {audit.get('dynamic_conflict')}",
         f"- execution plan: {json.dumps(audit.get('execution_plan'))}",
         f"- snapshot gate: {json.dumps(audit.get('snapshot_gate'))}", "",
         "| stage | ran | error |", "|---|---|---|"]
    for c in audit.get("checks") or []:
        err = (c.get("error") or "")[:80].replace("|", "\\|")
        L.append(f"| {c.get('stage')} | {c.get('ran')} | {err} |")
    out = pack_root / "report" / "AUDIT-REPORT.md"
    out.write_text("\n".join(L), encoding="utf-8")
    return {"ok": True, "path": str(out)}


def build_evidence_bundle(pack_root: Path) -> dict:
    L = [f"# Evidence Bundle — {sha_of(pack_root)[:16]}…", "",
         "Every evidence item with its provenance (raw file + producer stage).", ""]
    index = []
    for stage, files in (
            ("intake", ["intake.json", "META.json"]),
            ("quick", ["quick.json", "01-tools-raw.json", "META.json"]),
            ("deep", ["deep.json", "01-tools-raw.json", "META.json"]),
            ("dynamic", ["META.json", "STAGE.json", "SKIP.json",
                         "frida_trace.json", "procmon_summary.json",
                         "network.json"]),
            ("yara", ["rule_report.json", "META.json"]),
            ("report", ["report.json", "iocs.json", "META.json",
                         "REPORT-TECHNICAL-v3.md", "evidence-locators.json",
                         "claim-review.json"])):
        d = pack_root / stage
        if not d.is_dir():
            continue
        for f in files:
            p = d / f
            if p.is_file():
                index.append({"stage": stage, "file": f"{stage}/{f}",
                              "size": p.stat().st_size})
    for f in ("stage_trace.json", "audit.json"):
        p = pack_root / f
        if p.is_file():
            index.append({"stage": "root", "file": f, "size": p.stat().st_size})
    L.append("| location | size |")
    L.append("|---|---|")
    for it in index:
        L.append(f"| `{it['file']}` | {it['size']:,} |")
    L.append("")
    L.append("Report evidence keys resolve to exact artifact fields in "
             "`report/evidence-locators.json`; claim-level support results are "
             "in `report/claim-review.json`. Raw tool outputs remain under their "
             "own stage paths and are not replaced by report prose.")
    out = pack_root / "report" / "EVIDENCE-BUNDLE.md"
    out.write_text("\n".join(L), encoding="utf-8")
    return {"ok": True, "path": str(out), "items": len(index)}


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _sanitize_text(text: str) -> str:
    """Redact lab specifics so published packs stay public-safe."""
    red = IP_RE.sub("<redacted-ip>", text)
    red = re.sub(r"C:\\Users\\[^\\/\s\"']+", r"C:\\Users\\analyst", red)
    for token in ("FLARE-VM", "desktop-s8k347p"):
        red = red.replace(token, "<redacted-host>")
    red = re.sub(r"cadre-[0-9a-z.\-]*key", "<redacted-key>", red,
                 flags=re.IGNORECASE)
    red = re.sub(r"(?i)(api[_-]?key\s*[\"':=]+\s*)[^\s\"',}]+",
                 r"\1<redacted>", red)
    return red


def _mode_of_pack(pack_root: Path) -> str:
    meta = _load(pack_root / "META.json") or {}
    if meta.get("mode") in ("static", "agentic"):
        return meta["mode"]
    deep_meta = _load(pack_root / "deep" / "META.json") or {}
    if deep_meta.get("mode") in ("static", "agentic"):
        return deep_meta["mode"]
    engine = str(deep_meta.get("engine") or "")
    return "static" if "static" in engine else "agentic"


def publish_case(pack_root: Path, dest_root: Path | None = None,
                 mode: str | None = None) -> dict:
    """Publish a sanitized, mode-keyed case directory.

    Default destination: <repo>/docs/case-studies/<mode>/<sha>/.
    Only report-level artifacts (no binaries, no raw pcaps/dumps).
    """
    pack_root = Path(pack_root)
    sha = sha_of(pack_root)
    mode = mode or _mode_of_pack(pack_root)
    if mode not in ("static", "agentic"):
        mode = "agentic"
    if dest_root is None:
        dest_root = Path(__file__).resolve().parents[2] / "docs" / "case-studies"
    dest = Path(dest_root) / mode / sha
    dest.mkdir(parents=True, exist_ok=True)
    copied: list[str] = []
    for stage, name in _PUB_FILES:
        if name is None:  # yara rules: generated rule files only
            ydir = pack_root / "yara"
            if ydir.is_dir():
                for f in sorted(ydir.iterdir()):
                    if f.is_file() and f.suffix in (".yar", ".yml"):
                        (dest / f.name).write_text(
                            _sanitize_text(f.read_text(encoding="utf-8",
                                                       errors="replace")),
                            encoding="utf-8")
                        copied.append(f"yara/{f.name}")
            continue
        src = (pack_root / stage / name) if stage else (pack_root / name)
        if not src.is_file():
            continue
        (dest / src.name).write_text(
            _sanitize_text(src.read_text(encoding="utf-8", errors="replace")),
            encoding="utf-8")
        copied.append(f"{stage + '/' if stage else ''}{src.name}")
    (dest / "CASE.json").write_text(json.dumps({
        "sha256": sha,
        "mode": mode,
        "run_id": ((_load(pack_root / "META.json") or {}).get("run_id")),
        "engine": ((_load(pack_root / "deep" / "META.json") or {}).get("engine")),
        "source": ((_load(pack_root / "report" / "report.json") or {}).get("source")),
        "published_at": _utc(),
        "files": copied,
    }, indent=2) + "\n", encoding="utf-8")
    return {"ok": True, "mode": mode, "dest": str(dest), "files": copied}


def generate_all(pack_root: Path, *, review_claims: bool = True,
                 budget=None) -> dict:
    """Full reporting chain for one pack (static now; dynamic appends later)."""
    results = {}
    quick = _load(pack_root / "quick" / "quick.json") or {}
    deep = _load(pack_root / "deep" / "deep.json") or {}
    dyn_meta = _load(pack_root / "dynamic" / "META.json")

    results["tools_raw"] = write_tools_raw(pack_root)
    results["stage_trace"] = write_stage_trace(pack_root)

    # IOC extraction (dynamic network intel when present)
    dynamic_ctx = None
    ni = pack_root / "dynamic" / "network_intel.json"
    if ni.is_file():
        dynamic_ctx = {"network_intel": _load(ni) or {}}
    iocs = extract_iocs(quick, deep, dynamic_ctx)
    (pack_root / "report" / "iocs.json").write_text(
        json.dumps(iocs, indent=2) + "\n", encoding="utf-8")
    results["iocs"] = {"urls": len(iocs["urls"]), "domains": len(iocs["domains"]),
                       "ips": len(iocs["ips"]), "mutexes": len(iocs["mutexes"])}

    results["report_v3"] = build_report_v3(
        pack_root, review_claims=review_claims, budget=budget)
    results["audit_report"] = build_audit_report(pack_root)
    results["evidence_bundle"] = build_evidence_bundle(pack_root)
    return results

