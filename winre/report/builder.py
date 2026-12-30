"""winre.report.builder — submodule of winre.reporting (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403

def build_report_v3(pack_root: Path, *, review_claims: bool = True,
                    budget=None) -> dict:
    """Build and claim-review REPORT-TECHNICAL-v3.md from this pack's evidence."""
    sha = sha_of(pack_root)
    intake = _load(pack_root / "intake" / "intake.json") or {}
    quick = _load(pack_root / "quick" / "quick.json") or {}
    ev = quick.get("evidence") or {}
    # Merge deep-tool results (history results keyed by tool) so report
    # sections see supplemental deep evidence (crypto/decrypt-gate/IOC).
    deep = _load(pack_root / "deep" / "deep.json") or {}
    deep_ev = {}
    history_refs_by_tool: dict[str, list[str]] = {}
    deep_history = (deep.get("agent") or {}).get("history") or []
    for history_index, h in enumerate(deep_history):
        res = h.get("result")
        if isinstance(res, dict) and h.get("tool"):
            tool_name = str(h["tool"])
            deep_ev[tool_name] = res
            history_refs_by_tool.setdefault(tool_name, []).append(
                f"deep/deep.json#$.agent.history[{history_index}].result")
    ev = {**ev, **deep_ev}
    agent = (deep.get("agent") or {})
    verdict = agent.get("verdict") or {}
    if not isinstance(verdict, dict):
        verdict = {"verdict": verdict or "unknown"}
    src = agent.get("source") or "deterministic_fallback"
    iocs = _load(pack_root / "report" / "iocs.json") or {}
    yara_rep = _load(pack_root / "yara" / "rule_report.json") or {}
    dyn = _load(pack_root / "dynamic" / "META.json")
    dyn_stage = _load(pack_root / "dynamic" / "STAGE.json") or {}
    has_dynamic = bool(
        dyn_stage.get("detonation_ran") is True
        or (dyn or {}).get("detonation_ran") is True
        or (dyn or {}).get("sample_pid"))
    pack_mode = pack_root.name
    finding_record = _load(pack_root / "findings.json") or {}
    # findings.build writes the mode-specific finding object directly at
    # findings.json -> findings. The dynamic producer's run/evidence flags are
    # therefore direct children, not nested beneath a second "dynamic" key.
    dynamic_findings = ((finding_record.get("findings") or {})
                        if pack_mode == "dynamic" else {})
    dynamic_requested = bool(
        pack_mode == "dynamic"
        or (dyn_stage and dyn_stage.get("skipped") != "not requested")
    )
    dynamic_observed = bool(
        has_dynamic or dynamic_findings.get("run_observed") is True
    )
    dynamic_complete = bool(
        dynamic_observed
        and dynamic_findings.get("ok") is True
        and dynamic_findings.get("evidence_complete") is True
    )
    phase = (
        "static+dynamic" if dynamic_complete else
        "static+dynamic-incomplete" if dynamic_requested or dynamic_observed else
        "static+debugger" if pack_mode == "dbg" else
        # otherwise the phase IS the pack's mode - the evidence (META.json
        # $.mode) states it verbatim. A composed label ("static+agentic")
        # is a derivation the reviewer cannot confirm from the excerpts.
        pack_mode
    )
    composition = _load(pack_root / "composite.json") or {}
    selected_level = composition.get("level") or verdict.get("verdict")
    selected_confidence = (composition.get("confidence")
                           or verdict.get("confidence"))
    # The selected verdict comes from ONE mode's composite. Several modes can
    # be present in one pack (a static run corroborates an agentic one), so
    # the source label must be the mode that DECIDED the composite, not the
    # first mode in the selection map: a label naming a different mode
    # contradicts the evidence and the reviewer rejects the claim.
    selection = composition.get("selection") or {}
    selected_modes = [name for name, rec in selection.items()
                      if isinstance(rec, dict) and rec.get("selected")]
    selected_source = (composition.get("deciding_mode")
                       or (selected_modes[0] if selected_modes else None)
                       or ("mode-composite" if composition.get("level")
                           else src))
    raw = pack_root / "deep" / "01-tools-raw.json"

    L: list[str] = []
    locator_ids: dict[str, str] = {}
    claim_rows: list[dict] = []
    # A locator whose evidence excerpt exceeds the review limit is rejected by
    # the claim reviewer, so the claim can never be supported. The builder
    # records every over-broad locator it refused so the report states it
    # instead of shipping a claim the reviewer cannot verify.
    over_broad_refs: list[str] = []
    active_refs: tuple[str, ...] = ()
    reference_cache: dict[str, bool] = {}
    evidence_json_cache: dict[Path, Any] = {}
    jsonl_excerpt_cache: dict[tuple[str, str], bool] = {}
    unresolved_requested_refs: list[str] = []

    def _reference_exists(reference: str) -> bool:
        rel, sep, pointer = reference.partition("#")
        if not sep or not rel or not pointer:
            return False
        root = pack_root.resolve()
        path = (root / rel).resolve()
        if root not in path.parents or not path.is_file():
            return False
        if path.suffix.lower() == ".jsonl":
            from ..report_quality import reference_exists
            return reference_exists(pack_root, reference)
        if path not in evidence_json_cache:
            try:
                evidence_json_cache[path] = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                evidence_json_cache[path] = None
        decoded = evidence_json_cache[path]
        if decoded is None:
            return False
        try:
            from ..report_quality import resolve_value
            return bool(resolve_value(decoded, pointer))
        except ValueError:
            return False

    def _excerpt_too_large(reference: str) -> bool:
        """True when the evidence a locator points at cannot be shown whole.

        report_quality caps an evidence excerpt at 6,000 characters and
        REJECTS a truncated excerpt ("partial excerpt support a claim"), so
        a locator that points at a whole array makes its claim
        unverifiable whatever the reviewer answers. Builders must narrow
        broad locators; this measures the excerpt so a broad one is never
        published. JSONL selectors are measured with the reviewer's own
        resolver: they used to be exempt by accident (json.loads on the
        whole trace fails), while the reviewer resolved the selected rows
        and refused any excerpt over the limit — a run-failing asymmetry
        (2026-11-07 review).
        """
        rel, sep, pointer = reference.partition("#")
        if not sep or not rel or not pointer:
            return False
        path = (pack_root / rel).resolve()
        if not path.is_file():
            return False
        if path.suffix.lower() == ".jsonl":
            key = (str(path), pointer)
            if key not in jsonl_excerpt_cache:
                from ..report_quality import resolve_reference as _resolve
                resolved = _resolve(pack_root, reference)
                jsonl_excerpt_cache[key] = bool(
                    resolved.get("ok") and resolved.get("excerpt_truncated"))
            return jsonl_excerpt_cache[key]
        if path not in evidence_json_cache:
            try:
                evidence_json_cache[path] = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                evidence_json_cache[path] = None
        decoded = evidence_json_cache.get(path)
        if decoded is None:
            return False
        try:
            from ..report_quality import resolve_value
            values = resolve_value(decoded, pointer)
        except (ValueError, TypeError):
            return False
        if not values:
            return False
        size = len(json.dumps(values if len(values) > 1 else values[0],
                              ensure_ascii=False, sort_keys=True, default=str))
        return size > REVIEW_EXCERPT_LIMIT

    def _narrow_reference(reference: str, claim: str) -> list[str]:
        """Replace broad source objects with exact fields containing claim literals."""
        required_literals = [value.strip().casefold()
                             for value in re.findall(r"`([^`]{3,200})`", claim)
                             if value.strip()]
        # Only narrow on explicit values printed in the claim. Generic words
        # such as "network", "process", or "injection" can occur in unrelated
        # records and are not a safe basis for selecting evidence fields.
        required_literals = list(dict.fromkeys(required_literals))[:20]
        if not required_literals:
            return [reference]
        rel, sep, pointer = reference.partition("#")
        if not sep or not any(marker in pointer for marker in (
                "$.evidence", "$.agent.history[*].result", "$.captures[*]",
                "$.file_effects")):
            return [reference]
        root = pack_root.resolve()
        path = (root / rel).resolve()
        if root not in path.parents or not path.is_file():
            return [reference]
        if path not in evidence_json_cache:
            try:
                evidence_json_cache[path] = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                evidence_json_cache[path] = None
        value = evidence_json_cache.get(path)
        if value is None:
            return [reference]
        try:
            from ..report_quality import _tokens
            tokens = _tokens(pointer)
            nodes: list[tuple[Any, str]] = [(value, "$")]
            for token in tokens:
                next_nodes: list[tuple[Any, str]] = []
                for node, node_path in nodes:
                    if token == "*" and isinstance(node, list):
                        next_nodes.extend((child, f"{node_path}[{index}]")
                                           for index, child in enumerate(node[:200]))
                    elif token.isdigit() and isinstance(node, list) \
                            and int(token) < len(node):
                        next_nodes.append((node[int(token)], f"{node_path}[{token}]"))
                    elif isinstance(node, dict) and token in node:
                        if not re.fullmatch(r"[A-Za-z0-9_:-]+", token):
                            continue
                        next_nodes.append((node[token], f"{node_path}.{token}"))
                nodes = next_nodes[:200]
            # Keep compact single-row objects intact so sibling metadata fields
            # (e.g. xor_string_search mode/key/offset next to string) are not
            # stripped away from the claim reviewer.
            if (len(nodes) == 1 and isinstance(nodes[0][0], dict)
                    and len(json.dumps(nodes[0][0], default=str)) <= 500):
                return [reference]
            found: dict[str, set[str]] = {}
            visited = 0

            def scan(node: Any, node_path: str) -> None:
                nonlocal visited
                visited += 1
                if len(found) >= 64 or visited > 10000:
                    return
                if isinstance(node, str):
                    lower = node.casefold()
                    matched = {literal for literal in required_literals
                               if literal in lower}
                    if matched:
                        found[f"{rel}#{node_path}"] = matched
                elif isinstance(node, dict):
                    for key, child in node.items():
                        name = str(key)
                        if re.fullmatch(r"[A-Za-z0-9_:-]+", name):
                            scan(child, f"{node_path}.{name}")
                elif isinstance(node, list):
                    for index, child in enumerate(node):
                        scan(child, f"{node_path}[{index}]")

            for node, node_path in nodes:
                scan(node, node_path)
            # A narrowed citation is only used when the selected leaf fields
            # themselves cover every printed value. Otherwise retain the
            # original source object and let the claim reviewer fail closed.
            matched_literals = set().union(*found.values()) if found else set()
            if (found and set(required_literals).issubset(matched_literals)
                    and all(_reference_exists(found_ref) for found_ref in found)):
                return list(found)
        except (ValueError, TypeError):
            pass
        return [reference]

    def _coverage_refs(*, gaps_only: bool = False) -> list[str]:
        """Per-name coverage locators.

        The coverage map is ~6.3 KB - one claim short of the review limit -
        and the reviewer rejects a truncated excerpt, so the map is cited
        name by name (each entry is ~220 chars).
        """
        inventory = _load(pack_root / "artifact-manifest.json") or {}
        coverage = inventory.get("coverage") or {}
        refs: list[str] = []
        for name, row in coverage.items():
            if not isinstance(row, dict):
                continue
            if gaps_only and not (row.get("requested")
                                  and row.get("status") != "complete"):
                continue
            refs.extend([
                f"artifact-manifest.json#$.coverage.{name}.requested",
                f"artifact-manifest.json#$.coverage.{name}.status",
            ])
        return refs

    def set_evidence(*refs: str) -> None:
        nonlocal active_refs
        accepted = []
        for ref in dict.fromkeys(str(ref).strip() for ref in refs
                                 if str(ref).strip()):
            if ref not in reference_cache:
                reference_cache[ref] = _reference_exists(ref)
            if not reference_cache[ref]:
                if ref not in unresolved_requested_refs:
                    unresolved_requested_refs.append(ref)
                continue
            # A locator the reviewer cannot see is worse than no locator: the
            # claim review REJECTS a truncated excerpt, so an over-broad
            # reference makes the claim unverifiable no matter what the
            # reviewer answers, and the audit gate then refuses the run.
            # (First live static acceptance run, s02 2026-10-21: 16 of 79
            # claims unverifiable for exactly this reason.) Keep only refs
            # whose evidence excerpt fits the review limit; refs this builder
            # cannot measure (JSONL selectors) are kept as they are.
            if _excerpt_too_large(ref):
                if ref not in over_broad_refs:
                    over_broad_refs.append(ref)
                continue
            accepted.append(ref)
        active_refs = tuple(accepted)

    raw_frida_refs = _raw_frida_refs

    def A(line: str) -> None:
        """Append report prose with stable locators for its source fields."""
        text = str(line)
        if "\n" in text or "\r" in text:
            # One A() call is ONE report line: a multi-line error string
            # (floss crashed with an ASCII-art banner) used to split its
            # claim into three visible lines that no longer matched the
            # claim ledger (2026-10-27 s08 static M0001/U0001-3).
            lead = text[:len(text) - len(text.lstrip())]
            text = lead + re.sub(r"\s+", " ", text.strip())
        stripped = text.strip()
        structural = (not stripped or stripped.startswith(("#", "```"))
                      or bool(re.fullmatch(r"\|[\s:|\-]+\|", stripped)))
        if not structural and active_refs:
            ids = []
            claim_refs = []
            for active_ref in active_refs:
                claim_refs.extend(_narrow_reference(active_ref, stripped))
            for ref in dict.fromkeys(claim_refs):
                locator_id = locator_ids.get(ref)
                if locator_id is None:
                    locator_id = f"E{len(locator_ids) + 1:03d}"
                    locator_ids[ref] = locator_id
                ids.append(locator_id)
            marker = " ".join(f"[{locator_id}]" for locator_id in ids)
            text = f"{text} {marker}"
            claim_rows.append({"text": stripped, "locators": ids})
        elif not structural:
            claim_rows.append({"text": stripped, "locators": []})
        L.append(text)
    A(f"# WinRE Technical Report (v3) — {sha[:16]}…")
    A("")
    set_evidence("intake/intake.json#$.sha256", "intake/intake.json#$.file",
                 "intake/intake.json#$.size", "intake/intake.json#$.format")
    A(f"- **SHA256:** `{intake.get('sha256', sha)}`")
    A(f"- **Sample:** `{intake.get('file', '?')}`  |  size {intake.get('size', '?')}  |  "
      f"format {intake.get('format', '?')}")
    set_evidence("META.json#$.mode", "META.json#$.pack_mode")
    A(f"- **Mode:** `{pack_mode}`")
    if phase == "static+dynamic":
        set_evidence("findings.json#$.findings.dynamic",
                     "dynamic/STAGE.json#$.detonation_ran")
    elif phase == "static+dynamic-incomplete":
        set_evidence("META.json#$.mode",
                     "META.json#$.pack_mode",
                     "dynamic/STAGE.json#$.stage",
                     "dynamic/STAGE.json#$.detonation_ran",
                     "dynamic/STAGE.json#$.skipped",
                     "findings.json#$.findings.dynamic")
    elif phase == "static+debugger":
        # Cite the pack's own identity record too: the observation record
        # does not state a phase, and the reviewer refused "Phase: dbg" on
        # exactly that gap (2026-10-29 s13 dbg, claim C0004 - the same
        # refusal the other branches already fixed by citing META.json).
        set_evidence("META.json#$.mode",
                     "META.json#$.pack_mode",
                     "findings.json#$.findings.debug_observation")
    else:
        set_evidence("META.json#$.mode", "META.json#$.pack_mode")
    # The phase line must name what the EVIDENCE says, not a composed label:
    # the claim reviewer can only confirm a label it sees in an excerpt, and
    # it refused "static+debugger" (the pack's own META.json says "dbg") and
    # "static+agentic" ("agentic") for exactly that reason. The stages that
    # actually ran are described - and cited - in the sections below.
    A(f"- **Phase:** {pack_mode}")
    set_evidence("deep/deep.json#$.agent.source",
                 "deep/deep.json#$.agent.verdict")
    A(f"- **Analysis source:** `{src}`")
    A("")

    A("## 1. Verdict")
    A("")
    set_evidence("composite.json#$.level", "composite.json#$.confidence",
                 "composite.json#$.sources", "composite.json#$.selection")
    A(f"- Pipeline-selected composite verdict: **{str(selected_level or 'unknown').upper()}** "
      f"(confidence: {selected_confidence or 'n/a'}) — source `{selected_source}`.")
    if composition.get("deciding_mode"):
        set_evidence("composite.json#$.deciding_mode")
        A(f"- Deciding mode: `{composition['deciding_mode']}`")
    if composition.get("basis"):
        basis_refs = ["composite.json#$.basis"]
        gate = ((finding_record.get("findings") or {}).get("window") or {})
        if gate.get("gate_invocation_id"):
            basis_refs.extend([
                "findings.json#$.findings.window.gate_path",
                "findings.json#$.findings.window.gate_invocation_id",
                *raw_frida_refs(event_refs=[gate["gate_invocation_id"]]),
            ])
        set_evidence(*basis_refs)
        A("- Composite basis: " + ", ".join(
            f"`{item}`" for item in composition["basis"][:10]))
    A("")
    A("## 2. File overview")
    A("")
    # The whole pe object can exceed the 6 KB review limit on samples with
    # large import/version blocks (s12: 6,572 chars) - when it is refused as
    # over-broad the Machine/Signed lines published with NO locator and the
    # review marked them unverifiable. Cite the leaf fields the two lines
    # actually state; the whole object stays as a fallback for packs where
    # it fits.
    set_evidence("quick/quick.json#$.evidence.pe.machine",
                 "quick/quick.json#$.evidence.pe.entrypoint",
                 "quick/quick.json#$.evidence.pe.compile_ts",
                 "quick/quick.json#$.evidence.pe.signed",
                 "quick/quick.json#$.evidence.pe")
    pe = ev.get("pe") or {}
    if pe and (pe.get("ok") is False or pe.get("error")):
        set_evidence("quick/quick.json#$.evidence.pe.error",
                     "quick/quick.json#$.evidence.pe")
        A(f"- PE parse failed/unavailable: {str(pe.get('error') or 'unavailable')[:180]}")
    elif pe:
        A(f"- Machine: `{pe.get('machine')}` entrypoint `0x{pe.get('entrypoint', 0):x}` "
          f"timestamp {pe.get('compile_ts')}")
        A(f"- Signed: **{pe.get('signed')}**"
          + (f" (signer: `{pe.get('signer')}`)" if pe.get("signer") else ""))
        if pe.get("overlay_bytes"):
            set_evidence("quick/quick.json#$.evidence.pe.overlay_bytes",
                         "quick/quick.json#$.evidence.pe.overlay_offset",
                         "quick/quick.json#$.evidence.pe")
            A(f"- Overlay: {pe.get('overlay_bytes')} bytes (offset `{pe.get('overlay_offset')}`)")
        if pe.get("export_count"):
            set_evidence("quick/quick.json#$.evidence.pe.export_count",
                         "quick/quick.json#$.evidence.pe.exports",
                         "quick/quick.json#$.evidence.pe")
            exp_names = ", ".join(
                f"`{e.get('name')}`" for e in (pe.get("exports") or [])[:10]
                if isinstance(e, dict) and e.get("name"))
            A(f"- Exports: {pe.get('export_count')}" + (f" ({exp_names})" if exp_names else ""))
        vi = pe.get("version_info") or {}
        if isinstance(vi, dict) and vi:
            set_evidence("quick/quick.json#$.evidence.pe.version_info")
            vi_pairs = [f"{k}=`{str(vi[k])[:60]}`" for k in (
                "CompanyName", "ProductName", "FileDescription",
                "OriginalFilename", "FileVersion") if vi.get(k)]
            if vi_pairs:
                A("- VersionInfo: " + "; ".join(vi_pairs))
        section_rows = (pe.get("sections") or [])[:10]
        if section_rows:
            section_refs = [
                f"quick/quick.json#$.evidence.pe.sections[{index}].{field}"
                for index, _section in enumerate(section_rows)
                for field in ("name", "entropy")
            ]
            set_evidence(*section_refs)
            A("- Sections: " + ", ".join(
                f"`{section.get('name')}` (entropy {section.get('entropy')})"
                for section in section_rows))
        else:
            set_evidence("quick/quick.json#$.evidence.pe.sections")
            A("- Sections: none")
        pe_imports = pe.get("imports") or []
        imp_dll_count = pe.get("import_dll_count")
        if imp_dll_count is None:
            imp_dll_count = len(pe_imports)
        imp_count = pe.get("import_function_count")
        if imp_count is None:
            imp_count = sum(len(e.get("functions") or []) for e in pe_imports)
        if pe.get("import_dll_count") is not None and pe.get("import_function_count") is not None:
            set_evidence(
                "quick/quick.json#$.evidence.pe.import_dll_count",
                "quick/quick.json#$.evidence.pe.import_function_count",
                "quick/quick.json#$.evidence.pe.imports",
            )
        else:
            set_evidence("quick/quick.json#$.evidence.pe.imports")
        if active_refs:
            ord_cnt = pe.get("ordinal_import_count") or 0
            ord_note = f" ({ord_cnt} ordinal)" if ord_cnt else ""
            A(f"- Imports: {imp_dll_count} DLLs, {imp_count} functions{ord_note}")
        else:
            dll_refs = [f"quick/quick.json#$.evidence.pe.imports[{idx}].dll"
                        for idx in range(min(len(pe_imports), 30))]
            set_evidence(*dll_refs,
                         "quick/quick.json#$.evidence.pe_import_signals.import_count")
            if active_refs:
                scanned = (ev.get("pe_import_signals") or {}).get("import_count")
                scanned_note = (f"; {scanned} imports scanned"
                                if scanned is not None else "")
                A(f"- Imports: {imp_dll_count} DLLs (detailed import table "
                  f"exceeds review excerpt limit{scanned_note})")
    # Notable high-signal imports (e.g. CreateServiceW) surfaced with exact per-DLL locators
    _notable_import_re = re.compile(
        r"(?i)^(?:CreateService[AW]?|StartService[AW]?|OpenSCManager[AW]?|"
        r"RegSetValueEx[AW]?|RegCreateKeyEx[AW]?|VirtualAllocEx|WriteProcessMemory|"
        r"CreateRemoteThread|SetWindowsHookEx[AW]?|ShellExecuteEx?[AW]?|"
        r"URLDownloadToFile[AW]?|InternetOpen[AW]?|WinHttpOpen|CryptEncrypt|"
        r"BCryptEncrypt|SetFileTime|NtCreateThreadEx)$"
    )
    notable_hits: list[tuple[str, int, str]] = []
    for dll_idx, entry in enumerate((pe.get("imports") or []) if isinstance(pe, dict) else []):
        if not isinstance(entry, dict):
            continue
        dll_name = str(entry.get("dll") or "")
        for fn in (entry.get("functions") or []):
            fn_s = str(fn.get("name") if isinstance(fn, dict) else fn or "").strip()
            if fn_s and _notable_import_re.match(fn_s):
                notable_hits.append((fn_s, dll_idx, dll_name))
    if notable_hits:
        dedup_notable = []
        seen_fn = set()
        for fn_s, dll_idx, dll_name in notable_hits:
            if fn_s not in seen_fn:
                seen_fn.add(fn_s)
                dedup_notable.append((fn_s, dll_idx, dll_name))
            if len(dedup_notable) >= 12:
                break
        n_refs = list(dict.fromkeys(
            f"quick/quick.json#$.evidence.pe.imports[{d_i}]"
            for _, d_i, _ in dedup_notable
        ))
        set_evidence(*n_refs)
        if active_refs:
            A("- Notable imports: " + ", ".join(
                f"`{fn_s}` (`{d_n}`)" for fn_s, _, d_n in dedup_notable))
    gh = ev.get("ghidra") or {}
    if gh and gh.get("error") and gh.get("func_rows") is None:
        set_evidence("quick/quick.json#$.evidence.ghidra.error",
                     "quick/quick.json#$.evidence.ghidra",
                     "quick/quick.json#$.tool_failures",
                     *(history_refs_by_tool.get("ghidra_query") or []))
        A(f"- Ghidra: failed/unavailable ({str(gh.get('error'))[:160]})")
    elif gh:
        set_evidence("quick/quick.json#$.evidence.ghidra.func_rows",
                     "quick/quick.json#$.evidence.ghidra",
                     *(history_refs_by_tool.get("ghidra_query") or []))
        _gh_rows = gh.get("func_rows", 0)
        A(f"- Ghidra: {_gh_rows} functions")
    else:
        set_evidence("quick/quick.json#$.tool_failures")
        A("- Ghidra: no result recorded by the quick stage.")
    ida = ev.get("ida") or {}
    if ida.get("func_count") is not None:
        set_evidence("quick/quick.json#$.evidence.ida.func_count",
                     "quick/quick.json#$.evidence.ida")
        A(f"- IDA: {ida.get('func_count')} functions recorded in quick evidence")
    sink_scan = ev.get("sink_sites") or {}
    if isinstance(sink_scan, dict) and sink_scan:
        sink_refs = history_refs_by_tool.get("sink_sites") or []
        if sink_refs:
            set_evidence(*(f"{sink_refs[-1]}.{field}"
                           for field in ("functions_scanned", "sites", "sink_api_hits")))
            _sink_list = sink_scan.get("sites") or []
            _sink_names = ", ".join(
                f"`{s.get('api')}`@{s.get('function')}" for s in _sink_list[:8]
                if isinstance(s, dict))
            A(f"- Sink-site scan: {sink_scan.get('functions_scanned', 0)} functions scanned; "
              f"{len(_sink_list)} dangerous-API call sites recorded"
              + (f" ({_sink_names})." if _sink_names else "."))
    strings_record = ev.get("strings_tool") or {}
    if isinstance(strings_record, dict) and strings_record:
        strings_refs = history_refs_by_tool.get("strings_tool") or []
        if strings_refs:
            set_evidence(f"{strings_refs[-1]}.total")
            A(f"- Deep strings tool returned {strings_record.get('total', 0)} strings.")
            # The first strings in enumeration order are usually code-byte
            # fragments ("D$\;D$pt") with no analytic value, and duplicates
            # repeat across sections; every bullet becomes a claim the
            # reviewer must judge, and one fragment was noise-refused
            # (2026-10-27 s08 static, C0024 'contradicted' with no reason on
            # a claim that is its own quote). Emit only DISTINCT strings
            # that contain at least one 4-character alphanumeric run; locators
            # keep the original row indices. The 2026-10-29 s12 run showed the
            # 4-run filter alone is not enough on x64 samples: function
            # prologue fragments ("SUVWATAUAVAWH", "\$ UWAWH") are pure
            # uppercase alnum runs that pass it - require a lowercase letter
            # too (real words/identifiers are mixed case; pure-uppercase
            # acronyms are a display loss the raw string evidence keeps).
            shown = 0
            seen_strings: set[str] = set()
            for index, value in enumerate(strings_record.get("strings") or []):
                if shown >= 10:
                    break
                text = str(value)[:120]
                if text in seen_strings:
                    continue
                if not re.search(r"[A-Za-z0-9]{4}", text):
                    continue
                if not re.search(r"[a-z]", text):
                    continue
                seen_strings.add(text)
                set_evidence(f"{strings_refs[-1]}.strings[{index}]")
                A(f"  - `{text}`")
                shown += 1
    A("")

    A("## 3. Static evidence (per tool)")
    A("")
    capa = ev.get("capa") or {}
    A("### capa (Mandiant rules)")
    # The capability list is ~8.7 KB: a locator for the whole list can never
    # be shown to the reviewer, so cite each capability on its own.
    capa_history_refs = history_refs_by_tool.get("capa") or []
    capa_base = (capa_history_refs[-1] if capa_history_refs
                 else "quick/quick.json#$.evidence.capa")
    if capa.get("ok"):
        for index, c in enumerate((capa.get("capabilities") or [])[:15]):
            cname = str(c.get("name") or "")
            raw_atk = c.get("attack") or []
            if cname.strip().lower() == "contain obfuscated stackstrings":
                raw_atk = [
                    a.replace("T1027.005", "T1027")
                    if isinstance(a, str) and "T1027.005" in a else a
                    for a in raw_atk
                ]
            atk = ", ".join(raw_atk)
            set_evidence(f"{capa_base}.capabilities[{index}].name",
                         f"{capa_base}.capabilities[{index}].attack",
                         f"{capa_base}.capabilities[{index}].count")
            A(f"- {cname}" + (f" [{atk}]" if atk else ""))
    else:
        set_evidence(f"{capa_base}.skipped", f"{capa_base}.error")
        A(f"- skipped/error: {capa.get('skipped') or capa.get('error')}")
    A("")
    floss = ev.get("floss") or {}
    A("### floss (deobfuscated strings)")
    ds = floss.get("decoded_strings") or []
    if ds:
        for idx, s in enumerate(ds[:15]):
            set_evidence(f"quick/quick.json#$.evidence.floss.decoded_strings[{idx}]",
                         "quick/quick.json#$.evidence.floss.decoded_strings",
                         *(history_refs_by_tool.get("floss") or []))
            A(f"- `{s[:120]}`")
    elif floss.get("error") or floss.get("ok") is False:
        # A failed floss run is not a zero result: rendering the crash as
        # "none decoded (0 total)" told the reviewer the tool found nothing
        # when it never ran (2026-10-27 s08 static, C0030 insufficient - the
        # cited excerpt is the error record, and the silent-degradation
        # class B says a capability that did not run must not look like one
        # that found nothing).
        set_evidence("quick/quick.json#$.evidence.floss.error",
                     *(history_refs_by_tool.get("floss") or []))
        A(f"- floss failed on this sample - nothing was decoded "
          f"({str(floss.get('error'))[:160]})")
    elif floss:
        set_evidence("quick/quick.json#$.evidence.floss.total_decoded",
                     "quick/quick.json#$.evidence.floss.decoded_strings",
                     "quick/quick.json#$.evidence.floss",
                     *(history_refs_by_tool.get("floss") or []))
        A(f"- none decoded ({floss.get('total_decoded', 0)} total)")
    A("")
    mal = ev.get("malcat") or {}
    A("### Malcat")
    # The malcat blob is ~5.8 KB - one claim short of the review limit.
    # Cite its parts (and leaf scalars) instead of only the whole object.
    if mal.get("error") or mal.get("skipped"):
        set_evidence("quick/quick.json#$.evidence.malcat.error",
                     "quick/quick.json#$.evidence.malcat.skipped")
        A(f"- skipped/error: {mal.get('error') or mal.get('skipped')}")
    elif mal:
        f = mal.get("file") or {}
        if f:
            set_evidence("quick/quick.json#$.evidence.malcat.file",
                         "quick/quick.json#$.evidence.malcat.file.file_name",
                         "quick/quick.json#$.evidence.malcat.file.type",
                         "quick/quick.json#$.evidence.malcat.file.entropy")
            A(f"- file: {f.get('file_name')} | type {f.get('type')} | "
              f"entropy {f.get('entropy')}")
        an = (mal.get("anomalies") or {})
        an_list = an if isinstance(an, list) else (an.get("anomalies") or an.get("rows") or [])
        if an_list:
            for idx, a_ in enumerate(an_list[:10]):
                set_evidence(f"quick/quick.json#$.evidence.malcat.anomalies[{idx}]",
                             f"quick/quick.json#$.evidence.malcat.anomalies.anomalies[{idx}]",
                             f"quick/quick.json#$.evidence.malcat.anomalies.rows[{idx}]",
                             "quick/quick.json#$.evidence.malcat.anomalies")
                A(f"- anomaly: `{json.dumps(a_, default=str)[:160]}`")
        yh = mal.get("yara_hits") or {}
        yh_list = yh if isinstance(yh, list) else (yh.get("rows") or yh.get("hits") or [])
        if yh_list:
            for idx, y in enumerate(yh_list[:10]):
                set_evidence(f"quick/quick.json#$.evidence.malcat.yara_hits[{idx}]",
                             f"quick/quick.json#$.evidence.malcat.yara_hits.rows[{idx}]",
                             f"quick/quick.json#$.evidence.malcat.yara_hits.hits[{idx}]",
                             "quick/quick.json#$.evidence.malcat.yara_hits")
                A(f"- yara: `{json.dumps(y, default=str)[:160]}`")
        st = mal.get("strings") or {}
        st_rows = st.get("rows") if isinstance(st, dict) else st
        if st_rows:
            st_refs = [f"quick/quick.json#$.evidence.malcat.strings[{idx}]"
                       for idx in range(min(len(st_rows), 10))]
            st_refs += [f"quick/quick.json#$.evidence.malcat.strings.rows[{idx}]"
                        for idx in range(min(len(st_rows), 10))]
            set_evidence(*st_refs, "quick/quick.json#$.evidence.malcat.strings")
            A(f"- strings (top): " + ", ".join(
                f"`{str(s)[:60]}`" for s in st_rows[:10]))
    A("")
    xs = ev.get("xor_string_search")
    if isinstance(xs, dict) and xs:
        A("### XOR-encoded strings (brute force)")
        xor_hist_refs = history_refs_by_tool.get("xor_string_search") or []
        xor_refs = ["quick/quick.json#$.evidence.xor_string_search", *xor_hist_refs]
        for idx, c in enumerate((xs.get("candidates") or [])[:10]):
            c_refs = [f"quick/quick.json#$.evidence.xor_string_search.candidates[{idx}]"]
            c_refs.extend(f"{href}.candidates[{idx}]" for href in xor_hist_refs)
            set_evidence(*c_refs, *xor_refs)
            s_val = str(c.get("string"))[:100]
            fence = "``" if "`" in s_val else "`"
            pad = " " if "`" in s_val and (s_val.startswith("`") or s_val.endswith("`")) else ""
            A(f"- [{c.get('mode')} key={c.get('key')}] offset {c.get('offset')}: "
              f"{fence}{pad}{s_val}{pad}{fence}")
        if xs.get("ok") is True and not xs.get("candidates"):
            set_evidence(*xor_refs)
            A("- Search completed; candidate count: 0.")
        elif xs.get("ok") is not True:
            set_evidence(*xor_refs)
            A(f"- Search did not complete: {xs.get('error') or xs.get('skipped') or 'status unavailable'}.")
        A("")
    sig = ev.get("signature_match")
    A("### Signature DB match (agent-invoked)")
    signature_refs = history_refs_by_tool.get("signature_match") or []
    if sig:
        set_evidence(*(signature_refs or ["deep/deep.json#$.agent.history"]))
        A(f"- {json.dumps(sig, default=str)[:300]}")
    elif signature_refs:
        set_evidence(*signature_refs)
        A("- Signature-match invocation was recorded but returned no result object.")
    elif isinstance(deep_history, list) and deep_history:
        set_evidence("deep/deep.json#$.agent.history[*].tool")
        # Name the TOOL, not the concept: "signature-match" reads like YARA
        # scanning, which this run does contain, and the reviewer contradicted
        # the claim for that reason (2026-10-24 dynamic run).
        A("- The agent did not invoke the `signature_match` tool in this run.")
    A("")
    imp_sig = ev.get("pe_import_signals") or {}
    A("### PE import signals")
    if imp_sig.get("signals"):
        for idx, s in enumerate(imp_sig["signals"][:12]):
            set_evidence(f"quick/quick.json#$.evidence.pe_import_signals.signals[{idx}]",
                         "quick/quick.json#$.evidence.pe_import_signals")
            A(f"- {s.get('label')} ({s.get('api_match')}) [{', '.join(s.get('attack') or [])}]")
    else:
        set_evidence("quick/quick.json#$.evidence.pe_import_signals.import_count",
                     "quick/quick.json#$.evidence.pe_import_signals",
                     "deep/deep.json#$.agent.history[*].result")
        A(f"- none ({imp_sig.get('import_count', 0)} imports scanned)")
    A("")
    diec_ev = ev.get("diec") or {}
    if isinstance(diec_ev, dict) and diec_ev:
        A("### Detect It Easy (`diec`)")
        diec_hist = history_refs_by_tool.get("diec") or []
        set_evidence("quick/quick.json#$.evidence.diec",
                     "quick/quick.json#$.evidence.diec.detects", *diec_hist)
        d_hits = diec_ev.get("detects") or []
        if d_hits:
            A("- Detections: " + ", ".join(f"`{str(x)[:80]}`" for x in d_hits[:10]))
        elif diec_ev.get("ok"):
            A("- No packer/compiler detections reported.")
        else:
            A(f"- skipped/error: {diec_ev.get('skipped') or diec_ev.get('error')}")
        A("")
    mit_ev = ev.get("mitigations") or {}
    if isinstance(mit_ev, dict) and mit_ev.get("flags"):
        A("### PE Mitigations & API-Hash Check")
        mit_hist = history_refs_by_tool.get("mitigations") or []
        set_evidence("quick/quick.json#$.evidence.mitigations", *mit_hist)
        fl = mit_ev.get("flags") or {}
        enabled = [k for k, v in fl.items() if v]
        disabled = [k for k, v in fl.items() if not v]
        A(f"- Mitigations enabled: {', '.join(f'`{k}`' for k in enabled) or 'none'}; "
          f"disabled: {', '.join(f'`{k}`' for k in disabled) or 'none'}.")
        A("")
    ahr_ev = ev.get("api_hash_resolver") or {}
    if isinstance(ahr_ev, dict) and ahr_ev.get("ok"):
        ahr_hist = history_refs_by_tool.get("api_hash_resolver") or []
        set_evidence("quick/quick.json#$.evidence.api_hash_resolver", *ahr_hist)
        A(f"- API-hash resolver: signal=`{bool(ahr_ev.get('signal'))}`; "
          f"matches={ahr_ev.get('match_count', 0)}"
          + (f"; APIs: {', '.join(f'`{fn}`' for fn in (ahr_ev.get('functions') or [])[:8])}"
             if ahr_ev.get("functions") else ""))
        A("")
    # Specialized format / emulation / unpack / decompile static evidence cards
    go_ev = ev.get("goresym_analyze") or {}
    if isinstance(go_ev, dict) and go_ev.get("is_go"):
        A("### Go Symbols (`goresym_analyze`)")
        go_hist = history_refs_by_tool.get("goresym_analyze") or []
        set_evidence("quick/quick.json#$.evidence.goresym_analyze", *go_hist)
        bi = go_ev.get("build_info") or {}
        A(f"- Go version: `{go_ev.get('go_version') or bi.get('go_version') or '?'}` | "
          f"module path: `{bi.get('path') or '?'}` | "
          f"user functions: {go_ev.get('function_count', 0)} | "
          f"std functions: {go_ev.get('std_function_count', 0)}")
        if go_ev.get("user_functions"):
            A("- User functions: " + ", ".join(
                f"`{fn}`" for fn in go_ev["user_functions"][:15]))
        A("")
    dn_ev = ev.get("dotnet_analyze") or {}
    if isinstance(dn_ev, dict) and dn_ev.get("is_dotnet"):
        A("### .NET Assembly (`dotnet_analyze`)")
        dn_hist = history_refs_by_tool.get("dotnet_analyze") or []
        set_evidence("quick/quick.json#$.evidence.dotnet_analyze", *dn_hist)
        A(f"- Runtime: `{dn_ev.get('runtime_version') or '?'}` | "
          f"assembly: `{dn_ev.get('assembly_name') or '?'}` | "
          f"module: `{dn_ev.get('module_name') or '?'}` | "
          f"C# lines: {dn_ev.get('csharp_total_lines', dn_ev.get('il_total_lines', 0))}")
        if dn_ev.get("pinvoke_methods"):
            A("- P/Invoke imports: " + ", ".join(
                f"`{p}`" for p in dn_ev["pinvoke_methods"][:12]))
        A("")
    ole_ev = ev.get("olevba_analyze") or ev.get("olevba") or {}
    if isinstance(ole_ev, dict) and ole_ev.get("is_office_doc"):
        A("### Office / Macro Analysis (`olevba_analyze`)")
        ole_hist = history_refs_by_tool.get("olevba_analyze") or []
        set_evidence("quick/quick.json#$.evidence.olevba_analyze",
                     "quick/quick.json#$.evidence.olevba", *ole_hist)
        A(f"- Suspicious: `{bool(ole_ev.get('is_suspicious'))}` | "
          f"FILEPASS: `{bool(ole_ev.get('has_filepass'))}` | "
          f"XLM macro: `{bool(ole_ev.get('has_xlm_macro'))}` | "
          f"hidden sheets: {len(ole_ev.get('hidden_sheets') or [])}")
        if ole_ev.get("summary_flags"):
            A("- Flags: " + ", ".join(f"`{x[:80]}`" for x in ole_ev["summary_flags"][:10]))
        if ole_ev.get("iocs"):
            A("- Extracted IOCs: " + ", ".join(f"`{x[:100]}`" for x in ole_ev["iocs"][:8]))
        A("")
    pdf_ev = ev.get("peepdf_analyze") or ev.get("peepdf") or {}
    if isinstance(pdf_ev, dict) and pdf_ev.get("is_pdf"):
        A("### PDF Structural Analysis (`peepdf_analyze`)")
        pdf_hist = history_refs_by_tool.get("peepdf_analyze") or []
        set_evidence("quick/quick.json#$.evidence.peepdf_analyze",
                     "quick/quick.json#$.evidence.peepdf", *pdf_hist)
        elems = pdf_ev.get("elements") or {}
        if elems:
            A("- Elements: " + ", ".join(
                f"`{k}`={v}" for k, v in list(elems.items())[:14]))
        if pdf_ev.get("flags"):
            A("- Flags: " + ", ".join(f"`{f}`" for f in pdf_ev["flags"][:12]))
        if pdf_ev.get("urls"):
            A("- URLs: " + ", ".join(f"`{u[:120]}`" for u in pdf_ev["urls"][:8]))
        A("")
    sd_ev = ev.get("script_decode") or {}
    if isinstance(sd_ev, dict) and (sd_ev.get("is_script_like") or (sd_ev.get("embedded") or {}).get("urls")):
        A("### Script Deobfuscation (`script_decode`)")
        sd_hist = history_refs_by_tool.get("script_decode") or []
        set_evidence("quick/quick.json#$.evidence.script_decode", *sd_hist)
        emb = sd_ev.get("embedded") or {}
        A(f"- Layers decoded: {len(sd_ev.get('layers') or [])} | "
          f"embedded PE: `{bool(emb.get('pe'))}` | shellcode: `{bool(emb.get('shellcode'))}`")
        if emb.get("urls"):
            A("- Embedded URLs: " + ", ".join(f"`{u[:120]}`" for u in emb["urls"][:8]))
        A("")
    se_ev = ev.get("speakeasy_emulate") or ev.get("speakeasy") or {}
    if isinstance(se_ev, dict) and se_ev.get("ok"):
        A("### Speakeasy Emulation")
        se_hist = history_refs_by_tool.get("speakeasy_emulate") or []
        se_ref = se_hist[-1] if se_hist else None
        se_count_refs: list[str] = []
        if se_ref:
            for fk in ("runs_count", "entry_points_run", "api_call_count", "key_events", "strings"):
                se_count_refs.append(f"{se_ref}.{fk}")
        else:
            se_count_refs.extend((
                "quick/quick.json#$.evidence.speakeasy.runs_count",
                "quick/quick.json#$.evidence.speakeasy.api_call_count",
                "quick/quick.json#$.evidence.speakeasy_emulate.runs_count",
                "quick/quick.json#$.evidence.speakeasy_emulate.api_call_count",
            ))
        set_evidence(*se_count_refs)
        A(f"- Runs: {se_ev.get('runs_count', se_ev.get('entry_points_run', 0))} | "
          f"API calls: {se_ev.get('api_call_count', len(se_ev.get('api_calls') or []))} | "
          f"key events: {len(se_ev.get('key_events') or [])} | "
          f"strings: {len(se_ev.get('strings') or [])}")
        api_names = []
        api_refs = []
        for idx, a_item in enumerate((se_ev.get("api_calls") or [])[:12]):
            nm = a_item.get("api_name") if isinstance(a_item, dict) else str(a_item)
            if nm and nm not in api_names:
                api_names.append(str(nm))
                if se_ref and isinstance(a_item, dict):
                    api_refs.append(f"{se_ref}.api_calls[{idx}].api_name")
        if api_names:
            if api_refs:
                set_evidence(*api_refs)
            A("- API trace head: " + ", ".join(f"`{n}`" for n in api_names[:10]))
        A("")
    upx_ev = ev.get("upx_unpack") or ev.get("upx") or {}
    if isinstance(upx_ev, dict) and upx_ev.get("is_packed"):
        upx_hist = history_refs_by_tool.get("upx_unpack") or []
        set_evidence("quick/quick.json#$.evidence.upx_unpack",
                     "quick/quick.json#$.evidence.upx", *upx_hist)
        A(f"- **UPX unpack:** is_packed=`True`, unpacked_ok=`{bool(upx_ev.get('upx_ok'))}`")
    for dec_key, dec_label in (("ida_decompile", "IDA Hex-Rays pseudocode"),
                               ("ghidra_decompile", "Ghidra decompile")):
        dec_ev = ev.get(dec_key) or {}
        if isinstance(dec_ev, dict) and dec_ev.get("ok"):
            d_hist = history_refs_by_tool.get(dec_key) or []
            d_ref = d_hist[-1] if d_hist else None
            sel = dec_ev.get("selector") or dec_ev.get("requested") or dec_ev.get("function") or "?"
            fn_name = dec_ev.get("function") or dec_ev.get("func") or ""
            addr = dec_ev.get("address") or dec_ev.get("addr") or ""
            status = dec_ev.get("status") or "completed"
            if d_ref:
                leaf_refs = [f"{d_ref}.ok", f"{d_ref}.status"]
                if dec_ev.get("selector") is not None:
                    leaf_refs.append(f"{d_ref}.selector")
                if dec_ev.get("requested") is not None:
                    leaf_refs.append(f"{d_ref}.requested")
                if fn_name:
                    leaf_refs.append(f"{d_ref}.function")
                if addr:
                    leaf_refs.append(f"{d_ref}.address")
                if dec_ev.get("line_count") is not None:
                    leaf_refs.append(f"{d_ref}.line_count")
                set_evidence(*leaf_refs)
            parts = []
            if fn_name:
                parts.append(f"function `{fn_name}`")
            if addr:
                parts.append(f"address `{addr}`")
            if dec_ev.get("line_count") is not None:
                parts.append(f"{dec_ev.get('line_count')} lines")
            parts.append(f"status `{status}`")
            A(f"- **{dec_label}:** `{sel}` ({', '.join(parts)})")
    if isinstance(mal, dict) and (mal.get("carved") or mal.get("virtual_files") or mal.get("script_decompile")):
        mc_parts = []
        if mal.get("carved"):
            mc_parts.append("carved present")
        if mal.get("virtual_files"):
            mc_parts.append("virtual_files present")
        if mal.get("script_decompile"):
            mc_parts.append("script_decompile present")
        set_evidence("quick/quick.json#$.evidence.malcat")
        A("- Malcat multi-format views: " + ", ".join(mc_parts))
    A("")
    pif = ev.get("pe_import_signals")  # placehlder alignment
    A("### Ghidra/IDA SQL highlights")
    if gh and gh.get("error") and gh.get("func_rows") is None:
        set_evidence("quick/quick.json#$.evidence.ghidra.error",
                     "quick/quick.json#$.evidence.ghidra",
                     "quick/quick.json#$.tool_failures")
        A(f"- Ghidra: failed/unavailable ({str(gh.get('error'))[:160]})")
    else:
        set_evidence("quick/quick.json#$.evidence.ghidra.func_rows",
                     "quick/quick.json#$.evidence.ghidra.imports",
                     "quick/quick.json#$.evidence.ghidra",
                     "deep/deep.json#$.agent.history[*].result")
        A(f"- Ghidra funcs: {gh.get('func_rows', 0)}; imports surfaced: "
          f"{len(gh.get('imports') or [])}")
    if ida.get("func_count") is not None:
        set_evidence("quick/quick.json#$.evidence.ida.func_count",
                     "quick/quick.json#$.evidence.ida")
        A(f"- IDA funcs: {ida.get('func_count')}")
    A("")

    A("## 4. Agent analysis (source-tagged)")
    A("")
    set_evidence("deep/deep.json#$.agent.source")
    A(f"- Agent analysis source: `{src}`.")
    set_evidence("deep/deep.json#$.agent.verdict.verdict",
                 "deep/deep.json#$.agent.verdict.confidence")
    A(f"- Deep-stage assessment ({str(verdict.get('verdict', 'unknown')).upper()}; "
      f"confidence={verdict.get('confidence', 'n/a')}).")
    if verdict.get("summary"):
        # The whole quick evidence object is ~25 KB and the whole deep tool
        # history ~41 KB: neither can be shown to the reviewer. Cite the
        # summary's own field plus the bounded tool evidence it rests on.
        summary_text = str(verdict["summary"])
        # The summary usually NAMES capabilities ("the crypto capability hits
        # (RC4/SHA/Salsa20)"). A count cannot show that the named ones are
        # there, so cite each capability the summary actually names.
        capa_ev = ev.get("capa") or {}
        capa_history = history_refs_by_tool.get("capa") or []
        capa_source = (capa_history[-1] if capa_history
                       else "quick/quick.json#$.evidence.capa")
        named_caps = [
            f"{capa_source}.capabilities[{index}].name"
            for index, cap in enumerate(capa_ev.get("capabilities") or [])
            if cap.get("name")
            and str(cap["name"]).casefold() in summary_text.casefold()]
        # The agent's summary is an inference over ITS OWN tool results. The
        # reviewer can only judge it against the evidence it can see, so
        # cite every tool result the agent produced (set_evidence prunes the
        # ones too large to show) plus the quick-stage evidence it leans on.
        agent_refs: list[str] = []
        for tool_refs in history_refs_by_tool.values():
            agent_refs.extend(tool_refs)
        # The summary may name dbg-side results (the deterministic unpack
        # prepass, packed-section signal) and, when the verdict floor fired,
        # the floor record itself; the 2026-10-27 s09 dbg run failed its
        # review because the summary asserted prepass/OEP results with no
        # citable locator behind them (claim judged insufficient). Cite the
        # agent fields that back those assertions; set_evidence drops any
        # that do not exist.
        set_evidence("deep/deep.json#$.agent.verdict.summary",
                     "quick/quick.json#$.evidence.capa.total",
                     "quick/quick.json#$.evidence.pe.imports",
                     "quick/quick.json#$.evidence.threat_intel",
                     "quick/quick.json#$.evidence.yarascan",
                     "quick/quick.json#$.evidence.yarascan.high_signal",
                     "quick/quick.json#$.evidence.yarascan.hits",
                     "quick/quick.json#$.evidence.vt",
                     "deep/deep.json#$.agent.unpack_prepass",
                     "deep/deep.json#$.agent.unpack_prepass.ok",
                     "deep/deep.json#$.agent.unpack_prepass.oep",
                     "deep/deep.json#$.agent.unpack_prepass.method",
                     "deep/deep.json#$.agent.unpack_prepass.dump_path",
                     "deep/deep.json#$.agent.unpack_prepass.dump_kind",
                     "deep/deep.json#$.agent.unpack_prepass.dump_source",
                     "deep/deep.json#$.agent.unpack_prepass.error",
                     "deep/deep.json#$.agent.packed_signal",
                     "deep/deep.json#$.agent.verdict.verdict_floored",
                     "deep/deep.json#$.agent.verdict.floor_source",
                     "deep/deep.json#$.agent.verdict.original_verdict",
                     *named_caps[:20],
                     *agent_refs[:30])
        # The summary is the MODEL's judgment over the evidence, not a
        # finding in its own right. Presented as a bare fact ("Summary: ...")
        # the reviewer correctly contradicted it when it disagreed with the
        # cited VT ratio (2026-10-24 dbg run: "not malware" beside 16/71
        # detections). Attribution is the honest framing: the report states
        # who concluded it, and the evidence sections state what is known.
        A(f"  - **Agent's recorded summary (model judgment over the cited "
          f"evidence; not an independent finding):** {verdict['summary']}")
    A("")

    A("## 5. IOC table")
    A("")
    indicators = iocs.get("indicators") or []
    if indicators:
        for index, item in enumerate(indicators):
            refs = [f"report/iocs.json#$.indicators[{index}]"]
            refs.extend(str(ref) for ref in item.get("evidence_refs") or [])
            set_evidence(*refs)
            A(f"- **{item.get('category')} candidate:** `{item.get('value')}` "
              "(embedded static data; not proof of runtime use).")
    else:
        set_evidence("report/iocs.json#$.indicator_count")
        A("- No static indicator candidates were extracted from the configured sources.")
    network_observations = iocs.get("network_observations") or []
    if network_observations:
        set_evidence("report/iocs.json#$.excluded_sources",
                     "report/iocs.json#$.network_observations[0]",
                     str(network_observations[0].get("evidence_ref") or ""))
        A("- VM-wide packet-capture observations are retained separately with "
          "unresolved process attribution and are excluded from sample IOC claims.")
    A("")
    crypto = ev.get("crypto_constants") or {}
    crypto_ids = crypto.get("crypto_identified") or []
    if crypto_ids:
        set_evidence("quick/quick.json#$.evidence.crypto_constants",
                     *(history_refs_by_tool.get("crypto_constants") or []))
        A(f"- **Crypto identified (constants/shape):** "
          + ", ".join(f"`{c}`" for c in crypto_ids[:8])
          + " - found in executable sections; config/keys may be recoverable.")
        A("")
    dg = ev.get("decrypt_gate") or {}
    if dg.get("gate_decision") == "gate" or dg.get("status") == "gate":
        # The result lives in the deep history on every current pack (the
        # quick evidence never carries it), and the whole-history wildcard is
        # over-broad, so both refs dropped and the line published with no
        # locator at all - claim C0074 "no resolvable evidence locator"
        # (2026-10-27 s09 static). Cite the tool's own history result; if
        # nothing resolves, emit nothing rather than an uncited claim.
        set_evidence("quick/quick.json#$.evidence.decrypt_gate",
                     *(history_refs_by_tool.get("decrypt_gate") or []))
        if active_refs:
            A(f"- **Decrypt gate: GATED** ({dg.get('taxonomy') or 'unknown'} — "
              f"imports={dg.get('import_count')} sparse strings). Static "
              "capability evidence is unreliable; unpack + dynamic validation "
              "required before trusting capa/strings clusters.")
            A("")

    A("## 6. Behavior-context notes (kill-switch / CLI / artifacts)")
    A("")

    def _string_leaf_refs(values: list[str], *, limit: int = 12) -> list[str]:
        """Resolve exact leaf string locators matching the printed candidates."""
        needles = [str(v).strip().casefold() for v in values if str(v).strip()]
        if not needles:
            return []
        refs: list[str] = []
        quick_ev = quick.get("evidence") or {}
        for tool_key, list_key in (("strings", "strings"),
                                   ("strings_tool", "strings"),
                                   ("floss", "decoded_strings")):
            pool = (quick_ev.get(tool_key) or {}).get(list_key)
            if not isinstance(pool, list):
                continue
            for idx, entry in enumerate(pool):
                low = str(entry).casefold()
                if any(n in low for n in needles):
                    refs.append(f"quick/quick.json#$.evidence.{tool_key}.{list_key}[{idx}]")
                    if len(refs) >= limit:
                        return refs
        for tool_name in ("strings_tool", "floss", "ioc_extract"):
            for h_ref in history_refs_by_tool.get(tool_name) or []:
                refs.append(h_ref)
                if len(refs) >= limit:
                    return refs
        return refs

    _behavior_refs = ["quick/quick.json#$.evidence.floss",
                      "quick/quick.json#$.evidence.strings",
                      "quick/quick.json#$.evidence.capa.capabilities"]
    if agent.get("history"):
        _behavior_refs.append("deep/deep.json#$.agent.history[*].result")
    _bc = _behavior_context(ev)
    ks = _bc.get("kill_switch") or []
    if ks:
        ks_capa_ev = ev.get("capa") or {}
        ks_capa_refs = history_refs_by_tool.get("capa") or []
        ks_src = (ks_capa_refs[-1] if ks_capa_refs
                  else "quick/quick.json#$.evidence.capa")
        ks_refs = [
            f"{ks_src}.capabilities[{idx}].name"
            for idx, cap in enumerate(ks_capa_ev.get("capabilities") or [])
            if isinstance(cap, dict)
            and ("anti-vm" in str(cap.get("name") or "").lower()
                 or "anti-sandbox" in str(cap.get("name") or "").lower())
        ][:10]
        set_evidence(*ks_refs, *_behavior_refs)
        if active_refs:
            A("- **Static anti-VM/anti-sandbox capability candidates:** "
              + "; ".join(f"`{k}`" for k in ks[:6])
              + " — these matches indicate static capability, not proof of runtime checks.")
    domains = _bc.get("domains") or []
    if domains:
        domain_leafs = _string_leaf_refs(domains[:6])
        set_evidence(*domain_leafs,
                     *(history_refs_by_tool.get("ioc_extract") or []),
                     "quick/quick.json#$.evidence.strings",
                     "quick/quick.json#$.evidence.floss.decoded_strings")
        if active_refs:
            A("- **Domains present in static strings:** "
              + ", ".join(f"`{domain}`" for domain in domains[:6])
              + " — this does not establish a runtime connection or C2.")
    cli = _bc.get("cli") or []
    if cli:
        # Attribute the import only when import evidence shows it AND the
        # reviewer can see that evidence: the 2026-10-27 s07 static run (UPX
        # stub imports LoadLibraryA/GetProcAddress only) had this line assert
        # "GetCommandLine imports" the pack never contained, and the claim
        # review correctly refused the claim as unsupported. set_evidence
        # drops an over-broad import locator, so an attribution citing it
        # would assert the import on invisible evidence - fall back to the
        # honest wording instead.
        _import_refs = ("quick/quick.json#$.evidence.pe.imports",
                        "quick/quick.json#$.evidence.pe_import_signals")
        _cli_leafs = _string_leaf_refs(cli[:8])
        set_evidence(*_import_refs, *_cli_leafs, *_behavior_refs)
        _visible_import_refs = [ref for ref in _import_refs
                                if ref in active_refs]
        _imports_blob = json.dumps(
            [(ev.get("pe") or {}).get("imports"),
             ev.get("pe_import_signals")], default=str).lower()
        if active_refs and "getcommandline" in _imports_blob and _visible_import_refs:
            A(f"- **CLI behavior table:** "
              + "; ".join(f"`{c}`" for c in cli[:8])
              + " (switches from strings + GetCommandLine imports; verify "
              "per-branch in the debugger/dynamic phase).")
        elif active_refs:
            A(f"- **CLI-switch string candidates:** "
              + "; ".join(f"`{c}`" for c in cli[:8])
              + " (strings that look like command-line switches; this static "
              "evidence does not attribute them to command-line parsing; "
              "verify actual argument handling in the debugger/dynamic "
              "phase).")
    art = _bc.get("artifacts") or {}
    artifact_items = [
        ("mutex", art.get("mutexes") or []),
        ("registry", art.get("registry") or []),
        ("service/task", art.get("services") or []),
        ("file path", art.get("paths") or []),
    ]
    present_artifacts = [(label, values) for label, values in artifact_items if values]
    if present_artifacts:
        art_values = [v for _, values in present_artifacts for v in values[:5]]
        art_leafs = _string_leaf_refs(art_values)
        set_evidence(*art_leafs, *_behavior_refs)
        if active_refs:
            A("- **Static string-derived artifact candidates:** " + "; ".join(
                f"{label}: " + ", ".join(f"`{value}`" for value in values[:5])
                for label, values in present_artifacts))
    A("")

    A("## 7. YARA")
    A("")
    set_evidence("yara/rule_report.json#$.rule_id",
                 "yara/rule_report.json#$.empty_rule")
    A(f"- Rule ID: `{yara_rep.get('rule_id')}`; "
      f"empty_rule={yara_rep.get('empty_rule')}.")
    cur = (yara_rep.get("curation") or {})
    if cur.get("warnings"):
        set_evidence("yara/rule_report.json#$.curation.warnings",
                     "yara/rule_report.json#$.curation.short_strings",
                     "yara/rule_report.json#$.curation.string_count")
        A(f"- Curation warnings: {'; '.join(cur['warnings'])}")
    ys = ev.get("yarascan") or {}
    if isinstance(ys, dict) and ys:
        ys_hist = history_refs_by_tool.get("yarascan") or []
        set_evidence("quick/quick.json#$.evidence.yarascan", *ys_hist)
        _ys_blocked = (
            ys.get("status") == "blocked"
            or ys.get("blocked") is True
            or "dirty_guest" in str(ys.get("reason") or ys.get("error") or "").lower()
            or "dirty guest" in str(ys.get("reason") or ys.get("error") or "").lower()
        )
        if _ys_blocked:
            _why = str(ys.get("reason") or ys.get("error") or "dirty_guest_after_execution")
            A(f"- **Curated `yarascan`:** blocked ({_why[:120]}) — did not run")
        elif ys.get("ok") is False or (ys.get("error") and not ys.get("rules_scanned")):
            A(f"- **Curated `yarascan`:** unavailable/failed "
              f"({str(ys.get('error') or ys.get('reason') or 'error')[:120]})")
        else:
            A(f"- **Curated `yarascan`:** total={ys.get('total', 0)} hits "
              f"(rules_scanned={ys.get('rules_scanned', 0)}, rules_failed={ys.get('rules_failed', 0)})")
            if ys.get("high_signal"):
                A("  - high_signal: " + ", ".join(f"`{h}`" for h in ys["high_signal"][:10]))
            if ys.get("packer_signal"):
                A("  - packer_signal: " + ", ".join(f"`{h}`" for h in ys["packer_signal"][:8]))
            if ys.get("auto_generated"):
                A("  - auto_generated: " + ", ".join(f"`{h}`" for h in ys["auto_generated"][:8]))
    A("")

    A("## 8. Execution evidence")
    A("")

    set_evidence("artifact-manifest.json#$.artifact_count")
    if pack_mode == "dbg":
        A("### Debugger-assisted observation")
        A("")
        dbg_findings = finding_record.get("findings") or {}
        observation = dbg_findings.get("debug_observation") or {}
        unpack = dbg_findings.get("unpack") or {}
        if observation:
            set_evidence("findings.json#$.findings.debug_observation",
                         "deep/debug_monitor/META.json#$.status",
                         "deep/debug_monitor/META.json#$.summary.target_observed",
                         "deep/debug_monitor/process_summary.json#$.summary")
            A(f"- Bounded debugger window: completed={observation.get('window_completed')}; "
              f"observed={observation.get('observed_seconds')}s / "
              f"requested={observation.get('requested_seconds')}s; "
              f"target exit observed={observation.get('exit_observed')}.")
            A(f"- ETW process monitor: status=`{observation.get('monitor_status')}`; "
              f"target observed={observation.get('target_observed')}; "
              f"starts={observation.get('process_starts')}; "
              f"stops={observation.get('process_stops')}.")
            if observation.get("scope"):
                A(f"- Observer scope: {observation['scope']}.")
            if observation.get("unique_images"):
                # The image list lives in process_summary.json#$.summary.
                # unique_images; citing the whole summary here overflowed
                # the reviewer's excerpt (the list starts far beyond the
                # 512-char window) and the claimed images were invisible
                # to the reviewer - claim refused insufficient (2026-10-29
                # s13 dbg C0064). Cite the exact array. The monitor writes
                # under deep/ in dbg packs and under dynamic/ in detonation
                # packs - cite the stage that exists.
                _mon_base = ("deep/debug_monitor" if pack_mode == "dbg"
                             else "dynamic/debug_monitor")
                set_evidence(f"{_mon_base}/process_summary.json"
                             "#$.unique_images")
                # Render each stored value VERBATIM. A [:100] cut turned long
                # \Device\ paths into corrupt prefixes (...\Microsof, ...\
                # ServiceH) that no longer match the cited evidence values -
                # the reviewer correctly refused the claim insufficient
                # (2026-11-07 s17 dbg C0041, second instance after the s16
                # dbg variance; both traces show prefix-only matches).
                A("- Process images observed: " + ", ".join(
                    f"`{name}`"
                    for name in observation["unique_images"][:12]))
        else:
            set_evidence("findings.json#$.findings.debug_observation",
                         "dynamic/STAGE.json#$.debug_monitor")
            A("- No debugger observation record was produced for this run.")
        if unpack.get("ok"):
            set_evidence("findings.json#$.findings.unpack",
                         "deep/deep.json#$.agent.unpack_prepass.oep",
                         "deep/deep.json#$.agent.unpack_prepass.dump_path",
                         "dynamic/windbg_analysis.json#$.oep")
            A(f"- Unpack result: OEP `{unpack.get('oep')}`; "
              f"dump parses={unpack.get('parses')}; imports={unpack.get('imports')}.")
        else:
            debugger_probe = unpack.get("debugger_probe") or {}
            observation_completed = observation.get("window_completed") is True
            unpack_refs = ["findings.json#$.findings.unpack",
                           "deep/deep.json#$.agent.unpack_prepass.ok",
                           "deep/deep.json#$.agent.unpack_prepass.error",
                           "deep/deep.json#$.agent.debug_run.status",
                           "deep/deep.json#$.agent.dbg_ensure",
                           "dynamic/windbg_analysis.json#$.oep"]
            if observation:
                unpack_refs += [
                    "findings.json#$.findings.debug_observation.window_completed",
                    "findings.json#$.findings.debug_observation.completion_reason",
                    "deep/debug_monitor/META.json#$.status",
                ]
            set_evidence(*unpack_refs)
            if observation_completed:
                tail = (" This does not invalidate a completed debugger "
                        "observation.")
            else:
                # Never claim a completed observation the evidence does not
                # show: a failed debug session has no observation to
                # invalidate, and the reviewer correctly refused that claim
                # on the 2026-10-23 dbg pack.
                tail = (" The debugger observation did not complete in this "
                        "run, so this is a failed unpack attempt rather than "
                        "a completed observation without a dump.")
            if (debugger_probe.get("method") == "entrypoint_observation"
                    and debugger_probe.get("address")):
                A("- Unpack result: the debugger observed the original image "
                  f"entry point `{debugger_probe['address']}`; no unpacked dump "
                  "was produced." + tail)
            elif (debugger_probe.get("method") == "memory_execute_oep"
                  and debugger_probe.get("address")):
                A("- Unpack result: the debugger observed a candidate unpacked "
                  f"OEP at `{debugger_probe['address']}`, but no unpacked dump "
                  "was produced." + tail)
            else:
                A("- Unpack result: no unpacked OEP dump was recovered." + tail)
        for lim_idx, limitation in enumerate((finding_record.get("limitations") or [])[:5]):
            set_evidence(f"findings.json#$.limitations[{lim_idx}]",
                         "findings.json#$.limitations",
                         "deep/deep.json#$.agent.dbg_ensure",
                         "deep/deep.json#$.agent.debug_run.status",
                         "deep/deep.json#$.agent.debug_run.limitations",
                         "deep/deep.json#$.agent.unpack_prepass.error",
                         "deep/debug_monitor/META.json#$.status",
                         "deep/debug_monitor/META.json#$.summary.target_observed",
                         *_coverage_refs(gaps_only=True))
            A(f"- Limitation: {limitation}")
        A("")

    A("### Dynamic detonation")
    A("")

    inventory = _load(pack_root / "artifact-manifest.json") or {}
    coverage = inventory.get("coverage") or {}
    requested_gaps = [(name, row) for name, row in coverage.items()
                      if isinstance(row, dict) and row.get("requested")
                      and row.get("status") != "complete"]
    inventory_refs = ["artifact-manifest.json#$.artifact_count"]
    # The manifest records the gap count, so the statement is backed by one
    # decisive locator instead of a pile of per-source entries the reviewer
    # cannot take in.
    inventory_refs.append("artifact-manifest.json#$.coverage_gaps")
    set_evidence(*inventory_refs)
    A(f"- Artifact inventory: {inventory.get('artifact_count', 0)} files; "
      f"coverage gaps={len(requested_gaps)}.")
    capture = (_load(pack_root / "dynamic" / "off_box" / "capture.json")
               or _load(pack_root / "dynamic" / "external_capture.json") or {})
    if capture.get("requested"):
        set_evidence("dynamic/off_box/capture.json#$.status",
                     "dynamic/off_box/capture.json#$.interface",
                     "dynamic/off_box/capture.json#$.pcap_sha256",
                     "dynamic/external_capture.json#$.status",
                     "dynamic/external_capture.json#$.interface",
                     "dynamic/external_capture.json#$.pcap_sha256",
                     "dynamic/external_capture.json#$.promoted_sha256",
                     "dynamic/external_capture.json#$.packets_captured",
                     "dynamic/external_capture.json#$.reason")
        capture_details = [f"status=`{capture.get('status')}`"]
        if capture.get("interface"):
            capture_details.append(f"interface=`{capture['interface']}`")
        capture_sha = capture.get("pcap_sha256") or capture.get("promoted_sha256")
        if capture_sha:
            capture_details.append(f"pcap SHA256=`{capture_sha}`")
        if capture.get("packets_captured") is not None:
            capture_details.append(f"packets={capture['packets_captured']}")
        if capture.get("reason"):
            capture_details.append(f"reason=`{capture['reason']}`")
        A("- Off-box network capture: " + "; ".join(capture_details) + ".")
    for name, row in requested_gaps[:8]:
        # Cite the reason field too: the reviewer refused a gap line as
        # insufficient when only requested+status were cited - the status
        # says "failed" but the claim prints the reason, which was
        # invisible to the reviewer (2026-10-29 s13 dynamic C0062).
        set_evidence(f"artifact-manifest.json#$.coverage.{name}.requested",
                     f"artifact-manifest.json#$.coverage.{name}.status",
                     f"artifact-manifest.json#$.coverage.{name}.reason")
        A(f"  - `{name}`: {row.get('status')} - {row.get('reason')}")

    if has_dynamic:
        # W3 (RevAI review 2026-10-08): read the MODE ROOT.
        #
        # findings.build writes <mode>/findings.json; this read
        # <mode>/dynamic/findings.json - the stage dir. The producer-root
        # contract changed and this consumer was not moved with it, so for
        # every mode the report claimed "the analysis plane did not run" over a
        # pack that had findings. This is the third time one side of a
        # findings contract moved alone (MODES unimported in the embedded
        # helper; findings written to the stage dir; now the reader).
        #
        # tests/test_findings_contract.py asserts this end to end - producer
        # writes, report consumes the same file - because a string grep on the
        # reader is exactly the check that let the mismatch ship.
        dvi = _load(pack_root / "findings.json")
        if not dvi:
            set_evidence("dynamic/STAGE.json#$.detonation_ran",
                         "dynamic/META.json#$.frida_events")
            A(f"- Detonation ran (frida_events={dyn.get('frida_events')}). "
              "No findings.json was produced for this pack - the analysis "
              "plane did not run, so nothing below is a conclusion.")
        else:
            set_evidence("findings.json#$.verdict",
                         "dynamic/META.json#$.sample_pid",
                         "dynamic/frida_summary.json#$.file_effects",
                         "dynamic/network_intel.json#$.network")
            v = dvi.get("verdict") or {}
            A(f"- Findings-stage record: level=`{str(v.get('level')).upper()}`; "
              f"confidence=`{v.get('confidence')}`; derived on the analysis host "
              "from pulled evidence.")
            basis = v.get("basis") or []
            if basis:
                set_evidence("findings.json#$.verdict.basis",
                             "dynamic/frida_summary.json#$.top_apis",
                             *raw_frida_refs(apis=basis))
                A("  - declared basis: " + ", ".join(f"`{b}`" for b in basis[:10]))
            fd = dvi.get("findings") or {}
            if fd.get("drops"):
                drop_refs = ["findings.json#$.findings.drops"]
                drop_refs.extend(f"findings.json#$.findings.drops[{i}]"
                                 for i in range(min(len(fd["drops"]), 6)))
                set_evidence(*drop_refs,
                             "dynamic/frida_summary.json#$.file_effects")
                A(f"  - **payload drops ({len(fd['drops'])}):**")
                for drop_idx, d in enumerate(fd["drops"][:6]):
                    set_evidence(f"findings.json#$.findings.drops[{drop_idx}]",
                                 "findings.json#$.findings.drops",
                                 "dynamic/frida_summary.json#$.file_effects",
                                 *raw_frida_refs(event_refs=d.get("event_refs")))
                    flag = (" *(persistence location)*"
                            if d.get("persistence_location") else "")
                    A(f"    - `{d['path']}`{flag}")
            if fd.get("created_files"):
                created_refs = [f"findings.json#$.findings.created_files[{i}]"
                                for i in range(min(len(fd["created_files"]), 10))]
                set_evidence(*created_refs,
                             "findings.json#$.findings.created_files",
                             "dynamic/frida_summary.json#$.file_effects",
                             *[ref for item in fd["created_files"]
                               if isinstance(item, dict)
                               for ref in raw_frida_refs(event_refs=item.get("event_refs"))])
                # The created_files list captures create/truncate events on
                # drop-target paths. Some of those files ALSO have confirmed
                # writes (they appear in drops too). Saying "without a
                # confirmed write" when the data shows successful writes
                # contradicts the evidence (2026-10-31 s16 dynamic C0042).
                confirmed = [e for e in fd["created_files"]
                             if isinstance(e, dict) and (e.get("successful_writes") or 0) > 0]
                unconfirmed = [e for e in fd["created_files"]
                               if isinstance(e, dict) and not (e.get("successful_writes") or 0)]
                if confirmed:
                    paths = ", ".join(f"`{e.get('path', '?')}`" for e in confirmed[:5])
                    extra = f" and {len(confirmed) - 5} more" if len(confirmed) > 5 else ""
                    A(f"  - confirmed file writes on drop-target paths ({len(confirmed)}): {paths}{extra}")
                if unconfirmed:
                    A(f"  - successful create/truncate effects without a confirmed "
                      f"write: {len(unconfirmed)}; these are not counted as drops")
            effect_intent = fd.get("file_effect_intent") or {}
            if effect_intent:
                set_evidence("findings.json#$.findings.file_effect_intent",
                             "dynamic/frida_summary.json#$.file_effects")
                A(f"  - file-effect intent: {effect_intent.get('status')} — "
                  f"{effect_intent.get('note')}")
            if fd.get("device_writes"):
                set_evidence("findings.json#$.findings.device_writes",
                             "dynamic/frida_summary.json#$.file_effects")
                A("  - **raw-device writes:** "
                  + ", ".join(f"`{x}`" for x in fd["device_writes"][:4])
                  + " - a wiper or raw-disk tamper")
            net = fd.get("network") or {}
            leads = net.get("leads") or []
            for index, lead in enumerate(leads[:12]):
                refs = [f"findings.json#$.findings.network.leads[{index}]"]
                refs.extend(str(ref) for ref in lead.get("evidence_refs") or [])
                set_evidence(*refs)
                A(f"  - VM-wide network lead `{lead.get('host')}` observed as "
                  f"{', '.join(lead.get('observed_as') or [])}; process attribution "
                  "is unresolved, so this is not a sample contact or C2 finding.")
            # Legacy packs may still contain hosts in `c2`; preserve them as
            # explicitly unverified leads rather than repeating the old label.
            for index, candidate in enumerate((net.get("c2") or [])[:12]):
                set_evidence(f"findings.json#$.findings.network.c2[{index}]")
                A(f"  - Legacy network candidate `{candidate.get('host')}` is "
                  "not promoted to sample C2 because process attribution and "
                  "communication intent are not established.")
            if net.get("beacons"):
                set_evidence("findings.json#$.findings.network.beacons",
                             "findings.json#$.findings.network.beacon_scope")
                A(f"  - VM-wide beacon-pattern leads: {len(net['beacons'])}; "
                  "sample process/flow attribution is unresolved.")
            if net.get("frida_endpoint_count"):
                set_evidence("findings.json#$.findings.network",
                             "dynamic/frida_summary.json#$.network_endpoints")
                A(f"  - Frida endpoint observations: "
                  f"{net.get('frida_endpoint_count')} (sample-process API scope; "
                  f"truncated={net.get('frida_endpoints_truncated')})")
                _fr_doc = _load(pack_root / "dynamic" / "frida_summary.json") or {}
                for _ep in (_fr_doc.get("network_endpoints") or [])[:10]:
                    if not isinstance(_ep, dict):
                        continue
                    _addr = _ep.get("address") or _ep.get("endpoint") or ""
                    _caller = _ep.get("caller") or {}
                    _caddr = _caller.get("address") or ""
                    _csym = _caller.get("symbol") or ""
                    _cpart = f" (caller `{_caddr}` {_csym})".rstrip() if _caddr else ""
                    if _addr:
                        A(f"    - `{_ep.get('api') or 'connect'}` -> `{_addr}`{_cpart}")
            fc = fd.get("frida_coverage") or {}
            if fc:
                # The whole record is >6 KB (installed_exports alone is 5.6 KB),
                # so citing it yields no usable excerpt and the claim comes back
                # unverifiable. Cite the fields the sentence actually reports.
                set_evidence(
                    "findings.json#$.findings.frida_coverage.status",
                    "findings.json#$.findings.frida_coverage.requested",
                    "findings.json#$.findings.frida_coverage.installed",
                    "findings.json#$.findings.frida_coverage.apis_fired",
                )
                A(f"  - Frida hook coverage: {len(fc.get('installed') or [])}/"
                  f"{len(fc.get('requested') or [])} requested exports installed; "
                  f"{len(fc.get('apis_fired') or [])} APIs observed; "
                  f"status={fc.get('status')}")
            if net.get("pcap_deep_dive"):
                ni_doc = _load(pack_root / "dynamic" / "network_intel.json") or {}
                ni_caps = ni_doc.get("captures") or []
                cap_refs = []
                for ci in range(min(len(ni_caps), 4)):
                    for fld in ("name", "dns_queries", "http_requests", "tls_sni", "stats"):
                        cap_refs.append(f"dynamic/network_intel.json#$.captures[{ci}].{fld}")
                set_evidence("findings.json#$.findings.network.pcap_deep_dive",
                             *cap_refs,
                             "dynamic/network_intel.json#$.captures[*]")
                A(f"  - pcap deep-dive: {net['pcap_deep_dive']}")
            for inj in (fd.get("injection") or []):
                set_evidence("findings.json#$.findings.injection",
                             "dynamic/frida_summary.json#$.top_apis",
                             *raw_frida_refs(apis=inj.get("chain")))
                A("  - injection chain: "
                  + " -> ".join(f"`{a}`" for a in inj.get("chain") or [])
                  + f" ({inj.get('confidence')})")
            w = fd.get("window") or {}
            if w.get("effective_s") is not None:
                window_refs = [
                    "findings.json#$.findings.window",
                    "dynamic/META.json#$.window",
                ]
                if w.get("gate_invocation_id"):
                    window_refs.extend(raw_frida_refs(
                        event_refs=[w["gate_invocation_id"]]))
                set_evidence(*window_refs)
                requested_window_s = (w.get("requested_s")
                                      or ((dyn or {}).get("window") or {}).get("requested_s"))
                gate = (f"gate {w.get('gate_kind')}/{w.get('gate_api')} "
                        f"at {w.get('gate_at_s')}s"
                        if w.get("gate_fired") else "gate did not fire")
                requested_text = (f" / {requested_window_s}s requested"
                                  if requested_window_s is not None else "")
                A(f"  - window: {w.get('effective_s')}s observed{requested_text}, "
                  f"stop={w.get('stop_reason')}, {gate}")
            mem = fd.get("memory") or {}
            _mini = int(mem.get("memory_minidumps", mem.get("dumps") or 0))
            _pes = int(mem.get("unpacked_pe_dumps") or 0)
            _shc = int(mem.get("shellcode_blobs") or 0)
            if _mini or _pes or _shc:
                set_evidence(
                    "findings.json#$.findings.memory.memory_minidumps",
                    "findings.json#$.findings.memory.unpacked_pe_dumps",
                    "findings.json#$.findings.memory.shellcode_blobs",
                    "findings.json#$.findings.memory",
                    "artifact-manifest.json#$.coverage.memory")
                raw_bytes = int(mem.get("bytes") or 0)
                A(f"  - memory: {_mini} full minidump(s), {raw_bytes} bytes "
                  f"({raw_bytes / 1e6:.1f} MB / {raw_bytes / 1048576:.1f} MiB); "
                  f"{_pes} unpacked PE(s), {_shc} shellcode blob(s)")
            psf = mem.get("pe_sieve_findings") if isinstance(mem, dict) else None
            if isinstance(psf, dict):
                set_evidence("findings.json#$.findings.memory.pe_sieve_findings")
                A(f"  - pe-sieve memory scan: pids={psf.get('pids_scanned')}, "
                  f"modified={psf.get('modified_total')} "
                  f"(patched={psf.get('patched')}, "
                  f"implanted_pe={psf.get('implanted_pe')}, "
                  f"implanted_shc={psf.get('implanted_shc')}, "
                  f"frida_present={psf.get('frida_present')})")
            lim = dvi.get("limitations") or []
            if lim:
                lim_cov_refs = [
                    r for name, row in coverage.items()
                    if isinstance(row, dict) and row.get("requested") and row.get("status") != "complete"
                    for r in (
                        f"artifact-manifest.json#$.coverage.{name}.requested",
                        f"artifact-manifest.json#$.coverage.{name}.status",
                        f"artifact-manifest.json#$.coverage.{name}.reason",
                    )
                ]
                set_evidence("findings.json#$.limitations", *lim_cov_refs)
                A("  - **limitations:**")
                for l_idx, l in enumerate(lim[:5]):
                    if l.startswith("No confirmed drops, C2 candidates, or injection chains"):
                        set_evidence(
                            f"findings.json#$.limitations[{l_idx}]",
                            "findings.json#$.limitations",
                            "findings.json#$.findings.drops",
                            "findings.json#$.findings.network.c2",
                            "findings.json#$.findings.injection",
                            "findings.json#$.findings.window",
                            "findings.json#$.findings.frida_coverage.status",
                            "dynamic/META.json#$.window",
                            "dynamic/frida_summary.json#$.hook_coverage.status",
                            *lim_cov_refs)
                    else:
                        set_evidence(f"findings.json#$.limitations[{l_idx}]",
                                     "findings.json#$.limitations",
                                     "dynamic/META.json#$.window",
                                     "dynamic/frida_summary.json#$.hook_coverage.status",
                                     *lim_cov_refs)
                    A(f"    - {l}")
        ed = _load(pack_root / "dynamic" / "emu_diff.json") or {}
        if ed.get("ok"):
            # The computed figures (overlap_count, divergence_score) live in
            # the emu_diff record itself; citing only predicted/observed left
            # the printed overlap/divergence numbers invisible to the
            # reviewer and the claim was refused insufficient (2026-10-29
            # s13 dynamic C0074). Cite the computed fields too.
            set_evidence("dynamic/emu_diff.json#$.predicted",
                         "dynamic/emu_diff.json#$.observed",
                         "dynamic/emu_diff.json#$.overlap_count",
                         "dynamic/emu_diff.json#$.divergence_score",
                         "dynamic/speakeasy.json#$.api_calls",
                         "dynamic/frida_summary.json#$.top_apis")
            A(f"- **Emulation-vs-detonation:** speakeasy predicted "
              f"{ed.get('predicted')} APIs, Frida observed {ed.get('observed')}; "
              f"overlap {ed.get('overlap_count')}, divergence "
              f"{ed.get('divergence_score')} (0 = identical, 1 = disjoint).")
            if ed.get("only_predicted"):
                set_evidence("dynamic/emu_diff.json#$.only_predicted",
                             "dynamic/speakeasy.json#$.api_calls")
                A("- predicted-only: "
                  + ", ".join(f"`{a}`" for a in ed["only_predicted"][:10])
                  + " - emulation saw these, detonation didn't "
                  "(env-gating/anti-emulation candidate - investigate).")
            if ed.get("only_observed"):
                set_evidence("dynamic/emu_diff.json#$.only_observed",
                             "dynamic/frida_summary.json#$.top_apis")
                A("- observed-only: "
                  + ", ".join(f"`{a}`" for a in ed["only_observed"][:10])
                  + " - detonation saw these, emulation missed "
                  "(emulation coverage gap).")
    else:
        set_evidence("dynamic/STAGE.json#$.skipped",
                     "dynamic/STAGE.json#$.summary",
                     "execution_plan.json#$.execution_sites",
                     "execution_plan.json#$.gate_mode",
                     "execution_plan.json#$.auto_restore",
                     "execution_plan.json#$.budget_rationale")
        if pack_mode == "dbg":
            A("- No dynamic detonation was observed in this debugger-assisted run: "
              "the dynamic stage was skipped. The gate is `enforce` - one "
              "execution per clean restore, and restoring the snapshot is an "
              "operator action (WinRE never reverts the VM).")
        else:
            A("- No dynamic detonation was observed in this run: the dynamic "
              "stage was skipped. The gate is `enforce` - one execution per "
              "clean restore, and restoring the snapshot is an operator action "
              "(WinRE never reverts the VM).")
        if dyn_stage.get("summary"):
            set_evidence("dynamic/STAGE.json#$.summary")
            A(f"- Dynamic stage: {dyn_stage['summary']}")
    # Correlation is a cited analysis aid, not a verdict input. It remains
    # visible in static-only packs so the report says explicitly that no
    # current-run dynamic comparison was available.
    corr = finding_record.get("correlation") or {}
    if corr:
        A("### Static/runtime correlation (candidate links)")
        A("")
        set_evidence("findings.json#$.correlation.status")
        A(f"- Status: `{corr.get('status')}`.")
        counts = corr.get("counts") or {}
        if counts:
            set_evidence("findings.json#$.correlation.counts",
                         "findings.json#$.correlation.status")
            A("- Relationships: " + ", ".join(
                f"{name}={counts.get(name, 0)}" for name in
                ("confirmed", "predicted_not_observed", "observed_not_predicted", "unverifiable")))
        else:
            # No counts recorded: the correlation itself did not run, and the
            # status says so. A count no evidence states (and a status that
            # means "not measured", not "measured zero") must not be printed.
            set_evidence("findings.json#$.correlation.status")
            A(f"- Relationships: not correlated - correlation status "
              f"`{corr.get('status')}`.")
        hypothesis_rows = [h for h in corr.get("hypotheses") or []
                           if isinstance(h, dict)]
        observation_rows = [o for o in corr.get("observations") or []
                            if isinstance(o, dict)]
        hyps = {h.get("id"): h for h in hypothesis_rows}
        obs = {o.get("id"): o for o in observation_rows}
        hypothesis_indexes = {h.get("id"): index
                              for index, h in enumerate(hypothesis_rows)}
        observation_indexes = {o.get("id"): index
                               for index, o in enumerate(observation_rows)}
        for rel_index, rel in enumerate((corr.get("relationships") or [])[:8]):
            h = hyps.get(rel.get("hypothesis_id")) or {}
            observation_ids = rel.get("observation_ids") or []
            matched = [obs[o] for o in observation_ids if o in obs]
            label = h.get("value") or (matched[0].get("value") if matched else "unmatched candidate")
            relation_refs = [
                f"findings.json#$.correlation.relationships[{rel_index}]",
                "findings.json#$.correlation.coverage",
                "dynamic/manifest.json#$.coverage.frida",
                "dynamic/manifest.json#$.coverage.network",
                "dynamic/manifest.json#$.coverage.external_capture",
                "dynamic/frida_summary.json#$.hook_coverage.process_coverage_complete",
                "dynamic/frida_summary.json#$.hook_coverage.coverage_tree.process_coverage_complete",
                *([f"findings.json#$.correlation.hypotheses[{hypothesis_indexes[rel['hypothesis_id']]}]"]
                  if rel.get("hypothesis_id") in hypothesis_indexes else []),
                *[f"findings.json#$.correlation.observations[{observation_indexes[observation_id]}]"
                  for observation_id in observation_ids
                  if observation_id in observation_indexes],
                *(rel.get("hypothesis_refs") or []),
                *(rel.get("observation_refs") or []),
            ]
            set_evidence(*relation_refs)
            A(f"  - `{rel.get('status')}` `{label}` — {rel.get('reason')}.")
        for limitation_index, limitation in enumerate((corr.get("limitations") or [])[:5]):
            limitation_refs = [
                f"findings.json#$.correlation.limitations[{limitation_index}]",
            ]
            if corr.get("coverage") is not None:
                limitation_refs.append("findings.json#$.correlation.coverage")
            lower_limitation = str(limitation).casefold()
            if "frida" in lower_limitation or "instrumentation" in lower_limitation:
                limitation_refs.extend([
                    "dynamic/frida_summary.json#$.hook_coverage.process_coverage_complete",
                    "dynamic/frida_summary.json#$.hook_coverage.coverage_tree.limitations",
                    "dynamic/manifest.json#$.coverage.frida",
                ])
            if "network" in lower_limitation or "pcap" in lower_limitation:
                limitation_refs.extend([
                    "dynamic/manifest.json#$.coverage.network.status",
                    "dynamic/manifest.json#$.coverage.external_capture.status",
                ])
                capture_refs = [
                    "dynamic/external_capture.json#$.status",
                    "dynamic/external_capture.json#$.mode",
                    "dynamic/external_capture.json#$.promiscuous",
                    "dynamic/external_capture.json#$.interface",
                    "dynamic/external_capture.json#$.guest_ip",
                    "dynamic/external_capture.json#$.capture_filter",
                    "dynamic/external_capture.json#$.pcap_sha256",
                    "dynamic/external_capture.json#$.packets_captured",
                    "dynamic/external_capture.json#$.run_id",
                ]
                limitation_refs.extend(ref for ref in capture_refs
                                       if _reference_exists(ref))
                vm_wide_indexes = [
                    index for index, observation in enumerate(observation_rows)
                    if observation.get("scope") == "vm-wide-pcap"
                ][:5]
                limitation_refs.extend(
                    f"findings.json#$.correlation.observations[{index}]"
                    for index in vm_wide_indexes)
            if "no relationship" in lower_limitation or "confirmed" in lower_limitation:
                limitation_refs.extend([
                    "findings.json#$.correlation.counts.confirmed",
                    "findings.json#$.correlation.policy",
                ])
            set_evidence(*limitation_refs)
            A(f"  - coverage limitation: {limitation}")
        A("")
    A("")

    A("## 9. Quality and interpretation")
    A("")
    set_evidence("META.json#$.mode", "deep/deep.json#$.agent.source")
    A(f"- Analysis mode `{pack_mode}` used `{src}` for deep-stage assessment.")
    if composition.get("deciding_mode"):
        set_evidence("composite.json#$.level",
                     "composite.json#$.confidence",
                     "composite.json#$.deciding_mode",
                     "composite.json#$.sources")
        A(f"- Composite selection: deciding mode `{composition['deciding_mode']}` -> "
          f"**{str(selected_level or 'unknown').upper()}** "
          f"(confidence: {selected_confidence or 'unknown'}).")
    for c_idx, c in enumerate(composition.get("conflicts") or []):
        if not isinstance(c, dict):
            continue
        set_evidence(f"composite.json#$.conflicts[{c_idx}]",
                     "composite.json#$.deciding_mode")
        if c.get("kind") == "downgrade":
            A(f"- Cross-mode conflict (downgrade): `{c.get('from')}` -> `{c.get('to')}` "
              f"({c.get('levels')}).")
        else:
            A(f"- Cross-mode conflict ({c.get('kind')}): {c.get('detail') or c.get('from')}.")
    if verdict.get("verdict_floored"):
        set_evidence("deep/deep.json#$.agent.verdict.verdict_floored",
                     "deep/deep.json#$.agent.verdict.floor_source",
                     "deep/deep.json#$.agent.verdict.original_verdict")
        A(f"- Verdict floor applied from `{verdict.get('floor_source')}` "
          f"(original deep verdict `{verdict.get('original_verdict')}` superseded).")
    corr_obj = finding_record.get("correlation") or {}
    corr_counts = corr_obj.get("counts") or {}
    if corr_counts:
        set_evidence("findings.json#$.correlation.status",
                     "findings.json#$.correlation.counts")
        A(f"- Dynamic telemetry scope: correlation status `{corr_obj.get('status')}` "
          f"(confirmed={corr_counts.get('confirmed', 0)}, "
          f"unverifiable={corr_counts.get('unverifiable', 0)}).")
    pack_manifest_obj = _load(pack_root / "artifact-manifest.json")
    if isinstance(pack_manifest_obj, dict) and pack_manifest_obj.get("artifact_count") is not None:
        raw_gaps = pack_manifest_obj.get("coverage_gaps")
        gap_count = (len(raw_gaps) if isinstance(raw_gaps, (list, tuple, set, dict))
                     else int(raw_gaps or 0))
        set_evidence("artifact-manifest.json#$.artifact_count",
                     "artifact-manifest.json#$.coverage_gaps")
        A(f"- Pack inventory records {pack_manifest_obj.get('artifact_count')} artifact(s) "
          f"and {gap_count} coverage gap(s).")
    set_evidence()
    # Each report line cites a stable evidence-key. Keep the full relative file
    # and field locator beside the report, not in a human-readable sentence.
    L.append("")
    L.append("## Evidence locator keys")
    L.append("")
    for ref, locator_id in sorted(locator_ids.items(), key=lambda item: item[1]):
        L.append(f"- [{locator_id}] `{ref}`")
    md = "\n".join(L)
    out = pack_root / "report" / "REPORT-TECHNICAL-v3.md"
    out.write_text(md, encoding="utf-8")
    report_sha256 = hashlib.sha256(out.read_bytes()).hexdigest()
    root_meta = _load(pack_root / "META.json") or {}
    locator_manifest = {
        "schema": "winre-report-evidence-locators/v1",
        "sha256": sha,
        "run_id": root_meta.get("run_id"),
        "report_sha256": report_sha256,
        "locators": {locator_id: {"reference": ref}
                     for ref, locator_id in locator_ids.items()},
        "claims": [{"text": row["text"], "locators": row["locators"]}
                   for row in claim_rows],
        "unresolved_requested_refs": unresolved_requested_refs,
        "over_broad_refs": over_broad_refs,
    }
    (pack_root / "report" / "evidence-locators.json").write_text(
        json.dumps(locator_manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    from ..report_quality import review_report
    claim_review = review_report(pack_root, report_path=out,
                                 enabled=review_claims, budget=budget)
    return {"ok": True, "path": str(out), "sections": 9,
            "length": len(md), "claim_review": claim_review,
            "over_broad_refs": list(over_broad_refs)}

