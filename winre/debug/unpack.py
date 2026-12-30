"""winre.debug.unpack — submodule of winre.debug_loops (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403
from pathlib import Path
from winre.process_util import kill_process_tree, run_bounded

def _parse_module_list_response(lm: dict | None) -> list[dict]:
    """Parse x64dbg MCP `list_modules()` returning either structured dicts
    OR MCP text-table content (`0x400000 | 0x20000 | sample.exe`)."""
    if not isinstance(lm, dict):
        return []
    out: list[dict] = []
    raw_mods = lm.get("modules") or lm.get("result")
    if isinstance(raw_mods, list):
        for m in raw_mods:
            if isinstance(m, dict):
                base_m = m.get("base") or m.get("module_base") or m.get("addr")
                size_m = m.get("size") or m.get("module_size") or 0
                try:
                    base_i = int(base_m, 16) if isinstance(base_m, str) else int(base_m)
                except (TypeError, ValueError):
                    continue
                try:
                    size_i = int(size_m, 16) if isinstance(size_m, str) else int(size_m or 0)
                except (TypeError, ValueError):
                    size_i = 0
                out.append({"base": base_i, "size": size_i,
                            "name": str(m.get("name") or m.get("module") or hex(base_i))})
        if out:
            return out
    res = lm.get("result") if isinstance(lm.get("result"), dict) else lm
    texts: list[str] = []
    if isinstance(res.get("content"), list):
        for part in res["content"]:
            if isinstance(part, dict) and part.get("text"):
                texts.append(str(part["text"]))
    elif isinstance(res.get("text"), str):
        texts.append(res["text"])
    for txt in texts:
        for line in txt.splitlines():
            line = line.strip()
            if not line or line.startswith(("---", "===", "Base")):
                continue
            if "|" in line:
                parts = [p.strip() for p in line.split("|")]
                if len(parts) >= 3:
                    m_base = re.search(r"0x([0-9a-fA-F]+)|^([0-9a-fA-F]{6,16})$", parts[0])
                    m_size = re.search(r"0x([0-9a-fA-F]+)|^([0-9a-fA-F]{1,16})$", parts[1])
                    if m_base and m_size:
                        base_i = int(m_base.group(1) or m_base.group(2), 16)
                        size_i = int(m_size.group(1) or m_size.group(2), 16)
                        out.append({"base": base_i, "size": size_i, "name": parts[2]})
                        continue
            # Space-separated fallback: "0x00400000 0x00020000 sample.exe"
            m_sp = re.match(r"^(?:0x)?([0-9a-fA-F]{6,16})\s+(?:0x)?([0-9a-fA-F]{1,16})\s+(\S+)", line)
            if m_sp:
                out.append({"base": int(m_sp.group(1), 16),
                            "size": int(m_sp.group(2), 16),
                            "name": m_sp.group(3)})
    return out


def _rip_module_owner(xc: X64DbgClient, rip: int | None) -> str | None:
    if not rip:
        return None
    try:
        for m in _parse_module_list_response(xc.list_modules()):
            if m["base"] <= rip < m["base"] + max(m["size"], 0x1000):
                return m["name"]
    except Exception:
        pass
    return None


def api_loop(sample: str, api: str, xc: X64DbgClient | None = None,
             max_hits: int = 5, max_wait_s: int = 60) -> dict:
    """BP on an API (e.g. WriteProcessMemory) -> run -> capture regs/stack on
    each hit (bounded max_hits). Each hit's evidence includes the arg regs."""
    xc = xc or X64DbgClient()
    evidence: list[dict] = []
    r = ep_break(sample, xc)
    if not r.get("ok"):
        return r
    evidence.extend(r["evidence"])
    bp = xc.set_breakpoint(api)
    if not bp.get("ok"):
        return {"ok": False, "error": f"bp {api} failed: {bp.get('error')}",
                "evidence": evidence}
    hits = 0
    real_pauses = 0
    for _ in range(max_hits):
        xc.run()
        deadline = time.time() + max_wait_s
        paused = False
        while time.time() < deadline:
            time.sleep(2)
            st = _parse_state(xc.get_state())
            if st.get("isRunning") == "false":
                paused = True
                break
        state_txt = _state_text(xc.get_state())
        rip = _rip(xc) if paused else None
        if not paused or rip is None or "NO_TARGET" in state_txt:
            # timeout-without-pause or target exit is EVIDENCE, not a hit
            label = f"{api}_hit{hits + 1}_{'exited' if 'NO_TARGET' in state_txt else 'timeout'}"
            evidence.append({"label": label, "rip": None, "note": state_txt[:120]})
            break
        hits += 1
        real_pauses += 1
        evidence.append(_pause_evidence(xc, f"{api}_hit{hits}", rip))
    return {"ok": real_pauses > 0, "hits": hits, "api": api, "evidence": evidence,
            "error": None if real_pauses else f"no {api} pause within budget"}


def write_bp_trace(sample: str, xc: X64DbgClient | None = None,
                   region: str = "header") -> dict:
    """Write-BP memory-source tracing (Kaspersky AMAT Track 14, Cridex).

    Sets a hardware write breakpoint on the module base (MZ/PE header) or
    the first code section, runs, and on hit records WHO wrote it: the
    current instruction (RIP) + owning module + thread — the memory SOURCE
    of the unpacker. Bounded: one breakpoint, one hit, then cleanup.
    """
    xc = xc or X64DbgClient()
    evidence: list[dict] = []
    try:
        lb = xc.load_binary(sample)
        if not lb.get("ok"):
            return {"ok": False, "error": f"load: {lb.get('error')}",
                    "evidence": evidence}
        evidence.append({"label": "loaded"})
    except Exception as e:
        return {"ok": False, "error": f"load: {e}", "evidence": evidence}

    base, sections = _module_base_and_sections(xc, _win_stem(sample))
    if not base:
        return {"ok": False, "error": "module base not found",
                "evidence": evidence}
    if region == "section0" and sections:
        target = base + sections[0].get("va", 0x1000)
    else:
        target = base
    evidence.append({"label": "watch", "region": region, "address": hex(target)})

    try:
        hb = xc.set_hw_breakpoint(target, dr_index=0, bp_type="w", size=1)
        if not hb.get("ok"):
            return {"ok": False, "error": f"hw bp: {hb.get('error')}",
                    "evidence": evidence}
        evidence.append({"label": "hwbp_set"})
        xc.clear_event_log()
        xc.run()
        time.sleep(2)
        st = xc.get_state()
        xc.pause()
        if not _state_text(st).startswith("PAUSED"):
            # maybe it ran past; try pause + read state again
            time.sleep(1)
            st = xc.get_state()
        ev = xc.get_event_log() or {}
        evidence.append({"label": "after_run", "state": _state_text(st),
                         "event_log": (ev.get("result") or ev)[:400]})
    except Exception as e:
        evidence.append({"label": "run_error", "error": str(e)[:150]})

    # memory source: RIP + module at the hit (handles dict AND MCP text tables)
    rip = _rip(xc)
    mod_owner = _rip_module_owner(xc, rip)
    regs = _regs(xc)
    evidence.append({"label": "hit", "rip": hex(rip) if rip else None,
                     "module_owner": mod_owner,
                     "registers": regs[:300],
                     "disasm": _disasm(xc, rip, 4)})

    try:
        xc.delete_breakpoint(target)
    except Exception:
        pass
    ok = bool(rip and mod_owner)
    return {"ok": ok,
            "hit": {"rip": hex(rip) if rip else None, "module": mod_owner,
                    "registers": regs[:300]},
            "summary": (f"write to {region} by {mod_owner} @ {hex(rip) if rip else '?'} — "
                        "memory source of the unpacker write traced"
                        if ok else "no write hit captured in this window"),
            "evidence": evidence}


def _pause_failure(r: dict) -> bool:
    """True ONLY on a stable session end (restart may fix a dead session).

    Timeouts and transient no-target reads are NOT restart-worthy: the
    restart-retry previously fired on a valid pause and killed the session.
    """
    return bool((r or {}).get("session_ended"))


def _resolve_oep(sample: str, xc: X64DbgClient) -> dict:
    """OEP fallback chain: section mem-BP -> classic ESP trick.

    Returns the first success (with method + per-attempt record), or a
    combined failure carrying diagnostics from both attempts.
    """
    attempts: list[dict] = []
    r1 = oep_by_section(sample, xc)
    attempts.append({"method": "oep_by_section", "ok": bool(r1.get("ok")),
                     "error": r1.get("error")})
    if r1.get("ok"):
        r1["method"] = "oep_by_section"
        r1["attempts"] = attempts
        return r1
    r2 = oep_by_esp(sample, xc)
    attempts.append({"method": "oep_by_esp", "ok": bool(r2.get("ok")),
                     "error": r2.get("error")})
    if r2.get("ok"):
        r2["method"] = "oep_by_esp"
        r2["attempts"] = attempts
        return r2
    return {"ok": False,
            "error": (f"OEP unresolved: section={r1.get('error')}; "
                      f"esp={r2.get('error')}"),
            "entrypoint": r1.get("entrypoint") or r2.get("entrypoint"),
            "session_ended": bool(r1.get("session_ended")
                                  or r2.get("session_ended")),
            "attempts": attempts,
            "diagnostics": r2.get("diagnostics") or r1.get("diagnostics"),
            "evidence": ((r1.get("evidence") or []) + (r2.get("evidence") or []))}


def _restart_debugger(xc: X64DbgClient,
                      sample: str | None = None) -> dict:
    """Fresh x64dbg session (only for a stable session end).

    Remote (control plane): x64dbg_manager.restart_mcp() via SSH.
    Local (on the VM): taskkill + ensure_mcp_local().
    Diagnostics are captured BEFORE teardown — once the GUI is killed,
    GetDebugState can only ever show NO_TARGET.

    `sample` keeps the relaunch on the correct flavour: only x64dbg.exe used
    to be killed and only x64dbg.exe used to be launched, so a 32-bit retry
    restarted into the wrong debugger and failed the same way again (P1-F1).
    """
    info: dict = {"pre_restart_diagnostics": _debugger_diagnostics(xc)}
    try:
        from winre.mcp.x64dbg_manager import restart_mcp
        ok, meta = restart_mcp(sample=sample)
        info.update({"ok": bool(ok), "method": "remote", **(meta or {})})
        return info
    except Exception as e:
        info["remote_error"] = str(e)[:150]
    try:
        from winre.mcp import x64dbg_manager as mgr
        for proc in ("x32dbg.exe", "x64dbg.exe"):   # both flavours (P1-F1)
            try:
                run_bounded(["taskkill", "/F", "/IM", proc, "/T"], 15)
            except Exception:
                pass
        ok, meta = mgr.ensure_mcp_local(wait_s=60, sample=sample)
        info.update({"ok": bool(ok), "method": "local", **(meta or {})})
    except Exception as e:
        info["local_error"] = str(e)[:150]
        info.setdefault("ok", False)
    return info


def _wait_for_file(path: str, timeout_s: float = 15.0) -> bool:
    """Wait for an asynchronously-written file.

    x64dbg's DumpModule fallback queues `savedata` via cmdExec (async): the
    call returns ok before the file lands. An immediate is_file() check
    false-negatives (observed: dump ok, dir looked empty).
    """
    deadline = time.time() + max(0.0, timeout_s)
    while time.time() < deadline:
        if os.path.isfile(path):
            return True
        time.sleep(0.5)
    return os.path.isfile(path)


def _resolve_module_name(xc: X64DbgClient, basename: str, stem: str) -> str:
    """The module name x64dbg knows (usually WITH extension).

    ListModules is the source of truth: exact basename match first, then a
    unique prefix match on the stem. Falls back to the extension-suffixed
    basename, then the bare stem (older sessions accepted that form).
    """
    try:
        lm = xc.list_modules()
        res = lm.get("result") or {}
        text = ""
        if isinstance(res.get("content"), list) and res["content"]:
            text = str(res["content"][0].get("text", ""))
        names: list[str] = []
        for line in text.splitlines():
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 3 and parts[2]:
                names.append(parts[2])
        for n in names:
            if n.lower() == (basename or "").lower():
                return n
        cands = [n for n in names if stem and n.lower().startswith(stem.lower())]
        if len(cands) == 1:
            return cands[0]
    except Exception:
        pass
    return basename or stem


def _pesieve_imp_dump(xc: X64DbgClient, stem: str, pid, copy_to: str,
                      imp_mode: int = 1) -> dict:
    """pe-sieve import-recovery dump of the live (paused) process.

    pe-sieve /imp rebuilds the ImportTable from the in-memory IATs
    (Scylla class): verified 291 imports vs 0 for the savedata DumpModule.
    Runs locally when we ARE on the VM, otherwise over SSH. The chosen dump
    is copied to `copy_to` (the pack artifact path).
    """
    exe = os.environ.get("WINRE_PESIEVE",
                         r"C:\ProgramData\chocolatey\bin\pe-sieve.exe")
    out_dir = rf"C:\samples\{stem}_pesieve"
    try:
        from winre.remote_driver import flare_cfg
        cfg: dict = dict(flare_cfg() or {})
        remote = bool(cfg.get("host"))
    except Exception:
        cfg, remote = {}, False

    stdout = ""
    if not remote:
        import shutil
        try:
            shutil.rmtree(out_dir, ignore_errors=True)
            os.makedirs(out_dir, exist_ok=True)
            p = run_bounded(
                [exe, "/pid", str(pid), "/imp", str(imp_mode), "/dmode", "3",
                 "/report", "7", "/dir", out_dir, "/quiet", "/json"],
                timeout=300)
            if getattr(p, "timed_out", False):
                return {"ok": False,
                        "error": "pe-sieve local: timeout after 300s"}
            stdout = p.stdout or ""
        except Exception as e:
            return {"ok": False, "error": f"pe-sieve local: {str(e)[:150]}"}
    else:
        from winre.remote_driver import ssh_ps
        ps = (
            f"Remove-Item -Recurse -Force '{out_dir}' -ErrorAction SilentlyContinue\n"
            f"New-Item -ItemType Directory -Force -Path '{out_dir}' | Out-Null\n"
            f"& '{exe}' /pid {int(pid)} /imp {int(imp_mode)} /dmode 3 /report 7 "
            f"/dir '{out_dir}' /quiet /json 2>$null | Out-String"
        )
        try:
            r = ssh_ps(cfg, ps, timeout=300)
            stdout = r.stdout or ""
        except Exception as e:
            return {"ok": False, "error": f"pe-sieve ssh: {str(e)[:150]}"}

    report = None
    try:
        start, end = stdout.find("{"), stdout.rfind("}")
        if start >= 0 and end > start:
            report = json.loads(stdout[start:end + 1])
    except Exception:
        report = None
    if not isinstance(report, dict):
        try:
            raw = ""
            if remote:
                from winre.remote_driver import ssh_ps
                raw = ssh_ps(cfg, f"Get-Content -Raw '{out_dir}\\dump_report.json'",
                             timeout=60).stdout or ""
            else:
                with open(os.path.join(out_dir, "dump_report.json"),
                          encoding="utf-8") as fh:
                    raw = fh.read()
            report = json.loads(raw or "{}")
        except Exception as e:
            return {"ok": False, "error": f"pe-sieve report: {str(e)[:150]}"}

    dr = report.get("dump_report") or {}
    dumps = dr.get("dumps") or []
    pick = None
    for d in dumps:
        if not isinstance(d, dict):
            continue
        fn = str(d.get("dump_file") or "").lower()
        mf = str(d.get("module_file") or "").lower()
        if stem.lower() in fn or mf.endswith(f"{stem.lower()}.exe"):
            pick = d
            break
    if pick is None and dumps:
        pick = dumps[0]
    if not isinstance(pick, dict):
        return {"ok": False, "error": "pe-sieve: no dump entry"}
    src = rf"{out_dir}\{dr.get('output_dir') or f'process_{pid}'}\{pick.get('dump_file')}"
    try:
        if remote:
            from winre.remote_driver import ssh_ps
            ssh_ps(cfg, f"Copy-Item -Force '{src}' '{copy_to}'", timeout=120)
        else:
            import shutil
            shutil.copy2(src, copy_to)
    except Exception as e:
        return {"ok": False, "error": f"pe-sieve copy: {str(e)[:150]}"}
    return {"ok": True, "dump_path": copy_to, "source_dump": src,
            "imp_rec_result": pick.get("imp_rec_result"),
            "dump_mode": pick.get("dump_mode"),
            "module_file": pick.get("module_file")}


def _local_pe_static_triage(path: Path) -> dict:
    """Pure-Python host-side PE triage for pulled unpack dumps (zero guest contact)."""
    out: dict = {"ok": False, "import_count": 0, "imports": [], "strong_signals": [],
                 "max_section_entropy": 0.0, "strings_sample": [],
                 "persistence_markers": [], "size_bytes": 0}
    if not path or not path.is_file():
        return out
    try:
        raw = path.read_bytes()
    except OSError:
        return out
    out["size_bytes"] = len(raw)
    if raw[:2] != b"MZ":
        return out
    try:
        import pefile
        pe = pefile.PE(data=raw, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        imps: list[str] = []
        for entry in (getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or []):
            for imp in (getattr(entry, "imports", None) or []):
                if getattr(imp, "name", None):
                    imps.append(imp.name.decode("ascii", "ignore"))
                elif getattr(imp, "ordinal", None) is not None:
                    imps.append(f"ord_{int(imp.ordinal)}")
        ent_max = max((round(float(s.get_entropy()), 2) for s in pe.sections), default=0.0)
        pe.close()
        out["ok"] = True
        out["import_count"] = len(imps)
        out["imports"] = imps[:120]
        out["max_section_entropy"] = ent_max
    except Exception as exc:
        out["error"] = str(exc)[:160]
    # High-signal WinAPI imports (matches static pe_import_signals semantics)
    strong_apis = (
        "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx",
        "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext",
        "URLDownloadToFile", "CreateService", "StartService",
        "CryptEncrypt", "BCryptEncrypt", "RegSetValue",
    )
    low_imps = {i.lower() for i in out["imports"]}
    out["strong_signals"] = [
        api for api in strong_apis
        if any(api.lower() in li for li in low_imps)
    ]
    # Bounded ASCII strings & persistence/indicator markers from unpacked bytes
    ascii_strs = [m.decode("ascii", "ignore")
                  for m in re.findall(rb"[\x20-\x7e]{6,120}", raw[:4 * 1024 * 1024])]
    uniq_strs = list(dict.fromkeys(ascii_strs))
    out["strings_sample"] = uniq_strs[:60]
    persist_re = re.compile(
        r"(?i)(?:\\winlogon\\notify|\\shellexecutehooks|\\currentversion\\run|"
        r"\\currentcontrolset\\services\\|pendingfilerenameoperations|"
        r"\\windows\\system32\\[^\s\"'<>]{3,40}\.(?:dll|exe|cpl))")
    persist_hits = []
    for s in uniq_strs:
        if persist_re.search(s) and s not in persist_hits:
            persist_hits.append(s[:120])
            if len(persist_hits) >= 20:
                break
    out["persistence_markers"] = persist_hits
    return out


def host_compare_pulled_artifact(original_local, dump_local) -> dict:
    """Host-side (control-plane) comparison of the pulled unpack dump.

    No guest Malcat/SSH call is made here: runs deterministic pure-Python
    local PE triage on original vs pulled dump (preserving the dirty-guest
    boundary 100%) plus optional local Malcat MCP if reachable on THIS host.
    """
    orig_p = Path(str(original_local)) if original_local else None
    dump_p = Path(str(dump_local)) if dump_local else None
    dump_parse = (_dump_parse_check(str(dump_p))
                  if dump_p is not None and dump_p.is_file() else {
                      "checked": False, "parses": None, "imports": None,
                      "machine": None, "where": "local", "error": "dump absent"})
    orig_parse = (_dump_parse_check(str(orig_p))
                  if orig_p is not None and orig_p.is_file() else {
                      "checked": False, "parses": None, "imports": None,
                      "machine": None, "where": "local", "error": "sample absent"})
    orig_t = _local_pe_static_triage(orig_p) if orig_p else {"ok": False}
    dump_t = _local_pe_static_triage(dump_p) if dump_p else {"ok": False}

    orig_imp_set = set(orig_t.get("imports") or [])
    new_imports = [i for i in (dump_t.get("imports") or []) if i not in orig_imp_set]
    new_strong = [s for s in (dump_t.get("strong_signals") or [])
                  if s not in set(orig_t.get("strong_signals") or [])]
    orig_pm = set(orig_t.get("persistence_markers") or [])
    new_pm = [m for m in (dump_t.get("persistence_markers") or []) if m not in orig_pm]
    imp_delta = int(dump_t.get("import_count") or 0) - int(orig_t.get("import_count") or 0)
    ent_delta = round(float(dump_t.get("max_section_entropy") or 0.0)
                      - float(orig_t.get("max_section_entropy") or 0.0), 2)

    orig_v = new_v = "unknown"
    orig_an = new_an = 0
    host_malcat_called = False
    malcat_error = None

    def _verdict(a: dict) -> str:
        v = a.get("verdict") or a.get("summary") or {}
        if isinstance(v, dict):
            return str(v.get("verdict") or v.get("label") or "unknown")
        return str(v or "unknown")

    try:
        from winre.mcp import MalcatClient
        mc = MalcatClient(default_timeout=60)
        if mc.is_up():
            host_malcat_called = True
            ro = mc.analyse_file(str(orig_p)) if orig_p and orig_p.is_file() else {"ok": False, "error": "sample absent"}
            rn = mc.analyse_file(str(dump_p)) if dump_p and dump_p.is_file() else {"ok": False, "error": "dump absent"}
            if ro.get("ok") and rn.get("ok"):
                orig = ro.get("result") or {}
                new = rn.get("result") or {}
                orig_v, new_v = _verdict(orig), _verdict(new)
                orig_an = len(orig.get("anomalies") or [])
                new_an = len(new.get("anomalies") or [])
            else:
                malcat_error = f"orig={ro.get('error')} new={rn.get('error')}"[:200]
    except Exception as exc:
        malcat_error = f"{type(exc).__name__}: {str(exc)[:160]}"

    # Deterministic host-side unpacked verdict upgrade when new high-signal
    # capabilities or persistence markers emerge after unpacking.
    if new_v == "unknown" and dump_t.get("ok"):
        if (dump_t.get("strong_signals") and new_pm) or len(new_pm) >= 2:
            new_v = "malicious"
        elif new_strong or new_pm or (imp_delta >= 10 and ent_delta <= -0.5):
            new_v = "suspicious"

    known = {"malicious", "benign", "suspicious"}
    has_pe_delta = bool(dump_t.get("ok") and (
        imp_delta != 0 or new_imports or new_pm or abs(ent_delta) >= 0.2))
    conclusive = (orig_v in known or new_v in known or new_an > orig_an or has_pe_delta)
    return {
        "performed_on": "control_plane_host",
        "guest_malcat_called": False,
        "host_malcat_called": host_malcat_called,
        "host_pe_triage_ran": bool(dump_t.get("ok")),
        "malcat_error": malcat_error,
        "dump_parse": dump_parse,
        "original_parse": orig_parse,
        "original_verdict": orig_v,
        "unpacked_verdict": new_v,
        "verdicts_match": (orig_v == new_v) and (orig_v in known),
        "vacuous_compare": (orig_v == "unknown" and new_v == "unknown" and not has_pe_delta),
        "comparison_inconclusive": not conclusive,
        "original_anomalies": orig_an,
        "unpacked_anomalies": new_an,
        "anomaly_delta": new_an - orig_an,
        "import_count_original": int(orig_t.get("import_count") or 0),
        "import_count_unpacked": int(dump_t.get("import_count") or 0),
        "import_count_delta": imp_delta,
        "entropy_delta": ent_delta,
        "new_imports": new_imports[:40],
        "new_high_signal_imports": new_strong[:20],
        "recovered_persistence_markers": new_pm[:20],
        "unpacked_triage": {
            "size_bytes": dump_t.get("size_bytes", 0),
            "import_count": dump_t.get("import_count", 0),
            "max_section_entropy": dump_t.get("max_section_entropy", 0.0),
            "strong_signals": dump_t.get("strong_signals") or [],
            "persistence_markers": dump_t.get("persistence_markers") or [],
            "strings_sample": (dump_t.get("strings_sample") or [])[:25],
        },
    }


def agentic_unpack(sample: str, xc: X64DbgClient | None = None,
                   dump_suffix: str = "_unpacked.exe") -> dict:
    """OEP -> DumpModule -> static re-analysis of the dump -> compare.

    Deterministic fixed sequence (no LLM decisions): find the OEP with the
    fallback chain (section mem-BP -> ESP trick), dump the module from the
    live session, re-analyze the dumped image with Malcat, and compare
    original-vs-unpacked verdicts. A pause/session failure triggers ONE
    fresh-x64dbg retry (cold-start sessions + antidebug); if OEP still
    fails, a write-BP memory-source trace is captured as the artifact and
    debugger diagnostics ride along in the result.
    """
    xc = xc or X64DbgClient()
    evidence: list[dict] = []

    # 1. OEP — chain + one restart retry on pause/session failure
    oep_res = _resolve_oep(sample, xc)
    evidence.extend(oep_res.get("evidence") or [])
    if not oep_res.get("ok") and _pause_failure(oep_res):
        restart = _restart_debugger(xc, sample=sample)
        evidence.append({"label": "debugger_restart", **restart})
        if restart.get("ok"):
            oep_res = _resolve_oep(sample, xc)
            evidence.extend(oep_res.get("evidence") or [])
    if not oep_res.get("ok"):
        # last resort: write-BP memory-source trace (no OEP -> no dump)
        trace: dict = {}
        try:
            trace = write_bp_trace(sample, xc)
            evidence.append({"label": "write_bp_trace_fallback",
                             "ok": trace.get("ok"),
                             "hit": trace.get("hit"),
                             "summary": trace.get("summary")})
        except Exception as e:
            evidence.append({"label": "write_bp_trace_fallback",
                             "error": str(e)[:150]})
        return {"ok": False,
                "error": f"OEP failed: {oep_res.get('error')}",
                "oep_target": oep_res.get("target"),
                "attempts": oep_res.get("attempts"),
                "diagnostics": oep_res.get("diagnostics"),
                "fallback_trace": trace.get("hit") if trace else None,
                "fallback_summary": trace.get("summary") if trace else None,
                "evidence": evidence}
    oep = oep_res["oep"]
    evidence.append({"label": "oep_found", "oep": hex(oep),
                     "entrypoint": oep_res.get("entrypoint"),
                     "method": oep_res.get("method", "oep_by_section")})

    # 2. Dump the OEP artifact. Gate on OEP location: a module-image dump is
    # only valid when the OEP lies INSIDE the module (ListModules range); a
    # heap-OEP (stub unpacked its payload into an allocated region) must dump
    # that region instead — DumpModule would capture the still-packed image.
    name = _win_basename(sample)
    stem = _win_stem(sample)
    vm_dir = sample.replace("/", "\\").rsplit("\\", 1)[0] or r"C:\samples"
    dump_path = f"{vm_dir}\\{stem}{dump_suffix}"
    base, mod_size = _module_range(xc, stem)
    oep_in_module = _in_range(oep, base, mod_size)
    evidence.append({"label": "oep_location", "oep": hex(oep),
                     "module_base": hex(base) if base is not None else None,
                     "module_size": hex(mod_size or 0),
                     "in_module": oep_in_module})
    dump_kind = "module"
    dump_source: str | None = None
    heap_info: dict | None = None
    dr: dict = {}
    # Hoisted: the IAT-rebuild escalation below appends to it on the in-module
    # path, and both branches report it. It used to be initialised inside the
    # `if not oep_in_module:` branch only, so the ORDINARY module-dump path
    # - the one that actually succeeds - raised
    #   UnboundLocalError: imp_modes_tried
    # the moment x32dbg really loaded a PE32 sample (2026-10-06, P1-F1
    # verification). Latent until then: every 32-bit run died at the OEP.
    imp_modes_tried: list[int] = []
    if not oep_in_module:
        # heap-OEP: dump the committed region containing the OEP
        heap_info = _dump_heap_region(xc, oep, dump_path)
        evidence.append({"label": "heap_dump",
                         **{k: heap_info.get(k) for k in
                            ("ok", "region", "truncated", "error")}})
        if not heap_info.get("ok"):
            return {"ok": False,
                    "error": f"heap DumpMemory failed: {heap_info.get('error')}",
                    "oep": hex(oep), "oep_target": oep_res.get("target"),
                    "dump_kind": "heap", "heap_region": heap_info.get("region"),
                    "method": oep_res.get("method", "oep_by_section"),
                    "attempts": oep_res.get("attempts"),
                    "diagnostics": _debugger_diagnostics(xc),
                    "imp_modes_tried": imp_modes_tried,
                    "evidence": evidence}
        dump_kind = "heap"
        dump_source = "dumpmemory_heap"
    else:
        # Module image. Preferred artifact: pe-sieve /imp REBUILDS the
        # ImportTable from the in-memory IATs (Scylla class) — verified 291
        # imports vs 0 for the savedata dump, which makes the image parseable
        # by static tooling. savedata DumpModule stays the fallback; the
        # better-parse dump wins.
        savedata_path = dump_path
        pesieve_path = f"{vm_dir}\\{stem}_pesieve_unpacked.exe"
        pid = _parse_state(xc.get_state()).get("pid")
        ps_res: dict = {}
        ps_parse: dict = {}
        if pid:
            # IAT rebuild escalation: /imp 1 (in-memory IAT) then 3/4/5
            # (build the ImportTable from scratch from found IATs) until the
            # dump parses with imports. pe-sieve documents 3/4/5 as R0/R1/R2.
            for _m in (1, 3, 4, 5):
                imp_modes_tried.append(_m)
                ps_res = _pesieve_imp_dump(xc, stem, pid, pesieve_path,
                                           imp_mode=_m)
                evidence.append({"label": "pesieve_imp", "imp_mode": _m,
                                 **{k: ps_res.get(k) for k in
                                    ("ok", "imp_rec_result", "dump_mode",
                                     "module_file", "error")}})
                if not ps_res.get("ok"):
                    err = str(ps_res.get("error") or "").lower()
                    # Stop only when there is nothing to escalate (no dump
                    # produced / pe-sieve missing). An invalid /imp mode or a
                    # failed rebuild must fall through to the next mode.
                    if ("no dump" in err or "winerror 2" in err
                            or "cannot find the file" in err):
                        break
                    continue
                ps_parse = _dump_parse_check(pesieve_path)
                if ps_parse.get("parses") and int(ps_parse.get("imports") or 0) > 0:
                    break
        module = _resolve_module_name(xc, name, stem)
        evidence.append({"label": "dump_module_name", "module": module,
                         "dump_path": savedata_path})
        attempts_names = [module]
        if stem and stem != module:
            attempts_names.append(stem)  # compatibility fallback form
        for cand in attempts_names:
            dr = xc.dump_module(cand, savedata_path)
            if dr.get("ok"):
                break
            time.sleep(2)  # session may need a beat after the OEP pause
            dr = xc.dump_module(cand, savedata_path)
            if dr.get("ok"):
                break
        savedata_ok = bool(dr.get("ok"))
        ps_imports = int(ps_parse.get("imports") or 0)
        if ps_res.get("ok") and ps_parse.get("parses") and ps_imports > 0:
            dump_path, dump_source = pesieve_path, "pesieve_imp"
        elif savedata_ok:
            dump_path, dump_source = savedata_path, "dumpex_savedata"
        elif ps_res.get("ok"):
            dump_path, dump_source = pesieve_path, "pesieve_imp"
        else:
            return {"ok": False,
                    "error": (f"DumpModule failed: {dr.get('error')}; "
                              f"pe-sieve: {ps_res.get('error')}"),
                    "oep": hex(oep),
                    "oep_target": oep_res.get("target"),
                    "dump_kind": "module",
                    "method": oep_res.get("method", "oep_by_section"),
                    "attempts": oep_res.get("attempts"),
                    "diagnostics": _debugger_diagnostics(xc),
                    "evidence": evidence}
        evidence.append({"label": "dump_choice", "source": dump_source,
                         "pesieve_parse": ps_parse, "savedata_ok": savedata_ok,
                         "pesieve_imp_result": ps_res.get("imp_rec_result"),
                         "imp_modes_tried": imp_modes_tried})
    evidence.append({"label": "dumped", "dump_path": dump_path,
                     "kind": dump_kind, "source": dump_source,
                     "dump": (dr.get("result") if dump_kind == "module"
                              else (heap_info or {}).get("region"))})

    # dump sanity: does the image parse, and are imports present? A Scylla
    # rebuild is NOT scriptable on this image (OllyDumpEx is GUI-only), so
    # record it honestly instead of claiming a clean artifact.
    if dump_kind == "module" and dump_source == "dumpex_savedata":
        # x64dbg's savedata fallback is ASYNC — wait for the file to land
        _wait_for_file(str(dump_path), 15)
    dump_parse = _dump_parse_check(dump_path)
    rebuild_hint = None
    # ONLY claim "imports missing" when pefile actually ran and said so. When
    # the probe could not run (no pefile on the control plane, no reachable VM)
    # the old code reported parses=False and told the consumer to go and rebuild
    # a perfectly good dump (code audit 2026-10-06).
    if dump_parse.get("checked") and (not dump_parse.get("parses")
                                      or not dump_parse.get("imports")):
        rebuild_hint = ("imports missing/unparsable — Scylla-style rebuild "
                        "required (OllyDumpEx plugin on the VM console); "
                        "static re-analysis of this dump is degraded")
    elif not dump_parse.get("checked"):
        rebuild_hint = None
    evidence.append({"label": "dump_parse", **dump_parse,
                     "rebuild_hint": rebuild_hint})

    # 3+4. Comparison is deferred to the CONTROL-PLANE HOST over the pulled
    # artifact. The old implementation called Malcat over the SSH bridge
    # against the dirty guest after execution; that is now a dirty-plane
    # analysis and is refused here. The host merge step
    # (`host_compare_pulled_artifact`) performs the optional comparison.
    comparison = {
        "performed_on": "control_plane_host",
        "deferred_to_host": True,
        "guest_malcat_called": False,
        "dirty_plane": False,
        "original_verdict": "unknown",
        "unpacked_verdict": "unknown",
        "verdicts_match": False,
        "vacuous_compare": True,
        "comparison_inconclusive": True,
        "original_anomalies": 0,
        "unpacked_anomalies": 0,
        "anomaly_delta": 0,
        "reason": ("Malcat comparison runs on the control-plane host over the "
                   "pulled dump; guest-side post-execution analysis is dirty-plane"),
    }
    # When both paths are locally readable on the control plane, run the
    # host-side comparison now (never against the dirty guest). In the normal
    # remote dbg flow the dump path is guest-local and untransferred at this
    # point, so the comparison stays deferred until _pull_unpack_artifact.
    try:
        from winre.vm_gate import on_vm_repo_root
        if (on_vm_repo_root() is None
                and Path(str(sample)).is_file()
                and Path(str(dump_path)).is_file()):
            comparison = host_compare_pulled_artifact(sample, dump_path)
    except Exception as exc:
        comparison["host_compare_error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
    conclusive = comparison.get("comparison_inconclusive") is False
    evidence.append({"label": "compare", **comparison})
    common = {"ok": True, "oep": hex(oep), "dump_path": dump_path,
              "entrypoint": oep_res.get("entrypoint"),
              "dump_kind": dump_kind,
              "dump_source": dump_source,
              "heap_region": (heap_info or {}).get("region"),
              "dump_parse": dump_parse,
              "rebuild_hint": rebuild_hint,
              "comparison": comparison,
              "artifact": {"dump_path": dump_path,
                           "kind": dump_kind,
                           "source": dump_source,
                           "comparison_conclusive": conclusive,
                           "dump_parses": bool(dump_parse.get("parses")),
                           "imports": dump_parse.get("imports"),
                           "rebuild_hint": rebuild_hint},
              "method": oep_res.get("method", "oep_by_section"),
              "attempts": oep_res.get("attempts"),
              "oep_target": oep_res.get("target"),
              "imp_modes_tried": imp_modes_tried,
              "evidence": evidence}
    notes: list[str] = []
    if not conclusive:
        notes.append("compare inconclusive (no known verdict / anomaly delta)")
    if rebuild_hint:
        notes.append(rebuild_hint)
    if notes:
        return {**common, "note": "; ".join(notes)}
    return common

