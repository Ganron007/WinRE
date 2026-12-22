"""winre.orch.runners — submodule of winre.orchestrator (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403

def _x64dbg_oep_dump(sample: Path, dyn_dir: Path, meta: dict) -> None:
    """Best-effort x64dbg OEP detect + dump. MCP-down is non-fatal.

    ALWAYS writes a terminal `meta["x64dbg_dump"]` record with a reason, so
    "no dump" is never silent: {attempted, ok, reason, dump_path?, oep?,
    module?, detect_ok?, analyze_ok?, load_error?}.
    """
    def _terminal(ok: bool, reason: str | None = None, **extra) -> None:
        rec: dict = {"attempted": True, "ok": bool(ok), "reason": reason}
        rec.update(extra)
        meta["x64dbg_dump"] = rec

    try:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        from winre.mcp import X64DbgClient  # type: ignore
    except Exception as e:
        meta["x64dbg_mcp_skipped"] = f"client import: {e}"
        _terminal(False, f"client import: {e}", status="unavailable")
        return
    cli = X64DbgClient()
    # the import-facing dump schema (RevAI handoff item 10). Imported here and
    # defaulted, so a broken/partial debug_loops can never raise NameError in
    # the middle of a detonation: the record degrades to "schema unavailable"
    # instead of losing the dump evidence entirely.
    try:
        from winre.debug_loops import dump_schema_block as _dump_schema
    except Exception as _schema_err:                      # pragma: no cover
        # Python unbinds `except ... as e` when the handler EXITS, so a closure
        # over it inside the handler dies with it: calling this fallback later
        # raised `NameError: _schema_err` - which is exactly what the comment
        # above promises can never happen. Bind it into a default argument,
        # which is evaluated now and survives the handler.
        _schema_err_text = f"{type(_schema_err).__name__}: {str(_schema_err)[:120]}"

        def _dump_schema(path, *, dump_kind="module", oep=None,
                         ran_to_oep=False, rebuild_applicable=False,
                         rebuild_reason="", _err_text=_schema_err_text):
            return {"dump_kind": dump_kind, "is_pe": None, "pe_valid": None,
                    "dump_schema_error": _err_text}
    if not cli.is_up():
        # on-demand heal: the boot launcher starts with -NoX64dbg, so a
        # dynamic run must launch the GUI/plugin itself instead of silently
        # skipping the OEP/dump pass
        flag = os.environ.get("WINRE_MCP_AUTOSTART", "1").strip().lower()
        if flag in ("0", "false", "no", "off"):
            meta["x64dbg_mcp_unreachable"] = True
            _terminal(False, "x64dbg MCP unreachable and WINRE_MCP_AUTOSTART=0",
                      status="unavailable")
            return
        try:
            from winre.mcp.x64dbg_manager import ensure_mcp_local
            ok, info = ensure_mcp_local(wait_s=45, sample=str(sample))
            if not ok:
                meta["x64dbg_mcp_ensure_failed"] = info
                meta["x64dbg_mcp_unreachable"] = True
                _terminal(False, f"x64dbg MCP heal failed: {info}",
                          status="unavailable")
                return
        except Exception as e:
            meta["x64dbg_mcp_ensure_error"] = str(e)[:200]
            meta["x64dbg_mcp_unreachable"] = True
            _terminal(False, f"x64dbg MCP heal error: {str(e)[:200]}",
                      status="unavailable")
            return
    # x64dbg resolves module names through its expression parser (hyphens =
    # subtraction, hex stems = numbers) — stage an expression-safe copy
    dbg_sample = sample
    try:
        from winre.mcp.x64dbg_client import (module_name_is_safe,
                                             safe_module_filename)
        if not module_name_is_safe(sample.stem):
            safe = sample.with_name(safe_module_filename(sample.name, "x64dbg"))
            if not safe.exists():
                shutil.copy2(sample, safe)
            dbg_sample = safe
            meta["x64dbg_staged_sample"] = str(safe)
    except Exception:
        pass
    try:
        load_out = cli.load_binary(str(dbg_sample))
        if not load_out.get("ok"):
            meta["x64dbg_load_error"] = load_out.get("error")
            _terminal(False, f"LoadBinary failed: {load_out.get('error')}",
                      status="failed")
            return
        # module name resolution (WITH extension first; a bare stem can fail)
        wait_file = None
        try:
            from winre.debug_loops import _resolve_module_name, _wait_for_file
            wait_file = _wait_for_file
            module = _resolve_module_name(cli, dbg_sample.name, dbg_sample.stem)
        except Exception:
            module = dbg_sample.name
        analyze = cli.analyze_module(module)
        detect = cli.detect_oep(module)
        oep = None
        if detect.get("ok"):
            res = detect.get("result") or {}
            text = ""
            if isinstance(res, dict):
                c = res.get("content") or []
                if c and isinstance(c[0], dict):
                    text = str(c[0].get("text", ""))
                else:
                    oep = res.get("oep") or res.get("OEP")
            m = re.search(
                r"(?:Stated Entry Point|OEP)[^0-9A-Fa-fx]*(0x[0-9A-Fa-f]+)",
                text)
            if m:
                oep = m.group(1)
        dump_dir = dyn_dir / "x64dbg" / "dump"
        dump_dir.mkdir(parents=True, exist_ok=True)
        dump_path = dump_dir / f"{dbg_sample.stem}.dmp"
        attempts_names = [module]
        if dbg_sample.stem and dbg_sample.stem != module:
            attempts_names.append(dbg_sample.stem)
        dump: dict = {}
        for cand in attempts_names:
            dump = cli.dump_module(cand, str(dump_path))
            if dump.get("ok"):
                break
        meta["x64dbg_mcp"] = {
            "loaded": True,
            "module": module,
            "oep": oep,
            "analyze_ok": analyze.get("ok"),
            "detect_ok": detect.get("ok"),
            "dump_ok": dump.get("ok"),
            "dump_path": str(dump_path) if dump.get("ok") else None,
        }
        # x64dbg's savedata fallback writes ASYNC: wait for the file to land
        file_ok = (wait_file(str(dump_path), 15) if wait_file
                   else dump_path.is_file())
        status, reason = _dump_outcome(oep, bool(dump.get("ok")),
                                       dump.get("error"), bool(file_ok))
        meta["x64dbg_mcp"].update({"status": status})
        if status == "ok":
            meta["artifacts"]["x64dbg/dump/"] = str(dump_dir)
            # RevAI handoff item 10: emit the schema a third-party loader
            # reads (dump_kind / oep_target / PE validity). This path never
            # runs the sample to its OEP, so the dump is the PACKED module -
            # the shared block says exactly that, which stops a consumer from
            # reading a small import table as a corrupt dump (or from
            # concluding the payload was analysed when it was not).
            schema = _dump_schema(
                str(dump_path), dump_kind="module", oep=oep, ran_to_oep=False,
                rebuild_applicable=False,
                rebuild_reason="the --dynamic path loads the module but never "
                               "runs it to its OEP, so there is no unpacked "
                               "in-memory IAT to rebuild; use --agentic-dbg for "
                               "the pe-sieve /imp rebuild")
            _terminal(True, None, dump_path=str(dump_path),
                      oep=oep, module=module, status="ok",
                      detect_ok=bool(detect.get("ok")),
                      analyze_ok=bool(analyze.get("ok")),
                      **schema)
        elif status == "not_applicable":
            # No OEP signal and nothing dumpable: the module is not packed /
            # not paused at an OEP. That is an APPLICABILITY answer, not a
            # failure — say so in both records so no consumer counts it as a
            # broken tool (RevAI handoff item 6).
            rec = {"attempted": True, "ok": False, "status": status,
                   "reason": reason, "not_applicable": reason,
                   "module": module, "oep": oep,
                   "detect_ok": bool(detect.get("ok")),
                   "analyze_ok": bool(analyze.get("ok"))}
            meta["x64dbg_dump"] = rec
            meta["x64dbg_mcp"]["not_applicable"] = reason
        else:
            _terminal(False, reason, status=status, module=module, oep=oep,
                      detect_ok=bool(detect.get("ok")),
                      analyze_ok=bool(analyze.get("ok")))
    except Exception as e:
        meta["x64dbg_mcp_error"] = str(e)
        _terminal(False, f"{type(e).__name__}: {str(e)[:250]}")
    finally:
        # neat closure: stop the debuggee and close the x64dbg GUI — the
        # local-mode post-detonation dump must not leave a halted sample
        # inside a live debugger. WINRE_KEEP_DEBUGGER=1 preserves it.
        if os.environ.get("WINRE_KEEP_DEBUGGER", "").strip().lower() not in \
                ("1", "true", "yes"):
            try:
                cli.stop_debug()
            except Exception:
                pass
            try:
                cli.exit_gui()
            except Exception:
                pass
            subprocess.run(["taskkill", "/F", "/IM", "x64dbg.exe", "/T"],
                           capture_output=True, timeout=30)


def _kill_stale_local() -> None:
    """Local-mode orphan sweep (orchestrator RUNS ON THE VM — direct
    taskkill, no SSH). Mirrors the job's Kill-Stale so a timed-out or
    crashed job cannot leave the sample/Frida/FakeNet/Procmon running."""
    for im in STALE_IMAGES:
        try:
            subprocess.run(["taskkill", "/F", "/IM", im, "/T"],
                           capture_output=True, timeout=30)
        except Exception:
            pass


def _run_local_windows(sha: str, sample: Path, dyn_dir: Path,
                       max_seconds: int, apis: str,
                       enable_pesieve: bool, meta: dict,
                       adaptive: bool = False,
                       idle_stop_seconds: int = 0,
                       stop_on: str = "network,file",
                       stop_on_settle: int = 20,
                       dll_entry: str | None = None) -> dict:
    """Run flare_dynamic_job.ps1 on the local host (no SSH)."""
    if not LOCAL_JOB_PS1.is_file():
        meta["error"] = f"job ps1 missing: {LOCAL_JOB_PS1}"
        meta["ok"] = False
        return meta
    run_id = str(meta.get("run_id") or "").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{32}", run_id):
        run_id = f"manual-{time.time_ns()}"
    work_base = Path(os.environ.get("FLARE_LOCAL_WORK_ROOT",
                                   r"C:\WinRE\local-runs"))
    work_root = work_base / sha / run_id
    # The output tree is copied wholesale into the run pack. Isolate it by
    # nonce so old files from a previous analysis cannot leak into this run.
    # A repeated nonce is refused instead of reusing or deleting its evidence.
    try:
        work_root.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        meta["error"] = "local dynamic workspace already exists for this run ID"
        meta["ok"] = False
        return meta
    (work_root / "out").mkdir()
    job_args = [
        "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
        "-File", str(LOCAL_JOB_PS1),
        "-Sha256", sha,
        "-SamplePath", str(sample),
        "-WorkRoot", str(work_root),
        "-MaxSeconds", str(int(max_seconds)),
        "-Apis", apis,
    ]
    if enable_pesieve:
        job_args.append("-EnablePeSieve")
    # This path copies OutDir directly, so archiving the large Procmon CSV
    # only adds avoidable runtime and can outlive the job timeout.
    job_args.append("-SkipZip")
    if adaptive:
        job_args += ["-Adaptive", "-IdleStopSeconds", str(int(idle_stop_seconds))]
    if stop_on is not None:
        job_args += ["-StopOn", str(stop_on),
                      "-StopOnSettle", str(int(stop_on_settle))]
    if dll_entry:
        # a DLL cannot be spawned; it is hosted by rundll32 with this entry
        # point. Only the tracer acts on it, and only for a DLL target.
        job_args += ["-DllEntry", str(dll_entry)]
    print(f"[dynamic_run_v2] LOCAL powershell job -> {LOCAL_JOB_PS1}", flush=True)
    try:
        # Popen + taskkill-on-timeout: subprocess.run's kill() can BLOCK when
        # a grandchild is wedged in a driver call (observed hang), leaving the
        # orchestrator stuck with no META. Capture to files instead of pipes:
        # PowerShell descendants can inherit stdout/stderr handles, keeping
        # communicate() blocked on EOF even after the job itself logged DONE.
        # wait() observes only the job process, while taskkill /T plus the
        # stale-image sweep still handles a genuine timeout.
        with tempfile.TemporaryFile(mode="w+b") as stdout_capture, \
                tempfile.TemporaryFile(mode="w+b") as stderr_capture:
            proc = subprocess.Popen(job_args, stdout=stdout_capture,
                                    stderr=stderr_capture)
            try:
                proc.wait(timeout=int(max_seconds) + 300)
                meta["job_rc"] = proc.returncode
            except subprocess.TimeoutExpired:
                meta["job_timeout"] = True
                meta["error"] = (f"local powershell timeout after "
                                 f"{int(max_seconds) + 300}s")
                meta["ok"] = False
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        capture_output=True, timeout=60)
                except Exception:
                    pass
                _kill_stale_local()
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    meta["job_process_reap_timeout"] = True

            # Keep diagnostic output bounded even if a tool is noisy.
            for key, capture in (("job_stdout_tail", stdout_capture),
                                 ("job_stderr_tail", stderr_capture)):
                capture.flush()
                size = capture.seek(0, os.SEEK_END)
                capture.seek(max(0, size - 8192))
                meta[key] = capture.read().decode(
                    "utf-8", errors="replace")[-800:]
    except Exception as e:
        meta["error"] = f"local job launch failed: {e}"
        meta["ok"] = False

    # Pull artifacts from <work_root>\out into dyn_dir (also on timeout —
    # a nearly-complete pack is evidence, not trash)
    out_dir = work_root / "out"
    if out_dir.is_dir():
        for src in out_dir.rglob("*"):
            if not src.is_file():
                continue
            rel = src.relative_to(out_dir)
            dst = dyn_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            # copy when NEWER (mtime) or different size — a size-only check
            # silently kept stale files whose new content had equal length
            # (e.g. "sample_pid": null -> 4708), stalling downstream evidence
            if dst.exists():
                try:
                    st_src, st_dst = src.stat(), dst.stat()
                    if (st_dst.st_mtime >= st_src.st_mtime
                            and st_dst.st_size == st_src.st_size):
                        continue
                except OSError:
                    pass
            try:
                shutil.copy2(src, dst)
            except Exception:
                pass

    # Canonical artifact index (same as SSH path)
    for name in (
        "frida_trace.json", "frida_summary.json",
        "procmon.csv", "procmon_summary.json",
        "network.json", "network_intel.json",
        "process_snapshot.json", "META.job.json", "job.log",
        "ANALYST-NEXT.md", "analyst_next.json", "malcat-triage.json",
    ):
        p = dyn_dir / name
        if p.exists():
            meta["artifacts"][name] = str(p)

    mem_dir = dyn_dir / "memory"
    if mem_dir.is_dir():
        mem_files = [p for p in mem_dir.rglob("*") if p.is_file()]
        meta["artifacts"]["memory/"] = str(mem_dir)
        meta["memory_file_count"] = len(mem_files)
        meta["pe_sieve_artifacts"] = bool(mem_files)
    else:
        meta["memory_file_count"] = 0
        meta["pe_sieve_artifacts"] = False

    job_meta_path = dyn_dir / "META.job.json"
    if job_meta_path.is_file():
        try:
            jm = json.loads(job_meta_path.read_text(encoding="utf-8-sig"))
            _apply_job_record(meta, jm)
            meta["pe_sieve_ran"] = bool(jm.get("pe_sieve_ran"))
            meta["pe_sieve_pid"] = jm.get("pe_sieve_pid")
            meta["pe_sieve_rc"] = jm.get("pe_sieve_rc")
            # sample pid (captured while alive) -> post-mortem harvest +
            # ntdll integrity + DFIR-Nexus memory correlation
            meta["sample_pid"] = jm.get("sample_pid")
            # how the sample was launched. "rundll32" means a DLL was hosted
            # with a chosen entry point, and the trace header names rundll32 -
            # a reader needs that before interpreting a single line of it.
            meta["loader"] = jm.get("loader") or "direct"
            meta["loader_entry"] = jm.get("loader_entry")
            # detonation-window telemetry (behaviour gate; RevAI item 9)
            meta["max_seconds"] = jm.get("max_seconds")
            if isinstance(jm.get("window"), dict):
                w = dict(jm["window"])
                # surface the gate verdict at the top level too: a reader can
                # then answer "did the sample do anything, or did we just run
                # out the clock?" without digging into window.*
                g = w.get("gate") if isinstance(w.get("gate"), dict) else {}
                if g:
                    meta["window_gate"] = g
                meta["window_stop_reason"] = w.get("stop_reason")
                meta["window"] = w
        except Exception:
            pass

    _validate_behavior_summaries(meta, dyn_dir)
    trace = dyn_dir / "frida_trace.json"
    if not trace.is_file():
        trace = dyn_dir / "frida_trace.jsonl"
    # A Frida trace with zero events means one of two very different things:
    # the sample ran and did nothing (a real, reportable silence), or the
    # tracer never got it running (a failure). Presenting them alike is a lie:
    # b105's Procmon recorded 217k healthy rows while Frida had died on
    # "unsupported file format" - the file was a DLL - and the stage still
    # read ok=true. So the deciding question is whether a sample process was
    # ever observed, not whether the other instruments were busy.
    _apply_detonation_verdict(meta, trace=trace, dyn_dir=dyn_dir)
    # final local sweep: the job cleaned its own children; this catches any
    # survivor (hung helper, resumed sample) — nothing outlives the pipeline
    _kill_stale_local()
    return meta


def run_dynamic(
    sha: str,
    *,
    max_seconds: int = 150,
    dry_run: bool = False,
    apis: str | None = None,
    deploy_tools: bool = True,
    enable_pesieve: bool | None = None,
    mode: str | None = None,
    force: bool = False,
    sample_override: str | None = None,
    adaptive: bool = False,
    idle_stop_seconds: int = 0,
    stop_on: str = "network,file",
    stop_on_settle: int = 20,
    dll_entry: str | None = None,
    run_id: str | None = None,
) -> dict:
    cfg = _flare_cfg()
    # Section-aware dynamic dir: pipeline/remote drivers set WINRE_DYNAMIC_DIR
    # to logs/<sha>/<mode>/dynamic so detonation lands inside the run's mode
    # section. Manual CLI runs (no env) keep the legacy flat path.
    dyn_dir = Path(os.environ.get("WINRE_DYNAMIC_DIR")
                   or (LOGS_DIR / sha / "dynamic"))
    dyn_dir.mkdir(parents=True, exist_ok=True)
    # freshness: drop the previous run's memory captures so stale evidence
    # can never masquerade as this run's (recreated during the job)
    try:
        shutil.rmtree(dyn_dir / "memory", ignore_errors=True)
    except Exception:
        pass
    yara_lock = _yara_lock(sha)
    if enable_pesieve is None:
        enable_pesieve = _env_truthy("REVENG_DYNAMIC_PESIEVE")
    if mode is None:
        mode = os.environ.get("WINRE_ORCHESTRATOR_MODE", "ssh")

    meta: dict = {
        "schema_version": SCHEMA_VERSION,
        "sha256": sha,
        "started_at": _utc(),
        "flare_host": cfg["host"],
        "ok": False,
        "skipped": False,
        "error": None,
        "yara_lock": yara_lock,
        "snapshot_restore_required": True,
        "artifacts": {},
        "network_mode": "fakenet_on_flare" if mode == "ssh" else "fakenet_local",
        "pe_sieve_requested": bool(enable_pesieve),
        "orchestrator_mode": mode,
        # Which execution site this invocation is (audit trail: one marker
        # consumption per dynamic execution).
        "execution_kind": "dynamic",
        # Per-run nonce (winre/run_nonce.py): the control plane passes --run-id
        # and decides freshness by VALUE, never by comparing clocks. A manual
        # CLI run gets its own nonce so META always carries one.
        "run_id": (str(run_id).strip() or None) or os.environ.get(
            "WINRE_RUN_ID", "").strip() or None,
        "run_id_origin": None,
        # terminal record is ALWAYS present (no silent "no dump")
        "x64dbg_dump": {"attempted": False, "ok": False, "reason": "not-run"},
    }
    if meta["run_id"]:
        meta["run_id_origin"] = "control-plane nonce (--run-id / WINRE_RUN_ID)"
    else:
        try:
            from winre.run_nonce import new_run_id
            meta["run_id"] = new_run_id()
            meta["run_id_origin"] = "orchestrator-local (no control-plane nonce)"
        except Exception:
            meta["run_id"] = None
            meta["run_id_origin"] = "unavailable"
    # crash-visible pre-run record: if this process dies mid-run (observed:
    # native AV while Procmon's driver was starting), the pack still carries
    # a META with running=true instead of no evidence at all.
    meta["running"] = True
    _write_meta(dyn_dir, meta)

    if _env_truthy("REVENG_DYNAMIC_SKIP"):
        meta["skipped"] = True
        meta["ok"] = True
        meta["error"] = "REVENG_DYNAMIC_SKIP=1"
        meta["finished_at"] = _utc()
        _write_meta(dyn_dir, meta)
        print(f"[dynamic_run_v2] skipped REVENG_DYNAMIC_SKIP -> {dyn_dir}", flush=True)
        return meta

    try:
        session = load_session(sha)
    except Exception as e:
        # Session fallback: sha-only invocation with an explicit --sample
        # (or a session file lost on the VM). Repair the session instead of
        # dying — the caller told us where the sample lives.
        if sample_override and Path(sample_override).is_file():
            try:
                session = {
                    "sha256": sha,
                    "sample_path": str(sample_override),
                    "file_type": {"format": "pe"},
                }
                # A caller-pinned session file is run-specific. Repair it in
                # memory rather than falling back to the shared SHA registry,
                # where concurrent attempts could select each other's sample.
                if not os.environ.get("WINRE_SESSION_FILE", "").strip():
                    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
                    (SESSIONS_DIR / f"{sha}.json").write_text(
                        json.dumps(session), encoding="utf-8")
                meta["session_repaired"] = str(sample_override)
            except Exception as e2:
                meta["error"] = f"session repair failed: {e2}"
                meta["finished_at"] = _utc()
                _write_meta(dyn_dir, meta)
                return meta
        else:
            meta["error"] = (f"session load failed: {e} — pass --sample "
                             f"<path> to repair")
            meta["finished_at"] = _utc()
            _write_meta(dyn_dir, meta)
            return meta

    sample = session.get("sample_path") or ""
    if not sample or not Path(sample).is_file():
        meta["error"] = f"sample missing: {sample!r}"
        meta["finished_at"] = _utc()
        _write_meta(dyn_dir, meta)
        return meta

    fmt = _sample_format(session, sample)
    meta["file_format"] = fmt

    # Documents: no dynamic detonation — triage is intake-side
    if fmt in ("pdf", "ole", "ooxml"):
        meta["skipped"] = True
        meta["ok"] = True
        meta["error"] = "document_sample_use_doc_triage_not_dynamic"
        meta["platform"] = "document"
        meta["snapshot_restore_required"] = False
        meta["finished_at"] = _utc()
        _write_meta(dyn_dir, meta)
        # still emit analyst next pointing at doc_triage
        try:
            _post_pull_enrich(dyn_dir, sha)
        except Exception:
            pass
        print(f"[dynamic_run_v2] skip dynamic for document fmt={fmt}", flush=True)
        return meta

    if dry_run:
        meta["ok"] = True
        meta["skipped"] = True
        meta["error"] = "dry_run"
        meta["plan"] = {
            "sample": sample,
            "format": fmt,
            "worker": "remnux-elf" if fmt == "elf" else "flare-windows",
            "max_seconds": max_seconds,
            "pe_sieve": bool(enable_pesieve),
        }
        meta["finished_at"] = _utc()
        # Do not clobber a real prior META.json — write a sidecar
        dry_path = dyn_dir / "META.dry_run.json"
        dry_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        if not (dyn_dir / "META.json").is_file():
            _write_meta(dyn_dir, meta)
        print(f"[dynamic_run_v2] dry_run ok -> {dry_path}", flush=True)
        return meta

    t0 = time.time()

    # --- Local mode: run on Flare directly, no SSH hop ---
    if mode == "local" and fmt in ("pe",):
        if not _acquire_lock(force=force):
            meta["error"] = (f"orchestrator lock held: {LOCK_PATH} "
                             f"(writer pid={_lock_pid()}; --force to break)")
            meta["ok"] = False
            meta["elapsed_s"] = round(time.time() - t0, 1)
            meta["finished_at"] = _utc()
            _write_meta(dyn_dir, meta)
            return meta
        if force and LOCK_PATH.exists() and _lock_pid() not in (None, os.getpid()):
            meta["lock_forced"] = True
        # execution-site snapshot gate: NO marker consume -> NO execution
        # in enforce mode (see _exec_site_gate). Runs before anything spawns.
        if not _exec_site_gate("dynamic", sha, meta):
            meta["ok"] = False
            meta["elapsed_s"] = round(time.time() - t0, 1)
            meta["finished_at"] = _utc()
            _write_meta(dyn_dir, meta)
            _release_lock()
            print(f"[dynamic_run_v2] GATE BLOCKED: {meta.get('error')}",
                  flush=True)
            return meta
        try:
            # Malcat triage first (static pre-scan before the detonation)
            try:
                _static_pre_scan(Path(sample), dyn_dir, meta)
            except Exception as e:
                meta["malcat_pre_scan_error"] = str(e)
            meta["platform"] = "windows"
            meta["worker"] = "flare-local"
            api_list = apis or DEFAULT_APIS
            try:
                meta = _run_local_windows(sha, Path(sample), dyn_dir,
                                          max_seconds, api_list,
                                          enable_pesieve, meta,
                                          adaptive=adaptive,
                                          idle_stop_seconds=idle_stop_seconds,
                                          stop_on=stop_on,
                                          stop_on_settle=stop_on_settle,
                                          dll_entry=dll_entry)
            except Exception as e:
                meta["error"] = str(e)
                meta["ok"] = False
            # ---- the VM is dirty from here on ------------------------------
            # The x64dbg OEP/dump pass that used to run here executed the
            # SAME sample a second time on an already-contaminated VM
            # (LoadBinary -> analyze -> detect -> DumpModule) - exactly what
            # the one-shot guest marker plus control-plane ledger exist to
            # prevent. That artifact belongs to --agentic-dbg, which the runbook already defines
            # as a SEPARATE run on a SEPARATE restore.
            meta["x64dbg_dump"] = {
                "attempted": False, "ok": False, "status": "skipped",
                "reason": ("not attempted: the VM is dirty after "
                           "detonation and this pass would execute the "
                           "sample again. Use --agentic-dbg on its own "
                           "restore."),
            }
            meta["vm_dirty"] = True
            meta["restore_required"] = True
            meta["next_action"] = RESTORE_NOTICE
            meta["elapsed_s"] = round(time.time() - t0, 1)
            # local-artifact enrichment ONLY: it reads the pulled dyn_dir
            # and never touches the VM, so the evidence is still processed
            meta["post_pull"] = _post_pull_enrich(dyn_dir, sha, meta.get("sample_pid"))
            print("\n" + "!" * 72 + "\n" + RESTORE_NOTICE + "\n" + "!" * 72,
                  flush=True)
            meta["verdict_policy"] = {
                "static_yara_wins": True,
                "high_signal_yara": yara_lock.get("high_signal") or [],
                "note": "Dynamic corroboration only; cannot clear CADRE_*/family YARA",
            }
            meta["finished_at"] = _utc()
            _write_meta(dyn_dir, meta)
            print(
                f"[dynamic_run_v2] LOCAL ok={meta.get('ok')} events={meta.get('frida_events')} "
                f"err={meta.get('error')} -> {dyn_dir}",
                flush=True,
            )
            return meta
        finally:
            _release_lock()

    # --- ELF: Remnux local ---
    if fmt == "elf":
        try:
            meta = _run_elf_dynamic(sha, sample, dyn_dir, max_seconds, meta)
        except Exception as e:
            meta["error"] = str(e)
            meta["ok"] = False
        meta["elapsed_s"] = round(time.time() - t0, 1)
        meta["post_pull"] = _post_pull_enrich(dyn_dir, sha, meta.get("sample_pid"))
        meta["finished_at"] = _utc()
        # Merge worker META if present
        worker_meta = dyn_dir / "META.json"
        if worker_meta.is_file():
            try:
                wm = json.loads(worker_meta.read_text(encoding="utf-8"))
                meta["worker_meta"] = {k: wm.get(k) for k in ("ok", "exit_code", "platform", "worker")}
            except Exception:
                pass
        _write_meta(dyn_dir, meta)
        print(
            f"[dynamic_run_v2] ELF ok={meta.get('ok')} err={meta.get('error')} -> {dyn_dir}",
            flush=True,
        )
        return meta

    # --- Windows PE / .NET: Flare ---
    meta["platform"] = "windows"
    meta["worker"] = "flare"
    root = str(cfg["remote_root"]).replace("\\", "/").rstrip("/")
    tools = str(cfg["remote_tools"]).replace("\\", "/").rstrip("/")
    remote_dir = f"{root}/{sha}"
    remote_sample = f"{remote_dir}/sample.exe"
    remote_zip = f"{remote_dir}/artifacts.zip"
    remote_dir_win = remote_dir.replace("/", "\\")
    tools_win = tools.replace("/", "\\")
    api_list = apis or DEFAULT_APIS

    try:
        if not Path(cfg["key"]).is_file():
            raise FileNotFoundError(f"FLARE_SSH_KEY not found: {cfg['key']}")

        probe = _ssh_run(cfg, "echo FLARE_OK", timeout=30)
        if probe.returncode != 0 or "FLARE_OK" not in (probe.stdout or ""):
            raise RuntimeError(f"flare ssh probe failed: {probe.stderr[:300]}")

        # Cleanup hung tools (same coverage as the job's Kill-Stale)
        _kill_stale_ssh(cfg)

        _ssh_run(cfg, f'cmd /c "if not exist {remote_dir_win} mkdir {remote_dir_win}"', timeout=60)
        _ssh_run(cfg, f'cmd /c "if not exist {tools_win} mkdir {tools_win}"', timeout=60)

        if deploy_tools:
            for name in ("flare_dynamic_job.ps1", "summarize_dynamic.py", "procmon_approvelists.py"):
                local = _local_tool(name)
                if not local:
                    # also check sibling deploy paths
                    alt = Path("/opt/scripts") / name
                    local = alt if alt.is_file() else None
                if not local:
                    print(f"[dynamic_run_v2] WARN missing local tool {name}", flush=True)
                    continue
                print(f"[dynamic_run_v2] deploy {name}", flush=True)
                _scp_to(cfg, local, f"{tools}/{name}")
            # (The old frida_api_trace.py deploy block was removed 2026-11-07:
            # it scp'd RevAI-era copies to C:/Tools/flarevm-deploy/dynamic/ —
            # a path nothing reads. The job runs C:\WinRE\tools\
            # frida_api_trace.py, which the repo sync ships.)

        print(f"[dynamic_run_v2] scp sample -> {remote_sample}", flush=True)
        _scp_to(cfg, Path(sample), remote_sample)

        # FLARE_DYNAMIC_JOB overrides the job script ONLY when explicitly
        # set; the deployed tools copy is the default (the override used to
        # be silently discarded by the very next assignment — 2026-11-07
        # review; cfg["job_ps1"] carries a reveng-dynamic default that is
        # NOT the deployed copy, so it cannot be trusted as the fallback)
        job_win = (os.environ.get("FLARE_DYNAMIC_JOB", "").strip()
                   or f"{tools_win}\\flare_dynamic_job.ps1")
        pesieve_flag = " -EnablePeSieve" if enable_pesieve else ""
        # behaviour gate (RevAI handoff item 9). Quoted: the spec is a comma
        # list; an empty value disables the gate.
        gate_flag = ("" if not stop_on else
                     f' -StopOn "{stop_on}" -StopOnSettle '
                     f'"{int(stop_on_settle)}"')
        dll_flag = "" if not dll_entry else f' -DllEntry "{dll_entry}"'
        ps = (
            f'powershell -NoProfile -ExecutionPolicy Bypass -File "{job_win}" '
            f'-Sha256 "{sha}" -SamplePath "{remote_dir_win}\\sample.exe" '
            f'-MaxSeconds {int(max_seconds)} '
            f'-Apis "{api_list}"'
            f"{pesieve_flag}"
            f"{gate_flag}"
            f"{dll_flag}"
        )
        print(f"[dynamic_run_v2] job max_seconds={max_seconds}", flush=True)
        ssh_budget = int(max_seconds) + 300  # FakeNet/Procmon/CSV export overhead
        try:
            jr = _ssh_run(cfg, ps, timeout=ssh_budget)
        except subprocess.TimeoutExpired as te:
            meta["job_timeout"] = True
            meta["job_rc"] = -1
            meta["job_stderr_tail"] = f"ssh timeout after {ssh_budget}s: {te}"
            jr = subprocess.CompletedProcess(args=[], returncode=-1, stdout="", stderr=str(te))
            _kill_stale_ssh(cfg)

        meta["job_rc"] = jr.returncode
        meta["job_stdout_tail"] = (jr.stdout or "")[-800:]
        meta["job_stderr_tail"] = (jr.stderr or "")[-800:]

        local_zip = dyn_dir / "artifacts.zip"
        try:
            _scp_from(cfg, remote_zip, local_zip)
            meta["artifacts"]["artifacts.zip"] = str(local_zip)
            with zipfile.ZipFile(local_zip, "r") as zf:
                for info in zf.infolist():
                    # Windows Compress-Archive may use backslash names
                    name = info.filename.replace("\\", "/").lstrip("/")
                    if not name or name.endswith("/"):
                        continue
                    target = dyn_dir / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info) as src, target.open("wb") as dst:
                        shutil.copyfileobj(src, dst)
            meta["unzipped"] = True
        except Exception as e:
            meta["zip_pull_error"] = str(e)
            meta["unzipped"] = False

        # Canonical artifact index
        for name in (
            "frida_trace.json",
            "frida_summary.json",
            "procmon.csv",
            "procmon_summary.json",
            "network.json",
            "network_intel.json",
            "process_snapshot.json",
            "META.job.json",
            "job.log",
            "ANALYST-NEXT.md",
            "analyst_next.json",
        ):
            p = dyn_dir / name
            if p.exists():
                meta["artifacts"][name] = str(p)

        mem_dir = dyn_dir / "memory"
        if mem_dir.is_dir():
            mem_files = [p for p in mem_dir.rglob("*") if p.is_file()]
            meta["artifacts"]["memory/"] = str(mem_dir)
            meta["memory_file_count"] = len(mem_files)
            meta["pe_sieve_artifacts"] = bool(mem_files)
        else:
            meta["memory_file_count"] = 0
            meta["pe_sieve_artifacts"] = False

        job_meta_path = dyn_dir / "META.job.json"
        if job_meta_path.is_file():
            try:
                job_meta = json.loads(
                    job_meta_path.read_text(encoding="utf-8-sig")
                )
                _apply_job_record(meta, job_meta)
                meta["pe_sieve_ran"] = bool(job_meta.get("pe_sieve_ran"))
                meta["pe_sieve_pid"] = job_meta.get("pe_sieve_pid")
                meta["pe_sieve_rc"] = job_meta.get("pe_sieve_rc")
                meta["sample_pid"] = job_meta.get("sample_pid")
                # how the sample was launched: "rundll32" means a DLL was
                # hosted with a chosen entry point (the trace header will say
                # rundll32, so a reader needs this first)
                meta["loader"] = job_meta.get("loader") or "direct"
                meta["loader_entry"] = job_meta.get("loader_entry")
                # detonation-window telemetry (behaviour gate; RevAI item 9)
                meta["max_seconds"] = job_meta.get("max_seconds")
                if isinstance(job_meta.get("window"), dict):
                    w = dict(job_meta["window"])
                    g = w.get("gate") if isinstance(w.get("gate"), dict) else {}
                    if g:
                        meta["window_gate"] = g
                    meta["window_stop_reason"] = w.get("stop_reason")
                    meta["window"] = w
            except Exception:
                pass

        # frida event count
        trace = dyn_dir / "frida_trace.json"
        if not trace.is_file():
            trace = dyn_dir / "frida_trace.jsonl"
        if trace.is_file():
            try:
                meta["frida_events"] = sum(
                    1 for ln in trace.open("r", encoding="utf-8", errors="replace") if ln.strip()
                )
            except Exception:
                meta["frida_events"] = 0

        _validate_behavior_summaries(meta, dyn_dir)
        meta["verdict_policy"] = {
            "static_yara_wins": True,
            "high_signal_yara": yara_lock.get("high_signal") or [],
            "note": "Dynamic corroboration only; cannot clear CADRE_*/family YARA",
        }
        # Success = artifacts landed (Frida and/or Procmon). SSH timeout after job
        # finished must not fail a complete pack.
        has_core = bool(meta.get("frida_events")) or (dyn_dir / "procmon.csv").is_file()
        meta["ok"] = (
            bool(meta.get("unzipped")) and has_core and
            meta.get("job_ok") is not False and not meta.get("job_timeout")
        )
        if not meta["ok"] and not meta.get("error"):
            meta["error"] = (
                meta.get("summary_error") or
                f"incomplete pack job_rc={jr.returncode} timeout={meta.get('job_timeout')}"
            )
        meta["elapsed_s"] = round(time.time() - t0, 1)

        # Best-effort remote wipe of sample dir contents (keep structure)
        _ssh_run(
            cfg,
            f'cmd /c "del /q {remote_dir_win}\\sample.exe 2>nul & exit /b 0"',
            timeout=30,
        )
    except Exception as e:
        meta["error"] = str(e)
        meta["ok"] = False
        meta["elapsed_s"] = round(time.time() - t0, 1)
        (dyn_dir / "network.json").write_text(
            json.dumps({"status": "not_collected", "reason": f"run_failed:{e}"}, indent=2),
            encoding="utf-8",
        )

    meta["post_pull"] = _post_pull_enrich(dyn_dir, sha, meta.get("sample_pid"))
    meta["finished_at"] = _utc()
    _write_meta(dyn_dir, meta)
    print(
        f"[dynamic_run_v2] ok={meta['ok']} events={meta.get('frida_events')} "
        f"err={meta.get('error')} -> {dyn_dir}",
        flush=True,
    )
    return meta


def _winre_version() -> str:
    try:
        from .. import __version__
        return __version__
    except ImportError:
        try:
            from winre import __version__
            return __version__
        except ImportError:
            return "1.1.0"


def main() -> int:
    import hashlib

    ap = argparse.ArgumentParser(description="V6.2 Flare dynamic detonation (Remnux orchestrator)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {_winre_version()}")
    ap.add_argument("sample_or_sha",
                    help="64-hex sha256 (session lookup) OR a path to the sample")
    ap.add_argument("--sample", default=None,
                    help="explicit sample path (repairs a missing session)")
# RevAI handoff item 9: the 2026-09-11 measurement showed a 45s window
    # gives 497 Frida events and no DGA while 150s gives 694,692 and live
    # HTTP POST C2. Cap at 150s; the window ends early via the gate.
    ap.add_argument("--max-seconds", type=int, default=150)
    ap.add_argument("--stop-on", default="network,file",
                    help="behaviour gate (RevAI handoff item 9): end the "
                         "window once the sample does something notable and "
                         "settles. network,file or api:<ExportName>; empty "
                         "disables. The verdict is recorded in dynamic META.")
    ap.add_argument("--stop-on-settle", type=int, default=20,
                     help="keep tracing this long after the gate fires so the "
                          "follow-on traffic is captured too")
    ap.add_argument("--dll-entry", default=None,
                    help="entry point to call when the sample is a DLL "
                         "(export name or #ordinal); rundll32 hosts it")
    ap.add_argument("--apis", default=None, help="comma-separated API list override")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-deploy", action="store_true", help="skip SCP of job scripts (SSH mode only)")
    ap.add_argument("--force", action="store_true",
                    help="break a held orchestrator lock (operator override)")
    ap.add_argument(
        "--pesieve",
        action="store_true",
        help="run pe-sieve mid-detonation (same as REVENG_DYNAMIC_PESIEVE=1)",
    )
    ap.add_argument(
        "--mode",
        choices=["local"],
        default="local",
        help="local = run on Flare (legacy ssh mode retired in v2.0.0)",
    )
    ap.add_argument(
        "--run-id",
        default=None,
        help="per-run nonce stamped into META.json; the control plane decides "
             "pack freshness by this value (never by comparing clocks)",
    )
    args = ap.parse_args()

    arg = args.sample_or_sha.strip()
    sample_override = args.sample
    if len(arg) == 64 and all(c in "0123456789abcdefABCDEF" for c in arg):
        sha = arg.lower()
    elif Path(arg).is_file():
        # path given positionally — compute sha, align --sample
        p = Path(arg).resolve()
        h = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        sha = h.hexdigest()
        sample_override = str(p)
    else:
        print(f"ERROR: {arg!r} is neither 64-hex sha256 nor an existing file",
              file=sys.stderr)
        return 2
    if sample_override and not Path(sample_override).is_file():
        print(f"ERROR: --sample not found: {sample_override}", file=sys.stderr)
        return 2

    meta = run_dynamic(
        sha,
        max_seconds=args.max_seconds,
        dry_run=args.dry_run,
        apis=args.apis,
        deploy_tools=not args.no_deploy,
        enable_pesieve=True if args.pesieve else None,
        mode=args.mode,
        force=args.force,
        sample_override=sample_override,
        adaptive=False,
        idle_stop_seconds=0,
        stop_on=args.stop_on, stop_on_settle=args.stop_on_settle,
                 dll_entry=args.dll_entry,
        run_id=args.run_id,
    )
    if meta.get("skipped") or meta.get("ok"):
        return 0
    return 1

