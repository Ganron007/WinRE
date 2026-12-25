"""winre.orch.helpers — submodule of winre.orchestrator (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403
from winre.process_util import run_bounded

def load_session(sha: str) -> dict:
    """Load the caller-pinned session, with the legacy SHA path as fallback."""
    configured = os.environ.get("WINRE_SESSION_FILE", "").strip()
    path = Path(configured) if configured else SESSIONS_DIR / f"{sha}.json"
    if not path.is_file():
        raise FileNotFoundError(f"session registry not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sample_format(session: dict, sample: str) -> str:
    ft = session.get("file_type") or {}
    fmt = (ft.get("format") or "").lower()
    if fmt:
        return fmt
    # magic fallback
    try:
        with open(sample, "rb") as f:
            head = f.read(5)
        if head[:4] == b"\x7fELF":
            return "elf"
        if head.startswith(b"%PDF"):
            return "pdf"
        if head[:2] == b"MZ":
            return "pe"
    except OSError:
        pass
    return "unknown"


def _post_pull_enrich(dyn_dir: Path, sha: str,
                      sample_pid: int | None = None) -> dict:
    """Post-run steps after every dynamic pull (Win or ELF).

    SPLIT BY TRUST (docs/internal/DESIGN.md section 2). In remote mode this
    function runs ON THE FLAREVM, so only steps that need the live VM may run
    here - and only the memory/process collectors that emit raw artifacts,
    never steps that interpret them:

      VM-side, kept   - post_mortem memory/process collection

      host-side, moved - tshark pcap enrich, pcap beacon analysis, the Procmon
                         persistence catalog, emulation diff, ntdll integrity
                         interpretation and WinDbg dump analysis. Those run
                         in winre/analysis.py on the control plane, because a
                         box that has just executed the sample is not a
                         trustworthy analyst of it.

    This function always treats its process as an evidence producer. Moved
    steps are recorded as DEFERRED rather than silently absent, so a reader
    can tell "ran elsewhere" from "never ran".
    """
    # This process is the evidence producer (the documented local path runs
    # on Flare). Never let an environment override authorize post-run analysis
    # on the guest that just executed the sample.
    notes: dict = {"enrich_pcap": None, "analyst_next": None,
                   "pcap_beacon": None, "procmon_post": None,
                   "post_mortem": None, "emu_diff": None,
                   "windbg_dump": None}
    deferred = {
        k: "deferred: runs on the control plane (winre.analysis)"
        for k in ("enrich_pcap", "pcap_beacon", "procmon_post", "emu_diff",
                  "analyst_next", "windbg_dump")}

    # VM-side: collect process/memory artifacts only; interpretation is deferred.
    try:
        from winre.post_mortem import run_all as _pm
        if sample_pid is None:
            meta_f = dyn_dir / "META.json"
            if meta_f.is_file():
                try:
                    meta_pm = json.loads(meta_f.read_text(encoding="utf-8-sig")) or {}
                    sample_pid = meta_pm.get("sample_pid")
                except Exception:
                    pass
        notes["post_mortem"] = _pm(
            dyn_dir, sample_pid, analyze_integrity=False)
    except Exception as e:
        notes["post_mortem"] = {"error": str(e)[:200]}

    # ANALYST-NEXT moved to the control plane with the rest of the analysis.
    # It is pure enumeration over files already on disk, so there is no reason
    # to run it on a box that has just executed the sample. It used to run
    # here via `from winre.emit_analyst_next import emit` — a name that never
    # existed in that module, so every run since recorded an ImportError as
    # "analyst_next": {"error": ...}. The `except` below is what let a broken
    # import pass as a recorded failure instead of a crash; a run that
    # produced no ANALYST-NEXT read the same as one that did.
    notes["deferred_to_control_plane"] = deferred
    return notes


def _run_elf_dynamic(sha: str, sample: str, dyn_dir: Path, max_seconds: int, meta: dict) -> dict:
    """Remnux-local ELF worker — no Flare hop."""
    meta["platform"] = "linux"
    meta["worker"] = "remnux-elf"
    meta["network_mode"] = "tcpdump_local"
    meta["snapshot_restore_required"] = False
    job = _local_tool("elf_dynamic_job.sh")
    if not job:
        meta["error"] = "elf_dynamic_job.sh not found"
        meta["ok"] = False
        return meta
    # ensure executable bit ignored on Windows copy — invoke via bash
    bash = shutil.which("bash") or "/bin/bash"
    cmd = [bash, str(job), sample, str(dyn_dir), str(int(max_seconds))]
    print(f"[dynamic_run_v2] ELF job -> {job}", flush=True)
    try:
        cp = run_bounded(cmd, timeout=int(max_seconds) + 120,
                         raise_on_timeout=True)
        meta["job_rc"] = cp.returncode
        meta["job_stdout_tail"] = (cp.stdout or "")[-800:]
        meta["job_stderr_tail"] = (cp.stderr or "")[-800:]
    except subprocess.TimeoutExpired as te:
        meta["job_timeout"] = True
        meta["job_rc"] = -1
        meta["error"] = f"elf job timeout: {te}"
        meta["ok"] = False
        return meta

    for name in (
        "META.json",
        "strace_summary.json",
        "strace.log",
        "network.json",
        "process_snapshot_pre.txt",
        "process_snapshot_post.txt",
        "job.log",
    ):
        p = dyn_dir / name
        if p.exists():
            meta["artifacts"][name] = str(p)
    has_core = (dyn_dir / "strace.log").is_file() or (dyn_dir / "strace_summary.json").is_file()
    meta["ok"] = has_core and cp.returncode in (0, 124)  # 124 = timeout but may have data
    if not meta["ok"] and not meta.get("error"):
        meta["error"] = f"elf incomplete pack rc={cp.returncode}"
    return meta


def _flare_cfg() -> dict:
    # All values from env/.env - no lab defaults in code (.env.template has
    # the full block).
    return {
        "host": os.environ.get("FLARE_HOST", ""),
        "user": os.environ.get("FLARE_USER", "FLARE-VM"),
        "key": os.environ.get(
            "FLARE_SSH_KEY",
            str(Path.home() / ".ssh" / "id_ed25519"),
        ),
        "port": int(os.environ.get("FLARE_SSH_PORT", "22")),
        "remote_root": os.environ.get("FLARE_SAMPLES_ROOT", r"C:\samples"),
        "remote_tools": os.environ.get(
            "FLARE_DYNAMIC_TOOLS",
            r"C:\tools\reveng-dynamic",
        ),
        "python": os.environ.get("FLARE_PYTHON", r"C:\Python313\python.exe"),
        "job_ps1": os.environ.get(
            "FLARE_DYNAMIC_JOB",
            r"C:\tools\reveng-dynamic\flare_dynamic_job.ps1",
        ),
    }


def _ssh_base(cfg: dict) -> list[str]:
    return [
        "ssh",
        "-i", cfg["key"],
        "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=15",
        "-o", "BatchMode=yes",
        "-p", str(cfg["port"]),
        f"{cfg['user']}@{cfg['host']}",
    ]


def _scp_to(cfg: dict, local: Path, remote: str) -> None:
    cmd = [
        "scp",
        "-i", cfg["key"],
        "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=15",
        "-P", str(cfg["port"]),
        str(local),
        f"{cfg['user']}@{cfg['host']}:{remote}",
    ]
    r = run_bounded(cmd, timeout=600, raise_on_timeout=True)
    if r.returncode != 0:
        raise RuntimeError(f"scp to flare failed: {r.stderr[:400]}")


def _scp_from(cfg: dict, remote: str, local: Path) -> None:
    cmd = [
        "scp",
        "-i", cfg["key"],
        "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=15",
        "-P", str(cfg["port"]),
        f"{cfg['user']}@{cfg['host']}:{remote}",
        str(local),
    ]
    r = run_bounded(cmd, timeout=600, raise_on_timeout=True)
    if r.returncode != 0:
        raise RuntimeError(f"scp from flare failed: {r.stderr[:400]}")


def _ssh_run(cfg: dict, remote_cmd: str, timeout: int = 300) -> subprocess.CompletedProcess:
    cmd = _ssh_base(cfg) + [remote_cmd]
    return run_bounded(cmd, timeout=timeout, raise_on_timeout=True)


def _yara_lock(sha: str) -> dict:
    out = {"high_signal": [], "policy": "sandbox_cannot_clear_high_signal_yara"}
    for path in (
        LOGS_DIR / sha / "quick_scan" / "00-tools-raw.json",
        LOGS_DIR / sha / "verdict.json",
        LOGS_DIR / sha / "deep_dive" / "01-tools-raw.json",
    ):
        if not path.exists():
            continue
        try:
            data = json.loads(path.read_text())
        except Exception:
            continue
        yara = data.get("yara") if isinstance(data, dict) else None
        if not yara and isinstance(data, dict) and "matches" in data:
            yara = data
        hits = high_signal_yara_matches(yara if isinstance(yara, dict) else {})
        if hits:
            out["high_signal"] = hits
            break
        if isinstance(data, dict) and data.get("yara_family_hits"):
            out["high_signal"] = list(data.get("yara_family_hits") or [])
            break
    return out


def _write_schema(dyn_dir: Path) -> None:
    (dyn_dir / "SCHEMA.md").write_text(
        f"# Dynamic evidence schema ({SCHEMA_VERSION.upper()})\n\n"
        "- `META.json` — run status, platform (windows|linux), timings, yara_lock\n"
        "- Windows: `frida_trace.json`, `procmon.csv`, FakeNet `network_raw/`\n"
        "- Linux ELF: `strace.log`, `strace_summary.json`, tcpdump `network_raw/`\n"
        "- `network_intel.json` — tshark enrich (post-pull)\n"
        "- `ANALYST-NEXT.md` — human next actions (always)\n"
        "- `process_snapshot*` — pre/post process diff\n",
        encoding="utf-8",
    )


def _write_meta(dyn_dir: Path, meta: dict) -> None:
    dyn_dir.mkdir(parents=True, exist_ok=True)
    # A crashed orchestrator (e.g. native AV in a child-tool driver) leaves
    # the pre-run META (running=true) instead of nothing; any terminal-ish
    # write clears the flag so a finished pack is never marked in-progress.
    if meta.get("ok") or meta.get("error") or meta.get("skipped"):
        meta["running"] = False
    (dyn_dir / "META.json").write_text(json.dumps(meta, indent=2, default=str), encoding="utf-8")
    _write_schema(dyn_dir)


def _local_tool(name: str) -> Path | None:
    for base in (
        _REPO_SCRIPTS,
        Path("/opt/scripts"),
        Path(__file__).resolve().parent,
    ):
        p = base / name
        if p.is_file():
            return p
    return None


def _env_truthy(name: str) -> bool:
    return str(os.environ.get(name) or "").strip().lower() in ("1", "true", "yes", "on")


def _kill_stale_ssh(cfg, extra_timeout: int = 45) -> None:
    """SSH-path cleanup, same image list as the job's Kill-Stale."""
    cmd = " & ".join(f"taskkill /F /IM {im} /T 2>nul" for im in STALE_IMAGES)
    _ssh_run(cfg, f"{cmd} & exit /b 0", timeout=extra_timeout)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        if os.name == "nt":
            import ctypes
            SYNCHRONIZE = 0x00100000
            h = ctypes.windll.kernel32.OpenProcess(SYNCHRONIZE, 0, pid)
            if h:
                ctypes.windll.kernel32.CloseHandle(h)
                return True
            return False
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def _lock_pid() -> int | None:
    """Second line of the lockfile holds the writer's pid."""
    try:
        lines = LOCK_PATH.read_text(encoding="utf-8").splitlines()
        return int(lines[1].strip())
    except Exception:
        return None


def _acquire_lock(force: bool = False) -> bool:
    """Mutex to prevent local+SSH jobs from stomping each other.

    Atomic exclusive create (no check-then-write TOCTOU). Stale-lock
    recovery: a fresh lockfile whose writer pid is DEAD is takeover-able
    (crashed run). A live pid holds the lock unless force=True (operator
    says break it). Fails CLOSED on unexpected errors — two orchestrators
    stomping the same VM is worse than a spurious refusal.
    """
    try:
        LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
        if LOCK_PATH.exists():
            age = time.time() - LOCK_PATH.stat().st_mtime
            pid = _lock_pid()
            alive = _pid_alive(pid) if pid else None  # None = unknown
            if alive is True and age < 7200 and not force:
                return False
            if alive is None and age < 7200 and not force:
                return False  # unparseable but fresh — respect it
            # stale (dead writer / too old) or forced — take over
            try:
                LOCK_PATH.unlink()
            except Exception:
                return False
        try:
            # O_EXCL: atomic — a concurrent acquirer loses cleanly
            fd = os.open(str(LOCK_PATH), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(f"{_utc()}\n{os.getpid()}\n")
            return True
        except FileExistsError:
            return False
    except Exception:
        return False  # fail closed


def _release_lock() -> None:
    try:
        if LOCK_PATH.exists():
            LOCK_PATH.unlink()
    except Exception:
        pass


def _exec_site_gate(kind: str, sha: str, meta: dict) -> bool:
    marker = Path(os.environ.get(
        "WINRE_SNAPSHOT_MARKER", r"C:\WinRE\.clean_snapshot"))
    gmode = os.environ.get("WINRE_SNAPSHOT_GATE", "enforce").strip().lower()
    if gmode not in ("observe", "enforce", "off"):
        # FAIL CLOSED: an unrecognised value used to be rewritten to "observe",
        # which also made the "off" branch below unreachable and ate the
        # one-shot marker anyway (code audit 2026-09-28).
        meta["gate_mode_config_error"] = (
            f"unknown WINRE_SNAPSHOT_GATE={gmode!r}; enforcing")
        gmode = "enforce"
    meta["gate_mode"] = gmode
    if gmode == "off":
        meta["gate"] = "off"
        return True
    if marker.exists():
        try:
            marker.unlink()
            consumed = True
        except Exception:
            consumed = False
    else:
        consumed = False
    meta["gate_marker_consumed"] = consumed
    if gmode == "enforce" and not consumed:
        meta["error"] = ("snapshot gate: clean marker absent — restore the "
                         "VM snapshot before executing")
        return False
    # ledger (best-effort): logs/_vm_state.json next to the packs
    try:
        led = LOGS_DIR / "_vm_state.json"
        led.write_text(json.dumps({
            "last_action": "detonated" if kind == "dynamic" else "debugged",
            "ts": _utc(), "sha": sha, "detail": "execution-site consume",
            "gate_mode": gmode}, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass
    return True


def _static_pre_scan(sample: Path, dyn_dir: Path, meta: dict) -> None:
    """Cheap Malcat triage before Frida spawn. Writes malcat-triage.json.
    Never raises — Malcat failure is non-fatal.
    """
    try:
        from tools.malcat_win import canary  # type: ignore
    except Exception:
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
            from tools.malcat_win import canary  # type: ignore
        except Exception as e:
            meta["malcat_skipped"] = f"wrapper missing: {e}"
            return
    try:
        t0 = time.time()
        result = canary(sample)
        result["elapsed_s"] = round(time.time() - t0, 1)
        (dyn_dir / "malcat-triage.json").write_text(
            json.dumps(result, indent=2, default=str), encoding="utf-8"
        )
        meta["malcat_triage"] = {
            "ok": result.get("ok", False),
            "analysis_id": result.get("analysis_id"),
            "yara_count": len(result.get("views", {}).get("yara_hits", [])),
            "anomalies_count": len(result.get("views", {}).get("anomalies", [])),
            "imports_count": len(result.get("views", {}).get("imports", [])),
        }
        meta["artifacts"]["malcat-triage.json"] = str(dyn_dir / "malcat-triage.json")
        if not result.get("ok"):
            meta["malcat_triage"]["error"] = result.get("error")
    except Exception as e:
        meta["malcat_triage"] = {"ok": False, "error": str(e)}


def _dump_outcome(oep, dump_ok: bool, dump_error=None,
                  file_ok: bool = True) -> tuple[str, str | None]:
    """Classify the post-detonation OEP/dump pass: ok | failed | not_applicable.

    "No OEP signal and nothing to dump" is an APPLICABILITY answer, not a
    tool failure — an unpacked binary must not read like a broken dump
    (RevAI handoff 2026-09-27 item 6). Pure function so the classification
    is unit-tested (tests/test_contracts.py) instead of only observable on a
    real detonation.
    """
    if dump_ok and file_ok:
        return "ok", None
    if not oep and not dump_ok:
        return ("not_applicable",
                "no OEP signal (module not packed or not at an entry point) "
                "— no dump applies")
    if not dump_ok:
        return "failed", f"DumpModule failed: {dump_error or 'unknown'}"
    return "failed", "DumpModule reported ok but no file after 15s"


def _detonation_ran(meta: dict) -> bool:
    """Did a sample process ever exist? This, not instrument liveness, decides."""
    return bool(meta.get("sample_pid"))


def _apply_job_record(meta: dict, job_record: dict) -> None:
    """Carry the guest job's collection result into the pipeline verdict."""
    if isinstance(job_record.get("ok"), bool):
        meta["job_ok"] = job_record["ok"]
    if job_record.get("summary_error"):
        meta["summary_error"] = job_record["summary_error"]
    error = (job_record.get("error") or job_record.get("detonation_reason")
             or job_record.get("summary_error"))
    if error:
        meta["error"] = error


def _validate_behavior_summaries(meta: dict, dyn_dir: Path) -> None:
    """Require transferred/locally produced summaries for core behavior evidence."""
    issues: list[str] = []
    for name in ("frida_summary.json", "procmon_summary.json"):
        path = dyn_dir / name
        if not path.is_file():
            issues.append(f"{name} missing from collected artifacts")
            continue
        try:
            record = json.loads(path.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            issues.append(f"{name} unreadable: {exc}")
            continue
        if not isinstance(record, dict) or record.get("status") != "ok":
            status = record.get("status") if isinstance(record, dict) else "invalid"
            issues.append(f"{name} status={status}")
    if issues:
        summary_error = "; ".join(issues)
        meta["job_ok"] = False
        meta["summary_error"] = summary_error
        meta["error"] = meta.get("error") or summary_error


def _apply_detonation_verdict(meta: dict, *, trace, dyn_dir) -> None:
    # How the sample was launched is part of the evidence, not a log detail:
    # "rundll32" means the target was a DLL hosted by rundll32 with a chosen
    # entry point, and a reader needs to know that before reading the trace.
    # The job prints it to frida.stderr.txt and records it in META.
    loader = meta.get("loader")
    if loader and meta.get("loader_entry"):
        meta["loader_entry"] = meta.get("loader_entry")
    meta["loader"] = loader or "direct"
    """Set ok/error/frida_events from whether the detonation actually ran.

    A Frida trace with zero events means one of two very different things:
    the sample ran and did nothing (a real, reportable silence), or the tracer
    never got it running (a failure). Presenting them alike is a lie:
    b105's Procmon recorded 217k healthy rows while Frida had died on
    "unsupported file format" - the file was a DLL masquerading as .exe - and
    the stage still read ok=true with events=None.

    So the deciding question is whether a sample process was ever observed,
    and NOT whether the other instruments were busy.
    """
    spawned = _detonation_ran(meta)
    meta["detonation_ran"] = spawned
    n = 0
    if trace.is_file():
        try:
            n = sum(1 for ln in trace.open("r", encoding="utf-8",
                                          errors="replace") if ln.strip())
        except Exception:
            n = 0
    meta["frida_events"] = n

    if not spawned:
        meta["ok"] = False
        if not meta.get("error"):
            meta["error"] = (
                "sample process was never observed (no pid): the detonation "
                "never started. See frida.stderr.txt for the spawn failure.")
        return
    if meta.get("job_timeout"):
        # A live PID and a partial trace prove execution, not successful
        # collection. Do not let observed Frida events turn a timed-out job
        # green; the missing terminal record can hide unfinished collectors.
        meta["ok"] = False
        meta["note"] = (
            "the sample process was observed, but the collection job timed "
            "out; returned evidence is partial and cannot support a complete "
            "dynamic assessment")
        return
    if meta.get("job_ok") is False:
        meta["ok"] = False
        meta["note"] = (
            meta.get("error") or meta.get("summary_error") or
            "the dynamic job reported incomplete evidence collection")
        return
    meta["ok"] = bool(n) or bool(meta.get("job_ok"))
    if not n:
        meta["note"] = (
            "Frida attached and observed 0 API calls: either the sample "
            "touched no hooked API or the tracer lost it. Procmon and network "
            "evidence are unaffected - the silence is real, not a failure.")


def _finalize_ok(meta: dict) -> bool:
    """The stage's ok flag; launch alone cannot clear a collection timeout."""
    if (not _detonation_ran(meta) or meta.get("job_timeout") or
            meta.get("job_ok") is False):
        return False
    return bool(meta.get("frida_events")) or bool(meta.get("job_ok"))

