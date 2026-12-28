"""winre.transport.stages - submodule of winre.remote_driver (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403
from ..budget import BudgetExceeded, RunBudget

def remote_quick(sample_name: str, pack: EvidencePack, cfg: dict, *,
                 remote_sample: str | None = None,
                 budget: RunBudget | None = None) -> dict:
    """SSH: run the quick SQL wrappers on the VM via a helper script, pull JSON back.

    Uses a remote helper .py (scp'd) instead of nested inline quoting — the
    nested powershell -Command string mangles @ and quotes over SSH.
    """
    t0 = time.time()
    py = _remote_py(cfg)
    quick_ssh_timeout = 2100
    if budget is not None:
        try:
            quick_ssh_timeout = budget.cap_timeout(2100, scope="remote_quick")
        except BudgetExceeded as exc:
            failed = stage_result("quick", False, error=str(exc),
                                  reason_code="wall_clock_budget",
                                  budget_exhausted=True,
                                  budget=budget.as_dict())
            pack.write("quick", "quick.json", {
                "evidence": {}, "verdict": "unknown",
                "tool_failures": [str(exc)], "budget_exhausted": True})
            pack.write("quick", "META.json", failed)
            return {**failed, "evidence": {}, "verdict": "unknown",
                    "failures": [str(exc)], "warnings": [],
                    "capability_census": None, "budget_exhausted": True}
    try:
        remote_sample = _verified_remote_sample(
            pack, sample_name, cfg, supplied_path=remote_sample)
    except Exception as e:
        failed = stage_result("quick", False,
                              error=f"staging identity: {str(e)[:220]}")
        pack.write("quick", "quick.json", {"evidence": {}, "verdict": "unknown",
                                           "tool_failures": [failed["error"]]})
        pack.write("quick", "META.json", failed)
        return failed
    ensure_mcp_servers(cfg, only=("malcat",))  # Malcat serves this stage

    # helper script: runs ghidra + ida counts, prints JSON
    helper = REPO / "winre" / "_remote_quick_helper.py"
    helper.write_text(REMOTE_QUICK_HELPER, encoding="utf-8")
    try:
        scp_to(cfg, helper, rf'{cfg["remote_pipeline"]}\winre\_remote_quick_helper.py')
    except Exception as e:
        return {"ok": False, "error": f"scp helper: {e}"}

    cmd = (f'powershell -NoProfile -ExecutionPolicy Bypass -Command "& {py} '
           f'{cfg["remote_pipeline"]}\\winre\\_remote_quick_helper.py '
           f'"{remote_sample}" --json 2>&1"')
    r = ssh_run(cfg, cmd, timeout=quick_ssh_timeout)
    evidence: dict = {}
    parsed = False
    if r.returncode == 0:
        try:
            data = json.loads(r.stdout)
            evidence = data.get("evidence") or {}
            parsed = True
        except json.JSONDecodeError:
            pass
    if not evidence:
        evidence = {"ghidra": {"error": (r.stderr or r.stdout)[-200:]}}
    # Ghidra function census is this stage's required quick capability. IDA
    # and Malcat are optional cross-checks (IDA may not have a database yet;
    # Malcat is a commercial installation), so their absence/errors remain
    # visible warnings and never inflate the required-failure list.
    gh = evidence.get("ghidra") if isinstance(evidence, dict) else None
    gh_ok = (isinstance(gh, dict) and not gh.get("error")
             and gh.get("func_rows") is not None)
    tool_failures = ([] if gh_ok else [
        f"ghidra:{((gh or {}).get('error') or 'function census missing')[:100]}"
    ])
    warnings = [
        f"{name}:{(evidence.get(name) or {}).get('error') or (evidence.get(name) or {}).get('skipped')}"
        for name in ("ida", "malcat")
        if isinstance(evidence.get(name), dict)
        and (evidence[name].get("error") or evidence[name].get("skipped"))
    ]
    ok = bool(parsed and gh_ok)
    quick_census = {
        "schema": "winre-quick-capability-census/v1",
        "required": ["ghidra"],
        "capabilities": [
            {"tool": "ghidra", "required": True,
             "status": "completed" if gh_ok else "failed",
             "reason_code": "completed" if gh_ok else "ghidra_function_census_missing"},
            {"tool": "ida", "required": False,
             "status": "completed" if (evidence.get("ida") or {}).get("func_count") is not None
                      else "unavailable",
             "reason_code": "completed" if (evidence.get("ida") or {}).get("func_count") is not None
                           else "optional_cross_check_unavailable"},
            {"tool": "malcat", "required": False,
             "status": "completed" if malcat_has_evidence(evidence.get("malcat"))
                      else "unavailable",
             "reason_code": "completed" if malcat_has_evidence(evidence.get("malcat"))
                           else "commercial_tool_unavailable"},
        ],
        "required_failures": tool_failures,
        "optional_warnings": warnings,
    }

    # --- control-plane threat intel: VirusTotal HASH-ONLY -------------------
    # Runs on the driving box (never the air-gapped VM) and only sends the
    # SHA256. Evidence-only by policy: a detection count never decides a
    # verdict (commercial AV flags dual-use tooling constantly). Added AFTER
    # the failure/active accounting so VT errors can't fail the quick gate.
    try:
        from .. import vt as _vt
        # shared helper instead of the local hex-check workaround that
        # only this one call site had (code audit 2026-10-06)
        from ..evidence import sha_of
        vres = _vt.lookup(sha_of(pack.root))
        evidence["vt"] = vres
        ti = evidence.get("threat_intel")
        if isinstance(ti, dict):
            ti["vt"] = {k: vres.get(k) for k in
                        ("ok", "found", "malicious", "suspicious",
                         "detection_ratio", "family", "name", "link",
                         "error", "skipped")}
            if vres.get("malicious") and vres.get("family"):
                ti.setdefault("reasons", []).append(
                    f"VirusTotal: {vres['family']} "
                    f"({vres.get('detection_ratio')})")
    except Exception as e:  # noqa: BLE001
        evidence["vt"] = {"ok": False, "error": str(e)[:180]}

    verdict = "unknown"
    pack.write("quick", "quick.json", {"evidence": evidence, "verdict": verdict,
                                       "tool_failures": tool_failures,
                                       "tool_warnings": warnings,
                                       "capability_census": quick_census})
    pack.write("quick", "META.json", stage_result(
        "quick", ok,
        error=None if ok else "quick helper failed or required Ghidra census missing",
        summary=f"ghidra={evidence.get('ghidra',{}).get('func_rows')} "
                f"malcat={'yes' if malcat_has_evidence(evidence.get('malcat')) else 'skip'} "
                f"ida={evidence.get('ida',{}).get('func_count')}",
        verdict=verdict, tool_failures=tool_failures,
        tool_warnings=warnings, capability_census=quick_census,
        fallback=not ok, elapsed_s=round(time.time() - t0, 1)))
    return {"ok": ok, "error": None if ok else "quick helper failed or required Ghidra census missing",
            "reason_code": (None if ok else "quick_helper_failed"),
            "budget_exhausted": False,
            "evidence": evidence, "verdict": verdict,
            "failures": tool_failures, "warnings": warnings,
            "capability_census": quick_census}


def clock_skew_s(cfg: dict | None = None, *, cached: dict | None = None,
                 timeout: int = 30) -> dict:
    """VM-vs-control-plane clock skew, in seconds (RevAI handoff item 4).

    A skewed VM clock used to make every detonation look "not run" to the
    control plane (freshness was a string compare on timestamps) and makes
    a 5h-fast control plane look guilty even when Flare's clock was right.
    Freshness no longer depends on clocks (winre/run_nonce.py) — this is a
    DIAGNOSTIC, recorded in the pack (`clock_skew_s` in
    dynamic/STAGE.json, pack META.json, audit.json) and surfaced by the UI
    health probe, so a WinRE-only operator gets the same visibility RevAI
    exposes on its Test connection.

    cached: pass an earlier probe result to avoid a second SSH round-trip.
    """
    if cached:
        return cached
    cfg = cfg or flare_cfg()
    out: dict = {"clock_skew_s": None, "vm_time": None,
                 "control_plane_utc": datetime.now(timezone.utc)
                 .strftime("%Y-%m-%dT%H:%M:%SZ")}
    try:
        p = ssh_run(cfg, "powershell -NoProfile -Command "
                         "[DateTimeOffset]::Now.ToString('o')", timeout=timeout)
        raw = [ln.strip() for ln in (p.stdout or "").splitlines()
               if ln.strip() and "T" in ln]
        if p.returncode == 0 and raw:
            vm = datetime.fromisoformat(raw[-1].replace("Z", "+00:00"))
            out["vm_time"] = vm.astimezone(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
            out["clock_skew_s"] = round(
                (vm - datetime.now(timezone.utc)).total_seconds(), 1)
    except Exception as e:
        out["error"] = str(e)[:120]
    return out


def _requested_sources(pack, meta: dict) -> dict:
    """Which artifact sources this run actually asked for.

    The manifest's coverage verdict depends on this: a source that was never
    requested is `not_requested`, not silently missing. Guessing from what is
    present would make every pack look complete.
    """
    dyn = bool(meta.get("execution_kind") == "dynamic" or
               meta.get("detonation_ran") or meta.get("sample_pid"))
    req = {
        "frida": {"requested": dyn, "required": dyn},
        "procmon": {"requested": dyn, "required": dyn},
        "network": {"requested": dyn, "required": dyn},
        "network_enrichment": {"requested": dyn, "required": False},
        "process_snapshot": {"requested": dyn, "required": False},
        "memory": {"requested": dyn, "required": False},
        "malcat": {"requested": dyn, "required": False},
        "job": {"requested": dyn, "required": dyn},
        "pe_sieve": {"requested": bool(meta.get("pe_sieve_ran") or
                                         meta.get("pe_sieve_enabled")),
                      "required": False},
        "hollows_hunter": {"requested": bool(
            meta.get("hollows_hunter_requested") or
            meta.get("hollows_hunter_ran")), "required": False},
        "x64dbg": {"requested": bool((meta.get("x64dbg_dump") or {}).get("attempted")),
                   "required": False},
        "windbg": {"requested": dyn, "required": False},
        "external_capture": {
            "requested": bool(meta.get("external_capture_requested")),
            # Older integrated records had no separate required bit and
            # treated any explicit capture request as mandatory. New
            # standalone records can request capture as an optional extra.
            "required": bool(meta.get(
                "external_capture_required",
                meta.get("external_capture_requested")))},
    }
    return req


def _probe_remote_dynamic_state(cfg: dict, remote_dyn: str) -> dict | None:
    """Inspect a remote dynamic run dir after an SSH drop mid-detonation."""
    escaped = remote_dyn.replace("/", "\\").replace("'", "''")
    script = (
        "$ErrorActionPreference='SilentlyContinue'; "
        f"$d='{escaped}'; "
        "if (-not (Test-Path -LiteralPath $d -PathType Container)) { Write-Output '{\"exists\":false}'; exit 0 }; "
        "$mp=Join-Path $d 'META.json'; $jp=Join-Path $d 'job.log'; "
        "$meta=$null; if (Test-Path -LiteralPath $mp) { try { $meta=Get-Content -LiteralPath $mp -Raw | ConvertFrom-Json } catch { $meta=$null } }; "
        "$done=$false; if (Test-Path -LiteralPath $jp) { try { $tail=(Get-Content -LiteralPath $jp -Tail 20) -join \"`n\"; if ($tail -match 'DONE ok=') { $done=$true } } catch {} }; "
        "Write-Output (@{exists=$true; meta=$meta; job_done=$done} | ConvertTo-Json -Compress -Depth 6)"
    )
    try:
        res = ssh_ps(cfg, script, timeout=45)
    except Exception:
        return None
    if res.returncode != 0:
        return None
    for line in reversed((res.stdout or "").splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                pass
    return None


def _recover_remote_dynamic_completion(cfg: dict, remote_dyn: str,
                                     run_id: str, sha: str,
                                     max_wait_s: int) -> dict | None:
    """When FakeNet or VM network churn resets the blocking SSH session mid-window,
    poll until the guest helper actually finishes writing META.json."""
    deadline = time.time() + max(10, int(max_wait_s))
    announced = False
    while True:
        st = _probe_remote_dynamic_state(cfg, remote_dyn)
        if st is None:
            if time.time() >= deadline:
                return None
            if not announced:
                print(f"[winre-remote] dynamic SSH dropped; polling guest completion for run_id={run_id}",
                      flush=True)
                announced = True
            time.sleep(10)
            continue
        if not isinstance(st, dict) or not st.get("exists"):
            return None
        meta = st.get("meta")
        if (isinstance(meta, dict) and meta.get("sha256") == sha
                and meta.get("run_id") == run_id
                and not meta.get("running") and meta.get("finished_at")):
            return meta
        if time.time() >= deadline:
            return meta if isinstance(meta, dict) else None
        if not announced:
            print(f"[winre-remote] dynamic SSH dropped; polling guest completion for run_id={run_id}",
                  flush=True)
            announced = True
        time.sleep(10)


def remote_dynamic(sample_name: str, sha: str, pack: EvidencePack, cfg: dict,
                   max_seconds: int, enable_pesieve: bool,
                   adaptive: bool = False,
                   idle_stop_seconds: int = 0,
                   stop_on: str = "network,file",
                   stop_on_settle: int = 20,
                   clock: dict | None = None,
                   remote_sample: str | None = None,
                   run_id: str | None = None,
                   budget: RunBudget | None = None,
                   require_external_capture: bool = False,
                   dll_entry: str | None = None) -> dict:
    """SSH: run orchestrator --mode local on the VM via helper, scp pack back."""
    t0 = time.time()
    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    # --- snapshot gate: the control plane requires both the guest marker and
    # its independent clean-state ledger. The VM-side orchestrator then
    # consumes the marker at the execution site. Control plane never consumes
    # the guest marker here.
    from .. import snapshot_gate
    gate = snapshot_gate.preflight("dynamic", sha=sha, cfg=cfg, consume=False)
    if not gate.get("allowed"):
        # Honesty without destruction: the PREVIOUS run's artifacts must not be
        # presented as this run's evidence (2026-09-18: a blocked enforce run
        # still showed events=533) - but they are EVIDENCE, so they are MOVED
        # to previous_runs/ and the pointer is recorded. Deleting them (the old
        # behaviour) broke the append-only contract and left a record that
        # claimed "moved, never deleted" while pointing nowhere (code audit
        # 2026-09-28, HIGH).
        from ..evidence import (dynamic_skip_record, preserve_dynamic,
                               write_dynamic_skip)
        prev = preserve_dynamic(pack)
        blocked = stage_result("dynamic", False, error=gate.get("error"),
                              elapsed_s=round(time.time() - t0, 1),
                              gate_pass=False, gate=gate.get("gate"),
                              summary="blocked by snapshot gate"
                                      + (f"; previous pack preserved at "
                                         f"{prev['preserved_previous']}"
                                         if prev.get("preserved_previous") else ""),
                              preserved_previous=prev.get("preserved_previous"),
                              cleared_previous=False)
        try:
            pack.write("dynamic", "STAGE.json", blocked)
        except Exception:
            pass
        # sibling skip record: a consumer can tell "never asked" from
        # "asked and the gate refused" without parsing the stage wrapper
        write_dynamic_skip(pack, dynamic_skip_record(
            reason="snapshot_gate_blocked", ok=False,
            error=gate.get("error"),
            summary="blocked by snapshot gate (no detonation ran in this run)",
            preserved_previous=prev.get("preserved_previous"),
            preserved_artifacts=prev.get("preserved_artifacts") or None,
            extra={"gate_mode": gate.get("gate", {}).get("mode"),
                   "preserve_error": prev.get("preserve_error")}))
        return blocked
    try:
        remote_sample = _verified_remote_sample(
            pack, sample_name, cfg, supplied_path=remote_sample,
            expected_sha=sha)
    except Exception as e:
        failed = stage_result("dynamic", False,
                              error=f"staging identity: {str(e)[:220]}",
                              elapsed_s=round(time.time() - t0, 1),
                              gate=gate.get("gate"))
        pack.write("dynamic", "STAGE.json", failed)
        return failed
    py = _remote_py(cfg)
    # Helper source: the tracked file is the single source of truth; the
    # embedded copy is a fallback for checkouts without it (two drifting
    # copies of this script is how the --run-id arg nearly shipped missing).
    helper = REPO / "winre" / "_remote_dynamic_helper.py"
    try:
        # The helper is generated and gitignored. Always refresh it from the
        # embedded source before copying so a stale local helper cannot bypass
        # the run-specific directory/session contract.
        helper.write_text(REMOTE_DYNAMIC_HELPER, encoding="utf-8")
        scp_to(cfg, helper, rf'{cfg["remote_pipeline"]}\winre\_remote_dynamic_helper.py')
    except Exception as e:
        return stage_result("dynamic", False, error=f"scp helper: {e}",
                            elapsed_s=round(time.time() - t0, 1),
                            gate=gate.get("gate"))

    # Per-run nonce: freshness is decided by this VALUE (winre/run_nonce.py),
    # never by comparing the VM clock with the control plane's clock.
    run_id = run_id or new_run_id()
    if not re.fullmatch(r"[0-9a-f]{32}", run_id, flags=re.IGNORECASE):
        return stage_result("dynamic", False, error="invalid dynamic run ID",
                            elapsed_s=round(time.time() - t0, 1),
                            gate=gate.get("gate"))

    # Preserve the last accepted evidence before this run starts. A failed
    # archive means no detonation: the result would have nowhere safe to land.
    local_dyn = pack.stages["dynamic"]
    archived = archive_stage_for_fresh_run(pack)
    if not archived.get("ok"):
        failed = stage_result("dynamic", False,
                              error="could not archive prior dynamic evidence: "
                                    + str(archived.get("error") or "unknown error"),
                              archived=archived, run_id=run_id,
                              gate=gate.get("gate"))
        pack.write("dynamic", "STAGE.json", failed)
        return failed
    local_dyn.mkdir(parents=True, exist_ok=True)
    for wrapper in ("STAGE.json", "SKIP.json"):
        try:
            (local_dyn / wrapper).unlink()
        except FileNotFoundError:
            pass
        except OSError as e:
            failed = stage_result("dynamic", False,
                                  error=f"could not clear stale {wrapper}: {e}",
                                  archived=archived, run_id=run_id)
            pack.write("dynamic", "STAGE.json", failed)
            return failed
    # Gate mode is a CONTROL-PLANE decision: forward it (and the marker path)
    # to the VM helper so an operator's observe/off override works end-to-end.
    # Without this the helper's own default (enforce) blocks benign test
    # loops even when the host explicitly asked for observe.
    from .. import snapshot_gate as _sg
    _marker_fwd = (f"$env:WINRE_SNAPSHOT_MARKER='{_sg.MARKER}'; "
                   if os.environ.get("WINRE_SNAPSHOT_MARKER") else "")
    # Build a real PowerShell script and send it via -EncodedCommand.
    #
    # The previous form wrapped everything in one inline
    # `powershell -Command "..."` string. That quoting does not survive the
    # cmd  ssh  powershell nesting: the sample path's own double quotes were
    # consumed, PowerShell reported a parse error, `cmd` came back as the whole
    # script text, and the DETONATION NEVER RAN - while STAGE.json still
    # carried a stage result as though it had. ssh_ps() exists precisely for
    # this ("inline -Command strings get mangled by the nesting") and the rest
    # of the VM plumbing already uses it.
    capture_session = None
    capture_mode = ""
    capture_record: dict | None = None
    capture_requested = False
    try:
        from ..external_capture import CaptureSession, load_config, require_config
        # WinRE is a standalone product. Its dynamic run must not depend on a
        # RevAI/REMnux sensor being installed. When this is an integrated
        # RevAI run, the bridge opts into a hard requirement so missing or
        # unhealthy passive capture blocks detonation instead of silently
        # weakening the integrated evidence contract.
        capture_config = (require_config() if require_external_capture
                          else load_config())
        if capture_config is not None:
            capture_requested = True
            capture_mode = str(capture_config.get("mode") or "passive")
            capture_session = CaptureSession.start(capture_config)
    except Exception as e:
        capture_requested = True
        failed_capture = {"schema": "winre-external-capture/v1",
                          "requested": True, "status": "failed",
                          "required": bool(require_external_capture),
                          "reason": f"capture startup failed: {type(e).__name__}: {e}"[:300],
                          "run_id": run_id}
        if require_external_capture:
            failed = stage_result("dynamic", False, error=failed_capture["reason"],
                                  elapsed_s=round(time.time() - t0, 1),
                                  run_id=run_id, gate=gate.get("gate"),
                                  external_capture=failed_capture)
            pack.write("dynamic", "external_capture.json", failed_capture)
            pack.write("dynamic", "STAGE.json", failed)
            return failed
        # Capture is an optional enhancement for standalone WinRE. Preserve the
        # startup failure in the pack, but let the normal guest detonation and
        # WinRE-owned FakeNet/telemetry continue.
        capture_record = failed_capture

    if not capture_requested:
        capture_record = {
            "schema": "winre-external-capture/v1",
            "requested": False,
            "required": False,
            "status": "not_requested",
            "reason": "no passive capture sensor configured for this standalone run",
            "run_id": run_id,
        }

    _dll_entry_arg = ""
    if dll_entry:
        _clean_entry = re.sub(r"[^A-Za-z0-9_@.#?$+-]", "", str(dll_entry).strip())
        if _clean_entry:
            _dll_entry_arg = f" '--dll-entry={_clean_entry}'"
    _capture_env = (f"$env:WINRE_NETWORK_MODE='{capture_mode}'; "
                    if capture_session else "")
    _budget_window = int(max_seconds) + 700
    if budget is not None:
        _budget_window = max(30, min(_budget_window, int(budget.remaining())))
    _deadline_epoch = int(time.time()) + _budget_window
    _deadline_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                  time.gmtime(_deadline_epoch))
    _script = (_capture_env + f"$env:WINRE_SNAPSHOT_GATE='{_sg.mode()}'; "
               + f"$env:WINRE_DEADLINE_EPOCH='{_deadline_epoch}'; "
               + f"$env:WINRE_DEADLINE_UTC='{_deadline_utc}'; "
               + _marker_fwd
               + f"& '{py}' "
               f"'{cfg['remote_pipeline']}\\winre\\_remote_dynamic_helper.py' "
               f"'{sha}' '{remote_sample}' '{int(max_seconds)}'"
               f'{" --pesieve" if enable_pesieve else ""}'
               f'{"" if not stop_on else " --stop-on=" + str(stop_on)}'
               f'{"" if not stop_on else " --stop-on-settle=" + str(int(stop_on_settle))}'
               f' --section={pack.mode or "agentic"}'
               f' --run-id={run_id}'
               + _dll_entry_arg)
    try:
        r = ssh_ps(cfg, _script, timeout=_budget_window)
    except Exception as e:
        r = subprocess.CompletedProcess(
            args=[], returncode=-1, stdout="",
            stderr=f"dynamic helper SSH failed: {type(e).__name__}: {e}")
    finally:
        if capture_session:
            try:
                capture_record = capture_session.stop()
                capture_record["run_id"] = run_id
                capture_record["required"] = bool(require_external_capture)
            except Exception as e:
                capture_record = {"schema": "winre-external-capture/v1",
                                  "requested": True, "status": "failed",
                                  "required": bool(require_external_capture),
                                  "reason": f"capture shutdown failed: {type(e).__name__}: {e}"[:300],
                                  "run_id": run_id}
    # honest RC check: the helper prints RC=<code> as its last line
    helper_rc = None
    for line in reversed((r.stdout or "").splitlines()):
        line = line.strip()
        if line.startswith("RC="):
            try:
                helper_rc = int(line[3:])
            except ValueError:
                helper_rc = -1
            break
    job_ran = r.returncode == 0 and helper_rc is not None and helper_rc >= 0

    remote_root = str(cfg["remote_pipeline"]).replace("\\", "/").rstrip("/")
    remote_dyn = (f"{remote_root}/logs/{sha}/{pack.mode or 'agentic'}"
                  f"/dynamic/runs/{run_id}")
    recovered_meta = None
    if not job_ran:
        recovered_meta = _recover_remote_dynamic_completion(
            cfg, remote_dyn, run_id, sha, max_wait_s=max(30, int(max_seconds) + 180))
        if isinstance(recovered_meta, dict) and (
                recovered_meta.get("job_rc") == 0 or recovered_meta.get("ok")):
            job_ran = True
    ok = False
    err = None
    if not job_ran:
        err = (f"detonation did not run: ssh rc={r.returncode} "
               f"helper_rc={helper_rc}; stderr={(r.stderr or '')[:200]}")
    remote_inventory = None
    inventory_error = None
    try:
        remote_inventory = remote_file_inventory(cfg, remote_dyn)
    except Exception as e:
        inventory_error = f"remote inventory: {type(e).__name__}: {e}"

    incoming_parent = pack.root / ".incoming" / run_id
    pull_root = incoming_parent / "dynamic"
    transfer_error = None
    try:
        incoming_parent.mkdir(parents=True, exist_ok=True)
        if pull_root.exists():
            raise RuntimeError(f"incoming destination already exists: {pull_root}")
        scp_from(cfg, remote_dyn, pull_root, recursive=True)
    except Exception as e:
        transfer_error = f"transfer: {type(e).__name__}: {e}"

    incoming_meta: dict = {}
    incoming_inventory: dict[str, tuple[int, str]] = {}
    local_inventory_error = None
    try:
        if pull_root.is_dir():
            try:
                incoming_meta = json.loads(
                    (pull_root / "META.json").read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                incoming_meta = {}
            incoming_inventory = local_file_inventory(pull_root)
    except Exception as e:
        local_inventory_error = f"local inventory: {type(e).__name__}: {e}"

    inventory_matches = (remote_inventory is not None
                         and local_inventory_error is None
                         and incoming_inventory == remote_inventory)
    inventory_diff = None
    if remote_inventory is not None and local_inventory_error is None:
        inventory_diff = _inventory_diff(remote_inventory, incoming_inventory)
    nonce = run_nonce.check(incoming_meta, run_id)
    metadata_complete = bool(
        incoming_meta.get("sha256") == sha
        and not incoming_meta.get("running")
        and incoming_meta.get("finished_at"))
    transfer_complete = bool(
        transfer_error is None and inventory_matches
        and nonce.get("fresh") and metadata_complete and job_ran)
    transfer = {
        "complete": transfer_complete,
        "run_id": run_id,
        "remote_directory": remote_dyn,
        "remote_files": len(remote_inventory or {}),
        "local_files": len(incoming_inventory),
        "inventory_matches": inventory_matches,
        "fresh_meta": bool(nonce.get("fresh")),
        "metadata_complete": metadata_complete,
        "helper_completed": job_ran,
        "inventory_diff": inventory_diff,
        "error": transfer_error or inventory_error or local_inventory_error,
    }
    if remote_inventory is not None and not inventory_matches and not transfer["error"]:
        diff = inventory_diff or {}
        transfer["error"] = (
            "remote and received file inventories differ "
            f"(missing={diff.get('missing_local_count', 0)}, "
            f"unexpected={diff.get('unexpected_local_count', 0)}, "
            f"content_mismatch={diff.get('content_mismatch_count', 0)})")

    if transfer_complete:
        import shutil as _shutil
        try:
            # The receiver was emptied before detonation. Replace it only after
            # the full incoming inventory and current-run META have matched.
            local_dyn.rmdir()
            _shutil.move(str(pull_root), str(local_dyn))
            ok = True
        except OSError as e:
            transfer_complete = False
            transfer["complete"] = False
            transfer["error"] = f"promote incoming evidence failed: {e}"
            err = transfer["error"]
        if ok:
            for parent in (incoming_parent, incoming_parent.parent):
                try:
                    parent.rmdir()
                except OSError:
                    pass
    if not transfer_complete:
        if err is None:
            err = (transfer["error"] or inventory_error
                   or nonce.get("reason")
                   or ("run metadata is incomplete" if not metadata_complete
                       else "run did not complete"))
        partial_path = None
        if pull_root.exists():
            import shutil as _shutil
            partial_parent = pack.root / "previous_runs"
            partial_parent.mkdir(parents=True, exist_ok=True)
            partial_dest = partial_parent / f"dynamic_partial_{run_id}"
            if partial_dest.exists():
                partial_dest = partial_parent / f"dynamic_partial_{run_id}-{time.time_ns()}"
            try:
                _shutil.move(str(pull_root), str(partial_dest))
                partial_path = str(partial_dest.relative_to(pack.root)).replace("\\", "/")
            except OSError as e:
                transfer["preserve_error"] = str(e)[:200]
        transfer["partial_evidence"] = partial_path
        for parent in (incoming_parent, incoming_parent.parent):
            try:
                parent.rmdir()
            except OSError:
                pass
        meta = incoming_meta
    else:
        meta = pack.read("dynamic", "META.json") or {}
    if capture_requested:
        meta["network_mode"] = capture_mode or "passive"
        meta["external_capture_requested"] = True
        meta["external_capture_required"] = bool(require_external_capture)
        meta["external_capture"] = capture_record or {
            "schema": "winre-external-capture/v1", "requested": True,
            "status": "failed", "required": bool(require_external_capture),
            "reason": "capture did not produce a terminal record",
            "run_id": run_id}
        if capture_session:
            try:
                meta["external_capture"] = capture_session.promote(
                    local_dyn, meta["external_capture"])
            except Exception as e:
                meta["external_capture"] = {**meta["external_capture"],
                    "status": "failed",
                    "reason": f"capture promotion failed: {type(e).__name__}: {e}"[:300]}
            finally:
                capture_session.cleanup()
        try:
            (local_dyn / "external_capture.json").write_text(
                json.dumps(meta["external_capture"], indent=2) + "\n",
                encoding="utf-8")
            remote_meta_path = local_dyn / "META.json"
            if remote_meta_path.is_file():
                remote_meta = json.loads(remote_meta_path.read_text(encoding="utf-8"))
                if remote_meta.get("run_id") == run_id:
                    remote_meta.update({key: meta[key] for key in (
                        "network_mode", "external_capture_requested",
                        "external_capture_required", "external_capture")})
                    remote_meta_path.write_text(json.dumps(remote_meta, indent=2) + "\n",
                                                encoding="utf-8")
        except (OSError, json.JSONDecodeError) as e:
            meta["external_capture_metadata_error"] = str(e)[:200]
    else:
        meta["external_capture_requested"] = False
        meta["external_capture_required"] = False
        meta["external_capture"] = capture_record
        try:
            (local_dyn / "external_capture.json").write_text(
                json.dumps(capture_record, indent=2) + "\n", encoding="utf-8")
            remote_meta_path = local_dyn / "META.json"
            if remote_meta_path.is_file():
                remote_meta = json.loads(remote_meta_path.read_text(encoding="utf-8"))
                if remote_meta.get("run_id") == run_id:
                    remote_meta.update({"external_capture_requested": False,
                                        "external_capture_required": False,
                                        "external_capture": capture_record})
                    remote_meta_path.write_text(json.dumps(remote_meta, indent=2) + "\n",
                                                encoding="utf-8")
        except (OSError, json.JSONDecodeError) as e:
            meta["external_capture_metadata_error"] = str(e)[:200]
    # Freshness = the orchestrator stamped OUR nonce (value comparison).
    # No clocks in the decision: a skewed VM clock can neither make a fresh
    # run look stale nor an old pack look fresh (RevAI handoff item 5).
    nonce = run_nonce.check(meta, run_id)
    fresh = bool(nonce["fresh"])
    gate_mode = snapshot_gate.mode()
    gate_pass = (gate_mode != "enforce") or bool(meta.get("gate_marker_consumed"))
    # ok=sample-ran without the tracer surviving is not a green detonation.
    capture_ok = (not require_external_capture or not capture_requested or
                  (meta.get("external_capture") or {}).get("status") == "collected")
    ok = bool(transfer_complete and fresh and meta.get("ok") and capture_ok)
    if capture_requested and not capture_ok and err is None:
        err = "requested external packet capture did not complete cleanly"
    # A stage can be "not green" for two different reasons, and only one of
    # them is a product failure. Say which, so the pack is auditable:
    #   no detonation      -> the sample never ran (DLL, spawn refused)
    #   tracer failure     -> it ran but Frida lost it
    detonation_ran = meta.get("detonation_ran")
    if detonation_ran is not None and not detonation_ran:
        err = (meta.get("error")
               or "sample process was never observed: the detonation never started")
    if not ok and err is None:
        err = ("no fresh META from this run"
               if not fresh else f"orchestrator error: {meta.get('error')}")
    # clock skew is a DIAGNOSTIC only (never part of the freshness decision)
    skew = clock_skew_s(cfg, cached=clock)
    remote_dirty = bool(
        (isinstance(recovered_meta, dict)
         and (recovered_meta.get("detonation_ran") or recovered_meta.get("vm_dirty")))
        or incoming_meta.get("detonation_ran") or incoming_meta.get("vm_dirty"))
    restore_required = bool(meta.get("restore_required") or remote_dirty)
    if remote_dirty and not transfer_complete:
        try:
            snapshot_gate.record(
                "detonated", sha=sha,
                detail="guest dynamic META showed detonation after SSH disconnect")
        except Exception:
            pass

    # phase 3: the analysis half of _post_pull_enrich runs HERE after a
    # verified pull. The guest always defers interpretation.
    # stage_meta must already exist: an earlier version of this block ran
    # BEFORE `stage_meta = stage_result(...)`, so every detonation that
    # succeeded crashed the control plane AFTER the evidence had been pulled.
    # The pack then said "detonation did not run" over 32 files of real
    # evidence including two memory dumps - the exact dishonesty this
    # architecture is meant to prevent.
    post_analysis = None
    if transfer_complete and fresh:
        try:
            from .. import analysis as _analysis
            post_analysis = _analysis.run(pack.stages["dynamic"], budget=budget)
        except Exception as e:
            post_analysis = {"error": f"{type(e).__name__}: {e}"}

    # Finalize findings only after host-side enrichment has completed. The
    # earlier ordering wrote a verdict over an incomplete evidence view.
    dyn_findings = _findings.build(
        pack.mode or "dynamic", pack.root, sha=sha,
        evidence_dir=pack.stages["dynamic"], run_id=run_id,
        run_meta={"sample_pid": meta.get("sample_pid"),
                  "detonation_ran": meta.get("detonation_ran"),
                  "job_timeout": meta.get("job_timeout"),
                  "transfer": transfer, "ok": ok, "error": err})

    # ---- the artifact manifest (design §8) ---------------------------------
    # Written AFTER the analysis steps so it covers the derived files too, and
    # after the pull so it describes what actually arrived. This is what makes
    # "this run produced no network capture" distinguishable from "the network
    # capture is empty" - a distinction nothing recorded before.
    manifest_rec = None
    try:
        from .. import manifest as _manifest
        manifest_rec = _manifest.write_manifest(
            pack.stages["dynamic"], run_id=run_id, sha256=sha,
            mode=pack.mode or "dynamic", meta=meta,
            requested=_requested_sources(pack, meta))
    except Exception as e:
        manifest_rec = {"schema": "winre-artifact-manifest/v1", "ok": False,
                        "error": f"{type(e).__name__}: {e}"}

    stage_meta = stage_result("dynamic", ok, error=err,
                              summary=(f"events={meta.get('frida_events')} "
                                       f"ok={ok}"
                                       + (f" | findings="
                                          f"{(dyn_findings.get('verdict') or {}).get('level')}"
                                          if dyn_findings.get("verdict") else "")
                                       + (" | VM DIRTY - restore the "
                                          "snapshot before the next run"
                                          if restore_required else "")),
                              restore_required=restore_required,
                              vm_dirty=bool(meta.get("vm_dirty")),
                              frida_events=meta.get("frida_events"),
                              detonation_ran=meta.get("detonation_ran"),
                              sample_pid=meta.get("sample_pid"),
                              job_timeout=bool(meta.get("job_timeout")),
                              job_error=meta.get("error"),
                              verdict=((dyn_findings.get("verdict") or {})
                                       .get("level")) or meta.get("verdict"),
                              findings=dyn_findings,
                              elapsed_s=round(time.time() - t0, 1),
                              gate_pass=gate_pass, gate=gate.get("gate"),
                              helper_rc=helper_rc,
                              run_id=run_id, nonce=nonce,
                              archived=archived, transfer=transfer,
                              clock_skew_s=(skew or {}).get("clock_skew_s"),
                              control_plane_started_at=started_at,
                              vm_finished_at=meta.get("finished_at"),
                              post_analysis=post_analysis,
                              manifest=manifest_rec)
    pack.write("dynamic", "STAGE.json", stage_meta)
    return stage_meta


def remote_deep(sample_name: str, pack: EvidencePack, cfg: dict, dry_llm: bool,
                sha: str = "", dynamic: bool = False,
                mode: str = "agentic",
                remote_sample: str | None = None,
                local_sample_path: str | Path | None = None,
                run_id: str = "",
                budget: RunBudget | None = None) -> dict:
    """Deep dive from the control plane.

    mode="agentic" (default): LangGraph ReAct agent over the static toolset
    (Ghidra/IDA SQL over SSH + Malcat MCP over HTTP). When the LLM endpoint is
    configured the agent runs and the result is `llm_judge`; otherwise the
    stage records `deterministic_fallback` (honest, not green).
    mode="static": deterministic fixed-checklist deep dive; report claim review
    still uses the configured LLM unless --dry-llm is selected
    (RevAI scripted). dry_llm is orthogonal.
    Set dynamic=True to also expose the bounded x64dbg debug-loop tools
    to the agent (agentic mode only).
    """
    from .. import llm_client
    t0 = time.time()
    if not run_id:
        try:
            run_id = json.loads((pack.root / "META.json").read_text(
                encoding="utf-8")).get("run_id") or new_run_id()
        except Exception:
            run_id = new_run_id()
    try:
        remote_sample = _verified_remote_sample(
            pack, sample_name, cfg, supplied_path=remote_sample,
            expected_sha=sha or pack.sha)
    except Exception as e:
        failed = stage_result("deep", False,
                              error=f"staging identity: {str(e)[:220]}",
                              elapsed_s=round(time.time() - t0, 1))
        pack.write("deep", "deep.json", {"source": "staging_failure",
                                          "tool_failures": [failed["error"]],
                                          "agent": {"verdict": None}})
        pack.write("deep", "META.json", failed)
        return failed
    heal = ensure_mcp_servers(cfg)  # headless MCP self-heal (boot launcher is primary)
    mcp = remote_mcp_health(cfg)
    # commercial-optional: strip Malcat agent tools when Malcat is not
    # installed on the VM (honest degradation, no failures for absence)
    malcat_present = malcat_installed(cfg)
    if not malcat_present:
        mcp["malcat"] = "not-installed"
    engine = "static_deterministic" if mode == "static" else (
        "langgraph+dbg" if dynamic else "langgraph")
    out: dict = {"mcp": mcp, "mcp_heal": heal, "remote": True, "engine": engine}
    fallback = False
    failures: list[str] = []

    # Deep engine: static deterministic checklist, or LangGraph agent
    agent_result = None
    debug_capture: dict = {"requested": bool(dynamic),
                           "status": "not_requested" if not dynamic else "failed",
                           "run_id": run_id}
    debug_monitor_started = None
    debug_monitor_dir = pack.stages["deep"] / "debug_monitor"
    if dynamic:
        try:
            from ..debug_monitor import start_remote
            debug_monitor_started = start_remote(cfg, run_id)
            debug_capture = {"requested": True, **debug_monitor_started}
        except Exception as e:
            debug_capture = {"requested": True, "status": "failed",
                             "run_id": run_id,
                             "error": f"{type(e).__name__}: {str(e)[:240]}"}
            debug_monitor_dir.mkdir(parents=True, exist_ok=True)
            (debug_monitor_dir / "META.json").write_text(
                json.dumps(debug_capture, indent=2) + "\n", encoding="utf-8")
    try:
        quick_ev = pack.read("quick", "quick.json")
        if budget is not None and budget.expired():
            def _roles_snapshot() -> dict:
                try:
                    return llm_client.resolved()
                except Exception as exc:
                    return {"error": f"role resolution failed: {str(exc)[:120]}"}
            agent_result = {
                "verdict": None, "source": "deterministic_fallback",
                "history": [], "llm_analysis": "wall-clock budget exhausted",
                "fallback_reason": "wall_clock_budget",
                "budget_exhausted": True, "reason_code": "wall_clock_budget",
                "budget": budget.as_dict(), "capability_census": None,
                "tool_failures": [], "llm_roles": _roles_snapshot(),
            }
        elif mode == "static":
            from winre.static_deep import run_static_deep_dive
            agent_result = run_static_deep_dive(
                sample_name, sha or sample_name,
                mode="remote", quick=quick_ev, cfg=cfg,
                remote_sample=remote_sample,
                sample_path=local_sample_path)
        else:
            from winre.agentic import (run_langgraph_deep_dive, TOOL_NAMES)
            names: list[str] = list(TOOL_NAMES)
            if not malcat_present:
                names = [n for n in names if not n.startswith("malcat_")]
            agent_result = run_langgraph_deep_dive(sample_name, sha or sample_name,
                                                   max_steps=14, dry=dry_llm,
                                                   dynamic=dynamic,
                                                   available_tools=names,
                                                   quick=quick_ev,
                                                   remote_sample=remote_sample,
                                                   budget=budget)
        history = []
        for h in (agent_result.get("history") or [])[:80]:
            entry = {"step": h.get("step"), "tool": h.get("tool"),
                     "args": h.get("args"), "error": h.get("error"),
                     "reason": h.get("reason"), "status": h.get("status")}
            res = h.get("result")
            if isinstance(res, dict):
                # FULL result preserved (evidence contract — raw outputs are
                # citable); only stringified blobs get a sane length cap
                entry["result"] = res
            history.append(entry)
        out["agent"] = {
            "source": agent_result.get("source"),
            "verdict": agent_result.get("verdict"),
            # WHICH role actually produced the verdict. Dropping it here made
            # deep.json unable to show the routing even though the run knew it
            # (code audit 2026-09-28).
            "verdict_judged_by": agent_result.get("verdict_judged_by"),
            "judgment_pass_error": agent_result.get("judgment_pass_error"),
            "planner_draft": agent_result.get("planner_draft"),
            "debug_run": agent_result.get("debug_run"),
            "format_detection": agent_result.get("format_detection"),
            "llm_analysis": agent_result.get("llm_analysis"),
            "fallback_reason": agent_result.get("fallback_reason"),
            "tool_calls": len(agent_result.get("history") or []),
            "history": history,
            "capability_census": agent_result.get("capability_census"),
            "tool_failures": agent_result.get("tool_failures") or [],
            "packed_signal": agent_result.get("packed_signal"),
            "unpack_prepass": agent_result.get("unpack_prepass"),
            "windbg_dump": agent_result.get("windbg_dump"),
            "debug_monitor": debug_capture,
            # which debugger served the unpack (x32dbg vs x64dbg, P1-F1)
            "dbg_ensure": agent_result.get("dbg_ensure"),
            # per-role models actually used (RevAI handoff item 7)
            "llm_roles": agent_result.get("llm_roles"),
            "budget_exhausted": bool(agent_result.get("budget_exhausted")),
            "reason_code": agent_result.get("reason_code"),
            "budget": agent_result.get("budget"),
        }
        # pull the unpack artifact into the pack (it lives on the VM otherwise)
        art = _pull_unpack_artifact(cfg, pack,
                                    agent_result.get("unpack_prepass"),
                                    local_sample_path=local_sample_path)
        if art:
            out["unpack_artifact"] = art
        # Refresh x64dbg MCP visibility from the on-demand ensure outcome so
        # deep.json -> mcp doesn't leave ports stuck at False after launching.
        _dbg_ens = agent_result.get("dbg_ensure")
        if dynamic and isinstance(_dbg_ens, dict) and _dbg_ens.get("port"):
            _p = str(_dbg_ens["port"])
            _ports = dict(mcp.get("x64dbg_ports") or {})
            if not _dbg_ens.get("error"):
                _ports[_p] = True
                mcp["x64dbg"] = True
            mcp["x64dbg_ports"] = _ports
    except Exception as e:
        failures.append(f"agent:{e}")
        agent_result = None

    # Close the debugger before sealing the ETW stream. This captures any
    # target termination caused by debugger teardown, then lets the monitor's
    # run-scoped process identities drive the final descendant cleanup.
    if dynamic:
        try:
            from ..mcp.x64dbg_manager import teardown, keep_debugger
            if not keep_debugger():
                out["x64dbg_teardown"] = teardown()
        except Exception as e:
            out["x64dbg_teardown"] = {"error": str(e)[:150]}

    if debug_monitor_started:
        try:
            from ..debug_monitor import (cleanup_active_processes,
                                        stop_and_pull)
            debug_capture = stop_and_pull(
                cfg, debug_monitor_started, debug_monitor_dir,
                target_image=_debug_target_image(agent_result, sample_name))
            debug_capture["run_id"] = run_id
            debug_capture["cleanup"] = cleanup_active_processes(
                cfg, run_id, debug_capture.get("summary") or {})
            debug_capture["ok"] = bool(debug_capture.get("ok")
                                       and debug_capture["cleanup"].get("ok"))
            (debug_monitor_dir / "META.json").write_text(
                json.dumps(debug_capture, indent=2, default=str) + "\n",
                encoding="utf-8")
        except Exception as e:
            debug_capture = {"requested": True, "status": "failed",
                             "run_id": run_id,
                             "error": f"{type(e).__name__}: {str(e)[:240]}"}
            debug_monitor_dir.mkdir(parents=True, exist_ok=True)
            (debug_monitor_dir / "META.json").write_text(
                json.dumps(debug_capture, indent=2) + "\n", encoding="utf-8")
    if dynamic:
        out["debug_monitor"] = debug_capture
        if out.get("agent"):
            out["agent"]["debug_monitor"] = debug_capture
            if out.get("x64dbg_teardown") is not None:
                out["agent"]["x64dbg_teardown"] = out["x64dbg_teardown"]
        monitor_failure = _debug_monitor_failure(debug_capture)
        if monitor_failure:
            failures.append("debug_monitor:" + monitor_failure)

    # Capability outcomes are audited the same way for both engines.
    if agent_result:
        out["capability_census"] = agent_result.get("capability_census")
        for _tf in (agent_result.get("tool_failures") or []):
            if _tf not in failures:
                failures.append(_tf)

    if agent_result and agent_result.get("source") in ("llm_judge",
                                                        "static_deterministic"):
        # deep produced a real verdict (LLM or deterministic rules) — not a fallback
        fallback = False
    else:
        fallback = True
        if not out.get("agent"):
            out["agent"] = {"source": "deterministic_fallback",
                            "text": "agent unavailable on control plane"}
        # keep evidence-only summary so the pack is still useful
        try:
            if llm_client.available() and not dry_llm:
                pass  # agent already tried; fall through
        except Exception:
            pass

    # Verdict contract (RevAI handoff 2026-09-27 item 2): a deep dive that
    # produced NO verdict is not a successful stage. ok=True used to be
    # written unconditionally, so `truly_green: true` could sit next to
    # `verdict: null`. ok is now gated on a real verdict, and the flat
    # verdict/source/key_evidence fields are mirrored at the TOP level of
    # deep.json so a third-party consumer does not have to know they live
    # under `agent`.
    verdict_obj, verdict_label, no_verdict = _verdict_fields(
        (out.get("agent") or {}).get("verdict"))
    out.update({
        "verdict": verdict_label,
        "verdict_obj": verdict_obj,
        "source": (out.get("agent") or {}).get("source"),
        "confidence": (verdict_obj or {}).get("confidence"),
        "key_evidence": (verdict_obj or {}).get("key_evidence") or [],
        "llm_analysis": (out.get("agent") or {}).get("llm_analysis"),
        "tool_failures": failures,
        "capability_census": out.get("capability_census"),
        "no_verdict": no_verdict,
        "llm_roles": (out.get("agent") or {}).get("llm_roles"),
        "budget_exhausted": bool((out.get("agent") or {}).get("budget_exhausted")),
        "budget": (out.get("agent") or {}).get("budget"),
    })
    pack.write("deep", "deep.json", out)
    pack.write("deep", "META.json", stage_result(
        "deep", not no_verdict,
        error=(("deep stage produced no verdict"
                + (f" ({(out.get('agent') or {}).get('fallback_reason')})"
                   if (out.get("agent") or {}).get("fallback_reason") else ""))
               if no_verdict else None),
        summary=f"mcp={mcp} engine={engine} mode={mode} fallback={fallback}",
        engine=engine, mode=mode, fallback=fallback, tool_failures=failures,
        debug_monitor=debug_capture,
        verdict=verdict_label, no_verdict=no_verdict,
        budget_exhausted=out.get("budget_exhausted"),
        budget=out.get("budget"),
        elapsed_s=round(time.time() - t0, 1)))
    # surface the agent block so _report can source-tag correctly
    return {"ok": not no_verdict, "fallback": fallback,
            "error": (None if not no_verdict else
                      "deep stage produced no verdict"),
            "failures": failures, "mcp": mcp,
            "agent": out.get("agent"), "llm_analysis": out.get("llm_analysis"),
            "x64dbg": out.get("x64dbg"),
            "budget_exhausted": out.get("budget_exhausted"),
            "budget": out.get("budget")}


def _pull_unpack_artifact(cfg: dict, pack, prepass: dict | None,
                          *, local_sample_path: str | Path | None = None) -> dict | None:
    """Pull the x64dbg unpack dump from the VM into the pack (deep/x64dbg/).

    The dump is produced on the VM (C:\\samples\\<stem>_unpacked.exe); without
    this it would stay there and be lost to the evidence pack. Comparison runs
    HERE on the control plane after the pull (never a guest Malcat call).
    """
    if not isinstance(prepass, dict) or not prepass.get("ok"):
        return None
    vm_path = str(prepass.get("dump_path") or "")
    if not vm_path:
        return None
    name = vm_path.replace("/", "\\").rsplit("\\", 1)[-1]
    if not name:
        return None
    dest_dir = pack.stages["deep"] / "x64dbg"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / name
    try:
        scp_from(cfg, vm_path, dest)
        try:
            from ..debug.unpack import host_compare_pulled_artifact
            comparison = host_compare_pulled_artifact(
                local_sample_path, dest)
        except Exception as exc:
            comparison = {"performed_on": "control_plane_host",
                          "guest_malcat_called": False,
                          "error": f"{type(exc).__name__}: {str(exc)[:160]}"}
        return {"vm": vm_path, "local": f"deep/x64dbg/{name}",
                "bytes": dest.stat().st_size, "comparison": comparison}
    except Exception as e:
        return {"vm": vm_path, "error": f"pull: {str(e)[:150]}"}


def run_remote_pipeline(sample: Path, *, max_seconds: int = 150,
                        enable_pesieve: bool = False, enable_dynamic: bool = False,
                        dry_llm: bool = False,
                        enable_agentic_dbg: bool = False,
                        require_external_capture: bool = False,
                        mode: str = "agentic",
                        adaptive: bool = False,
                        idle_stop_seconds: int = 0,
                        stop_on: str = "network,file",
                        stop_on_settle: int = 20,
                        run_id: str | None = None,
                        dll_entry: str | None = None,
                        max_wall_seconds: float | None = None) -> dict:
    """Control-plane pipeline driver: SSH/HTTP to the VM + local LLM + local audit.

    DEFAULT = static-only (quick + deep + yara + report + audit). Dynamic is
    opt-in (enable_dynamic) and runs LAST, segregated, static_yara_wins.
    enable_agentic_dbg is independent: it gives the deep-dive agent the
    bounded x64dbg debug-loop tools (engine langgraph+dbg), without running
    the detonation phase.

    mode: "agentic" (default, RevAI agentic) or "static" (deterministic,
    RevAI scripted). dry_llm stays orthogonal.
    """
    from ..evidence import sha256_file, resolve_pack_mode
    from .. import audit as audit_mod
    from .. import yara_gen

    cfg = flare_cfg()
    sha = sha256_file(sample)
    # one authority decides which pack root this run owns (docs/internal/
    # DESIGN.md 1.2e: dbg/dynamic used to share the agentic root and overwrite
    # each other)
    try:
        pack_mode = resolve_pack_mode(mode, agentic_dbg=enable_agentic_dbg,
                                      dynamic=enable_dynamic)
    except ValueError as e:
        return {"sha": sha, "aborted": True, "error": str(e),
                "results": {"audit": {"truly_green": False,
                                       "aborted": True,
                                       "aborted_reason": str(e)}}}
    pack = EvidencePack(LOCAL_LOGS, sha, mode=pack_mode).ensure()
    run_id = run_nonce.normalize_run_id(run_id) if run_id else new_run_id()
    from ..evidence import archive_root_provenance_for_new_run
    archive_root_provenance_for_new_run(pack, run_id)
    (pack.root / "META.json").write_text(json.dumps({
        "sha256": sha, "mode": pack_mode, "pack_mode": pack_mode,
        "run_id": run_id, "status": "in_progress",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }, indent=2) + "\n", encoding="utf-8")

    # ---- RUN-LEVEL EXECUTION PLAN (fail fast, before any stage) -----------
    # Under `enforce` the clean marker is one-shot: a run that asks for two
    # executions (--dynamic + --agentic-dbg) used to half-execute — the debug
    # preflight consumed the marker, then dynamic was refused mid-run
    # (RevAI handoff 2026-09-27 item 1). Refuse up front, with one clear
    # message, and record the plan so audit.json states how many executions
    # the run intended.
    from .. import snapshot_gate as _gate
    _gate.reset_session()      # debug-session scope is per run, not per process
    # phase 5 (DESIGN.md section 7): every mode invokes guest-side analysis
    # tools, which may have been tampered with by a prior sample. Require the
    # operator-attested clean marker before invoking any of them.
    from .. import vm_gate as _vmgate
    gate_ok, blocker = _vmgate.require_clean_vm(
        cfg, mode=mode, agentic_dbg=enable_agentic_dbg, dynamic=enable_dynamic)
    if blocker:
        _vmgate.record_refusal(pack, blocker)
        print(f"[winre-remote] VM GATE: {blocker.get('reason')}", flush=True)
        for _step in blocker.get("how_to_clear") or []:
            print(f"[winre-remote]   -> {_step}", flush=True)
    plan = _gate.execution_plan(dynamic=enable_dynamic, debug=enable_agentic_dbg)
    write_execution_plan(pack, plan, run_id=run_id)
    results: dict = {"execution_plan": plan, "vm_gate": blocker}
    if not gate_ok or not plan.get("ok"):
        _msg = blocker.get("reason") if blocker else plan.get("error")
        print(f"[winre-remote] ABORT: {_msg}", flush=True)
        if blocker:
            for step in blocker.get("how_to_clear") or []:
                print(f"[winre-remote]   -> {step}", flush=True)
        results["aborted"] = True
        results["error"] = _msg
        # An audit must ALWAYS reflect the latest attempt: without this the
        # previous run's `truly_green: true` survived a refused run and the UI
        # showed a green section whose newest run never executed anything
        # (code audit 2026-09-28, HIGH).
        _aborted_audit = {
            "truly_green": False, "all_green": False, "quality_green": False,
            "aborted": True, "aborted_reason": _msg,
            "run_id": run_id,
            "execution_plan": plan,
            "unmet_expectations": [f"run aborted before any stage: {_msg}"],
            "checks": [], "fallback_stages": [], "failed_tools": [],
            "dynamic_conflict": False, "dynamic_blocked": False,
            "static_yara_wins": True, "static_verdict": None,
            "deep_verdict": None, "deep_verdict_source": None,
            "llm_roles": None, "dynamic_verdict": None,
            "snapshot_gate": {"mode": _gate.mode(),
                              "ok": bool(plan.get("ok")),
                              "detail": plan},
            "vm_gate": blocker,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        results["audit"] = _aborted_audit
        (pack.root / "audit.json").write_text(
            json.dumps(_aborted_audit, indent=2) + "\n", encoding="utf-8")
        (pack.root / "META.json").write_text(json.dumps({
            "sha256": sha, "mode": pack_mode, "engine_mode": mode,
            "pack_mode": pack_mode,
            "run_id": run_id, "aborted": True,
            "error": plan.get("error"),
            "truly_green": False,
            "execution_plan": plan,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }, indent=2) + "\n", encoding="utf-8")
        return {"sha": sha, "results": results, "aborted": True}

    # one clock probe per run: recorded as a diagnostic, never used for the
    # freshness decision (winre/run_nonce.py)
    clock = clock_skew_s(cfg)
    results["clock"] = clock

    # Stage under a unique run directory, then verify bytes before any tool,
    # debugger, or detonation stage can consume them.
    remote_path = _remote_staging_destination(sample, sha, run_id)
    try:
        staging = stage_remote_sample(cfg, sample, sha, run_id)
    except Exception as e:
        print(f"[winre-remote] ABORT: sample staging failed: {e}", flush=True)
        return _remote_staging_abort(pack, sha, run_id, str(e), remote_path)
    remote_sample = staging["remote_path"]
    pack.write("intake", "REMOTE-STAGING.json", {
        **staging,
        "verified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })
    results["staging"] = staging

    # ---- Canonical stage execution via winre.stage_core (DUAL-ORCH) ----
    from ..pipeline import _intake, _report
    from ..stage_core import STAGE_ORDER, record_stage_trace, run_stage_sequence
    _state: dict = {"abort": None, "audit": None}
    run_budget = RunBudget(max_wall_seconds, scope="remote_pipeline")

    def _r_budget_skip(stage: str, exc: Exception) -> dict:
        results["budget_exhausted"] = True
        err = f"wall-clock budget exhausted before {stage}: {exc}"
        rec = stage_result(stage, False, error=err,
                           reason_code="wall_clock_budget",
                           budget_exhausted=True, budget=run_budget.as_dict(),
                           elapsed_s=0)
        pack.write(stage, "META.json", rec)
        return {"ok": False, "error": err, "summary": "budget_exhausted"}

    def _r_intake() -> dict:
        intake = _intake(sample, pack)
        results["intake"] = intake
        return {"ok": not bool(intake.get("error")),
                "error": intake.get("error"),
                "summary": str(intake.get("sha256") or "")[:12]}

    def _r_quick() -> dict:
        if run_budget.expired():
            return _r_budget_skip("quick", BudgetExceeded(
                f"budget exhausted after {run_budget.elapsed():.1f}s",
                scope="quick"))
        results["quick"] = remote_quick(sample.name, pack, cfg,
                                        remote_sample=remote_sample,
                                        budget=run_budget)
        if results["quick"].get("budget_exhausted"):
            results["budget_exhausted"] = True
        if (not results["quick"].get("ok")
                and "staging identity:" in str(results["quick"].get("error") or "")):
            aborted = _remote_staging_abort(
                pack, sha, run_id, str(results["quick"].get("error")), remote_path)
            aborted["results"].update(results)
            aborted["results"]["staging"] = {
                **staging, "ok": False,
                "error": results["quick"].get("error"),
            }
            _state["abort"] = aborted
            return {"ok": False, "error": str(results["quick"].get("error"))}
        return {"ok": bool(results["quick"].get("ok", True)),
                "error": results["quick"].get("error")}

    def _r_deep() -> dict:
        if _state["abort"] is not None:
            return {"ok": True, "skipped": True, "summary": "aborted on staging identity"}
        if run_budget.expired():
            return _r_budget_skip("deep", BudgetExceeded(
                f"budget exhausted after {run_budget.elapsed():.1f}s",
                scope="deep"))
        results["deep"] = remote_deep(sample.name, pack, cfg, dry_llm, sha=sha,
                                      dynamic=enable_agentic_dbg, mode=mode,
                                      remote_sample=remote_sample,
                                      local_sample_path=sample.resolve(),
                                      run_id=run_id, budget=run_budget)
        if results["deep"].get("budget_exhausted"):
            results["budget_exhausted"] = True
        if (not results["deep"].get("ok")
                and "staging identity:" in str(results["deep"].get("error") or "")):
            aborted = _remote_staging_abort(
                pack, sha, run_id, str(results["deep"].get("error")), remote_path)
            aborted["results"].update(results)
            aborted["results"]["staging"] = {
                **staging, "ok": False,
                "error": results["deep"].get("error"),
            }
            _state["abort"] = aborted
            return {"ok": False, "error": str(results["deep"].get("error"))}
        return {"ok": bool(results["deep"].get("ok", True)),
                "error": results["deep"].get("error")}

    def _r_dynamic() -> dict:
        if _state["abort"] is not None:
            return {"ok": True, "skipped": True, "summary": "aborted on staging identity"}
        if not enable_dynamic:
            from ..evidence import mark_dynamic_not_requested
            out = mark_dynamic_not_requested(pack)
            return {"ok": not bool(out.get("error")),
                    "error": out.get("error"),
                    "skipped": True, "summary": "dynamic not requested"}
        results["dynamic"] = remote_dynamic(sample.name, sha, pack, cfg,
                                            max_seconds, enable_pesieve,
                                            adaptive=adaptive,
                                            idle_stop_seconds=idle_stop_seconds,
                                            stop_on=stop_on,
                                            stop_on_settle=stop_on_settle,
                                            clock=clock,
                                            remote_sample=remote_sample,
                                            run_id=run_id,
                                            require_external_capture=require_external_capture,
                                            dll_entry=dll_entry,
                                            budget=run_budget)
        return {"ok": bool(results["dynamic"].get("ok", True)),
                "error": results["dynamic"].get("error")}

    def _r_yara() -> dict:
        if _state["abort"] is not None:
            return {"ok": True, "skipped": True, "summary": "aborted on staging identity"}
        try:
            rep = yara_gen.generate_rules(pack.root, pack.stages["yara"])
            compile_failed = (rep.get("compiled") is False
                              or rep.get("sigma_valid") is False)
            yara_ok = not compile_failed
            err = None
            is_benign_stub = (
                rep.get("quality") == "stub"
                and rep.get("severity") == "informational"
            )
            if compile_failed:
                err = ("YARA compile failed: " + str(rep.get("compile_error"))[:200]
                       if rep.get("compiled") is False else
                       "Sigma YAML invalid: " + str(rep.get("sigma_error"))[:200])
            elif rep.get("empty_rule") and not is_benign_stub:
                err = "empty rule (no evidence)"
            # mirror the local path: an evidence-free rule is a fallback, so the
            # audit can see it (the remote writer previously omitted it entirely,
            # making `condition: false` rules invisible - code audit 2026-09-28)
            pack.write("yara", "META.json", stage_result(
                "yara", yara_ok, summary=f"rule={rep.get('rule_id')}",
                rule_id=rep.get("rule_id"),
                fallback=bool(rep.get("empty_rule")) and not is_benign_stub,
                quality=rep.get("quality"),
                severity=rep.get("severity"),
                compiled=rep.get("compiled"),
                compile_error=rep.get("compile_error"),
                sigma_valid=rep.get("sigma_valid"),
                sigma_error=rep.get("sigma_error"),
                match_condition=rep.get("match_condition"),
                rule_sha256=rep.get("rule_sha256"),
                error=err))
            results["yara"] = {"ok": yara_ok, "rule_id": rep.get("rule_id"),
                               "empty_rule": rep.get("empty_rule"),
                               "compiled": rep.get("compiled"),
                               "compile_error": rep.get("compile_error"),
                               "sigma_valid": rep.get("sigma_valid"),
                               "sigma_error": rep.get("sigma_error"),
                               "error": err}
            return {"ok": yara_ok, "error": err,
                    "summary": f"rule={rep.get('rule_id')}"}
        except Exception as e:
            results["yara"] = {"ok": False, "error": str(e)}
            return {"ok": False, "error": str(e)}

    def _r_report() -> dict:
        if _state["abort"] is not None:
            return {"ok": True, "skipped": True, "summary": "aborted on staging identity"}
        # Findings are finalized after enrichment and before report/export.
        results["findings"] = _findings.build(
            pack_mode, pack.root, sha=sha,
            evidence_dir=pack.stages["dynamic"], run_id=run_id,
            run_meta=results.get("dynamic"))
        if pack_mode == "dynamic":
            dynamic_stage = pack.read("dynamic", "STAGE.json") or {}
            dynamic_stage["findings"] = results["findings"]
            dynamic_stage["verdict"] = (results["findings"].get("verdict") or {}).get("level")
            pack.write("dynamic", "STAGE.json", dynamic_stage)
        from ..compose import compose_for_sample
        results["composite"] = compose_for_sample(
            sha, LOCAL_LOGS, pending={pack_mode: results["findings"]})
        results["composite"]["run_id"] = run_id
        (pack.root / "composite.json").write_text(
            json.dumps(results["composite"], indent=2, default=str) + "\n",
            encoding="utf-8")

        # Refresh YARA once findings/composite settle on benign/clean (static
        # mode runs _r_yara before _r_report writes findings.json, which would
        # otherwise emit severity=low + MSVC prologues on clean OS binaries).
        _final_lvl = str(
            (results["findings"].get("verdict") or {}).get("level")
            or results["composite"].get("level")
            or ""
        ).strip().lower()
        if _final_lvl in ("benign", "clean", "legitimate"):
            try:
                _y_prev = pack.read("yara", "META.json") or {}
                if _y_prev.get("severity") != "informational" or _y_prev.get("quality") != "stub":
                    _r_yara()
            except Exception:
                pass

        # report + audit + RevAI-contract reporting chain (local)
        results["report"] = _report(pack, sha, results["quick"],
                                    results.get("dynamic"), results["deep"],
                                    composition=results["composite"])

        # Stage manifests feed the audit's requested-source coverage gate.
        try:
            from ..manifest import write_pack_manifests
            results["artifact_manifests"] = write_pack_manifests(
                pack.root, run_id=run_id, sha256=sha, mode=pack_mode,
                dynamic_requested=enable_dynamic)
        except Exception as e:
            results["artifact_manifests"] = {
                "ok": False, "error": f"{type(e).__name__}: {str(e)[:200]}"}

        # Render and source-review the report before the final audit. Claim support
        # is part of the quality gate, so the report cannot be generated only after
        # the run has already been declared green.
        try:
            from ..reporting import generate_all
            results["reporting"] = generate_all(
                pack.root, review_claims=not dry_llm, budget=run_budget)
        except Exception as e:
            results["reporting"] = {"error": str(e)[:200]}
        report_ok = (bool(results["report"].get("ok", True))
                     if isinstance(results.get("report"), dict) else True)
        return {"ok": report_ok,
                "error": (None if report_ok else
                          "report carries no verdict (deep stage produced none)"),
                "summary": "findings+report+manifests"}

    def _r_audit() -> dict:
        if _state["abort"] is not None:
            return {"ok": True, "skipped": True, "summary": "aborted on staging identity"}
        audit_res = audit_mod.audit(pack.root, require_dynamic=enable_dynamic)
        if results.get("budget_exhausted") or run_budget.expired():
            audit_res["budget_exhausted"] = True
            audit_res["budget"] = run_budget.as_dict()
            unmet = list(audit_res.get("unmet_expectations") or [])
            unmet.append("wall-clock budget exhausted; remaining work was "
                         "stopped and the pack is partial")
            audit_res["unmet_expectations"] = unmet
            audit_res["truly_green"] = False
            audit_res["all_green"] = False
            audit_res["quality_green"] = False
        (pack.root / "audit.json").write_text(
            json.dumps(audit_res, indent=2) + "\n", encoding="utf-8")
        results["audit"] = audit_res
        _state["audit"] = audit_res
        return {"ok": bool(audit_res.get("truly_green", True)),
                "summary": f"truly_green={audit_res.get('truly_green')}"}

    _stage_trace: list[dict] = []
    run_stage_sequence(
        {
            "intake": _r_intake,
            "quick": _r_quick,
            "deep": _r_deep,
            "dynamic": _r_dynamic,
            "yara": _r_yara,
            "report": _r_report,
            "audit": _r_audit,
        },
        order=STAGE_ORDER,
        trace=_stage_trace,
        stop_on_error=False,
    )
    if _state["abort"] is not None:
        return _state["abort"]
    audit_res = _state["audit"] or {}
    try:
        record_stage_trace(pack.root, _stage_trace, run_id=run_id, mode=pack_mode, driver="remote")
    except Exception:
        pass
    try:
        from ..reporting import build_audit_report, build_evidence_bundle
        results["reporting"]["audit_report"] = build_audit_report(pack.root)
        results["reporting"]["evidence_bundle"] = build_evidence_bundle(pack.root)
    except Exception as e:
        results.setdefault("reporting", {})["finalize_error"] = str(e)[:200]

    # pack-level META: mode/engine/source for UI rows + publish paths
    try:
        _deep_meta = pack.read("deep", "META.json") or {}
        (pack.root / "META.json").write_text(json.dumps({
            "sha256": sha,
            "mode": pack_mode, "pack_mode": pack_mode,
            "run_id": run_id, "status": "completed",
            "engine": _deep_meta.get("engine"),
            "source": (results.get("report") or {}).get("source"),
            "phase": (results.get("report") or {}).get("phase"),
            "verdict": (results["composite"].get("level")
                        or audit_res.get("selected_verdict")
                        or audit_res.get("static_verdict")),
            "mode_verdict": audit_res.get("static_verdict"),
            "selected_verdict_source": (results.get("report") or {})
                                       .get("selected_verdict_source"),
            "budget_exhausted": bool(results.get("budget_exhausted")
                                     or run_budget.expired()),
            "budget": run_budget.as_dict(),
            "truly_green": audit_res["truly_green"],
            "unmet_expectations": audit_res.get("unmet_expectations") or [],
            "execution_plan": plan,
            "findings": results["findings"],
            "composite": results["composite"],
            "llm_roles": audit_res.get("llm_roles"),
            "clock_skew_s": (clock or {}).get("clock_skew_s"),
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass

    # Refresh the inventory after the audit, rendered reports and final pack
    # metadata exist, then seal that exact view into a case export if needed.
    try:
        from ..manifest import write_pack_manifests
        results["artifact_manifests"] = write_pack_manifests(
            pack.root, run_id=run_id, sha256=sha, mode=pack_mode,
            dynamic_requested=enable_dynamic)
    except Exception as e:
        results["artifact_manifests_final"] = {
            "ok": False, "error": f"{type(e).__name__}: {str(e)[:200]}"}

    # Build the DFIR export after all reports, audit and pack metadata are
    # complete and pinned to this run.
    results["case_pack"] = None
    if not results.get("dynamic") or results["dynamic"].get("ok"):
        try:
            from ..casepack import build_case
            results["case_pack"] = build_case(pack.root, sha, pack_mode)
        except Exception as e:
            results["case_pack"] = {"ok": False,
                                    "error": f"case pack: {str(e)[:200]}"}

    results["corpus_registry"] = None
    try:
        from .. import corpus_registry
        results["corpus_registry"] = corpus_registry.record_pipeline_run(
            sample,
            sha=sha,
            mode=pack_mode,
            run_id=run_id,
            outcome=("completed" if audit_res.get("all_green") else "failed"),
            logs_dir=pack.logs_dir,
            config={
                "driver": "remote",
                "mode": pack_mode,
                "dry_llm": dry_llm,
                "max_seconds": max_seconds,
                "enable_dynamic": enable_dynamic,
                "enable_agentic_dbg": enable_agentic_dbg,
                "dll_entry": dll_entry,
            },
        )
    except Exception as e:
        results["corpus_registry"] = {"ok": False,
                                      "error": f"corpus registry: {str(e)[:200]}"}

    # ---- final tool sweep: nothing keeps running after the pipeline ----
    results["cleanup"] = _final_sweep(cfg, dynamic=enable_dynamic,
                                      debug=enable_agentic_dbg)

    # Verdict line: never print a bare "unknown" that could be either a real
    # unknown verdict or a deep stage that produced nothing (RevAI handoff
    # item 6) — the two are different facts.
    _mode_verdict = (audit_res or {}).get("static_verdict")
    if _mode_verdict:
        _mode_vs = str(_mode_verdict)
    else:
        _mode_vs = ("none (deep stage produced no verdict)"
               if any("verdict" in str(u) for u in
                      (audit_res.get("unmet_expectations") or []))
               else "none")
    _selected_verdict = (results["composite"].get("level")
                         or audit_res.get("selected_verdict")
                         or _mode_vs)
    print(f"[winre-remote] {sha} verdict={_selected_verdict} "
          f"mode_verdict={_mode_vs} "
          f"dynamic={_dynamic_status_label(results.get('dynamic'))} "
          f"truly_green={audit_res['truly_green']}", flush=True)
    return {"sha": sha, "pack_mode": pack_mode, "run_id": run_id,
            "verdict": _selected_verdict,
            "results": results}


def _final_sweep(cfg: dict, *, dynamic: bool, debug: bool) -> dict:
    """Neat tool closure after a run: no sample, frida helper, or x64dbg GUI
    left alive on the VM. Idempotent, best-effort, never raises. Skipped
    entirely with WINRE_KEEP_DEBUGGER=1 (operator wants the session)."""
    from ..mcp.x64dbg_manager import teardown, keep_debugger
    out: dict = {"skipped": keep_debugger()}
    if out["skipped"]:
        return out
    try:
        if debug:
            out["x64dbg"] = teardown()
    except Exception as e:
        out["x64dbg_error"] = str(e)[:150]
    try:
        if dynamic:
            # catch detonation orphans (job-timeout survivors etc.) — the
            # job's own Kill-Stale handles the normal path; this is the net
            images = ["sample.exe", "frida-helper-64.exe", "frida-helper-32.exe",
                      "hollows_hunter.exe", "pe-sieve.exe", "fakenet.exe",
                      "Procmon64.exe", "Procmon.exe", "Procdump64.exe",
                      "x64dbg.exe", "x32dbg.exe"]
            cmd = " & ".join(f"taskkill /F /IM {i} /T 2>nul" for i in images)
            r = ssh_run(cfg, f"{cmd} & exit /b 0", timeout=60)
            out["process_sweep"] = r.returncode == 0
    except Exception as e:
        out["sweep_error"] = str(e)[:150]
    try:
        # SQL servers are kept alive across helpers during the run (reuse is
        # required: killing a server holding an open Ghidra project can roll
        # the project back). Close them only now, after all SQL usage.
        images = ["ghidrasql.exe", "idasql.exe"]
        cmd = " & ".join(f"taskkill /F /IM {i} /T 2>nul" for i in images)
        r = ssh_run(cfg, f"{cmd} & exit /b 0", timeout=60)
        out["sql_sweep"] = r.returncode == 0
    except Exception as e:
        out["sql_sweep_error"] = str(e)[:150]
    return out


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
    import argparse
    ap = argparse.ArgumentParser(description="WinRE control-plane driver")
    ap.add_argument("--version", action="version", version=f"%(prog)s {_winre_version()}")
    ap.add_argument("sample", type=Path)
# RevAI handoff item 9: 45s missed the DGA that 150s caught, so the
# cap is 150s and the window ends early via the behaviour gate.
    ap.add_argument("--max-seconds", type=int, default=150)
    ap.add_argument("--max-wall-seconds", type=float, default=None,
                    help="global wall-clock budget for the run (default 3600s/env)")
    ap.add_argument("--pesieve", action="store_true")
    ap.add_argument("--dynamic", action="store_true",
                    help="enable segregated dynamic phase (opt-in)")
    ap.add_argument("--agentic-dbg", action="store_true",
                    help="give the deep-dive agent bounded x64dbg tools "
                         "(engine langgraph+dbg; no detonation)")
    ap.add_argument("--dry-llm", action="store_true")
    ap.add_argument("--stop-on", default="network,file",
                    help="behaviour gate (RevAI handoff item 9): end the "
                         "window once the sample does something notable "
                         "and settles. Empty disables.")
    ap.add_argument("--stop-on-settle", type=int, default=20,
                    help="seconds to keep tracing after the gate fires")
    ap.add_argument("--mode", choices=["agentic", "static"], default="agentic",
                    help="deep-dive engine: agentic = LangGraph ReAct (RevAI "
                         "agentic); static = deterministic fixed-checklist, "
                         "no agentic analysis calls; report claim review still uses the configured LLM")
    ap.add_argument("--run-id", default=None,
                    help="parent execution ID (RevAI remote-driver integration)")
    ap.add_argument("--require-external-capture", action="store_true",
                    help="require the REMnux passive sensor before detonation; "
                         "used by the integrated RevAI path")
    ap.add_argument("--dll-entry", default=None,
                    help="DLL export name or ordinal to invoke via rundll32 during --dynamic (ignored for EXE)")
    ap.add_argument("--publish", action="store_true",
                    help="publish sanitized case to docs/case-studies/<mode>/<sha>/")
    args = ap.parse_args()
    if not args.sample.is_file():
        print(f"ERROR: sample not found: {args.sample}", file=sys.stderr)
        return 2
    import os as _os
    enable_dynamic = args.dynamic or _os.environ.get(
        "WINRE_ENABLE_DYNAMIC", "").strip().lower() in ("1", "true", "yes")
    enable_agentic_dbg = args.agentic_dbg or _os.environ.get(
        "WINRE_AGENTIC_DBG", "").strip().lower() in ("1", "true", "yes")
    res = run_remote_pipeline(args.sample, max_seconds=args.max_seconds,
                              enable_pesieve=args.pesieve,
                              enable_dynamic=enable_dynamic, dry_llm=args.dry_llm,
                              enable_agentic_dbg=enable_agentic_dbg,
                              mode=args.mode,
                              adaptive=False,
                              idle_stop_seconds=0,
                               stop_on=getattr(args, "stop_on", "network,file"),
                               stop_on_settle=getattr(args, "stop_on_settle", 20),
                              run_id=args.run_id,
                              require_external_capture=args.require_external_capture,
                              dll_entry=getattr(args, "dll_entry", None),
                              max_wall_seconds=args.max_wall_seconds)
    if res.get("aborted"):
        # fail fast BEFORE anything executed (execution plan over budget)
        return 2
    if args.publish:
        from ..evidence import EvidencePack
        from ..reporting import publish_case
        # LOCAL_LOGS, NOT pipeline.LOGS_DIR: this run just created its pack
        # under LOCAL_LOGS, so publishing looked in a different root and
        # either failed or published somebody else's pack (code audit
        # 2026-10-06).
        _pub_mode = res.get("pack_mode") or args.mode
        pub = publish_case(
            EvidencePack(LOCAL_LOGS, res["sha"], mode=_pub_mode).root,
            mode=_pub_mode)
        print(f"[winre-remote] published {pub['dest']}", flush=True)
    return 0 if res["results"]["audit"]["truly_green"] else 1

