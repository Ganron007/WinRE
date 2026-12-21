#!/usr/bin/env python3
"""snapshot_gate.py — VM snapshot-restore gate for WinRE.

Three layers, per the 2026-09-03 design:

L1  In-VM clean marker. `C:\\WinRE\\.clean_snapshot` is restored with the
    pristine snapshot and consumed at an execution site. It prevents ordinary
    repeated runs, but it is guest-writable and is NOT a trust anchor: sample
    code may recreate it.

L2  Hypervisor auto-restore: REMOVED, deliberately not a feature.
    Restoring is an OPERATOR action and stays outside the product (operator
    directive 2026-10-06). Hypervisor settings are report-only.

L3  Control-plane VM-state ledger + operator attestation (the independent
    enforcement input). The VM is ONE shared resource, so state is global
    (`internal/_vm_state.json` on the control plane), never per-sha.
    `restored` / `verified_clean` = clean; `detonated` / `debugged` = dirty.
    Enforce mode requires BOTH a present guest marker AND a clean ledger.
    The ledger remains dirty if guest code recreates the marker; only an
    operator action from the control plane can attest a restore. Missing or
    unreadable ledger state fails closed.

Modes (WINRE_SNAPSHOT_GATE):
    enforce (DEFAULT) — one execution per clean restore; an over-budget
                        run is refused BEFORE any stage runs.
    observe           — execution budget is advisory, but the separate
                        pipeline trust gate still requires clean state.
    off               — execution-budget gate inert; pipeline trust gate
                        remains active (ledger still written).
    Anything else     — FAILS CLOSED to enforce: a typo must never be
                        able to weaken enforcement.

Deterministic spine only — the gate is NEVER an agentic decision.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import time
from pathlib import Path

from .envfile import load_dotenv  # noqa: F401  (ensures .env is loaded)
from .remote_driver import REPO, flare_cfg, ssh_run

MARKER = os.environ.get("WINRE_SNAPSHOT_MARKER", r"C:\WinRE\.clean_snapshot")
# This is deliberately outside the configurable evidence root. `internal/` is
# gitignored and excluded by `ops/sync_to_flare.ps1`, so snapshot restore and
# guest-side evidence writes cannot roll back or rewrite the control-plane gate.
LEDGER = REPO / "internal" / "_vm_state.json"
CLEAN_ACTIONS = ("restored", "verified_clean")
DIRTY_ACTIONS = ("detonated", "debugged")


def mode() -> str:
    """Resolve the gate mode. FAIL CLOSED on anything we do not understand.

    A typo must never weaken enforcement: `WINRE_SNAPSHOT_GATE=true` used to
    fall back to `observe`, which silently disabled the marker, the budget and
    the audit gate check (code audit 2026-09-28, CRITICAL). Unknown -> enforce.
    """
    m = os.environ.get("WINRE_SNAPSHOT_GATE", "enforce").strip().lower()
    if m not in ("observe", "enforce", "off"):
        print(f"[snapshot_gate] ERROR unknown WINRE_SNAPSHOT_GATE={m!r} "
              f"(expected observe|enforce|off) - FAILING CLOSED to enforce",
              flush=True)
        return "enforce"
    return m


# Debug-execution session scope: the FIRST debug preflight in this process
# consumes the marker; later debug calls in the SAME run are allowed against
# the in-memory flag (the VM is already dirty from call #1).
#
# This state must never outlive a run: a long-lived host process (the Flask
# console) that debugged sha X once would otherwise allow a SECOND run of the
# same sha with no marker probe and no consume - i.e. execution straight off
# an armed, freshly restored snapshot (code audit 2026-09-28, HIGH). Every
# driver therefore calls reset_session() before the first execution site.
_debug_consumed: set = set()


def reset_session() -> None:
    """Forget debug-session scope. Called at the start of every pipeline run."""
    _debug_consumed.clear()


# --- run-level execution plan (RevAI handoff 2026-09-27, item 1) --------------
# Under `enforce` the clean marker is a
# one-shot: the first execution consumes it, so ONE clean restore buys
# exactly ONE execution. A run that asks for two (`--dynamic` +
# `--agentic-dbg`) used to half-execute — debug consumed the marker, then
# dynamic was refused mid-run. The plan is computed BEFORE any stage runs so
# the driver can fail fast with one clear message, and it is recorded in the
# pack (`execution_plan.json` → `audit.json`) so a third party can see how
# many executions the run intended.
def execution_plan(*, dynamic: bool = False, debug: bool = False) -> dict:
    """How many VM executions does this run intend, and can the gate honor it?

    No I/O: pure function of (requested flags, gate mode, hypervisor config).
    `budget` is the number of executions the current posture allows per clean
    restore — 1 for `enforce`, and unlimited when the gate is not enforcing.
    """
    m = mode()
    hc = hypervisor_cfg()
    sites: list[str] = []
    if debug:
        sites.append("debug")        # agentic-dbg: x64dbg executes the sample
    if dynamic:
        sites.append("dynamic")      # detonation: FakeNet/Procmon/Frida
    requested = len(sites)
    if m != "enforce":
        budget, why = requested, f"gate={m} (advisory — no execution budget)"
    else:
        # Unconditional. It USED to be `budget = requested` whenever a
        # hypervisor was configured, on the theory that auto-restore
        # re-armed the marker per execution. That re-arming is not a
        # product feature (operator directive 2026-10-06): it moves the
        # "this VM is clean again" decision out of the operator's hands.
        budget, why = (1 if requested else 0), (
            "gate=enforce: the clean marker is one-shot, so exactly 1 "
            "execution per clean restore. Restoring the snapshot is an "
            "OPERATOR action - WinRE never reverts the VM for you.")
    plan = {
        "gate_mode": m,
        "auto_restore": False,
        "auto_restore_note": "not a product capability: WinRE never "
                             "reverts the VM; restore the snapshot "
                             "yourself between executions",
        "hypervisor": (hc or {}).get("hypervisor"),
        "execution_sites": sites,
        "executions_requested": requested,
        "executions_available": budget,
        "budget_rationale": why,
        "ok": requested <= budget,
    }
    if not plan["ok"]:
        plan["error"] = (
            f"this run requests {requested} VM executions "
            f"({' + '.join(sites)}) but the current posture allows {budget}: "
            f"{why}. Restore the snapshot between them and run them as "
            f"separate runs (--dynamic … restore … --agentic-dbg). "
            f"WINRE_SNAPSHOT_GATE=observe is for deliberate benign test loops "
            f"only. WinRE never restores snapshots automatically; after each "
            f"restore, verify the marker and attest verified_clean from the "
            f"separate control plane.")
    return plan


def _enc(ps: str) -> str:
    return base64.b64encode(ps.encode("utf-16-le")).decode("ascii")


def _ssh_ps(cfg: dict, script: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return ssh_run(cfg, f"powershell -NoProfile -EncodedCommand {_enc(script)}",
                   timeout=timeout)


# --- L1: marker -------------------------------------------------------------

def _on_vm_repo_root() -> Path | None:
    """This process's repo root when it runs ON the VM, else None.

    Reads the same marker file the SSH path would check, locally - so a
    VM-local run is not blocked by its own gate. Mirrors
    winre/vm_gate.py::on_vm_repo_root(); if that one changes, change this.

    Returning None on the control plane is the important half: the checkout
    there is elsewhere, and answering for the wrong machine would silently
    authorise an execution on a dirty VM.
    """
    try:
        here = Path(__file__).resolve().parents[1]
    except (NameError, OSError):
        return None
    return here if str(here).upper() == str(_VM_REPO_ROOT).upper() else None


_VM_REPO_ROOT = Path("C:/WinRE")


def _local_marker_path(local: Path) -> Path:
    """Where the marker file actually is, when this process runs ON the VM.

    MARKER defaults to the absolute VM path `C:\\WinRE\\.clean_snapshot`, so it
    is already correct on the VM - building `local / MARKER` from it produced
    `C:/STUDY/.../C:\\WinRE\\.clean_snapshot`, an invalid path that always
    looked absent. Only a marker overridden to a RELATIVE name has to be
    resolved against the repo root.
    """
    p = Path(MARKER)
    return p if p.is_absolute() else (local / p.name)


def marker_exists(cfg: dict | None = None, timeout: int = 45) -> bool | None:
    """True/False per the VM; None when SSH/marker probe fails."""
    # Running ON the VM, the marker is a local file; SSHing to reach it is
    # ssh-to-self with an empty hostname, which times out - and this returns
    # None, so gate_status() reports "VM unreachable" and blocks a run on a VM
    # whose marker is sitting right there. winre/vm_gate.py::_probe fixed this
    # for the VM gate; this is the same defect in the other gate, and the two
    # disagreeing about whether a VM is clean is the worst possible outcome.
    local = _on_vm_repo_root()
    if local is not None:
        return _local_marker_path(local).is_file()
    cfg = cfg or flare_cfg()
    try:
        p = _ssh_ps(cfg, f"Test-Path -LiteralPath '{MARKER}'", timeout=timeout)
        out = (p.stdout or "").strip().lower()
        if p.returncode == 0 and out in ("true", "false"):
            return out == "true"
    except Exception:
        pass
    return None


def consume_marker(cfg: dict | None = None, timeout: int = 45) -> bool | None:
    """Delete the marker iff present; True=consumed, False=absent, None=unknown."""
    # Same rule as marker_exists: on the VM the marker is a local file, so the
    # delete is a local delete. SSHing to reach it is ssh-to-self, which fails -
    # and a failed consume reads as "not consumed", so a VM-local execution
    # would not be recorded and the next run would reuse the same clean state.
    local = _on_vm_repo_root()
    if local is not None:
        p = _local_marker_path(local)
        if not p.is_file():
            return False
        try:
            p.unlink()
            return True
        except OSError:
            return None
    cfg = cfg or flare_cfg()
    try:
        p = _ssh_ps(cfg, f"if (Test-Path -LiteralPath '{MARKER}') "
                         f"{{ Remove-Item -LiteralPath '{MARKER}' -Force; 'consumed' }} "
                         f"else {{ 'absent' }}", timeout=timeout)
        out = (p.stdout or "").strip().lower()
        if p.returncode == 0 and out in ("consumed", "absent"):
            return out == "consumed"
    except Exception:
        pass
    return None


def create_marker(cfg: dict | None = None, timeout: int = 45) -> bool:
    """One-time setup helper: create the marker (run BEFORE taking the snapshot).

    Content is audit-only (`created` + `boot_epoch`); the gate contract stays
    presence-based so pre-existing empty markers remain valid.
    """
    local = _on_vm_repo_root()
    if local is not None:
        # On the VM this is a local file write. Run the same shape of content so
        # a locally-armed marker and an SSH-armed one are indistinguishable.
        try:
            boot = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime"
                 ".ToString('o')"],
                capture_output=True, text=True, timeout=30)
            created = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "(Get-Date -Format o)"],
                capture_output=True, text=True, timeout=30)
            v = (f"created={created.stdout.strip()};"
                 f"boot_epoch={boot.stdout.strip()}")
            p = _local_marker_path(local)
            p.write_text(v, encoding="ascii")
            return p.is_file()
        except Exception:
            return False
    cfg = cfg or flare_cfg()
    p = _ssh_ps(cfg, "$boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime; "
                     f"$v='created=' + (Get-Date -Format o) + ';boot_epoch=' + $boot.ToString('o'); "
                     f"Set-Content -LiteralPath '{MARKER}' -Value $v -Encoding ASCII; "
                     f"Test-Path -LiteralPath '{MARKER}'", timeout=timeout)
    return (p.stdout or "").strip().lower() == "true"


# --- L3: global ledger --------------------------------------------------------

def vm_state() -> dict:
    try:
        d = json.loads(LEDGER.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {"ledger_error": "not an object"}
    except FileNotFoundError:
        return {"ledger_error": "missing"}
    except Exception as e:
        return {"ledger_error": f"unreadable: {type(e).__name__}: {e}"}


def record(action: str, *, sha: str = "", detail: str = "") -> dict:
    if action not in CLEAN_ACTIONS + DIRTY_ACTIONS:
        raise ValueError(f"bad action: {action}")
    st = {"last_action": action, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                      time.gmtime()),
          "sha": sha, "detail": detail, "gate_mode": mode(),
          "persisted": True}
    tmp = LEDGER.with_name(f"{LEDGER.name}.{os.getpid()}.{time.time_ns()}.tmp")
    try:
        LEDGER.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(st, indent=2) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, LEDGER)
    except Exception as e:
        st["persisted"] = False
        st["persist_error"] = f"{type(e).__name__}: {e}"
        try:
            tmp.unlink()
        except OSError:
            pass
    return st


def ledger_clean() -> bool:
    return vm_state().get("last_action") in CLEAN_ACTIONS


def attest(action: str, *, sha: str = "", verify_marker: bool = True) -> dict:
    """HITL attestation (UI button / CLI). Next execution dirties the ledger.

    In any active mode, a `verified_clean` attestation is only accepted when
    the marker probe agrees (None/False → refused) — the operator's claim
    must match the VM's fact.
    """
    if _on_vm_repo_root() is not None:
        return {"ok": False, "error": "clean-state attestation must be made "
                "from the separate control plane; a guest-local ledger is not "
                "an independent trust boundary"}
    if action not in CLEAN_ACTIONS:
        return {"ok": False, "error": f"action must be one of {CLEAN_ACTIONS}"}
    m = mode()
    if m == "off":
        return {"ok": False, "error": "gate is off (WINRE_SNAPSHOT_GATE=off)"}
    marker = marker_exists() if (verify_marker and action == "verified_clean") \
        else None
    if action == "verified_clean" and marker is not True:
        return {"ok": False,
                "error": "marker probe does not confirm clean "
                         f"(marker={marker}) — restore the snapshot first",
                "marker": marker}
    st = record(action, sha=sha,
                detail="attested" + ("" if marker is not True
                                     else " (marker verified)"))
    if not st.get("persisted"):
        return {"ok": False, "error": "control-plane ledger write failed; "
                "clean state was not recorded", "state": st, "marker": marker}
    return {"ok": True, "state": st, "marker": marker}


# --- L2 (REMOVED): hypervisor auto-restore -------------------------------
# Deliberately not a product capability. Reverting the VM re-arms the
# one-shot clean marker, which would let one run execute the sample many
# times with no operator deciding the VM was clean again. Restoring a
# snapshot is an operator action (operator directive 2026-10-06).
# hypervisor_cfg() below is report-only and exists purely so `gate status`
# can say so out loud.
# -------------------------------------------------------------------------

DEFAULT_SNAPSHOT = "GOLD-2026-11-30"


def hypervisor_cfg() -> dict | None:
    """Report-only. WinRE does NOT revert snapshots (operator directive).

    Kept so `gate status` can tell an operator who left these variables in
    their .env that they buy no automatic restore and no extra execution
    budget - silence would let them believe enforcement is weaker than it
    is. Nothing in this module acts on it.
    """
    hv = os.environ.get("WINRE_HYPERVISOR", "").strip().lower()
    vmp = os.environ.get("WINRE_VM_PATH", "").strip()
    snap = os.environ.get("WINRE_SNAPSHOT", "").strip()
    if hv in ("vmware", "vbox") and vmp and snap:
        return {"hypervisor": hv, "vm_path": vmp, "snapshot": snap,
                "product_capability": False,
                "note": "reported for visibility only - WinRE never "
                        "reverts the VM. Restoring the snapshot is an "
                        "OPERATOR action, and it buys no extra execution "
                        "budget."}
    return None


def snapshot_name() -> str:
    """Resolve configured clean baseline snapshot label for UI/restore hints."""
    hc = hypervisor_cfg()
    if hc and hc.get("snapshot"):
        return str(hc["snapshot"])
    env = os.environ.get("WINRE_SNAPSHOT", "").strip()
    return env or DEFAULT_SNAPSHOT


# --- preflight (the one call sites use) ---------------------------------------

def gate_status(cfg: dict | None = None, *, probe: bool = True) -> dict:
    """Full gate picture for UI/CLI/audit.

    Enforce semantics: both independent latches must agree. The marker is on
    the guest and can be recreated by sample code; the control-plane ledger
    cannot be reset by snapshot restore or guest marker manipulation. A restore
    therefore needs an explicit operator attestation after the marker probe.
    Observe mode: everything allowed, all recorded.
    """
    m = mode()
    hc = hypervisor_cfg()
    marker = marker_exists(cfg) if (probe and m != "off") else None
    state = vm_state()
    clean_ledger = state.get("last_action") in CLEAN_ACTIONS
    if m == "off":
        blocked, reason = False, "gate off"
    elif not probe:
        blocked, reason = (m == "enforce"), (
            "marker not probed; cannot assert clean" if not clean_ledger else
            "ledger attested clean; marker not probed")
    elif marker is True and clean_ledger:
        blocked, reason = False, (
            "armed (marker present; control-plane ledger attested clean)")
    elif marker is True and not clean_ledger:
        blocked, reason = (m == "enforce"), (
            "marker is present but the control-plane ledger is not attested "
            f"clean (last_action={state.get('last_action')!r}); restore the "
            "snapshot, then attest verified_clean from the control plane")
    elif marker is None and not hc:
        blocked, reason = (m == "enforce"), "VM unreachable / marker unknown"
    else:
        blocked, reason = (m == "enforce"), "VM dirty (no clean marker)"
    return {"mode": m, "marker": marker, "vm_state": state,
            "ledger_clean": clean_ledger, "hypervisor": hc,
            "snapshot": snapshot_name(),
            "blocked": blocked, "reason": reason,
            "marker_path": MARKER}


def preflight(kind: str, *, sha: str = "", cfg: dict | None = None,
              consume: bool = True) -> dict:
    """Gate check before executing anything on the VM (detonation or debug).

    Enforce-mode contract: `allowed=True` is returned ONLY when the control-
    plane ledger and guest marker were clean at preflight, the marker was
    consumed this call, and the dirty ledger update persisted. A consume that
    reports absent/unknown fails closed.
    """
    cfg = cfg or flare_cfg()
    m = mode()
    hc = hypervisor_cfg()
    action_taken = None
    consumed = None
    gate = None
    if m == "enforce" and _on_vm_repo_root() is not None:
        return {"allowed": False, "gate": {
            "mode": m, "blocked": True,
            "reason": "execution preflight requires an independent "
                      "control-plane ledger; use the remote driver"},
            "action": None, "consumed": None,
            "error": "snapshot gate: this guest-local process cannot verify "
                     "the independent control-plane ledger"}
    # NOTE: there is deliberately NO auto-restore branch here. An earlier
    # version reverted the snapshot from inside preflight() whenever
    # WINRE_HYPERVISOR/VM_PATH/SNAPSHOT were set. That made the product
    # re-arm its own one-shot clean marker, so a single run could execute
    # the sample repeatedly with nobody deciding the VM was clean again.
    # Snapshot restore is an OPERATOR action and stays outside the product
    # (operator directive 2026-10-06).
    if True:
        # debug calls in this same process already consumed the marker for
        # this sha: the VM is dirty from call #1, but this agent run's
        # trajectory continues against the SAME dirty session — allow it.
        if m == "enforce" and kind == "debug" and consume \
                and sha in _debug_consumed:
            consumed = "session"
        else:
            st = gate_status(cfg)
            blocked = st["blocked"] and m == "enforce"
            if blocked:
                # refusal consumes nothing — ledger stays an honest trail
                return {"allowed": False, "gate": st, "action": None,
                        "consumed": None,
                        "error": f"snapshot gate: {st['reason']}"}
            if m == "enforce" and consume:
                consumed = consume_marker(cfg)
                if consumed is not True:
                    return {"allowed": False, "gate": st, "action": None,
                            "consumed": consumed,
                            "error": "snapshot gate: marker consume not "
                                     f"confirmed ({consumed})"}
                if kind == "debug":
                    _debug_consumed.add(sha)
    if m != "off":
        st = record("detonated" if kind == "dynamic" else "debugged", sha=sha,
                    detail=action_taken or "gate pass")
        if m == "enforce" and not st.get("persisted"):
            gate = gate_status(cfg, probe=False)
            gate["blocked"] = True
            gate["reason"] = "control-plane dirty-state ledger could not be persisted"
            return {"allowed": False, "gate": gate, "action": None,
                    "consumed": consumed,
                    "error": "snapshot gate: control-plane dirty-state "
                             "ledger could not be persisted; execution refused"}
    # coherent post-decision status: blocked=False is the truth here
    gate = gate_status(cfg, probe=False)
    gate["blocked"] = False
    gate["reason"] = ("executing" if not action_taken
                      else f"executing (marker {consumed})")
    return {"allowed": True, "gate": gate, "action": action_taken,
            "consumed": consumed, "error": None}


if __name__ == "__main__":
    import argparse
    try:
        from . import __version__ as _VER
    except ImportError:
        try:
            from winre import __version__ as _VER
        except ImportError:
            _VER = "1.0.0"
    ap = argparse.ArgumentParser(description="WinRE snapshot gate")
    ap.add_argument("--version", action="version", version=f"%(prog)s {_VER}")
    ap.add_argument("cmd", choices=["status", "attest", "marker-create", "plan"])
    ap.add_argument("--action", default="restored",
                    choices=["restored", "verified_clean"])
    ap.add_argument("--sha", default="")
    ap.add_argument("--dynamic", action="store_true",
                    help="plan: count a detonation execution")
    ap.add_argument("--agentic-dbg", action="store_true",
                    help="plan: count a debugger execution")
    a = ap.parse_args()
    if a.cmd == "status":
        print(json.dumps(gate_status(), indent=2))
    elif a.cmd == "plan":
        plan = execution_plan(dynamic=a.dynamic, debug=a.agentic_dbg)
        print(json.dumps(plan, indent=2))
        raise SystemExit(0 if plan["ok"] else 1)
    elif a.cmd == "attest":
        result = attest(a.action, sha=a.sha)
        print(json.dumps(result, indent=2, default=str))
        raise SystemExit(0 if result.get("ok") else 1)
    else:
        print(json.dumps({"marker_created": create_marker()}, indent=2))
