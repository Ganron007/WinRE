r"""analysis.py - the CONTROL-PLANE half of the old _post_pull_enrich.

Phase 3 of docs/internal/DESIGN.md.

`orchestrator._post_pull_enrich` used to run everything - tshark enrich,
beacon analysis, the Procmon persistence catalog, the emulation diff - inside
the orchestrator process. In remote mode that process runs ON THE FLAREVM, via
`ssh flare "python orchestrator.py --mode local ..."`. So every one of those
analyses executed on a box that had just run the sample, whose Python, tshark
and libraries are all fair game for a sample that wanted to tamper with its own
analysis environment.

The rule is: THE VM IS AN EVIDENCE PRODUCER AND NOTHING ELSE.

Split:
  * host-side (this module) - pcap enrich, beacon analysis, Procmon catalog,
    emulation diff. Pure Python over pulled files plus tshark on the host.
  * VM-side (stays in orchestrator) - process snapshots and memory capture
    only. WinDbg dump triage runs here against pulled files. Ntdll integrity
    interpretation remains deferred until its reference can be collected and
    checked off-box.

The orchestrator records what it deferred so a reader can see the analysis ran
elsewhere rather than never ran.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

from .process_util import run_bounded


def _tool(dyn_dir: Path, name: str) -> Path | None:
    """Find an analysis tool by name.

    Looks in the pulled pack first (a packed copy wins), then the repo's `tools/`
    and `winre/` directories. The `winre/` entry is not redundant: the
    host-side analysis tools - enrich_pcap_tshark, pcap_beacon, emu_diff,
    procmon_post - all live in `winre/`, and looking only in `tools/` made
    enrich_pcap skip every single run with "not found" while tshark was
    installed and the pcaps were sitting right there.
    """
    repo = Path(__file__).resolve().parents[1]
    for cand in (dyn_dir.parents[1] / "tools" / name,
                 dyn_dir.parents[0] / "tools" / name,
                 repo / "tools" / name,
                 repo / "winre" / name,
                 repo / name):
        if cand.is_file():
            return cand
    return None


def enrich_pcap(dyn_dir: Path, budget=None) -> dict:
    """tshark enrichment of the pulled pcaps. Runs here, where tshark is OUR
    tshark - not the VM's, which the sample could have replaced."""
    if not any((dyn_dir / rel).is_dir() for rel in
               ("network_raw", "off_box/network_raw")):
        return {"skipped": True, "reason": "no guest or off-box network capture pulled"}
    exe = shutil.which("tshark") or shutil.which("tshark.exe")
    if not exe:
        return {"skipped": True,
                "reason": "tshark is not installed on the analysis host"}
    script = _tool(dyn_dir, "enrich_pcap_tshark.py") or (
        Path(__file__).resolve().parents[1] / "tools" / "enrich_pcap_tshark.py")
    if not script.is_file():
        return {"skipped": True, "reason": "enrich_pcap_tshark.py not found"}
    try:
        from .budget import BudgetExceeded
        timeout = budget.cap_timeout(300, scope="enrich_pcap") if budget else 300
    except BudgetExceeded as exc:
        return {"ok": False, "status": "budget_exhausted",
                "reason_code": "wall_clock_budget", "error": str(exc)}
    try:
        repo_root = Path(__file__).resolve().parents[1]
        r = run_bounded(
            [sys.executable, "-m", "winre.enrich_pcap_tshark", str(dyn_dir)],
            timeout=timeout,
            cwd=str(repo_root),
        )
        try:
            intel = json.loads((dyn_dir / "network_intel.json").read_text(
                encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            intel = {}
        return {"ok": bool(r.returncode == 0 and intel.get("ok")),
                "status": intel.get("status") or
                         ("failed" if r.returncode else "unknown"),
                "reason_code": intel.get("reason_code"),
                "error": intel.get("error") or
                         ((r.stderr or r.stdout or "tshark enrichment failed")[-400:]
                          if r.returncode else None),
                "rc": r.returncode, "stdout": (r.stdout or "")[-400:],
                "host": "control-plane"}
    except Exception as e:
        return {"error": str(e)[:200]}


def beacon(dyn_dir: Path, budget=None) -> dict:
    try:
        from winre.pcap_beacon import analyze_pcaps
        return analyze_pcaps(dyn_dir, budget=budget)
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:160]}"}


def procmon_catalog(dyn_dir: Path, budget=None) -> dict:
    """Procmon's persistence catalog. Note the counts are window-wide totals
    for the whole VM - see winre.findings, which is the consumer that keeps
    them labelled as such."""
    if not (dyn_dir / "procmon.csv").is_file():
        return {"skipped": True, "reason": "no procmon.csv pulled"}
    try:
        from winre.procmon_post import build_procmon_report
        return build_procmon_report(dyn_dir, budget=budget)
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:160]}"}


def emulation_diff(dyn_dir: Path) -> dict:
    try:
        from winre.emu_diff import compare
        return compare(dyn_dir)
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:160]}"}


def analyst_next(dyn_dir: Path) -> dict:
    """ANALYST-NEXT.md + analyst_next.json — the human next-steps checklist.

    Moved off the VM. It is pure enumeration over files already on disk, so a
    box that has just executed the sample has no business producing it. It is
    also NOT a verdict: it lists what was collected and what a human still has
    to do, and `analyst_only` items must never be reported as complete.

    This used to run on the VM via `from winre.emit_analyst_next import emit`,
    which was a name that never existed — so every run recorded an ImportError
    and produced nothing. `winre/tests/test_off_vm_split.py` now pins both the
    import and the host-side wiring so that cannot regress.
    """
    try:
        from winre.emit_analyst_next import emit
        return emit(dyn_dir)
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:160]}"}


def windbg_dump(dyn_dir: Path) -> dict:
    """Analyze a pulled Bucket-1 MDMP dump here; never use a guest debugger."""
    try:
        from winre.windbg_post import analyze_dump
        return analyze_dump(dyn_dir)
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:160]}"}


def ntdll_integrity_check(dyn_dir: Path) -> dict:
    """Run passive off-box ntdll verification against pulled memory dumps."""
    try:
        from winre.windbg_post import ntdll_integrity_off_vm
        return ntdll_integrity_off_vm(dyn_dir)
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:160]}"}


def ensure_host_dump_analysis(dyn_dir: Path, budget=None) -> dict:
    """Run host cdb analysis + ntdll check when cdb exists and an MDMP dump is
    present. Used by analysis.run AND by report rebuilds."""
    try:
        from winre import windbg_post
    except Exception as e:
        return {"ok": False, "error": str(e)[:160]}
    try:
        cdb = windbg_post.local_cdb()
        if cdb is None:
            return {"ok": False, "skipped": "no cdb.exe on this host"}
        dumps = windbg_post.find_dumps(dyn_dir)
        if not dumps:
            return {"ok": False, "skipped": "no Bucket-1 MDMP minidump found"}
        timeout = 300
        if budget is not None:
            from .budget import BudgetExceeded
            try:
                timeout = max(30, int(min(300, budget.cap_timeout(
                    300, scope="windbg_dump"))))
            except BudgetExceeded as exc:
                return {"ok": False, "status": "budget_exhausted",
                        "reason_code": "wall_clock_budget", "error": str(exc)}
        wb = windbg_post.analyze_dump(dyn_dir, dump=dumps[0].name,
                                      timeout=timeout)
        nt = windbg_post.ntdll_integrity_off_vm(dyn_dir, dump=dumps[0].name,
                                                timeout=min(120, timeout))
        return {"ok": bool(wb.get("ok")), "cdb": str(cdb),
                "dump": dumps[0].name, "windbg": wb, "ntdll": nt}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:160]}"}


def memory_manifest(dyn_dir: Path) -> dict:
    """Build + persist the classified memory artifact manifest for this pull."""
    try:
        from winre.memory_classifier import (
            discover_artifacts, write_memory_manifest)
        dyn_dir = Path(dyn_dir)
        if not dyn_dir.is_dir():
            return {"skipped": "dynamic directory absent"}
        root = dyn_dir.parent
        deep = {}
        try:
            deep = json.loads((root / "deep" / "deep.json").read_text(
                encoding="utf-8-sig")) or {}
        except (OSError, json.JSONDecodeError):
            deep = {}
        manifest = discover_artifacts(root, dyn_dir, deep=deep)
        write_memory_manifest(dyn_dir, manifest)
        return manifest
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:160]}"}


def run(dyn_dir: Path, budget=None) -> dict:
    """Every host-side analysis step, best-effort and individually reported.

    Never raises: a failed step must not lose the detonation, and it must say
    it failed rather than silently producing a partial picture claimed as
    complete.
    """
    from .budget import BudgetExceeded, RunBudget
    r_budget = budget or RunBudget.from_env(scope="host_analysis")
    out: dict = {"ran_on": "control-plane", "steps": {},
                 "budget_exhausted": False,
                 "budget": r_budget.as_dict()}
    steps = (
        ("enrich_pcap", enrich_pcap, True),
        ("pcap_beacon", beacon, True),
        ("procmon_post", procmon_catalog, True),
        ("emu_diff", emulation_diff, False),
        ("analyst_next", analyst_next, False),
        ("windbg_dump", ensure_host_dump_analysis, True),
    )
    for name, fn, accepts_budget in steps:
        try:
            r_budget.check(f"analysis.{name}")
        except BudgetExceeded as exc:
            out["budget_exhausted"] = True
            out["steps"][name] = {
                "ok": False, "status": "budget_exhausted",
                "reason_code": "wall_clock_budget", "error": str(exc)}
            continue
        try:
            out["steps"][name] = (fn(dyn_dir, budget=r_budget)
                                  if accepts_budget else fn(dyn_dir))
        except Exception as e:                      # pragma: no cover
            out["steps"][name] = {"error": str(e)[:200]}
    try:
        r_budget.check("analysis.ntdll_integrity")
        out["ntdll_integrity"] = ntdll_integrity_check(dyn_dir)
    except BudgetExceeded as exc:
        out["budget_exhausted"] = True
        out["ntdll_integrity"] = {
            "ok": False, "status": "budget_exhausted",
            "reason_code": "wall_clock_budget", "error": str(exc)}
    except Exception as e:                          # pragma: no cover
        out["ntdll_integrity"] = {"error": str(e)[:200]}
    try:
        out["memory_manifest"] = memory_manifest(Path(dyn_dir))
    except Exception as e:                          # pragma: no cover
        out["memory_manifest"] = {"ok": False, "error": str(e)[:200]}
    out["budget"] = r_budget.as_dict()
    try:
        (dyn_dir / "post_analysis.json").write_text(
            json.dumps(out, indent=2, default=str) + "\n", encoding="utf-8")
    except Exception:
        pass
    return out


if __name__ == "__main__":
    import sys as _s
    d = Path(_s.argv[1]) if len(_s.argv) > 1 else Path(".")
    print(json.dumps(run(d), indent=2, default=str))
