#!/usr/bin/env python3
"""stage_core.py — shared stage-execution core for WinRE local & remote drivers.

Centralizes the canonical stage ordering, execution trace recording, manifest
refresh hooks, and fail-closed stage error handling so `winre/pipeline.py`
(local execution) and `winre/remote_driver.py` (SSH/SCP/MCP execution) share
one authoritative sequencing implementation while keeping transport logic inside
their respective thin adapters.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

STAGE_ORDER: tuple[str, ...] = (
    "intake",
    "quick",
    "deep",
    "dynamic",
    "yara",
    "report",
    "audit",
)


@dataclass
class StageResult:
    """Normalized outcome for one pipeline stage execution."""

    stage: str
    ok: bool
    elapsed_s: float = 0.0
    skipped: bool = False
    error: str | None = None
    summary: str = ""
    artifacts: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "ok": bool(self.ok),
            "elapsed_s": round(float(self.elapsed_s), 3),
            "skipped": bool(self.skipped),
            "error": self.error,
            "summary": self.summary,
            "artifacts": list(self.artifacts),
        }


def canonical_stage_index(stage: str) -> int:
    """Return canonical ordering index for a stage name (unknown sorts last)."""
    try:
        return STAGE_ORDER.index(stage)
    except ValueError:
        return len(STAGE_ORDER)


def run_stage_sequence(
    handlers: dict[str, Callable[[], dict[str, Any] | None]],
    *,
    order: tuple[str, ...] = STAGE_ORDER,
    trace: list[dict[str, Any]] | None = None,
    on_manifest_refresh: Callable[[str], None] | None = None,
    stop_on_error: bool = True,
) -> dict[str, Any]:
    """Execute registered stages in canonical order and return structured trace.

    Handlers not present in `handlers` are skipped cleanly. Any exception is
    captured as an explicit failed `StageResult` (never silently swallowed).
    """
    records: list[dict[str, Any]] = trace if trace is not None else []
    failed_stage: str | None = None
    for stage in order:
        fn = handlers.get(stage)
        if fn is None:
            continue
        t0 = time.monotonic()
        try:
            payload = fn() or {}
            elapsed = time.monotonic() - t0
            ok = bool(payload.get("ok", True))
            res = StageResult(
                stage=stage,
                ok=ok,
                elapsed_s=elapsed,
                skipped=bool(payload.get("skipped", False)),
                error=payload.get("error"),
                summary=str(payload.get("summary") or ""),
                artifacts=list(payload.get("artifacts") or []),
            )
        except Exception as exc:  # noqa: BLE001
            elapsed = time.monotonic() - t0
            res = StageResult(
                stage=stage,
                ok=False,
                elapsed_s=elapsed,
                error=f"{type(exc).__name__}: {exc}",
            )
        records.append(res.as_dict())
        if on_manifest_refresh is not None:
            on_manifest_refresh(stage)
        if not res.ok and not res.skipped:
            failed_stage = stage
            if stop_on_error:
                break
    return {
        "schema": "winre-stage-core/v1",
        "order": [r["stage"] for r in records],
        "stages": records,
        "ok": failed_stage is None,
        "failed_stage": failed_stage,
    }


def record_stage_trace(
    pack_root: Path,
    stages: list[dict[str, Any]],
    *,
    run_id: str | None = None,
    mode: str | None = None,
    driver: str = "local",
) -> Path:
    """Persist normalized `stage_trace.json` under `pack_root`."""
    root = Path(pack_root)
    root.mkdir(parents=True, exist_ok=True)
    out = root / "stage_trace.json"
    payload = {
        "schema": "winre-stage-core/v1",
        "driver": driver,
        "mode": mode,
        "run_id": run_id,
        "canonical_order": list(STAGE_ORDER),
        "stages": list(stages),
        "total_elapsed_s": round(sum(float(s.get("elapsed_s") or 0.0) for s in stages), 3),
        "ok": all(bool(s.get("ok", True)) or bool(s.get("skipped", False)) for s in stages),
    }
    out.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return out


def compute_stage_timing(stages: list[dict[str, Any]]) -> dict[str, float]:
    """Split stage elapsed seconds into RE vs report/publish share."""
    re_s = sum(
        float(s.get("elapsed_s") or 0.0)
        for s in stages
        if s.get("stage") in ("intake", "quick", "deep", "dynamic", "yara")
    )
    pub_s = sum(
        float(s.get("elapsed_s") or 0.0)
        for s in stages
        if s.get("stage") in ("report", "audit")
    )
    total = re_s + pub_s
    return {
        "re_seconds": round(re_s, 3),
        "publish_seconds": round(pub_s, 3),
        "re_share_pct": round((re_s / total * 100.0) if total > 0 else 0.0, 2),
    }
