#!/usr/bin/env python3
"""bench_pipeline.py — deterministic offline benchmark & accuracy scorer (Q7).

Evaluates a sectioned evidence pack tree (`tests/fixtures/sample_pack` with
`--fixture`, or `WINRE_PIPELINE_LOGS` / `logs/`) and emits machine-readable JSON
with RE/publish timing ratios and claim-entailment metrics.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from winre.evidence import EvidencePack, read_verdict_contract  # noqa: E402
from winre.stage_core import compute_stage_timing  # noqa: E402

MODES = EvidencePack.MODES

DEFAULT_FIXTURE = REPO / "tests" / "fixtures" / "sample_pack"


def score_logs_root(logs_root: Path) -> dict:
    root = Path(logs_root)
    if not root.is_dir():
        return {"ok": False, "error": f"logs root not found: {root}", "packs": []}

    packs: list[dict] = []
    total_re = 0.0
    total_pub = 0.0
    total_claims = 0
    total_supported = 0

    for sample_dir in sorted(p for p in root.iterdir() if p.is_dir() and len(p.name) == 64):
        for mode in MODES:
            pack_dir = sample_dir / mode
            if not pack_dir.is_dir():
                continue
            trace_path = pack_dir / "stage_trace.json"
            stages = []
            if trace_path.is_file():
                try:
                    stages = json.loads(trace_path.read_text(encoding="utf-8-sig")).get("stages") or []
                except (OSError, json.JSONDecodeError):
                    stages = []
            timing = compute_stage_timing(stages)
            total_re += timing["re_seconds"]
            total_pub += timing["publish_seconds"]

            audit_path = pack_dir / "audit.json"
            audit = {}
            if audit_path.is_file():
                try:
                    audit = json.loads(audit_path.read_text(encoding="utf-8-sig"))
                except (OSError, json.JSONDecodeError):
                    audit = {}
            vc = read_verdict_contract(audit)
            cr = audit.get("report_claim_review") or {}
            claims = int(cr.get("claims_total") or 0)
            supported = int((cr.get("by_status") or {}).get("supported") or 0)
            total_claims += claims
            total_supported += supported

            packs.append({
                "sha256": sample_dir.name,
                "mode": mode,
                "truly_green": bool(audit.get("truly_green")),
                "composite_verdict": vc["composite_verdict"],
                "mode_verdict": vc["mode_verdict"],
                "re_seconds": timing["re_seconds"],
                "publish_seconds": timing["publish_seconds"],
                "re_share_pct": timing["re_share_pct"],
                "claims_total": claims,
                "claims_supported": supported,
            })

    total = total_re + total_pub
    return {
        "schema": "winre-bench/v1",
        "ok": bool(packs),
        "logs_root": str(root),
        "pack_count": len(packs),
        "re_seconds": round(total_re, 3),
        "publish_seconds": round(total_pub, 3),
        "re_share_pct": round((total_re / total * 100.0) if total > 0 else 0.0, 2),
        "claims_total": total_claims,
        "claims_supported": total_supported,
        "claim_support_rate_pct": round((total_supported / total_claims * 100.0) if total_claims > 0 else 0.0, 2),
        "packs": packs,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Deterministic offline WinRE benchmark & accuracy scorer")
    ap.add_argument("--fixture", action="store_true", help="Score committed tests/fixtures/sample_pack")
    ap.add_argument("--logs", default=None, help="Evidence root to score")
    args = ap.parse_args(argv)
    if args.fixture:
        target = DEFAULT_FIXTURE
    elif args.logs:
        target = Path(args.logs)
    else:
        target = Path(os.environ.get("WINRE_PIPELINE_LOGS") or (REPO / "logs"))
    result = score_logs_root(target)
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
