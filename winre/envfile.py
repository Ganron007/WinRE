#!/usr/bin/env python3
"""envfile.py — dual-read env loader for the WinRE control plane.

Resolution order (highest precedence first — existing process env always wins):
  1. Explicit process environment variables
  2. Explicit file overrides (`WINRE_LLM_ENV`, `WINRE_LAB_ENV`, or `WINRE_ENV`)
  3. Canonical split config: `<repo>/config/llm.env` and `<repo>/config/lab.env`
  4. Legacy fallback: `<repo>/.env` (emits ONE deprecation notice per process)

FlareVM stores no LLM config or secrets.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_ENV_PATH = os.environ.get("WINRE_ENV", str(_REPO_ROOT / ".env"))
_LEGACY_NOTICE_EMITTED = False


def _parse_file(path: Path) -> dict[str, str]:
    parsed: dict[str, str] = {}
    if not path.is_file():
        return parsed
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k:
            parsed[k] = v
    return parsed


def candidate_env_files(explicit_path: str | None = None) -> list[tuple[str, Path]]:
    """Return ordered `(kind, Path)` env files to load."""
    if explicit_path:
        return [("explicit", Path(explicit_path))]
    winre_env = os.environ.get("WINRE_ENV", "").strip()
    llm_env = os.environ.get("WINRE_LLM_ENV", "").strip()
    lab_env = os.environ.get("WINRE_LAB_ENV", "").strip()
    if winre_env or llm_env or lab_env:
        out: list[tuple[str, Path]] = []
        if llm_env:
            out.append(("llm", Path(llm_env)))
        if lab_env:
            out.append(("lab", Path(lab_env)))
        if winre_env:
            out.append(("explicit", Path(winre_env)))
        return out
    return [
        ("llm", _REPO_ROOT / "config" / "llm.env"),
        ("lab", _REPO_ROOT / "config" / "lab.env"),
        ("legacy", _REPO_ROOT / ".env"),
    ]


def active_env_files() -> list[Path]:
    """Return existing env files matching current resolution order."""
    return [p for _kind, p in candidate_env_files() if p.is_file()]


def load_dotenv(path: str | None = None) -> dict:
    """Load configured env file(s) into os.environ (env vars win). Returns loaded pairs."""
    global _LEGACY_NOTICE_EMITTED
    loaded: dict[str, str] = {}
    for kind, p in candidate_env_files(path):
        if not p.is_file():
            continue
        if kind == "legacy" and not _LEGACY_NOTICE_EMITTED:
            _LEGACY_NOTICE_EMITTED = True
            print(
                f"[envfile] deprecation notice: loaded legacy {p}; "
                "prefer config/llm.env and config/lab.env (v3.1.0+).",
                file=sys.stderr,
                flush=True,
            )
        for k, v in _parse_file(p).items():
            if k not in os.environ:
                os.environ[k] = v
                loaded[k] = v
    return loaded


# Load once at import so every consumer (llm_client, agentic, remote_driver)
# sees the config values without extra ceremony.
load_dotenv()
