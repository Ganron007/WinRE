#!/usr/bin/env python3
"""Run-scoped wall-clock budget for the WinRE pipeline.

`RunBudget` gives every stage/tool/collector one shared deadline so a hung
LLM turn, tool subprocess, tshark loop, or claim-review batch cannot turn a
run into a multi-hour hang. The default wall clock is one hour and can be
overridden with ``--max-wall-seconds`` / ``WINRE_MAX_WALL_SECONDS``.
"""
from __future__ import annotations

import os
import time
from typing import Callable


DEFAULT_MAX_WALL_SECONDS = 3600


class BudgetExceeded(RuntimeError):
    """Raised when the run's wall-clock budget is exhausted."""

    def __init__(self, message: str, *, scope: str = "run") -> None:
        super().__init__(message)
        self.scope = scope


def _env_seconds() -> float | None:
    raw = (os.environ.get("WINRE_MAX_WALL_SECONDS") or "").strip()
    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        return None
    return value if value > 0 else None


class RunBudget:
    """Monotonic wall-clock deadline shared by all analysis work in a run."""

    def __init__(self, max_seconds: float | None = None, *,
                 clock: Callable[[], float] | None = None,
                 scope: str = "run") -> None:
        self._clock = clock or time.monotonic
        seconds = max_seconds if max_seconds is not None else _env_seconds()
        if seconds is None:
            seconds = DEFAULT_MAX_WALL_SECONDS
        try:
            seconds = float(seconds)
        except (TypeError, ValueError):
            seconds = DEFAULT_MAX_WALL_SECONDS
        if seconds <= 0:
            seconds = DEFAULT_MAX_WALL_SECONDS
        self.max_seconds = seconds
        self.scope = scope
        self.started_at = self._clock()
        self.deadline = self.started_at + seconds

    @classmethod
    def from_env(cls, *, scope: str = "run",
                 clock: Callable[[], float] | None = None) -> "RunBudget":
        return cls(None, clock=clock, scope=scope)

    def remaining(self) -> float:
        return max(0.0, self.deadline - self._clock())

    def elapsed(self) -> float:
        return max(0.0, self._clock() - self.started_at)

    def expired(self) -> bool:
        return self._clock() >= self.deadline

    def check(self, scope: str | None = None) -> None:
        if self.expired():
            where = scope or self.scope
            raise BudgetExceeded(
                f"wall-clock budget exhausted ({self.max_seconds:.0f}s) "
                f"before {where}", scope=where)

    def cap_timeout(self, timeout: float, *, minimum: float = 1.0,
                    scope: str | None = None) -> float:
        """Return a timeout no larger than the remaining budget."""
        self.check(scope)
        return max(minimum, min(float(timeout), self.remaining()))

    def exhausted_after(self, timeout: float) -> bool:
        return self.remaining() <= 0 or timeout > self.remaining()

    def as_dict(self) -> dict:
        return {
            "max_wall_seconds": self.max_seconds,
            "elapsed_s": round(self.elapsed(), 3),
            "remaining_s": round(self.remaining(), 3),
            "expired": self.expired(),
        }


__all__ = [
    "BudgetExceeded", "DEFAULT_MAX_WALL_SECONDS", "RunBudget",
]
