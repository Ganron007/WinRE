#!/usr/bin/env python3
"""Bounded subprocess execution with process-tree teardown.

Every long-running tool/subprocess in WinRE goes through :func:`run_bounded`
(or the tree-kill helpers below) so a timeout cannot leave orphaned Java,
Ghidra, IDA, pe-sieve, tshark, cdb, or analyzer children behind.

Windows uses a Job Object with ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`` and a
``taskkill /F /T /PID`` fallback. POSIX uses a new session/process group and
``os.killpg`` so tests run cross-platform.
"""
from __future__ import annotations

import os
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024

# --- Windows Job Object support (optional; degrades to taskkill /T) ---------


def _win_kernel32():
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    # Keep types alive for callers.
    kernel32._winre_wintypes = wintypes  # type: ignore[attr-defined]
    return kernel32


def _create_kill_job(proc: subprocess.Popen) -> Any:
    """Assign ``proc`` to a kill-on-close Job Object; None if unavailable."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in (
                "ReadOperationCount", "WriteOperationCount",
                "OtherOperationCount", "ReadTransferCount",
                "WriteTransferCount", "OtherTransferCount")]

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.POINTER(ctypes.c_ulong)),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
        info.BasicLimitInformation.LimitFlags = 0x2000
        ok = kernel32.SetInformationJobObject(
            job, 9, ctypes.byref(info), ctypes.sizeof(info))  # 9=ExtendedLimit
        if not ok:
            kernel32.CloseHandle(job)
            return None
        if not kernel32.AssignProcessToJobObject(job, int(proc._handle)):
            kernel32.CloseHandle(job)
            return None
        return job
    except Exception:
        return None


def _close_job(job: Any, *, terminate: bool = False) -> None:
    if not job or os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        if terminate:
            try:
                kernel32.TerminateJobObject(job, 1)
            except Exception:
                pass
        kernel32.CloseHandle(job)
    except Exception:
        pass


def kill_process_tree(pid: int, *, timeout: float = 15.0) -> None:
    """Best-effort kill of a PID and its descendants (never raises)."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return
    if pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                stdin=subprocess.DEVNULL, capture_output=True,
                timeout=max(1.0, float(timeout)))
        except Exception:
            pass
        return
    # POSIX: kill the whole process group/session created by Popen.
    try:
        pgid = os.getpgid(pid)
        os.killpg(pgid, signal.SIGKILL)
    except Exception:
        pass
    try:
        os.kill(pid, signal.SIGKILL)
    except Exception:
        pass


def _read_capped(handle: Any, max_bytes: int) -> bytes:
    try:
        handle.flush()
    except Exception:
        pass
    try:
        handle.seek(0)
        data = handle.read(max_bytes + 1)
    except Exception:
        return b""
    if not isinstance(data, bytes):
        try:
            data = bytes(data)
        except Exception:
            return b""
    if len(data) > max_bytes:
        return data[:max_bytes]
    return data


def run_bounded(
    cmd: list[str] | tuple[str, ...] | str,
    timeout: float,
    *,
    cwd: str | os.PathLike[str] | None = None,
    env: dict[str, str] | None = None,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    text: bool = True,
    encoding: str = "utf-8",
    errors: str = "replace",
    raise_on_timeout: bool = False,
    creationflags: int = 0,
    shell: bool = False,
) -> subprocess.CompletedProcess:
    """Run ``cmd`` with a wall timeout and guaranteed process-tree teardown.

    Output is captured to temporary files (not pipes) so an inherited handle
    in a grandchild cannot deadlock ``communicate()``. On timeout the entire
    process tree is killed and, unless ``raise_on_timeout`` is true, a
    CompletedProcess with ``returncode=-1``, ``timed_out=True`` and a
    ``timeout after ...s`` stderr marker is returned.
    """
    timeout_s = max(0.1, float(timeout))
    max_bytes = max(1024, int(max_output_bytes))
    argv: Any = cmd if shell else [str(x) for x in cmd]  # type: ignore[union-attr]
    argv_list = [str(x) for x in cmd] if isinstance(cmd, (list, tuple)) else [str(cmd)]

    stdout_f = tempfile.TemporaryFile()
    stderr_f = tempfile.TemporaryFile()
    job = None
    timed_out = False
    started = time.monotonic()
    try:
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": stdout_f,
            "stderr": stderr_f,
            "cwd": str(cwd) if cwd is not None else None,
            "env": env,
            "shell": shell,
        }
        if creationflags:
            popen_kwargs["creationflags"] = creationflags
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(argv, **popen_kwargs)
        job = _create_kill_job(proc)
        try:
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            if job:
                _close_job(job, terminate=True)
                job = None
            kill_process_tree(proc.pid)
            try:
                proc.wait(timeout=30.0)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=5.0)
                except Exception:
                    pass
        finally:
            # Close-after-wait with KILL_ON_JOB_CLOSE also reaps any
            # descendants left behind by a short-lived parent.
            if job:
                _close_job(job, terminate=True)
                job = None
        elapsed = round(time.monotonic() - started, 3)
        out_bytes = _read_capped(stdout_f, max_bytes)
        err_bytes = _read_capped(stderr_f, max_bytes)
        if text:
            stdout = out_bytes.decode(encoding, errors=errors)
            stderr = err_bytes.decode(encoding, errors=errors)
        else:
            stdout = out_bytes  # type: ignore[assignment]
            stderr = err_bytes  # type: ignore[assignment]
        if timed_out:
            marker = f"timeout after {int(timeout_s)}s"
            if text:
                stderr = (f"{stderr}\n{marker}" if stderr else marker)
            else:
                stderr = (stderr or b"") + b"\n" + marker.encode()
            if raise_on_timeout:
                exc = subprocess.TimeoutExpired(
                    cmd, timeout_s, output=stdout, stderr=stderr)
                try:
                    exc.elapsed_s = elapsed  # type: ignore[attr-defined]
                except Exception:
                    pass
                raise exc
            result = subprocess.CompletedProcess(
                args=argv_list, returncode=-1, stdout=stdout, stderr=stderr)
            try:
                result.timed_out = True  # type: ignore[attr-defined]
                result.elapsed_s = elapsed  # type: ignore[attr-defined]
            except Exception:
                pass
            return result
        result = subprocess.CompletedProcess(
            args=argv_list, returncode=proc.returncode,
            stdout=stdout, stderr=stderr)
        try:
            result.timed_out = False  # type: ignore[attr-defined]
            result.elapsed_s = elapsed  # type: ignore[attr-defined]
        except Exception:
            pass
        return result
    finally:
        if job:
            _close_job(job, terminate=True)
        for fh in (stdout_f, stderr_f):
            try:
                fh.close()
            except Exception:
                pass


def kill_tree_from_ps_pid(pid: int) -> None:
    """Alias kept for discoverability in tests."""
    kill_process_tree(pid)


__all__ = [
    "DEFAULT_MAX_OUTPUT_BYTES", "run_bounded", "kill_process_tree",
    "kill_tree_from_ps_pid",
]
