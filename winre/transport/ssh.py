"""winre.transport.ssh — submodule of winre.remote_driver (v2.0.0)."""
from __future__ import annotations

from ._shared import *  # noqa: F401,F403
from ..process_util import run_bounded

_ORIG_SUBPROCESS_RUN = subprocess.run

def flare_cfg() -> dict:
    """Execution-plane connection config for direct access on the lab network."""
    return {
        "host": os.environ.get("FLARE_HOST", ""),
        "user": os.environ.get("FLARE_USER", "FLARE-VM"),
        "key": os.environ.get("FLARE_SSH_KEY",
                              str(Path.home() / ".ssh" / "id_ed25519")),
        "port": int(os.environ.get("FLARE_SSH_PORT", "22")),
        "remote_pipeline": os.environ.get("WINRE_REMOTE_PIPELINE", r"C:\WinRE"),
        "proxy_command": "",
    }


def _dynamic_status_label(result: dict | None) -> str:
    """Describe whether a requested detonation ran, even when it failed."""
    if not isinstance(result, dict):
        return "not-requested"
    if result.get("ok"):
        return "ok"
    if result.get("detonation_ran") is True:
        return "failed-after-start"
    return "not-run"


def _ssh_base(cfg: dict) -> list[str]:
    cmd = [
        "ssh", "-n", "-i", cfg["key"], "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=15", "-o", "BatchMode=yes",
        "-o", "ServerAliveInterval=60", "-o", "ServerAliveCountMax=5",
        "-p", str(cfg["port"]),
    ]
    proxy = str(cfg.get("proxy_command") or "").strip()
    if proxy:
        cmd += ["-o", f"ProxyCommand={proxy}"]
    cmd.append(f"{cfg['user']}@{cfg['host']}")
    return cmd


def _scp_base(cfg: dict) -> list[str]:
    cmd = [
        "scp", "-i", cfg["key"], "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=15", "-o", "BatchMode=yes",
        "-o", "ServerAliveInterval=60", "-o", "ServerAliveCountMax=5",
        "-P", str(cfg["port"]),
    ]
    proxy = str(cfg.get("proxy_command") or "").strip()
    if proxy:
        cmd += ["-o", f"ProxyCommand={proxy}"]
    return cmd


def ssh_run(cfg: dict, remote_cmd: str, timeout: int = 600) -> subprocess.CompletedProcess:
    """Run a command on the FlareVM (quoted as ONE remote command string)."""
    if subprocess.run is not _ORIG_SUBPROCESS_RUN:
        # Preserve monkeypatched subprocess.run test seams.
        return subprocess.run(_ssh_base(cfg) + [remote_cmd],
                              stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=timeout, encoding="utf-8",
                              errors="replace")
    return run_bounded(_ssh_base(cfg) + [remote_cmd], timeout=timeout,
                       raise_on_timeout=True)


def ssh_ps(cfg: dict, script: str, timeout: int = 120) -> subprocess.CompletedProcess:
    """Run a PowerShell script on the VM via -EncodedCommand.

    The ONLY reliable way to send non-trivial PowerShell over SSH — inline
    -Command strings get mangled by the cmd→ssh nesting ($, @, quotes).
    """
    import base64
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return ssh_run(cfg, f"powershell -NoProfile -EncodedCommand {enc}",
                   timeout=timeout)


def scp_to(cfg: dict, local: Path, remote: str) -> None:
    cmd = _scp_base(cfg) + [
        str(local), f"{cfg['user']}@{cfg['host']}:{remote}"]
    r = run_bounded(cmd, timeout=600, raise_on_timeout=True)
    if r.returncode != 0:
        raise RuntimeError(f"scp to flare failed: {r.stderr[:300]}")


def scp_from(cfg: dict, remote: str, local: Path,
             *, recursive: bool = False) -> None:
    # scp remote paths MUST use forward slashes: Windows OpenSSH accepts
    # them, but a Linux scp client (e.g. RevAI on .43) mangles backslashes
    # in the remote path -> "No such file or directory". Normalize here so
    # every download call site is safe (uploads are left as-is).
    remote = remote.replace("\\", "/")
    cmd = _scp_base(cfg)
    if recursive:
        cmd.append("-r")
    cmd += [f"{cfg['user']}@{cfg['host']}:{remote}", str(local)]
    r = run_bounded(cmd, timeout=900, raise_on_timeout=True)
    if r.returncode != 0:
        raise RuntimeError(f"scp from flare failed: {r.stderr[:300]}")


def remote_sha256(cfg: dict, remote_path: str) -> str:
    """Read a remote file's SHA-256 without transferring its contents."""
    escaped = remote_path.replace("'", "''")
    script = (
        "$ErrorActionPreference='Stop'; "
        f"$p='{escaped}'; "
        "if (-not (Test-Path -LiteralPath $p -PathType Leaf)) "
        "{ throw 'staged sample is missing' }; "
        "(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash"
    )
    result = ssh_ps(cfg, script, timeout=90)
    if result.returncode != 0:
        raise RuntimeError("remote SHA-256 failed: "
                           + (result.stderr or result.stdout or "unknown error")[:240])
    hashes = re.findall(r"(?i)\b[0-9a-f]{64}\b", result.stdout or "")
    if not hashes:
        raise RuntimeError("remote SHA-256 returned no valid digest")
    return hashes[-1].lower()


def remote_file_inventory(cfg: dict, remote_dir: str) -> dict[str, tuple[int, str]]:
    """Inventory a finished producer directory by relative path, size and hash."""
    root = remote_dir.replace("/", "\\").replace("'", "''")
    script = (
        "$ErrorActionPreference='Stop'; "
        f"$root=(Resolve-Path -LiteralPath '{root}').Path.TrimEnd('\\'); "
        "$rows=@(Get-ChildItem -LiteralPath $root -File -Recurse -Force | "
        "ForEach-Object { "
        "if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) "
        "{ throw ('reparse point is not accepted: ' + $_.FullName) }; "
        "$rel=$_.FullName.Substring($root.Length).TrimStart('\\').Replace('\\','/'); "
        "$h=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(); "
        "[pscustomobject]@{path=$rel;size_bytes=[int64]$_.Length;sha256=$h} }); "
        "ConvertTo-Json -InputObject $rows -Depth 4 -Compress"
    )
    result = ssh_ps(cfg, script, timeout=900)
    if result.returncode != 0:
        raise RuntimeError("remote inventory failed: "
                           + (result.stderr or result.stdout or "unknown error")[:240])
    try:
        rows = json.loads((result.stdout or "").strip())
    except json.JSONDecodeError as e:
        raise RuntimeError(f"remote inventory was not JSON: {e}") from e
    if isinstance(rows, dict):
        rows = [rows]
    if not isinstance(rows, list):
        raise RuntimeError("remote inventory has an invalid shape")
    inventory: dict[str, tuple[int, str]] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise RuntimeError("remote inventory contains an invalid entry")
        rel = str(row.get("path") or "").replace("\\", "/")
        digest = str(row.get("sha256") or "").lower()
        size_bytes = row.get("size_bytes")
        if (not rel or rel.startswith("/") or ".." in rel.split("/")
                or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or not isinstance(size_bytes, int)
                or isinstance(size_bytes, bool) or size_bytes < 0
                or rel in inventory):
            raise RuntimeError(
                "remote inventory contains an unsafe, invalid, or duplicate entry")
        inventory[rel] = (size_bytes, digest)
    return inventory


def local_file_inventory(root: Path) -> dict[str, tuple[int, str]]:
    """Hash every regular file in an incoming directory without following links."""
    from ..evidence import sha256_file

    inventory: dict[str, tuple[int, str]] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise RuntimeError(f"incoming transfer contains a symbolic link: {path}")
        if not path.is_file():
            continue
        rel = str(path.relative_to(root)).replace("\\", "/")
        inventory[rel] = (path.stat().st_size, sha256_file(path))
    return inventory


def _inventory_diff(remote: dict[str, tuple[int, str]],
                    received: dict[str, tuple[int, str]],
                    *, limit: int = 20) -> dict:
    """Explain which relative paths failed the remote-to-host hash check."""
    remote_paths, received_paths = set(remote), set(received)
    missing = sorted(remote_paths - received_paths)
    unexpected = sorted(received_paths - remote_paths)
    mismatched = sorted(
        path for path in remote_paths & received_paths
        if remote[path] != received[path])
    mismatch_details = [
        {
            "path": path,
            "remote_size_bytes": remote[path][0],
            "received_size_bytes": received[path][0],
            "remote_sha256": remote[path][1],
            "received_sha256": received[path][1],
        }
        for path in mismatched[:limit]
    ]
    return {
        "missing_local_count": len(missing),
        "unexpected_local_count": len(unexpected),
        "content_mismatch_count": len(mismatched),
        "missing_local": missing[:limit],
        "unexpected_local": unexpected[:limit],
        "content_mismatch": mismatched[:limit],
        "content_mismatch_details": mismatch_details,
        "truncated": any(len(items) > limit
                          for items in (missing, unexpected, mismatched)),
    }


def _remote_staging_destination(sample: Path, sha: str, run_id: str) -> str:
    suffix = sample.suffix.lower()
    if not re.fullmatch(r"\.[a-z0-9]{1,10}", suffix):
        suffix = ".bin"
    return f"C:/samples/winre/{sha.lower()}/{run_id.lower()}/sample{suffix}"


def stage_remote_sample(cfg: dict, sample: Path, sha: str,
                        run_id: str) -> dict:
    """Copy a sample to a unique remote path and prove the bytes match.

    A failed or partial copy is left in its unique run directory for diagnosis;
    callers must stop before invoking any analysis or execution tool.
    """
    from ..evidence import sha256_file

    if not re.fullmatch(r"(?i)[0-9a-f]{64}", str(sha or "")):
        raise ValueError("expected sample SHA-256 is invalid")
    if not re.fullmatch(r"(?i)[0-9a-f]{32}", str(run_id or "")):
        raise ValueError("run ID is invalid")
    expected = sha.lower()
    local_before = sha256_file(sample)
    if local_before != expected:
        raise RuntimeError("local sample changed after run identity was computed")

    remote_path = _remote_staging_destination(sample, expected, run_id)
    remote_dir = remote_path.rsplit("/", 1)[0]
    escaped_dir = remote_dir.replace("'", "''")
    escaped_path = remote_path.replace("'", "''")
    ready = ssh_ps(
        cfg,
        "$ErrorActionPreference='Stop'; "
        f"$d='{escaped_dir}'; $p='{escaped_path}'; "
        "New-Item -ItemType Directory -Force -Path $d | Out-Null; "
        "if (Test-Path -LiteralPath $p) { throw 'run staging destination exists' }; "
        "'STAGING_READY'",
        timeout=90,
    )
    if ready.returncode != 0 or "STAGING_READY" not in (ready.stdout or ""):
        raise RuntimeError("remote staging directory could not be prepared: "
                           + (ready.stderr or ready.stdout or "unknown error")[:240])

    scp_to(cfg, sample, remote_path)
    remote_hash = remote_sha256(cfg, remote_path)
    local_after = sha256_file(sample)
    if local_after != expected:
        raise RuntimeError("local sample changed while it was being uploaded")
    if remote_hash != expected:
        raise RuntimeError(f"remote sample hash mismatch: expected {expected}, "
                           f"received {remote_hash}")
    return {
        "schema": "winre.remote-staging/v1",
        "ok": True,
        "run_id": run_id.lower(),
        "sha256": expected,
        "remote_sha256": remote_hash,
        "remote_path": remote_path,
        "original_name": sample.name,
        "bytes": sample.stat().st_size,
    }


def _verified_remote_sample(pack: EvidencePack, sample_name: str,
                            cfg: dict, *, supplied_path: str | None = None,
                            expected_sha: str | None = None) -> str:
    """Resolve the run's staged sample and verify its identity before use."""
    expected = (expected_sha or pack.sha or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise RuntimeError("analysis refused: evidence pack has no valid sample SHA-256")

    remote_path = supplied_path
    if remote_path is None:
        staged = pack.read("intake", "REMOTE-STAGING.json") or {}
        if (staged.get("schema") == "winre.remote-staging/v1"
                and staged.get("ok") is True
                and str(staged.get("sha256") or "").lower() == expected
                and staged.get("original_name") == sample_name):
            candidate = str(staged.get("remote_path") or "")
            normalized = candidate.replace("/", "\\")
            required_prefix = f"C:\\samples\\winre\\{expected}\\"
            tail = normalized[len(required_prefix):] if normalized.lower().startswith(
                required_prefix.lower()) else ""
            if (tail and re.fullmatch(r"[0-9a-f]{32}\\sample\.[a-z0-9]{1,10}",
                                      tail, flags=re.IGNORECASE)):
                remote_path = normalized
        # Legacy/manual-stage fallback remains safe only because its bytes are
        # checked against this pack's SHA before any tool is called.
        if remote_path is None:
            from pathlib import PureWindowsPath
            clean_name = PureWindowsPath(sample_name.replace("/", "\\")).name
            if not clean_name or clean_name != sample_name or ".." in sample_name or "\n" in sample_name or "\r" in sample_name or "'" in sample_name:
                raise RuntimeError(f"analysis refused: malformed legacy sample name: {sample_name!r}")
            remote_path = rf"C:\samples\{clean_name}"

    remote_hash = remote_sha256(cfg, remote_path)
    if remote_hash != expected:
        raise RuntimeError(f"analysis refused: remote sample identity mismatch "
                           f"(expected {expected}, received {remote_hash})")
    return remote_path


def _remote_staging_abort(pack: EvidencePack, sha: str, run_id: str,
                          error: str, remote_path: str | None = None) -> dict:
    """Make a rejected staging attempt visible and non-green in its pack."""
    message = f"sample staging rejected: {str(error)[:240]}"
    staging = {
        "schema": "winre.remote-staging/v1", "ok": False,
        "run_id": run_id, "sha256": sha, "remote_path": remote_path,
        "error": message, "recorded_at": time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    pack.write("intake", "REMOTE-STAGING.json", staging)
    pack.write("intake", "META.json", stage_result(
        "intake", False, error=message, summary="remote sample identity not established"))
    audit = {
        "truly_green": False, "all_green": False, "quality_green": False,
        "aborted": True, "aborted_reason": message,
        "checks": [], "fallback_stages": [], "failed_tools": [],
        "unmet_expectations": [message], "dynamic_conflict": False,
        "dynamic_blocked": False, "static_yara_wins": True,
        "static_verdict": None, "deep_verdict": None,
        "deep_verdict_source": None, "llm_roles": None,
        "dynamic_verdict": None,
        "staging": {"ok": False, "run_id": run_id, "sha256": sha,
                    "remote_path": remote_path},
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    (pack.root / "audit.json").write_text(
        json.dumps(audit, indent=2) + "\n", encoding="utf-8")
    (pack.root / "META.json").write_text(json.dumps({
        "sha256": sha, "mode": pack.mode, "pack_mode": pack.mode,
        "run_id": run_id, "aborted": True, "truly_green": False,
        "error": message,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }, indent=2) + "\n", encoding="utf-8")
    return {"sha": sha, "pack_mode": pack.mode,
            "results": {"staging": staging, "audit": audit},
            "aborted": True, "error": message}


def _remote_py(cfg: dict | None = None) -> str:
    """Path of the repo's python on the VM (FLARE_PYTHON or C:\\Python313 preferred)."""
    env_py = os.environ.get("FLARE_PYTHON")
    if env_py and env_py.strip():
        return env_py.strip()
    if cfg and cfg.get("python"):
        return str(cfg["python"]).strip()
    for cand in (r"C:\Python313\python.exe", r"C:\ProgramData\chocolatey\bin\python.exe"):
        if cand:  # probed lazily per call; first is standard on FlareVM
            return cand
    return "python"

