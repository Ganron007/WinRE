from winre import remote_driver


def test_flare_cfg_uses_direct_vmnet2_ssh_even_with_legacy_gateway_env(monkeypatch):
    monkeypatch.setenv("FLARE_HOST", "192.168.77.42")
    monkeypatch.setenv("FLARE_USER", "FLARE-VM")
    monkeypatch.setenv("FLARE_SSH_KEY", r"C:\keys\flare")
    monkeypatch.setenv("WINRE_GATEWAY_HOST", "192.168.77.43")
    monkeypatch.setenv("WINRE_GATEWAY_USER", "remnux")
    monkeypatch.setenv("WINRE_GATEWAY_SSH_KEY", r"C:\keys\gateway")

    cfg = remote_driver.flare_cfg()

    assert cfg["proxy_command"] == ""
    assert not any(arg.startswith("ProxyCommand=")
                   for arg in remote_driver._ssh_base(cfg))
    assert not any(arg.startswith("ProxyCommand=")
                   for arg in remote_driver._scp_base(cfg))


def test_legacy_gateway_host_does_not_route_winre_ssh_through_revai(monkeypatch):
    monkeypatch.setenv("WINRE_GATEWAY_HOST", "192.168.77.43")
    monkeypatch.delenv("WINRE_GATEWAY_SSH_KEY", raising=False)

    cfg = remote_driver.flare_cfg()
    assert cfg["proxy_command"] == ""
    assert not any(arg.startswith("ProxyCommand=")
                   for arg in remote_driver._ssh_base(cfg))


def test_flare_cfg_keeps_direct_route_when_no_gateway_is_configured(monkeypatch):
    monkeypatch.delenv("WINRE_GATEWAY_HOST", raising=False)
    monkeypatch.delenv("WINRE_GATEWAY_SSH_KEY", raising=False)

    cfg = remote_driver.flare_cfg()

    assert cfg["proxy_command"] == ""
    assert not any(arg.startswith("ProxyCommand=")
                   for arg in remote_driver._ssh_base(cfg))
    assert not any(arg.startswith("ProxyCommand=")
                   for arg in remote_driver._scp_base(cfg))


def test_ssh_run_detaches_stdin_and_sets_keepalive(monkeypatch):
    import subprocess
    cfg = remote_driver.flare_cfg()
    base = remote_driver._ssh_base(cfg)
    assert "-n" in base
    assert "ServerAliveInterval=60" in base
    assert "ServerAliveCountMax=5" in base
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        seen["kw"] = kw
        return subprocess.CompletedProcess(cmd, 0, "ok", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    r = remote_driver.ssh_run(cfg, "echo ok", timeout=30)
    assert r.returncode == 0
    assert seen["kw"].get("stdin") is subprocess.DEVNULL


def test_recover_remote_dynamic_completion_polls_across_ssh_drops_and_running(monkeypatch):
    sha = "a" * 64
    run_id = "b" * 32
    states = iter([
        None,
        {"exists": True, "meta": {"sha256": sha, "run_id": run_id, "running": True}, "job_done": False},
        {"exists": True, "meta": {"sha256": sha, "run_id": run_id, "running": False,
                                  "finished_at": "2026-11-29T13:36:54Z", "ok": True, "job_rc": 0}, "job_done": True},
    ])
    monkeypatch.setattr(remote_driver, "_probe_remote_dynamic_state", lambda *_a, **_kw: next(states))
    slept = []
    monkeypatch.setattr(remote_driver.time, "sleep", lambda s: slept.append(s))

    meta = remote_driver._recover_remote_dynamic_completion(
        {"host": "192.168.77.42"}, "C:/WinRE/logs/x", run_id, sha, max_wait_s=60)
    assert isinstance(meta, dict)
    assert meta["ok"] is True
    assert meta["finished_at"] == "2026-11-29T13:36:54Z"
    assert len(slept) == 2


def test_recover_remote_dynamic_returns_immediately_when_dir_absent(monkeypatch):
    monkeypatch.setattr(remote_driver, "_probe_remote_dynamic_state", lambda *_a, **_kw: {"exists": False})
    slept = []
    monkeypatch.setattr(remote_driver.time, "sleep", lambda s: slept.append(s))
    meta = remote_driver._recover_remote_dynamic_completion(
        {"host": "192.168.77.42"}, "C:/WinRE/logs/missing", "b" * 32, "a" * 64, max_wait_s=60)
    assert meta is None
    assert slept == []
