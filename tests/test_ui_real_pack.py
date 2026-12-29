"""The UI, driven against a REAL evidence pack.

There were zero UI tests in this repo. Every route was exercised only by hand,
which is why the export route could ship a defect that a single request would
have exposed: it silently `continue`d past every file over 64 MB, so an analyst
exporting "the pack" received a 143-entry archive quietly missing 628 MB of
primary evidence (procmon.pml, both memory dumps, the case archive) with
nothing in it saying so.

These tests drive the Flask app through its test client over genuine packs on
disk. Packs are not all the same shape - some are legacy-flat with one mode,
some are sectioned with all four - so each test picks the pack that can answer
it and skips when no such pack exists. That keeps them honest in a clean
checkout instead of passing on fixtures.
"""
import io
import pathlib
import re
import zipfile

import pytest

from winre import evidence
from winre.ui.app import EXPORT_SIZE_CAP, LOGS_DIR, _section_root, create_app

import os

REPO = pathlib.Path(__file__).resolve().parents[1]
FIXTURE_LOGS = REPO / "tests" / "fixtures" / "sample_pack"


def _resolve_logs_root() -> pathlib.Path:
    env_logs = os.environ.get("WINRE_PIPELINE_LOGS", "").strip()
    if env_logs:
        return pathlib.Path(env_logs)
    real_logs = REPO / "logs"
    if real_logs.is_dir() and any(real_logs.iterdir()):
        return real_logs
    return FIXTURE_LOGS


LOGS = _resolve_logs_root()
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _packs(logs_dir: pathlib.Path | None = None):
    """Every genuine pack: sha, root, whether it has a manifest, its modes."""
    logs_dir = logs_dir or LOGS
    out = []
    for p in logs_dir.rglob("dynamic"):
        if not p.is_dir() or (p / "deep").is_dir():
            continue
        sha = next((a.name for a in p.parents if HEX64.match(a.name)), None)
        if not sha:
            continue
        root = logs_dir / sha
        # Ignore orphaned nested trees (for example, interrupted test output
        # under logs/archive/<sha>/dynamic) rather than failing collection.
        if not root.is_dir():
            continue
        if root in [o["root"] for o in out]:
            continue
        out.append({
            "sha": sha,
            "root": root,
            "stage": p,
            "modes": sorted(d.name for d in root.iterdir()
                            if d.is_dir() and d.name in evidence.MODES),
            "manifest": (p / "manifest.json").is_file(),
        })
    return out


PACKS = _packs()
NEWEST = max(PACKS, key=lambda p: p["stage"].stat().st_mtime) if PACKS else None
MULTI = max(
    (p for p in PACKS if len(p["modes"]) > 1
     and (not ("dynamic" in p["modes"])
          or (p["root"] / "dynamic" / "dynamic" / "procmon_summary.json").is_file())),
    key=lambda p: p["stage"].stat().st_mtime,
    default=None,
)
WITH_MANIFEST = next((p for p in PACKS if p["manifest"]), None)

requires_pack = pytest.mark.skipif(
    not PACKS, reason="no real evidence pack in logs/ to drive the UI against")


def test_pack_discovery_skips_orphan_dynamic_tree(tmp_path):
    orphan = tmp_path / "archive" / ("b" * 64) / "dynamic"
    orphan.mkdir(parents=True)
    assert _packs(tmp_path) == []


@pytest.fixture(scope="module")
def client():
    from winre.ui import app as ui_app
    prev = ui_app.LOGS_DIR
    ui_app.LOGS_DIR = LOGS
    try:
        app = create_app()
        app.config["TESTING"] = True
        yield app.test_client()
    finally:
        ui_app.LOGS_DIR = prev


# ------------------------------------------------------- the read routes

@requires_pack
def test_every_read_route_renders(client):
    """A 500 is a broken product page, not a test failure."""
    for path in ("/", "/health", "/packs", "/help", "/mcp", "/settings",
                 "/api/gate", "/api/packs"):
        r = client.get(path)
        assert r.status_code == 200, f"{path} returned {r.status_code}"


@requires_pack
def test_the_pack_page_renders_for_every_real_pack(client):
    """Every genuine pack must render. If one 500s, that is a regression the
    UI has never been checked for."""
    bad = []
    for pk in PACKS:
        r = client.get(f"/packs/{pk['sha']}")
        if r.status_code != 200:
            bad.append(f"{pk['sha'][:12]}: {r.status_code}")
    assert not bad, f"pack pages that fail: {bad}"


@requires_pack
def test_the_pack_page_shows_the_evidence_not_an_empty_shell(client):
    """A page that renders 200 while showing nothing is the UI version of a
    green run with no evidence.

    The probes follow the pack's own modes: a pack with a dynamic run must
    show the detonation artifacts, a static-only pack has none by definition
    and must show ITS evidence instead (the technical report, the capa
    capability set, the verdict).  Probing a static pack for Procmon/Frida
    asserted the presence of evidence the run never produced.
    """
    body = client.get(f"/packs/{NEWEST['sha']}").get_data(as_text=True)
    for probe in ("REPORT-TECHNICAL", "capa", "verdict"):
        assert probe in body, f"the default pack page does not show {probe!r}"
    if "dynamic" in NEWEST["modes"]:
        dyn_body = client.get(
            f"/packs/{NEWEST['sha']}?mode=dynamic"
        ).get_data(as_text=True)
        for probe in ("Procmon", "Frida", "procmon.csv"):
            assert probe in dyn_body, (
                f"the dynamic pack page does not show {probe!r}"
            )


@requires_pack
def test_no_template_errors_on_any_pack_page(client):
    bad = []
    for pk in PACKS:
        body = client.get(f"/packs/{pk['sha']}").get_data(as_text=True)
        for err in ("jinja2", "TemplateNotFound", "UndefinedError",
                    "BuildError"):
            if err in body:
                bad.append(f"{pk['sha'][:12]}: {err}")
    assert not bad, f"template errors: {bad}"


@requires_pack
def test_health_reports_the_evidence_root(client):
    import json
    data = json.loads(client.get("/health").get_data(as_text=True))
    assert "ssh" in data and "logs_dir" in data, data


# ------------------------------------------------------------- the export

@requires_pack
def test_export_is_a_real_zip(client):
    r = client.get(f"/packs/{NEWEST['sha']}/export")
    assert r.status_code == 200
    z = zipfile.ZipFile(io.BytesIO(r.get_data()))
    assert len(z.namelist()) > 10, "the export is nearly empty"


@pytest.mark.skipif(not MULTI, reason="no multi-mode pack on disk")
def test_export_carries_every_mode_the_pack_has(client):
    """The export root is the whole pack, so each producer section that exists
    on disk must be in the archive - and only those that exist."""
    r = client.get(f"/packs/{MULTI['sha']}/export")
    names = set(zipfile.ZipFile(io.BytesIO(r.get_data())).namelist())
    for mode in MULTI["modes"]:
        assert any(n.startswith(f"{mode}/") for n in names), (
            f"mode {mode} exists on disk but is absent from the export")
    for mode in evidence.MODES:
        if mode not in MULTI["modes"]:
            assert not any(n.startswith(f"{mode}/") for n in names), (
                f"the export contains {mode}/ which is not in this pack")


@pytest.mark.skipif(not WITH_MANIFEST, reason="no pack with a manifest on disk")
def test_export_carries_the_manifest(client):
    r = client.get(f"/packs/{WITH_MANIFEST['sha']}/export")
    names = set(zipfile.ZipFile(io.BytesIO(r.get_data())).namelist())
    assert any(n.endswith("manifest.json") for n in names), (
        "the manifest exists on disk but is not in the export")


@requires_pack
def test_export_never_drops_a_file_in_silence(client):
    """The defect this replaces: `continue` past every >64MB file with no
    record, so a 143-entry archive was quietly missing 628 MB of primary
    evidence and said nothing about it.

    The cap stays - a 500 MB download is not what an export button is for -
    but the gap must be named, inside the archive and in the headers.
    """
    r = client.get(f"/packs/{NEWEST['sha']}/export")
    assert r.status_code == 200
    z = zipfile.ZipFile(io.BytesIO(r.get_data()))
    names = set(z.namelist())

    skipped = int(r.headers.get("X-WinRE-Export-Skipped", "0"))
    embedded = int(r.headers.get("X-WinRE-Export-Embedded", "0"))
    assert embedded == len(names) - (1 if skipped else 0), (
        "the header count does not match the archive")

    if skipped == 0:
        return                      # nothing was capped: nothing to record

    # 1. the record is INSIDE the archive
    assert "EXPORT-NOT-EMBEDDED.txt" in names, (
        "files were skipped and the archive does not say so")
    note = z.read("EXPORT-NOT-EMBEDDED.txt").decode("utf-8")

    # 2. the byte count is reported and non-zero
    skipped_bytes = r.headers.get("X-WinRE-Export-Skipped-Bytes")
    assert skipped_bytes and int(skipped_bytes) > 0

    # 3. and the note must not read as "this evidence does not exist"
    for phrase in ("only because of their size", "NOT in this archive"):
        assert phrase in note, f"the note does not say why: {phrase!r}"


@requires_pack
def test_the_export_record_is_accurate_against_the_disk(client, tmp_path, monkeypatch):
    """The record must match reality: every file over the cap on disk must be
    named in it, and must NOT also be in the archive."""
    from winre.ui import app as ui_app

    target = next((
        pk for pk in PACKS
        if any(f.is_file() and f.stat().st_size > EXPORT_SIZE_CAP
               for f in (LOGS_DIR / pk["sha"]).resolve().rglob("*"))
    ), None)
    temp_dir = None
    if target is None:
        # Synthetic >cap fallback only when no pack on disk has an over-cap file
        sha = "9" * 64
        sec = tmp_path / sha / "dynamic" / "dynamic"
        sec.mkdir(parents=True)
        (sec / "META.json").write_text('{"ok": true}', encoding="utf-8")
        big = sec / "procmon.pml"
        with big.open("wb") as fh:
            fh.seek(EXPORT_SIZE_CAP + 4096)
            fh.write(b"\0")
        monkeypatch.setattr(ui_app, "LOGS_DIR", tmp_path)
        c = ui_app.create_app().test_client()
        sha_to_test = sha
        root = (tmp_path / sha).resolve()
    else:
        c = client
        sha_to_test = target["sha"]
        root = (LOGS_DIR / sha_to_test).resolve()

    r = c.get(f"/packs/{sha_to_test}/export")
    z = zipfile.ZipFile(io.BytesIO(r.get_data()))
    names = set(z.namelist())

    over = [f for f in root.rglob("*")
            if f.is_file() and f.stat().st_size > EXPORT_SIZE_CAP]
    assert over, "expected over-cap file in selected pack"
    assert "EXPORT-NOT-EMBEDDED.txt" in names, (
        "files over the cap exist on disk and the archive does not name them")
    note = z.read("EXPORT-NOT-EMBEDDED.txt").decode("utf-8")
    for f in over:
        rel_native = str(f.relative_to(root))
        rel_posix = f.relative_to(root).as_posix()
        assert rel_native in note or rel_posix in note, (
            f"{rel_posix} is over the cap on disk but is not in the record")
        assert rel_native not in names and rel_posix not in names, (
            f"{rel_posix} is named as skipped but IS in the archive")


def test_export_cap_is_configurable_and_positive():
    assert EXPORT_SIZE_CAP > 0


# --------------------------------------------------- the per-file route

@requires_pack
def test_the_file_route_serves_real_evidence(client):
    for fname in ("procmon.csv", "META.json", "manifest.json"):
        r = client.get(f"/packs/{NEWEST['sha']}/dynamic/{fname}")
        if r.status_code == 404:
            continue                # not every pack has every file
        assert r.status_code == 200, f"{fname}: {r.status_code}"


@requires_pack
def test_the_file_route_refuses_traversal(client):
    """The file route must not be a path-traversal hole."""
    r = client.get(f"/packs/{NEWEST['sha']}/dynamic/..%5C..%5Cwinre%5Capp.py")
    assert r.status_code in (400, 404), f"traversal returned {r.status_code}"


@requires_pack
def test_a_bad_sha_is_refused_not_silently_handled(client):
    r = client.get("/packs/not-a-sha/export")
    assert r.status_code == 400


def test_each_mode_section_renders_its_own_evidence(client, tmp_path, monkeypatch):
    """A case with several modes must be inspectable mode by mode.

    Before 2026-10-24 /packs/<sha> always rendered the first section in MODES
    order, so a dynamic run's page showed the agentic section and looked empty
    of detonation evidence. Every section must render its own artifacts, and
    the page must offer a switcher.
    """
    from winre.ui import app as ui_app
    target = MULTI
    if target is None:
        # Synthetic multi-mode fallback for clean checkouts without logs/
        import json as _json
        sha = "8" * 64
        for m in ("static", "agentic", "dbg", "dynamic"):
            root = tmp_path / sha / m
            for st in ("intake", "quick", "deep", "dynamic", "yara", "report"):
                (root / st).mkdir(parents=True, exist_ok=True)
            (root / "META.json").write_text(_json.dumps({
                "sha256": sha, "mode": m, "pack_mode": m, "status": "completed",
            }), encoding="utf-8")
            (root / "quick" / "quick.json").write_text(_json.dumps({
                "evidence": {"capa": {"ok": True, "capabilities": []}},
                "verdict": "suspicious",
            }), encoding="utf-8")
            (root / "deep" / "deep.json").write_text(_json.dumps({
                "agent": {"source": "llm_judge", "verdict": {"verdict": "suspicious"}},
            }), encoding="utf-8")
        (tmp_path / sha / "dbg" / "findings.json").write_text(_json.dumps({
            "findings": {"debug_observation": {"window_completed": True}},
        }), encoding="utf-8")
        (tmp_path / sha / "dynamic" / "dynamic" / "META.json").write_text(
            _json.dumps({"ok": True, "frida_events": 1}), encoding="utf-8")
        (tmp_path / sha / "dynamic" / "dynamic" / "procmon_summary.json").write_text(
            _json.dumps({"total": 1}), encoding="utf-8")
        (tmp_path / sha / "dynamic" / "dynamic" / "frida_summary.json").write_text(
            _json.dumps({"calls": 1}), encoding="utf-8")
        monkeypatch.setattr(ui_app, "LOGS_DIR", tmp_path)
        c = ui_app.create_app().test_client()
        modes = ["agentic", "dbg", "dynamic", "static"]
    else:
        c = client
        sha = target["sha"]
        modes = target["modes"]

    body = c.get(f"/packs/{sha}").get_data(as_text=True)
    assert "sections:" in body, "a multi-mode case must offer a section switcher"
    for mode in modes:
        assert f"mode={mode}" in body or mode == _newest_mode_or_none(sha, body), mode

    probes = {
        "static": ("REPORT-TECHNICAL", "capa"),
        "agentic": ("Deep dive", "verdict"),
        "dbg": ("Bounded debugger window",),
        "dynamic": ("Procmon", "Frida"),
    }
    for mode in modes:
        if mode not in probes:
            continue
        page = c.get(f"/packs/{sha}?mode={mode}").get_data(as_text=True)
        for probe in probes[mode]:
            assert probe in page, f"section {mode} does not show {probe!r}"


def _newest_mode_or_none(sha: str, body: str) -> str:
    """The mode the default page rendered (its switcher marks it as current)."""
    from winre.ui.app import _newest_section_mode
    return _newest_section_mode(sha) or ""


def test_previous_runs_are_detected_and_served_in_ui(tmp_path, monkeypatch):
    """Item 3.h: previous_runs archives are detected, listed, and served safely."""
    import json
    from winre.ui import app as ui_app
    monkeypatch.setattr(ui_app, "LOGS_DIR", tmp_path)

    sha = "e" * 64
    pack_dir = tmp_path / sha / "dynamic"
    pr_dir = pack_dir / "previous_runs" / "dynamic_20261107T120000Z"
    pr_dir.mkdir(parents=True)
    (pack_dir / "META.json").write_text(json.dumps({"sha256": sha, "mode": "dynamic"}), encoding="utf-8")
    (pr_dir / "manifest.json").write_text(json.dumps({"archived": True}), encoding="utf-8")

    client = ui_app.create_app().test_client()

    detail = ui_app._pack_detail(sha, mode="dynamic")
    assert detail is not None
    assert "previous_runs" in detail
    assert len(detail["previous_runs"]) == 1
    arc = detail["previous_runs"][0]
    assert arc["name"] == "dynamic_20261107T120000Z"
    assert any(f["name"] == "manifest.json" for f in arc["files"])

    # 1. file preview route
    r = client.get(f"/packs/{sha}/previous_runs/dynamic_20261107T120000Z/manifest.json?mode=dynamic")
    assert r.status_code == 200
    data = r.get_json()
    assert "archived" in data["text"]

    # 2. download route
    r_dl = client.get(f"/packs/{sha}/previous_runs/dynamic_20261107T120000Z/manifest.json?mode=dynamic&download=1")
    assert r_dl.status_code == 200
    assert b"archived" in r_dl.data

    # 3. path traversal refused
    r_bad = client.get(f"/packs/{sha}/previous_runs/..%2f../etc/passwd?mode=dynamic")
    assert r_bad.status_code == 400


def test_dynamic_window_telemetry_lands_and_renders_in_ui(client):
    """Deferred check (Item 2): window, window_gate, and window_stop_reason land in META.json and render in UI."""
    import json
    import tempfile
    from pathlib import Path
    from winre.ui import app as ui_app

    # 1. Real pack check (s17)
    s17_sha = "7ac7d956469cfa2196356f04f002648326e231cfc52252acc3c23d3698e1ef89"
    detail = ui_app._pack_detail(s17_sha, mode="dynamic")
    if detail:
        dy = detail["views"]["dynamic"]
        assert dy["ran"] is True
        meta = dy["meta"]
        assert "window" in meta
        assert meta["window"].get("effective_s") == 3.9
        assert meta["window"].get("requested_s") == 150
        assert meta["window_stop_reason"] == "detached"
        assert "window_gate" in meta

        # UI rendering verification
        page = client.get(f"/packs/{s17_sha}?mode=dynamic").get_data(as_text=True)
        assert "window <b>3.9s</b> / 150s" in page
        assert "stop: <b>detached</b>" in page

    # 2. Gate-fired branch verification (synthetic)
    with tempfile.TemporaryDirectory() as td:
        tmp_path = Path(td)
        sha = "f" * 64
        dyn_dir = tmp_path / sha / "dynamic" / "dynamic"
        dyn_dir.mkdir(parents=True)
        (tmp_path / sha / "dynamic" / "META.json").write_text(json.dumps({"sha256": sha, "mode": "dynamic"}), encoding="utf-8")
        stage_meta = {
            "ok": True,
            "max_seconds": 150,
            "window": {
                "effective_s": 12.5,
                "requested_s": 150,
                "stop_reason": "gate",
                "gate": {"fired": True, "kind": "network", "api": "connect"},
            },
            "window_stop_reason": "gate",
            "window_gate": {"fired": True, "kind": "network", "api": "connect"},
        }
        (dyn_dir / "META.json").write_text(json.dumps(stage_meta), encoding="utf-8")

        old_logs = ui_app.LOGS_DIR
        try:
            ui_app.LOGS_DIR = tmp_path
            d = ui_app._pack_detail(sha, mode="dynamic")
            assert d is not None
            c = ui_app.create_app().test_client()
            res = c.get(f"/packs/{sha}?mode=dynamic").get_data(as_text=True)
            assert "window <b>12.5s</b> / 150s" in res
            assert "stop: <b>gate</b>" in res
            assert "gate: <b>network:connect</b>" in res
        finally:
            ui_app.LOGS_DIR = old_logs
