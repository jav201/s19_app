"""Batch B U2 Inc 2 — Linux LoadDialog Recent Sources & OS-Aware Placeholder (UX-09).

Verifies R-U2.7 through R-U2.12 (US-U2-2):
- R-U2.7: Pure POSIX recent_store_path() under XDG_STATE_HOME / HOME/.local/state
  (rejecting "/", "/.", "..", "//", relative, control, bidi; fail-closed on invalid
  non-empty XDG_STATE_HOME; preserving Windows LOCALAPPDATA verbatim).
- R-U2.8: POSIX absolute file path validation in _recent_entry_ok() (rejecting
  leading "//", trailing "/", relative, UNC, control, bidi, wrong kind; retaining
  strict Windows drive-rooted-only validation on Windows).
- R-U2.9: Safe POSIX store dir creation (existing non-symlink base, step-by-step
  0o700 mkdir with parents=False), symlink/reparse refusal across base/.local/
  .local/state/s19_app/recent_sources.json, atomic write, and bounded read.
- R-U2.10: Live Linux LoadDialog Recent Sources persistence, zero-probe preview,
  and reload.
- R-U2.11: OS-aware LoadDialog #load_path placeholder via _load_dialog_path_placeholder()
  with zero new module imports in s19_app/tui/screens.py (SCREENS_MODULES_AT_BASE).
- R-U2.12: conftest.py XDG_STATE_HOME isolation & dual-path POSIX session guard,
  CRLF preservation, C-7 purity, and tui_lint zero-regression gate.
"""

from __future__ import annotations

import ast
import builtins
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from textual.widgets import Input

import s19_app.tui.screens as screens_module
import s19_app.tui.workspace as workspace_module
from tests.support import b100_load_dialog as ld
from tests.support import b100_projects as projects

REPO_ROOT = Path(__file__).resolve().parents[1]
CASE01_S19 = REPO_ROOT / "examples" / "case_01_basic_valid" / "firmware.s19"
TUI_LINT = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"
POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="POSIX Linux/XDG host arm")


def _sample_s19_bytes() -> bytes:
    return CASE01_S19.read_bytes()


def _write_s19(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_sample_s19_bytes())
    return path


def _seed_store_file(store: Path, sources: list[dict]) -> None:
    store.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        {"schema_version": 1, "sources": sources},
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")
    store.write_bytes(payload)


def _has_single_consistent_eol(path: Path) -> bool:
    raw = path.read_bytes()
    crlf_count = raw.count(b"\r\n")
    bare_lf_count = raw.count(b"\n") - crlf_count
    bare_cr_count = raw.count(b"\r") - crlf_count
    if bare_cr_count > 0:
        return False
    return (crlf_count > 0) ^ (bare_lf_count > 0)


# ---------------------------------------------------------------------------
# R-U2.7 — Pure POSIX recent_store_path() & Windows parity
# ---------------------------------------------------------------------------


@POSIX_ONLY
def test_r_u2_7_posix_and_windows_recent_store_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-U2.7/1: XDG_STATE_HOME / HOME/.local/state resolution, purity,
    fail-closed invalid XDG_STATE_HOME, '/' and '..' rejection, and Windows parity."""
    from s19_app.tui.workspace import (
        RECENT_STORE_DIRNAME,
        RECENT_STORE_FILENAME,
        recent_store_path,
    )

    assert hasattr(workspace_module, "_recent_is_windows")
    assert workspace_module._recent_is_windows() is False

    xdg = tmp_path / "xdg_state"
    xdg.mkdir()
    home = tmp_path / "home_dir"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg))

    # 1. Valid XDG_STATE_HOME (and with trailing slash) — pure, creates nothing.
    expected_xdg = xdg / RECENT_STORE_DIRNAME / RECENT_STORE_FILENAME
    assert recent_store_path() == expected_xdg
    assert list(xdg.iterdir()) == []
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg) + "/")
    assert recent_store_path() == expected_xdg

    # 2. Dynamic call-time re-read.
    xdg2 = tmp_path / "xdg_state_2"
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg2))
    assert recent_store_path() == xdg2 / RECENT_STORE_DIRNAME / RECENT_STORE_FILENAME
    assert not xdg2.exists()

    # 3. Unset or empty XDG_STATE_HOME falls back to HOME/.local/state — pure.
    expected_home = home / ".local" / "state" / RECENT_STORE_DIRNAME / RECENT_STORE_FILENAME
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    assert recent_store_path() == expected_home
    assert list(home.iterdir()) == []
    monkeypatch.setenv("XDG_STATE_HOME", "")
    assert recent_store_path() == expected_home

    # 4. Invalid non-empty XDG_STATE_HOME MUST fail closed (None), NEVER fall back to HOME.
    assert workspace_module._posix_abs_text_ok("/tmp/a\x00b") is False
    assert workspace_module._posix_abs_text_ok("/tmp/a\udc80b") is False
    invalid_bases = [
        "relative/state",
        "state",
        "//host/share",
        "///triple",
        "/",
        "/.",
        "/tmp/link/..",
        "/tmp/a/../b",
        r"C:\Users\eng\AppData\Local",
        "/tmp/a\x1bb",
        "/tmp/a\x7fb",
        "/tmp/a\x9bb",
        "/tmp/a\u202eb",
        "/tmp/a\u2028b",
        "/tmp/a\u2029b",
    ]
    for bad in invalid_bases:
        monkeypatch.setenv("XDG_STATE_HOME", bad)
        assert recent_store_path() is None, f"expected None for XDG_STATE_HOME={bad!r}"

    # 5. Unset XDG_STATE_HOME + invalid or unset HOME -> None.
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    for bad in ("", *invalid_bases):
        monkeypatch.setenv("HOME", bad)
        assert recent_store_path() is None, f"expected None for HOME={bad!r}"
    monkeypatch.delenv("HOME", raising=False)
    assert recent_store_path() is None

    # 6. Windows parity via _recent_is_windows seam: LOCALAPPDATA verbatim, ignores XDG/HOME.
    monkeypatch.setattr(workspace_module, "_recent_is_windows", lambda: True)
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("LOCALAPPDATA", r"C:\Users\eng\AppData\Local")
    assert recent_store_path() == Path(r"C:\Users\eng\AppData\Local") / RECENT_STORE_DIRNAME / RECENT_STORE_FILENAME
    for bad_lad in ("", "/tmp/posix_lad", "relative\\lad", "C:lad", r"\\host\share\lad"):
        monkeypatch.setenv("LOCALAPPDATA", bad_lad)
        assert recent_store_path() is None, f"expected None on Windows for LOCALAPPDATA={bad_lad!r}"
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    assert recent_store_path() is None


# ---------------------------------------------------------------------------
# R-U2.8 — POSIX & Windows _recent_entry_ok() validation
# ---------------------------------------------------------------------------


@POSIX_ONLY
def test_r_u2_8_posix_and_windows_recent_entry_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-U2.8/1: POSIX absolute file entries accepted alongside Windows drive-rooted
    entries on POSIX; malformed/network/trailing-slash/control/bidi rejected;
    Windows host retains drive-rooted-only rejection of POSIX paths."""
    from s19_app.tui.workspace import RecentEntry, _recent_entry_ok

    # 1. Valid POSIX entries and valid Windows drive-rooted entries accepted on POSIX.
    accepted_posix = [
        ("/tmp/x/fw.s19", "s19"),
        ("/tmp/x/A.SREC", "s19"),
        ("/opt/ecu/cal.hex", "hex"),
        ("/home/eng/patch.mac", "mac"),
        ("/srv/desc/ecu.a2l", "a2l"),
        ("/tmp/x/[bold]fw.s19", "s19"),
        (r"C:\x\a.s19", "s19"),
        ("C:/x/b.hex", "hex"),
    ]
    for path_text, kind in accepted_posix:
        entry = _recent_entry_ok({"path": path_text, "kind": kind})
        assert entry == RecentEntry(path=path_text, kind=kind), (path_text, kind, entry)

    # 2. Refused entries on POSIX.
    refused_posix = [
        {"path": "x.s19", "kind": "s19"},
        {"path": "./x.s19", "kind": "s19"},
        {"path": "sub/x.s19", "kind": "s19"},
        {"path": "//host/share/x.s19", "kind": "s19"},
        {"path": "///x.s19", "kind": "s19"},
        {"path": "/tmp/x/fw.s19/", "kind": "s19"},
        {"path": "/", "kind": "s19"},
        {"path": r"\x.s19", "kind": "s19"},
        {"path": r"\\host\share\x.s19", "kind": "s19"},
        {"path": r"\\?\GLOBALROOT\x.s19", "kind": "s19"},
        {"path": r"\\.\C:\x.s19", "kind": "s19"},
        {"path": "C:x.s19", "kind": "s19"},
        {"path": "/tmp/x/a\x00.s19", "kind": "s19"},
        {"path": "/tmp/x/\x1b[2Ja.s19", "kind": "s19"},
        {"path": "/tmp/x/a\x7f.s19", "kind": "s19"},
        {"path": "/tmp/x/a\x9b.s19", "kind": "s19"},
        {"path": "/tmp/x/a\u202eb.s19", "kind": "s19"},
        {"path": "/tmp/x/a\u2028b.s19", "kind": "s19"},
        {"path": "/tmp/x/a\u2029b.s19", "kind": "s19"},
        {"path": "/tmp/x/a\udc80b.s19", "kind": "s19"},
        {"path": "/tmp/x/a.s19", "kind": "a2l"},
        {"path": "/tmp/x/a.exe", "kind": "s19"},
        {"path": "/tmp/x/a.s19.", "kind": "s19"},
        {"path": 123, "kind": "s19"},
        "not-a-dict",
        None,
    ]
    for raw in refused_posix:
        assert _recent_entry_ok(raw) is None, f"expected refusal for {raw!r}"

    # 3. Windows parity: POSIX paths MUST be refused on Windows hosts.
    monkeypatch.setattr(workspace_module, "_recent_is_windows", lambda: True)
    assert _recent_entry_ok({"path": "/tmp/x/fw.s19", "kind": "s19"}) is None
    assert _recent_entry_ok({"path": r"C:\x\fw.s19", "kind": "s19"}) == RecentEntry(
        path=r"C:\x\fw.s19", kind="s19"
    )
    assert _recent_entry_ok({"path": r"C:\x\NUL.s19", "kind": "s19"}) is None
    assert _recent_entry_ok({"path": r"C:\x\a:b.s19", "kind": "s19"}) is None


# ---------------------------------------------------------------------------
# R-U2.9 — Safe POSIX store creation, symlink refusal, atomic write & bounds
# ---------------------------------------------------------------------------


@POSIX_ONLY
def test_r_u2_9_posix_store_creation_symlink_refusal_and_atomic_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-U2.9/1: absent base refusal, 0o700 step-by-step HOME/.local/state creation,
    5-locus symlink refusal, dedup/limit/size bounds, monkeypatch compatibility,
    and os.replace/os.unlink retained inside record_recent_source."""
    from s19_app.tui.workspace import (
        RECENT_LIMIT,
        RECENT_PROBLEM_UNREADABLE,
        RECENT_STORE_DIRNAME,
        RECENT_STORE_FILENAME,
        RECENT_STORE_MAX_BYTES,
        read_recent_sources,
        record_recent_source,
    )

    src_dir = tmp_path / "sources"
    fw_a = _write_s19(src_dir / "a.s19")
    fw_b = _write_s19(src_dir / "b.s19")

    # 1. Absent XDG_STATE_HOME: write returns False (0 dirs created), read returns empty/None.
    absent_xdg = tmp_path / "absent_xdg"
    monkeypatch.setenv("XDG_STATE_HOME", str(absent_xdg))
    assert record_recent_source(fw_a) is False
    assert not absent_xdg.exists()
    res = read_recent_sources()
    assert res.entries == () and res.problem is None
    assert not absent_xdg.exists()

    # 2. Absent HOME (with XDG_STATE_HOME unset): write returns False, absent HOME stays absent.
    absent_home = tmp_path / "absent_home"
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setenv("HOME", str(absent_home))
    assert record_recent_source(fw_a) is False
    assert not absent_home.exists()
    res = read_recent_sources()
    assert res.entries == () and res.problem is None

    # 3. Existing HOME without .local/state: creates .local, .local/state, s19_app at 0o700.
    home = tmp_path / "fresh_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    assert record_recent_source(fw_a) is True
    for folder in (
        home / ".local",
        home / ".local" / "state",
        home / ".local" / "state" / RECENT_STORE_DIRNAME,
    ):
        assert folder.is_dir()
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700, (folder, oct(folder.stat().st_mode))
    store_file = home / ".local" / "state" / RECENT_STORE_DIRNAME / RECENT_STORE_FILENAME
    assert store_file.is_file()
    assert stat.S_IMODE(store_file.stat().st_mode) == 0o600
    loaded = read_recent_sources()
    assert loaded.problem is None
    assert [(e.path, e.kind) for e in loaded.entries] == [(str(fw_a), "s19")]

    # 4. Deduplication (newest-first, lexical '..' collapse) and RECENT_LIMIT=20 cap.
    xdg = tmp_path / "xdg_bounds"
    xdg.mkdir()
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg))
    assert record_recent_source(fw_a) is True
    assert record_recent_source(fw_b) is True
    # Re-recording fw_a via a lexical '..' segment moves it to index 0 without duplicating.
    fw_a_dotdot = Path(str(src_dir / "sub" / ".." / "a.s19"))
    assert record_recent_source(fw_a_dotdot) is True
    loaded = read_recent_sources()
    assert [(e.path, e.kind) for e in loaded.entries] == [(str(fw_a), "s19"), (str(fw_b), "s19")]

    for idx in range(25):
        p = src_dir / f"img_{idx:02d}.s19"
        assert record_recent_source(p) is True
    loaded25 = read_recent_sources()
    assert loaded25.problem is None
    assert len(loaded25.entries) == RECENT_LIMIT
    assert loaded25.entries[0].path == str(src_dir / "img_24.s19")
    assert loaded25.entries[-1].path == str(src_dir / "img_05.s19")
    raw_bytes = (xdg / RECENT_STORE_DIRNAME / RECENT_STORE_FILENAME).read_bytes()
    assert len(raw_bytes) <= RECENT_STORE_MAX_BYTES

    # 5. Symlink refusal across all 5 POSIX loci (read -> UNREADABLE, write -> False, 0 target writes).
    # 5a. XDG_STATE_HOME itself is a symlink.
    target_a = tmp_path / "sym_target_a"
    target_a.mkdir()
    _seed_store_file(target_a / RECENT_STORE_DIRNAME / RECENT_STORE_FILENAME, [{"path": str(fw_a), "kind": "s19"}])
    sym_xdg = tmp_path / "sym_xdg"
    os.symlink(target_a, sym_xdg)
    monkeypatch.setenv("XDG_STATE_HOME", str(sym_xdg))
    res_a = read_recent_sources()
    assert res_a.entries == () and res_a.problem == RECENT_PROBLEM_UNREADABLE
    before_a = (target_a / RECENT_STORE_DIRNAME / RECENT_STORE_FILENAME).read_bytes()
    assert record_recent_source(fw_b) is False
    assert (target_a / RECENT_STORE_DIRNAME / RECENT_STORE_FILENAME).read_bytes() == before_a

    # 5b. HOME/.local is a symlink.
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    target_b = tmp_path / "sym_target_b"
    target_b.mkdir()
    home_b = tmp_path / "home_sym_local"
    home_b.mkdir()
    os.symlink(target_b, home_b / ".local")
    monkeypatch.setenv("HOME", str(home_b))
    res_b = read_recent_sources()
    assert res_b.entries == () and res_b.problem == RECENT_PROBLEM_UNREADABLE
    assert record_recent_source(fw_a) is False
    assert list(target_b.iterdir()) == [], "must refuse before mkdir under symlinked .local"

    # 5c. HOME/.local/state is a symlink (also verify 0 open() calls on symlinked read).
    target_c = tmp_path / "sym_target_c"
    target_c.mkdir()
    home_c = tmp_path / "home_sym_state"
    (home_c / ".local").mkdir(parents=True)
    os.symlink(target_c, home_c / ".local" / "state")
    monkeypatch.setenv("HOME", str(home_c))
    open_hits: list[str] = []
    real_open = builtins.open

    def _spy_open(file, *a, **k):
        open_hits.append(str(file))
        return real_open(file, *a, **k)

    with monkeypatch.context() as mp_open:
        mp_open.setattr(builtins, "open", _spy_open)
        res_c = read_recent_sources()
    assert res_c.entries == () and res_c.problem == RECENT_PROBLEM_UNREADABLE
    assert open_hits == [], f"symlinked .local/state must refuse before open(): {open_hits}"
    assert record_recent_source(fw_a) is False
    assert list(target_c.iterdir()) == [], "must refuse before mkdir under symlinked .local/state"

    # 5d. s19_app folder is a symlink.
    target_d = tmp_path / "sym_target_d"
    target_d.mkdir()
    xdg_d = tmp_path / "xdg_sym_app"
    xdg_d.mkdir()
    os.symlink(target_d, xdg_d / RECENT_STORE_DIRNAME)
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg_d))
    res_d = read_recent_sources()
    assert res_d.entries == () and res_d.problem == RECENT_PROBLEM_UNREADABLE
    assert record_recent_source(fw_a) is False
    assert list(target_d.iterdir()) == []

    # 5e. recent_sources.json file is a symlink.
    target_file = tmp_path / "sym_target_file.json"
    _seed_store_file(target_file, [{"path": str(fw_a), "kind": "s19"}])
    xdg_e = tmp_path / "xdg_sym_file"
    (xdg_e / RECENT_STORE_DIRNAME).mkdir(parents=True)
    os.symlink(target_file, xdg_e / RECENT_STORE_DIRNAME / RECENT_STORE_FILENAME)
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg_e))
    before_e = target_file.read_bytes()
    res_e = read_recent_sources()
    assert res_e.entries == () and res_e.problem == RECENT_PROBLEM_UNREADABLE
    assert record_recent_source(fw_b) is False
    assert target_file.read_bytes() == before_e

    # 6. Monkeypatched recent_store_path remains honored by read & record.
    patched_dir = tmp_path / "patched_root"
    patched_dir.mkdir()
    patched_store = patched_dir / RECENT_STORE_DIRNAME / RECENT_STORE_FILENAME
    monkeypatch.setattr(workspace_module, "recent_store_path", lambda: patched_store)
    assert record_recent_source(fw_a) is True
    assert patched_store.is_file()
    assert [(e.path, e.kind) for e in read_recent_sources().entries] == [(str(fw_a), "s19")]

    # 7. E3 R3: os.replace and os.unlink remain directly inside record_recent_source (test_b99_staging allowlist).
    ws_tree = ast.parse((REPO_ROOT / "s19_app" / "tui" / "workspace.py").read_text(encoding="utf-8"))
    rec_fn = next(
        n for n in ast.walk(ws_tree) if isinstance(n, ast.FunctionDef) and n.name == "record_recent_source"
    )
    os_calls = {
        n.func.attr
        for n in ast.walk(rec_fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and isinstance(n.func.value, ast.Name)
        and n.func.value.id == "os"
    }
    assert {"replace", "unlink"}.issubset(os_calls), os_calls


# ---------------------------------------------------------------------------
# R-U2.10 — Live Linux LoadDialog Recent Sources persistence, preview & reload
# ---------------------------------------------------------------------------


@POSIX_ONLY
def test_r_u2_10_linux_load_dialog_records_lists_previews_and_reloads_recent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-U2.10/1: Loading an outside POSIX .s19 persists to XDG_STATE_HOME,
    reopening LoadDialog lists & previews it with 0 fs probes on the recorded
    path, and selecting it reloads the image."""
    xdg = tmp_path / "xdg_live"
    xdg.mkdir()
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg))
    outside = _write_s19(tmp_path / "outside" / "ecu_fw.s19")
    base1 = tmp_path / "app1"

    # Session 1: load outside file -> persists into POSIX recent_sources.json.
    async def load_and_inspect(app, pilot, log):
        app._load_path_from_user_input(outside)
        await ld.wait_for(
            pilot,
            lambda: app.current_file is not None and Path(app.current_file.path).name == "ecu_fw.s19",
            "outside s19 load",
        )
        await pilot.press("l")
        await ld.wait_for(pilot, lambda: len(app.screen_stack) == 2, "LoadDialog open")
        rows_all = ld.section_prompts(app.screen, "Recent", loadable_only=False)
        rows_loadable = ld.section_prompts(app.screen, "Recent", loadable_only=True)

        # Install counting fs spy before highlighting the Recent row.
        target_key = os.path.normcase(str(outside))
        spy_hits: list[tuple[str, str]] = []

        def _check(p, how: str) -> None:
            try:
                text = os.path.normcase(os.fspath(p))
            except TypeError:
                return
            if text == target_key:
                spy_hits.append((how, text))

        def _wrap_fn(mod, attr: str) -> None:
            orig = getattr(mod, attr)

            def _wrapped(p, *a, **k):
                _check(p, attr)
                return orig(p, *a, **k)

            monkeypatch.setattr(mod, attr, _wrapped)

        def _wrap_path(attr: str) -> None:
            orig = getattr(pathlib.Path, attr)

            def _wrapped(self, *a, **k):
                _check(self, f"Path.{attr}")
                return orig(self, *a, **k)

            monkeypatch.setattr(pathlib.Path, attr, _wrapped)

        for name in ("stat", "lstat", "scandir", "listdir"):
            _wrap_fn(os, name)
        _wrap_fn(os.path, "exists")
        _wrap_fn(builtins, "open")
        for name in ("exists", "is_file", "resolve"):
            _wrap_path(name)

        await pilot.press("tab")
        await pilot.pause()
        await ld.highlight_row(pilot, app, "ecu_fw.s19 (s19)")
        await pilot.pause()
        preview_static = app.screen.query_one("#load_preview Static")
        rendered = preview_static.render()
        preview = rendered.plain if hasattr(rendered, "plain") else str(rendered)
        return rows_all, rows_loadable, preview, list(spy_hits)

    rows_all, rows_loadable, preview, spy_hits = projects.run_app(base1, load_and_inspect)
    store_file = xdg / "s19_app" / "recent_sources.json"
    assert store_file.is_file(), "POSIX recent_sources.json was not written"
    doc = json.loads(store_file.read_text(encoding="utf-8"))
    assert doc["sources"] == [{"path": str(outside), "kind": "s19"}], doc
    assert rows_loadable == ["ecu_fw.s19 (s19)"], (rows_all, rows_loadable)
    assert "no recent sources" not in rows_all
    assert str(outside) in preview
    assert "kind s19" in preview
    assert "checked when loaded" in preview
    assert spy_hits == [], f"preview probed recorded path on disk: {spy_hits}"

    # Undo spies from monkeypatch before Session 2 (reload from Recent row).
    monkeypatch.undo()
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg))
    base2 = tmp_path / "app2"

    async def reload_from_recent(app, pilot, log):
        await pilot.press("l")
        await ld.wait_for(pilot, lambda: len(app.screen_stack) == 2, "LoadDialog open")
        await pilot.press("tab")
        await pilot.pause()
        await ld.highlight_row(pilot, app, "ecu_fw.s19 (s19)")
        await pilot.press("enter")
        await ld.wait_for(
            pilot,
            lambda: app.current_file is not None and Path(app.current_file.path).name == "ecu_fw.s19",
            "reload from POSIX Recent row",
        )
        return Path(app.current_file.path).name

    assert projects.run_app(base2, reload_from_recent) == "ecu_fw.s19"


# ---------------------------------------------------------------------------
# R-U2.11 — OS-aware LoadDialog #load_path placeholder
# ---------------------------------------------------------------------------


@POSIX_ONLY
def test_r_u2_11_load_dialog_os_aware_placeholder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-U2.11/1: POSIX placeholder on Linux (helper + live LoadDialog),
    Windows placeholder when _recent_is_windows() / sys.platform == 'win32'."""
    assert hasattr(screens_module, "_load_dialog_path_placeholder")
    posix_expected = "/path/to/file.s19, .hex, .mac, .a2l, or a project folder"
    win_expected = r"C:\path\to\file.s19, .hex, .mac, .a2l, or a project folder"

    assert screens_module._load_dialog_path_placeholder() == posix_expected

    async def read_placeholder(app, pilot, log):
        await pilot.press("l")
        await ld.wait_for(pilot, lambda: len(app.screen_stack) == 2, "LoadDialog open")
        return app.screen.query_one("#load_path", Input).placeholder

    live_placeholder = projects.run_app(tmp_path / "app", read_placeholder)
    assert live_placeholder == posix_expected
    assert not live_placeholder.startswith("C:\\")

    # Verify Windows arm both via _recent_is_windows seam and dynamic sys.platform.
    monkeypatch.setattr(screens_module, "_recent_is_windows", lambda: True)
    assert screens_module._load_dialog_path_placeholder() == win_expected
    monkeypatch.undo()
    monkeypatch.setattr(sys, "platform", "win32")
    assert screens_module._load_dialog_path_placeholder() == win_expected


# ---------------------------------------------------------------------------
# R-U2.12 — conftest isolation, CRLF preservation, C-7 purity & tui_lint
# ---------------------------------------------------------------------------


def test_r_u2_12_conftest_isolation_crlf_c7_and_lint_guards() -> None:
    """R-U2.12/1: XDG_STATE_HOME isolated (HOME unpatched), dual-path POSIX guard
    present in conftest.py, CRLF preserved, workspace.py C-7 pure, tui_lint clean."""
    # 1. Runtime isolation check: XDG_STATE_HOME points at a per-test temp dir (not session dir or ~/.local).
    if sys.platform != "win32":
        cur_xdg = os.environ.get("XDG_STATE_HOME", "")
        cur_name = Path(cur_xdg).name if cur_xdg else ""
        assert (
            cur_xdg.startswith("/")
            and cur_name.startswith("xdg-state")
            and "session" not in cur_name
        ), cur_xdg
        real_local = str(Path.home() / ".local")
        assert not cur_xdg.startswith(real_local), cur_xdg

    # 2. Load tests/conftest.py helpers directly and verify dual-path POSIX guard.
    conftest_path = REPO_ROOT / "tests" / "conftest.py"
    spec = importlib.util.spec_from_file_location("_u2_inc2_conftest_probe", conftest_path)
    assert spec is not None and spec.loader is not None
    conftest_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(conftest_mod)
    assert hasattr(conftest_mod, "_real_recent_store_folders"), (
        "conftest.py must define _real_recent_store_folders to guard both XDG_STATE_HOME and HOME/.local/state"
    )
    posix_folders = conftest_mod._real_recent_store_folders(
        {"XDG_STATE_HOME": "/var/state", "HOME": "/home/alice"},
        windows=False,
    )
    assert posix_folders == (
        Path("/var/state") / "s19_app",
        Path("/home/alice") / ".local" / "state" / "s19_app",
    ), posix_folders
    conftest_src = conftest_path.read_text(encoding="utf-8")
    assert '"XDG_STATE_HOME"' in conftest_src
    # HOME must NOT be monkeypatched inside _recent_store_isolated or _recent_store_session_guard.
    assert 'setenv("HOME"' not in conftest_src

    # 3. Single consistent EOL preserved on workspace.py, conftest.py, test_b100_recents.py (Batch D Inc 3 R-BD.9b).
    for rel in (
        "s19_app/tui/workspace.py",
        "tests/conftest.py",
        "tests/test_b100_recents.py",
    ):
        assert _has_single_consistent_eol(REPO_ROOT / rel), f"{rel} has mixed or invalid line endings"

    # 4. C-7 purity on s19_app/tui/workspace.py: zero textual/rich imports.
    ws_tree = ast.parse((REPO_ROOT / "s19_app" / "tui" / "workspace.py").read_text(encoding="utf-8"))
    bad_imports: list[str] = []
    for node in ast.walk(ws_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith(("textual", "rich")):
                    bad_imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.startswith(("textual", "rich")):
                bad_imports.append(node.module)
    assert bad_imports == [], f"C-7 violation in workspace.py: {bad_imports}"

    # 5. tui_lint.py gate: workspace.py and screens.py both pass --strict 0E/0W (upgraded in U2 Inc 4).
    if TUI_LINT.is_file():
        proc_ws = subprocess.run(
            [sys.executable, str(TUI_LINT), "--strict", str(REPO_ROOT / "s19_app" / "tui" / "workspace.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_ws.returncode == 0, proc_ws.stdout + proc_ws.stderr

        proc_scr = subprocess.run(
            [sys.executable, str(TUI_LINT), "--strict", str(REPO_ROOT / "s19_app" / "tui" / "screens.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_scr.returncode == 0, proc_scr.stdout + proc_scr.stderr
        findings = [
            line for line in (proc_scr.stdout + proc_scr.stderr).splitlines()
            if line.startswith("s19_app/") or "s19_app/tui/screens.py:" in line
        ]
        assert findings == [], findings
