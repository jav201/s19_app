"""Shared probes for the CI-green inc-3 G1/G3 tests (top-menu folder and help
entries, the chip toasts, the panel focus column, the run-list layer).

Every probe reads the shipped surface: the compositor's painted strips, the
status line the app writes, the notifications the app posts, and the argv and
keyword arguments the product hands to ``subprocess.Popen``. The file-manager
start is stubbed twice: ``subprocess.Popen`` is replaced by a recorder, and
``PATH`` leads with stand-in ``xdg-open`` / ``open`` / ``explorer`` scripts
that do nothing, so no real file manager can start on the operator's desktop
even through an import the recorder does not reach.

Expected texts are read from the committed requirement rows of
``.dev-flow/2026-12-12-ci-green/inc-3/01-requirements.md`` (``req_literals``),
never retyped.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Tuple

import pytest

from tests.b97_probes import painted_rows, painted_style
from tests.support.timing import wait_until

REPO_ROOT = Path(__file__).resolve().parent.parent
REQ_FILE = REPO_ROOT / ".dev-flow" / "2026-12-12-ci-green" / "inc-3" / "01-requirements.md"

#: The six chip windows (screen key) and the six other main windows of the
#: rail, as the requirement Definitions list them.
CHIP_WINDOWS = ("patch", "check_editor", "checks", "crc_designer", "flow", "flow_execution")
OTHER_WINDOWS = ("workspace", "a2l", "mac", "map", "issues", "diff")
SPLIT_JOIN = "split_join"
MAIN_WINDOWS = OTHER_WINDOWS + CHIP_WINDOWS + (SPLIT_JOIN,)


# --------------------------------------------------------------------------- #
# Requirement text, read from the committed file
# --------------------------------------------------------------------------- #


def req_cells(req_id: str) -> List[str]:
    """The cells of the requirement row ``req_id`` (Requirement, Pass threshold,
    Negative control), read from the committed requirements file."""
    prefix = "| " + req_id + " |"
    for line in REQ_FILE.read_text(encoding="utf-8").splitlines():
        if line.startswith(prefix):
            return [cell.strip() for cell in line.strip().strip("|").split("|")][1:]
    raise AssertionError(f"{req_id} has no row in {REQ_FILE}")


def req_literals(req_id: str, column: int = 0) -> List[str]:
    """The backticked literals of one cell of the row ``req_id``."""
    return re.findall(r"`([^`]+)`", req_cells(req_id)[column])


def entry_name_session() -> str:
    """The Flow Execution entry name, from R-CHIP-001.2."""
    return req_literals("R-CHIP-001.2")[0]


def entry_name_folder(folder: str) -> str:
    """``Open <chip folder>/`` from R-CHIP-001.1, filled with ``folder``."""
    return req_literals("R-CHIP-001.1")[0].replace("<chip folder>", folder)


def no_target_toast(name: str) -> str:
    """The R-CHIP-001.16 toast, filled with an entry name."""
    return req_literals("R-CHIP-001.16")[0].replace("<entry name>", name)


def palette_label() -> str:
    """The palette command label of R-CHIP-001.20."""
    return req_literals("R-CHIP-001.20")[0]


# --------------------------------------------------------------------------- #
# Isolation: HOME / XDG, the file-manager stand-ins, the Popen recorder
# --------------------------------------------------------------------------- #


def isolate_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point HOME and every XDG folder into ``tmp_path`` and put no-op
    file-manager stand-ins first on PATH. Returns the app base folder."""
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    for var in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
        folder = home / var.lower()
        folder.mkdir(exist_ok=True)
        monkeypatch.setenv(var, str(folder))
    bindir = tmp_path / "fm_bin"
    bindir.mkdir(exist_ok=True)
    for name in ("xdg-open", "open", "explorer", "gio"):
        script = bindir / name
        script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    monkeypatch.setenv("PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))
    base = tmp_path / "base"
    base.mkdir(exist_ok=True)
    return base


class _FakeProcess:
    pid = 0
    returncode = 0

    def poll(self) -> int:
        return 0

    def wait(self, timeout: Optional[float] = None) -> int:
        return 0


class PopenSpy:
    """Replaces ``subprocess.Popen`` with a recorder of ``(argv, kwargs)``.

    ``raise_exc`` makes every start raise it, the failing file manager of
    R-CHIP-001.11.
    """

    def __init__(self, monkeypatch: pytest.MonkeyPatch, raise_exc: Optional[BaseException] = None) -> None:
        self.calls: List[Tuple[List[str], dict]] = []
        self._raise = raise_exc
        monkeypatch.setattr(subprocess, "Popen", self._popen)

    def _popen(self, args, *rest, **kwargs):
        self.calls.append(([str(a) for a in args], dict(kwargs)))
        if self._raise is not None:
            raise self._raise
        return _FakeProcess()

    def opened_paths(self) -> List[str]:
        """The last argv element of every start: the folder handed over."""
        return [argv[-1] for argv, _ in self.calls]


class NotifySpy:
    """Records every ``notify`` the app posts (message, severity, markup),
    then lets the real ``App.notify`` post it."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from s19_app.tui.app import S19TuiApp

        self.posted: List[dict] = []
        original = S19TuiApp.notify
        spy = self

        def recording(app_self, message, *args, **kwargs):
            markup = kwargs.get("markup", True)
            severity = kwargs.get("severity", "information")
            spy.posted.append({"message": str(message), "severity": severity, "markup": markup})
            return original(app_self, message, *args, **kwargs)

        monkeypatch.setattr(S19TuiApp, "notify", recording)


def record_status(monkeypatch: pytest.MonkeyPatch) -> list:
    """Every ``set_status`` message, whole, in order (the status log keeps
    only its last lines, clipped at the terminal width)."""
    from tests.b97_probes import record_statuses

    return record_statuses(monkeypatch)


# --------------------------------------------------------------------------- #
# App driving
# --------------------------------------------------------------------------- #


async def settle(pilot, rounds: int = 4) -> None:
    for _ in range(rounds):
        await pilot.pause()


async def show_window(app, pilot, key: str) -> None:
    """Make ``key`` the active main window through the app's own actions."""
    if key == SPLIT_JOIN:
        app.action_open_split_join_export()
    else:
        app.action_show_screen(key)
    await settle(pilot)
    await wait_until(
        pilot,
        lambda: getattr(app, "_active_screen_key", None) == key,
        lambda: f"window {key!r} never became active (active={getattr(app, '_active_screen_key', None)!r})",
    )
    await settle(pilot, 2)


def make_project_dirs(app, name: str = "proj1", folders: Tuple[str, ...] = ()) -> Path:
    """Create ``<workarea>/<name>/`` with a copy of ``prg.s19`` and ``folders``."""
    from tests.b97_fixtures import make_project

    project_dir = make_project(app, name)
    for folder in folders:
        (project_dir / folder).mkdir(parents=True, exist_ok=True)
    return project_dir


def folder_entry(app):
    from textual.widgets import Button

    return app.query_one("#n1_folder", Button)


def entry_painted_text(app) -> str:
    """The folder entry's painted label, trimmed."""
    entry = folder_entry(app)
    rows = painted_rows(app, entry)
    return rows[0].strip() if rows else ""


def entry_paint(app) -> Tuple[Optional[Tuple[int, int, int]], Optional[Tuple[int, int, int]]]:
    """The painted (fg, bg) RGB of the folder entry's first label cell."""
    entry = folder_entry(app)
    region = entry.region
    if region.width == 0 or region.height == 0:
        return None, None
    row = painted_rows(app, entry)[0]
    offset = len(row) - len(row.lstrip())
    style = painted_style(app, region.x + offset, region.y)
    if style is None:
        return None, None
    fg = tuple(style.color.get_truecolor()) if style.color is not None else None
    bg = tuple(style.bgcolor.get_truecolor()) if style.bgcolor is not None else None
    return fg, bg


def contrast_ratio(fg: Tuple[int, int, int], bg: Tuple[int, int, int]) -> float:
    """WCAG 2.x contrast ratio of two sRGB colours."""

    def lum(rgb):
        out = []
        for c in rgb:
            c = c / 255.0
            out.append(c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
        return 0.2126 * out[0] + 0.7152 * out[1] + 0.0722 * out[2]

    a, b = lum(fg), lum(bg)
    hi, lo = max(a, b), min(a, b)
    return (hi + 0.05) / (lo + 0.05)


async def hover_tooltip(app, pilot, selector: str) -> str:
    """Hover ``selector`` and return the tooltip text the screen paints."""
    from textual.widgets._tooltip import Tooltip

    await pilot.hover(selector)
    screen = app.screen

    def shown() -> bool:
        try:
            tip = screen.get_child_by_type(Tooltip)
        except Exception:
            return False
        return bool(tip.display) and tip.region.width > 0

    await wait_until(pilot, shown, f"no tooltip painted on hover of {selector}", timeout=5.0)
    await settle(pilot, 2)
    tip = screen.get_child_by_type(Tooltip)
    return " ".join(row.strip() for row in painted_rows(app, tip) if row.strip())


def painted_toasts(app) -> List[str]:
    """The text of every painted toast, whitespace and border glyphs removed,
    rows joined, so a wrapped line reads as one string."""
    from textual.widgets._toast import Toast

    out = []
    for toast in app.screen.query(Toast):
        if toast.region.width == 0:
            continue
        rows = painted_rows(app, toast)
        out.append("".join(re.sub(r"[\s▀-▟]", "", row) for row in rows))
    return out


async def click_entry(app, pilot, selector: str = "#n1_folder") -> None:
    await pilot.click(selector)
    await settle(pilot, 6)


def make_executable(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


PYTHON = sys.executable
