"""CI-green inc-3, groups G1 and G3: the folder entry and the help entry of the
top menu bar, the chip toasts, the palette command ``Open project folder``,
the Reports dialog title row, and the file-manager start.

Requirements traced here (rows of
``.dev-flow/2026-12-12-ci-green/inc-3/01-requirements.md``): R-NAV-N1.10,
R-NAV-N1.13, R-WHELP.2, R-WHELP.4.1, R-WHELP.4.2, R-CRC-TEMPLATE-001.17,
R-CHIP-001.1, R-CHIP-001.2, R-CHIP-001.3, R-CHIP-001.4, R-CHIP-001.5,
R-CHIP-001.6, R-CHIP-001.7, R-CHIP-001.8, R-CHIP-001.9, R-CHIP-001.10,
R-CHIP-001.11, R-CHIP-001.12, R-CHIP-001.13, R-CHIP-001.14, R-CHIP-001.15,
R-CHIP-001.16, R-CHIP-001.17, R-CHIP-001.18, R-CHIP-001.19, R-CHIP-001.20,
R-CHIP-001.21, R-CHIP-001.22.

Black-box: every press is a real ``pilot.click`` on the painted entry, the
palette is driven by keys, the outcome is read from the painted screen, the
status line, the posted notification and the ``Popen`` argv. Expected texts
come from the committed requirement rows (``tests/ci_green_inc3_probes.py``).
"""
from __future__ import annotations

import asyncio
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from s19_app.tui.app import S19TuiApp
from s19_app.tui.services.flow_persistence_service import FLOWS_SUBDIR
from s19_app.tui.services.project_gather_service import (
    PROJECT_CHECKS_DIR,
    PROJECT_PATCHES_DIR,
    PROJECT_TEMPLATES_DIR,
)
from s19_app.tui.workspace import WORKAREA_DIRNAME, WORKAREA_PATCHES, WORKAREA_SUBDIR
from tests.b97_fixtures import load_project, unload_project
from tests.b97_probes import painted_rows
from tests.ci_green_inc3_probes import (
    CHIP_WINDOWS,
    MAIN_WINDOWS,
    OTHER_WINDOWS,
    PYTHON,
    NotifySpy,
    PopenSpy,
    click_entry,
    contrast_ratio,
    entry_name_folder,
    entry_name_session,
    entry_paint,
    entry_painted_text,
    folder_entry,
    hover_tooltip,
    isolate_home,
    make_executable,
    make_project_dirs,
    no_target_toast,
    painted_toasts,
    palette_label,
    record_status,
    req_literals,
    settle,
    show_window,
)
from tests.support.timing import wait_until

SIZE_WIDE = (120, 34)
SIZE_NARROW = (80, 24)

#: chip window -> the folder its target sits in, inside the project
#: (CTX-CHIPS); ``None`` is the project folder itself (Flow Execution).
PROJECT_TARGET = {
    "patch": PROJECT_PATCHES_DIR,
    "check_editor": PROJECT_CHECKS_DIR,
    "checks": PROJECT_CHECKS_DIR,
    "crc_designer": PROJECT_TEMPLATES_DIR,
    "flow": FLOWS_SUBDIR,
    "flow_execution": None,
}
ALL_FOLDERS = (PROJECT_PATCHES_DIR, PROJECT_CHECKS_DIR, PROJECT_TEMPLATES_DIR, FLOWS_SUBDIR)


def _target(project_dir: Path, key: str) -> Path:
    folder = PROJECT_TARGET[key]
    return project_dir if folder is None else project_dir / folder


def _entry_name(key: str) -> str:
    folder = PROJECT_TARGET[key]
    return entry_name_session() if folder is None else entry_name_folder(folder)


def _project_app(base: Path, folders=ALL_FOLDERS):
    app = S19TuiApp(base_dir=base)
    project_dir = make_project_dirs(app, "proj1", folders)
    return app, project_dir


# --------------------------------------------------------------------------- #
# R-NAV-N1.10 — the folder entry shows on the 6 chip windows only
# --------------------------------------------------------------------------- #


def test_r_nav_n1_10_folder_entry_painted_on_chip_windows_only(tmp_path, monkeypatch) -> None:
    """R-NAV-N1.10/1: 6/6 chip windows paint the folder entry (width >= 1, a
    non-blank label) and 0/6 other main windows paint it."""
    base = isolate_home(tmp_path, monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=base)
        seen = {}
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            for key in OTHER_WINDOWS + CHIP_WINDOWS:
                await show_window(app, pilot, key)
                entry = folder_entry(app)
                seen[key] = (entry.region.width, entry_painted_text(app) if entry.region.width else "")
        return seen

    seen = asyncio.run(_drive())
    shown_chip = [k for k in CHIP_WINDOWS if seen[k][0] >= 1 and seen[k][1]]
    shown_other = [k for k in OTHER_WINDOWS if seen[k][0] >= 1]
    assert shown_chip == list(CHIP_WINDOWS), f"chip windows painting the entry: {seen}"
    assert shown_other == [], f"non-chip windows painting the entry: {shown_other} ({seen})"


# --------------------------------------------------------------------------- #
# R-CHIP-001.1 / R-CHIP-001.2 — painted labels at 120 x 34
# --------------------------------------------------------------------------- #


def test_r_chip_001_1_and_2_folder_entry_labels_in_a_full_project(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.1/1 (5/5 windows label ``Open <chip folder>/``) and
    R-CHIP-001.2/1 (Flow Execution labels ``Open session``), painted at
    120 x 34 in a project with every folder present."""
    base = isolate_home(tmp_path, monkeypatch)

    async def _drive():
        app, _ = _project_app(base)
        labels = {}
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            for key in CHIP_WINDOWS:
                await show_window(app, pilot, key)
                labels[key] = entry_painted_text(app)
        return labels

    labels = asyncio.run(_drive())
    expected = {key: _entry_name(key) for key in CHIP_WINDOWS}
    assert labels == expected


# --------------------------------------------------------------------------- #
# R-CHIP-001.3, .15, .10, R-CRC-TEMPLATE-001.17, .21 (Popen kwargs), .22
# --------------------------------------------------------------------------- #


def _click_in_project(key, tmp_path, monkeypatch):
    """One click on the folder entry of ``key`` in a project with every folder:
    returns (resolved target, Popen calls, posted notifications, statuses)."""
    base = isolate_home(tmp_path, monkeypatch)
    spy = PopenSpy(monkeypatch)
    notes = NotifySpy(monkeypatch)
    statuses = record_status(monkeypatch)

    async def _drive():
        app, project_dir = _project_app(base)
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            await show_window(app, pilot, key)
            spy.calls.clear()
            notes.posted.clear()
            del statuses[:]
            await click_entry(app, pilot)
            return project_dir

    project_dir = asyncio.run(_drive())
    return _target(project_dir, key).resolve(), spy.calls, notes.posted, statuses


@pytest.mark.parametrize("key", CHIP_WINDOWS)
def test_r_chip_001_3_15_click_opens_the_target_exactly_once(key, tmp_path, monkeypatch) -> None:
    """R-CHIP-001.3/1-6, R-CHIP-001.15/1-6 and (crc_designer)
    R-CRC-TEMPLATE-001.17/1: one click on the folder entry of a chip window in
    a project starts the file manager exactly once, with the CTX-CHIPS target
    as its one argument."""
    target, calls, _, _ = _click_in_project(key, tmp_path, monkeypatch)
    assert [argv[-1] for argv, _ in calls] == [str(target)], f"{key}: starts {calls}"


@pytest.mark.parametrize("key", CHIP_WINDOWS)
def test_r_chip_001_10_open_posts_the_plain_toast_and_status(key, tmp_path, monkeypatch) -> None:
    """R-CHIP-001.10/1-6 and R-CHIP-001.19/5: after the open, the toast
    ``Opened folder: <path>`` (the resolved target) is posted whole with markup
    off, and the same text is written to the status line."""
    target, _, posted, statuses = _click_in_project(key, tmp_path, monkeypatch)
    expected = req_literals("R-CHIP-001.10")[0].replace("<path>", str(target))
    toasts = [n for n in posted if n["message"] == expected]
    assert len(toasts) == 1, f"toasts posted: {posted}"
    assert toasts[0]["markup"] is False
    assert expected in statuses, f"statuses: {statuses}"


@pytest.mark.parametrize("key", CHIP_WINDOWS)
def test_r_chip_001_21_start_detaches_the_three_streams(key, tmp_path, monkeypatch) -> None:
    """R-CHIP-001.21/1: the start the folder entry makes hands ``Popen``
    standard input, output and error equal to the null device."""
    _, calls, _, _ = _click_in_project(key, tmp_path, monkeypatch)
    assert len(calls) == 1, calls
    kwargs = calls[0][1]
    assert {s: kwargs.get(s) for s in ("stdin", "stdout", "stderr")} == dict.fromkeys(
        ("stdin", "stdout", "stderr"), subprocess.DEVNULL
    ), kwargs


def test_r_chip_001_10_long_hostile_path_toast_whole_at_80x24(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.10/2: at 80 x 24, a target path of 100 characters or more
    under a folder named ``[b]x[/]`` is posted whole, markup off, and painted
    literally in the toast (rows joined)."""
    root = isolate_home(tmp_path, monkeypatch)
    base = root / ("long_" * 12) / "[b]x[" / "]"
    base.mkdir(parents=True)
    spy = PopenSpy(monkeypatch)
    notes = NotifySpy(monkeypatch)

    async def _drive():
        app, project_dir = _project_app(base)
        async with app.run_test(size=SIZE_NARROW, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            await show_window(app, pilot, "flow")
            notes.posted.clear()
            await click_entry(app, pilot)
            painted = painted_toasts(app)
            return project_dir, painted

    project_dir, painted = asyncio.run(_drive())
    target = (project_dir / FLOWS_SUBDIR).resolve()
    assert len(str(target)) >= 100 and "[b]x[/]" in str(target)
    expected = req_literals("R-CHIP-001.10")[0].replace("<path>", str(target))
    assert spy.opened_paths() == [str(target)]
    posted = [n for n in notes.posted if n["message"] == expected]
    assert len(posted) == 1 and posted[0]["markup"] is False, notes.posted
    assert any(expected.replace(" ", "") in text for text in painted), painted


def test_r_chip_001_22_link_above_the_chip_root_opens_the_resolved_path(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.22/1: with the app base folder reached through a link above
    the parent of the chip root, the one start argument equals the resolved
    path of the checked target."""
    root = isolate_home(tmp_path, monkeypatch)
    real = root / "real_base"
    real.mkdir()
    link = root / "linked_base"
    os.symlink(real, link, target_is_directory=True)
    spy = PopenSpy(monkeypatch)

    async def _drive():
        app, project_dir = _project_app(link)
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            await show_window(app, pilot, "flow")
            spy.calls.clear()
            await click_entry(app, pilot)
            return project_dir

    project_dir = asyncio.run(_drive())
    resolved = (project_dir / FLOWS_SUBDIR).resolve()
    assert str(resolved) != str(project_dir / FLOWS_SUBDIR), "the fixture must hold a link"
    assert [argv[1:] for argv, _ in spy.calls] == [[str(resolved)]], spy.calls


# --------------------------------------------------------------------------- #
# R-CHIP-001.16, .19 — no project: a plain warning toast, no start
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("key", ("flow", "flow_execution"))
def test_r_chip_001_16_no_project_click_posts_the_plain_warning_toast(key, tmp_path, monkeypatch) -> None:
    """R-CHIP-001.16/1-2 and R-CHIP-001.19/1-2: with no project, a click on
    the Flow Builder / Flow Execution entry starts nothing and posts the
    warning toast ``<entry name>: no active project — load a project first (p).``
    with markup off; the same text is written to the status line, whose painted
    line starts it."""
    base = isolate_home(tmp_path, monkeypatch)
    spy = PopenSpy(monkeypatch)
    notes = NotifySpy(monkeypatch)
    statuses = record_status(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=base)
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await show_window(app, pilot, key)
            notes.posted.clear()
            del statuses[:]
            await click_entry(app, pilot)
            return list(app.log_lines)

    log_lines = asyncio.run(_drive())
    expected = no_target_toast(_entry_name(key))
    assert spy.calls == []
    posted = [n for n in notes.posted if n["message"] == expected]
    assert len(posted) == 1, notes.posted
    assert posted[0]["markup"] is False and posted[0]["severity"] == "warning", posted
    assert expected in statuses, statuses
    assert any(line and expected.startswith(line) for line in log_lines), log_lines


# --------------------------------------------------------------------------- #
# R-CHIP-001.17, .18, .19, .20 — the palette command
# --------------------------------------------------------------------------- #


async def _run_palette_command(app, pilot, label: str) -> None:
    await pilot.press("ctrl+k")
    await wait_until(
        pilot,
        lambda: app.focused is not None and app.focused.id == "palette_input",
        "the palette filter input focused",
    )
    await pilot.press(*label)
    await wait_until(
        pilot,
        lambda: app.query_one("#command_bar").visible_palette_labels()[:1] == [label],
        lambda: f"palette does not list {label!r} first: {app.query_one('#command_bar').visible_palette_labels()}",
    )
    await pilot.press("enter")
    await settle(pilot, 6)


def test_r_chip_001_20_palette_filtered_by_folder_paints_the_command(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.20/1: the palette filtered by ``folder`` lists, and paints,
    the command ``Open project folder``."""
    base = isolate_home(tmp_path, monkeypatch)
    label = palette_label()

    async def _drive():
        app = S19TuiApp(base_dir=base)
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await pilot.press("ctrl+k")
            await wait_until(
                pilot,
                lambda: app.focused is not None and app.focused.id == "palette_input",
                "the palette filter input focused",
            )
            await pilot.press(*"folder")
            await settle(pilot)
            listed = app.query_one("#command_bar").visible_palette_labels()
            strips = app.screen._compositor.render_strips()
            painted = ["".join(seg.text for seg in strip) for strip in strips]
            return listed, painted

    listed, painted = asyncio.run(_drive())
    assert label in listed, listed
    assert any(label in row for row in painted), "the command is not painted"


def test_r_chip_001_17_palette_opens_the_project_folder(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.17/1 and R-CHIP-001.19/5: in an open project, the palette
    command starts the file manager once with the project folder; the open
    toast is written to the status line too."""
    base = isolate_home(tmp_path, monkeypatch)
    spy = PopenSpy(monkeypatch)
    notes = NotifySpy(monkeypatch)
    statuses = record_status(monkeypatch)

    async def _drive():
        app, project_dir = _project_app(base)
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            await show_window(app, pilot, "patch")
            spy.calls.clear()
            notes.posted.clear()
            del statuses[:]
            await _run_palette_command(app, pilot, palette_label())
            return project_dir, list(app.log_lines)

    project_dir, log_lines = asyncio.run(_drive())
    assert spy.opened_paths() == [str(project_dir.resolve())], spy.calls
    toast = req_literals("R-CHIP-001.10")[0].replace("<path>", str(project_dir.resolve()))
    assert [n["message"] for n in notes.posted].count(toast) == 1, notes.posted
    assert toast in statuses, statuses
    assert any(line and toast.startswith(line) for line in log_lines), log_lines


def test_r_chip_001_18_palette_with_no_project_posts_the_plain_warning(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.18/1 and R-CHIP-001.19/3: with no project, the palette
    command starts nothing and posts the warning toast
    ``Open project folder: no active project — load a project first (p).``
    with markup off; the same text goes to the status line."""
    base = isolate_home(tmp_path, monkeypatch)
    spy = PopenSpy(monkeypatch)
    notes = NotifySpy(monkeypatch)
    statuses = record_status(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=base)
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            notes.posted.clear()
            del statuses[:]
            await _run_palette_command(app, pilot, palette_label())
            return list(app.log_lines)

    log_lines = asyncio.run(_drive())
    expected = [t for t in req_literals("R-CHIP-001.18") if ": no active project" in t][0]
    assert spy.calls == []
    posted = [n for n in notes.posted if n["message"] == expected]
    assert len(posted) == 1, notes.posted
    assert posted[0]["markup"] is False and posted[0]["severity"] == "warning"
    assert expected in statuses, statuses
    assert any(line and expected.startswith(line) for line in log_lines), log_lines


# --------------------------------------------------------------------------- #
# R-CHIP-001.4, .14 — dimmed with a readable contrast, the tooltip on hover
# --------------------------------------------------------------------------- #


def test_r_chip_001_4_no_target_entries_dimmed_with_contrast(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.4/1-2: with no project, the Flow Builder and Flow Execution
    entries paint dimmed (a text colour different from the same entry painted
    with a target) with a contrast of at least 4.5:1 against the menu bar at
    120 x 34."""
    base = isolate_home(tmp_path, monkeypatch)

    async def _drive():
        app, _ = _project_app(base)
        out = {}
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            for key in ("flow", "flow_execution"):
                await show_window(app, pilot, key)
                out[("none", key)] = entry_paint(app)
            await load_project(app)
            for key in ("flow", "flow_execution"):
                await show_window(app, pilot, key)
                out[("project", key)] = entry_paint(app)
        return out

    out = asyncio.run(_drive())
    for key in ("flow", "flow_execution"):
        dim_fg, dim_bg = out[("none", key)]
        full_fg, _ = out[("project", key)]
        assert dim_fg is not None and dim_bg is not None and full_fg is not None, out
        assert dim_fg != full_fg, f"{key}: the no-target entry paints undimmed {dim_fg}"
        ratio = contrast_ratio(dim_fg, dim_bg)
        assert ratio >= 4.5, f"{key}: dimmed contrast {ratio:.2f}:1 ({dim_fg} on {dim_bg})"


@pytest.mark.parametrize("key", ("flow", "flow_execution"))
def test_r_chip_001_14_no_target_tooltip_paints_on_hover(key, tmp_path, monkeypatch) -> None:
    """R-CHIP-001.14/1-2: with no project, hovering the Flow Builder / Flow
    Execution entry at 80 x 24 paints the tooltip
    ``Load or save a project to open its folder``."""
    base = isolate_home(tmp_path, monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=base)
        async with app.run_test(size=SIZE_NARROW, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await show_window(app, pilot, key)
            return await hover_tooltip(app, pilot, "#n1_folder")

    painted = asyncio.run(_drive())
    assert painted == req_literals("R-CHIP-001.14")[0], painted


# --------------------------------------------------------------------------- #
# R-CHIP-001.6, .12, .13 — dimmed with the missing-target tooltips
# --------------------------------------------------------------------------- #


def _dimmed_and_tip(base: Path, size, setup, key):
    async def _drive():
        app = S19TuiApp(base_dir=base)
        async with app.run_test(size=size, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            reference = await setup(app, pilot)
            await show_window(app, pilot, key)
            fg, bg = entry_paint(app)
            tip = await hover_tooltip(app, pilot, "#n1_folder")
            return fg, reference, tip

    return asyncio.run(_drive())


async def _undimmed_session_fg(app, pilot):
    await show_window(app, pilot, "flow_execution")
    return entry_paint(app)[0]


def test_r_chip_001_6_missing_folder_in_a_project_dimmed_with_tooltip(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.6/1: the Patch Editor entry in a project with no ``patches``
    folder paints dimmed with the tooltip ``folder does not exist yet``."""
    base = isolate_home(tmp_path, monkeypatch)

    async def setup(app, pilot):
        project_dir = make_project_dirs(app, "proj1")
        await load_project(app)
        shutil.rmtree(project_dir / PROJECT_PATCHES_DIR, ignore_errors=True)
        assert not (project_dir / PROJECT_PATCHES_DIR).exists()
        return await _undimmed_session_fg(app, pilot)

    fg, reference, tip = _dimmed_and_tip(base, SIZE_WIDE, setup, "patch")
    assert fg is not None and reference is not None
    assert fg != reference, f"the entry paints undimmed {fg}"
    assert tip == req_literals("R-CHIP-001.6")[0], tip


def test_r_chip_001_12_no_project_missing_common_folder_dimmed_with_tooltip(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.12/1: with no project and no common ``patches`` folder, the
    Checks entry paints dimmed with the tooltip
    ``no project — files are in the common folders``."""
    base = isolate_home(tmp_path, monkeypatch)
    common = base / WORKAREA_DIRNAME / WORKAREA_SUBDIR / WORKAREA_PATCHES

    async def setup(app, pilot):
        shutil.rmtree(common, ignore_errors=True)
        assert not common.exists()
        # the undimmed reference: the same entry once the common folder exists
        common.mkdir(parents=True)
        await show_window(app, pilot, "checks")
        ref = entry_paint(app)[0]
        shutil.rmtree(common)
        await show_window(app, pilot, "workspace")
        return ref

    fg, reference, tip = _dimmed_and_tip(base, SIZE_WIDE, setup, "checks")
    assert fg is not None and reference is not None
    assert fg != reference, f"the entry paints undimmed {fg}"
    assert tip == req_literals("R-CHIP-001.12")[0], tip


def test_r_chip_001_13_missing_project_folder_dimmed_with_tooltip(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.13/1: after the project folder is removed, the Flow Execution
    entry paints dimmed with the tooltip ``project folder is missing``."""
    base = isolate_home(tmp_path, monkeypatch)

    async def setup(app, pilot):
        project_dir = make_project_dirs(app, "proj1")
        await load_project(app)
        ref = await _undimmed_session_fg(app, pilot)
        shutil.rmtree(project_dir)
        await show_window(app, pilot, "workspace")
        return ref

    fg, reference, tip = _dimmed_and_tip(base, SIZE_WIDE, setup, "flow_execution")
    assert fg is not None and reference is not None
    assert fg != reference, f"the entry paints undimmed {fg}"
    assert tip == req_literals("R-CHIP-001.13")[0], tip


# --------------------------------------------------------------------------- #
# R-CHIP-001.5 — closing a project announces the two lost targets
# --------------------------------------------------------------------------- #


def test_r_chip_001_5_closing_a_project_announces_flows_and_session(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.5/1: closing the project writes the status
    ``<label>: no active project — load a project first.`` once for the Flow
    Builder chip and once for the Flow Execution chip (label = the folder
    glyph, one space, the entry name)."""
    base = isolate_home(tmp_path, monkeypatch)
    statuses = record_status(monkeypatch)

    async def _drive():
        app, _ = _project_app(base)
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            await show_window(app, pilot, "flow")
            del statuses[:]
            unload_project(app)
            await settle(pilot, 6)

    asyncio.run(_drive())
    template = req_literals("R-CHIP-001.5")[0]
    expected = [
        template.replace("<label>", "\U0001F4C2 " + name)
        for name in (_entry_name("flow"), _entry_name("flow_execution"))
    ]
    for text in expected:
        assert statuses.count(text) == 1, f"{text!r} in {statuses}"


def test_r_chip_001_5_start_with_no_project_announces_nothing(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.5/2: a start with no project writes no ``no active project``
    status."""
    base = isolate_home(tmp_path, monkeypatch)
    statuses = record_status(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=base)
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot, 8)
            await show_window(app, pilot, "flow")

    asyncio.run(_drive())
    marker = req_literals("R-CHIP-001.5")[0].split(": ", 1)[1].rstrip(".")
    assert [s for s in statuses if marker in s] == [], statuses


# --------------------------------------------------------------------------- #
# R-CHIP-001.7, .8 — a missing target is created; a refused creation
# --------------------------------------------------------------------------- #


def test_r_chip_001_7_missing_flows_created_then_opened(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.7/1: a click on the Flow Builder entry with no ``flows``
    folder creates it and starts the file manager once naming it."""
    base = isolate_home(tmp_path, monkeypatch)
    spy = PopenSpy(monkeypatch)

    async def _drive():
        app, project_dir = _project_app(base, folders=())
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            shutil.rmtree(project_dir / FLOWS_SUBDIR, ignore_errors=True)
            await show_window(app, pilot, "flow")
            spy.calls.clear()
            await click_entry(app, pilot)
            return project_dir

    project_dir = asyncio.run(_drive())
    created = project_dir / FLOWS_SUBDIR
    assert created.is_dir()
    assert spy.opened_paths() == [str(created.resolve())], spy.calls


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root ignores folder permissions")
@pytest.mark.skipif(os.name != "posix", reason="read-only folder by chmod is POSIX only")
def test_r_chip_001_8_refused_creation_shows_the_failure_status(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.8/1: when the project folder refuses the creation of
    ``flows``, a click writes the status ``Failed to create folder: <reason>``
    and starts nothing."""
    base = isolate_home(tmp_path, monkeypatch)
    spy = PopenSpy(monkeypatch)
    statuses = record_status(monkeypatch)
    holder = {}

    async def _drive():
        app, project_dir = _project_app(base, folders=())
        holder["dir"] = project_dir
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            shutil.rmtree(project_dir / FLOWS_SUBDIR, ignore_errors=True)
            await show_window(app, pilot, "flow")
            project_dir.chmod(0o555)
            try:
                spy.calls.clear()
                del statuses[:]
                await click_entry(app, pilot)
            finally:
                project_dir.chmod(0o755)

    asyncio.run(_drive())
    probe = holder["dir"] / "probe_dir"
    holder["dir"].chmod(0o555)
    try:
        probe.mkdir()
        reason = None
    except PermissionError as exc:
        reason = exc.strerror
    finally:
        holder["dir"].chmod(0o755)
    assert reason, "the fixture could not refuse a folder creation"
    prefix = req_literals("R-CHIP-001.8")[0].split("<reason>")[0]
    failures = [s for s in statuses if s.startswith(prefix)]
    assert len(failures) == 1 and reason in failures[0], statuses
    assert spy.calls == []


# --------------------------------------------------------------------------- #
# R-CHIP-001.9 — refusal of a target that is not a real folder
# --------------------------------------------------------------------------- #


def _refusal_case(base: Path, case: str):
    """Build the ``flows`` target of ``case`` inside ``proj1``; return the
    (app, project_dir) pair."""
    app, project_dir = _project_app(base, folders=())
    flows = project_dir / FLOWS_SUBDIR
    if case == "file":
        flows.write_text("not a folder", encoding="utf-8")
    elif case == "link_out":
        outside = base / "outside_target"
        outside.mkdir(exist_ok=True)
        os.symlink(outside, flows, target_is_directory=True)
    elif case == "link_in":
        inside = project_dir / "other"
        inside.mkdir()
        os.symlink(inside, flows, target_is_directory=True)
    return app, project_dir


@pytest.mark.skipif(os.name != "posix", reason="symlink fixtures are POSIX here")
@pytest.mark.parametrize("case", ("file", "link_out", "link_in"))
def test_r_chip_001_9_not_a_real_folder_is_refused_with_a_plain_toast(case, tmp_path, monkeypatch) -> None:
    """R-CHIP-001.9/1-3 and R-CHIP-001.19/4: a ``flows`` target that is a
    file, a link out of the project or a link inside it is refused: 0 starts,
    the warning toast ``Refused to open <target>: not a real folder inside
    <chip root name>/`` read whole, markup off, and the same text on the
    status line. The base folder sits under a folder named ``[b]x[/]``, painted
    literally in the toast at 80 x 24."""
    root = isolate_home(tmp_path, monkeypatch)
    base = root / "[b]x[" / "]"
    base.mkdir(parents=True)
    spy = PopenSpy(monkeypatch)
    notes = NotifySpy(monkeypatch)
    statuses = record_status(monkeypatch)

    async def _drive():
        app, project_dir = _refusal_case(base, case)
        async with app.run_test(size=SIZE_NARROW, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            await show_window(app, pilot, "flow")
            spy.calls.clear()
            notes.posted.clear()
            del statuses[:]
            await click_entry(app, pilot)
            return project_dir, painted_toasts(app)

    project_dir, painted = asyncio.run(_drive())
    template = req_literals("R-CHIP-001.9")[0]
    head, tail = template.split("<target>")
    tail = tail.replace("<chip root name>", project_dir.name)
    # ``<target>`` is the resolved path the real-folder check examined, the
    # same path R-CHIP-001.22 hands the file manager (conductor ruling at E4).
    expected = head + str((project_dir / FLOWS_SUBDIR).resolve()) + tail
    assert spy.calls == [], spy.calls
    posted = [n for n in notes.posted if n["message"].startswith(head)]
    assert len(posted) == 1, notes.posted
    assert posted[0]["message"] == expected, (posted[0]["message"], expected)
    assert posted[0]["markup"] is False and posted[0]["severity"] == "warning", posted
    assert posted[0]["message"] in statuses, statuses
    assert "[b]x[/]" in posted[0]["message"]
    assert any("[b]x[/]" in text for text in painted), painted


# --------------------------------------------------------------------------- #
# R-CHIP-001.11 — a file manager that cannot start
# --------------------------------------------------------------------------- #


def test_r_chip_001_11_failing_file_manager_shows_the_status(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.11/1: when the file manager cannot be started, a click on
    the Patch Editor entry writes ``Failed to open folder: <reason>`` and the
    app raises nothing."""
    base = isolate_home(tmp_path, monkeypatch)
    failure = OSError("no file manager")
    spy = PopenSpy(monkeypatch, raise_exc=failure)
    statuses = record_status(monkeypatch)

    async def _drive():
        app, _ = _project_app(base)
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            await show_window(app, pilot, "patch")
            del statuses[:]
            await click_entry(app, pilot)
            return app._exception, app.is_running

    try:
        exception, running = asyncio.run(_drive())
    except Exception as exc:  # the launch error reached the top of the app
        pytest.fail("the launch error propagated out of the app: %r" % (exc,))
    expected = req_literals("R-CHIP-001.11")[0].replace("<reason>", str(failure))
    assert len(spy.calls) == 1
    assert expected in statuses, statuses
    assert exception is None and running


# --------------------------------------------------------------------------- #
# R-CHIP-001.21 — the started process's streams are the null device
# --------------------------------------------------------------------------- #


@pytest.mark.skipif(not Path("/proc/self/fd").is_dir(), reason="reads the child's streams from /proc")
def test_r_chip_001_21_stand_in_file_manager_streams_are_detached(tmp_path, monkeypatch, capfd) -> None:
    """R-CHIP-001.21/2: a real start of a stand-in ``xdg-open`` that writes to
    its own output and error: its 3 streams are the null device, and 0 bytes
    reach the app's output or error stream."""
    from s19_app.tui.services import folder_open_service as fos

    isolate_home(tmp_path, monkeypatch)
    bindir = tmp_path / "fm_bin"
    mark = tmp_path / "opener_streams.txt"
    script = (
        "#!" + PYTHON + "\n"
        "import os, sys\n"
        "fds = [os.readlink('/proc/self/fd/%d' % i) for i in range(3)]\n"
        "for stream in (sys.stdout, sys.stderr):\n"
        "    try:\n"
        "        stream.write('OPENER-WROTE-THIS\\n'); stream.flush()\n"
        "    except Exception:\n"
        "        pass\n"
        "tmp = " + repr(str(mark)) + " + '.tmp'\n"
        "open(tmp, 'w').write('\\n'.join(fds))\n"
        "os.replace(tmp, " + repr(str(mark)) + ")\n"
    )
    for name in ("xdg-open", "open", "explorer"):
        make_executable(bindir / name, script)
    folder = tmp_path / "target_folder"
    folder.mkdir()
    capfd.readouterr()
    opened = fos.open_folder_in_file_manager(folder)
    deadline = time.monotonic() + 20
    while not mark.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    out, err = capfd.readouterr()
    assert opened is True
    assert mark.exists(), "the stand-in file manager never ran"
    assert mark.read_text().splitlines() == [os.devnull] * 3
    assert "OPENER-WROTE-THIS" not in out and "OPENER-WROTE-THIS" not in err, (out, err)


# --------------------------------------------------------------------------- #
# R-WHELP.2, R-WHELP.4.1 — the help entry
# --------------------------------------------------------------------------- #


def test_r_whelp_2_help_entry_painted_on_every_main_window(tmp_path, monkeypatch) -> None:
    """R-WHELP.2/1: each of the 13 main windows paints the help entry with a
    width of at least 1 and a non-blank label."""
    base = isolate_home(tmp_path, monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=base)
        seen = {}
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            for key in MAIN_WINDOWS:
                await show_window(app, pilot, key)
                entry = app.query_one("#n1_help")
                text = painted_rows(app, entry)[0].strip() if entry.region.width else ""
                seen[key] = (entry.region.width, text)
        return seen

    seen = asyncio.run(_drive())
    assert len(seen) == 13
    missing = {k: v for k, v in seen.items() if v[0] < 1 or not v[1]}
    assert missing == {}, missing


@pytest.mark.parametrize("key", ("patch", "check_editor", "flow", "flow_execution"))
def test_r_whelp_4_1_help_entry_click_opens_the_window_help(key, tmp_path, monkeypatch) -> None:
    """R-WHELP.4.1/1-4: a click on the help entry opens the help window of
    the active main window (its own section, its title painted)."""
    from s19_app.tui.window_help import WINDOW_HELP_SECTIONS, WindowHelpScreen

    base = isolate_home(tmp_path, monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=base)
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await show_window(app, pilot, key)
            await pilot.click("#n1_help")
            await wait_until(pilot, lambda: isinstance(app.screen, WindowHelpScreen), "no help window opened")
            await settle(pilot, 2)
            strips = app.screen._compositor.render_strips()
            painted = ["".join(seg.text for seg in strip) for strip in strips]
            return app.screen.section_key, painted

    section, painted = asyncio.run(_drive())
    assert section == key
    title = WINDOW_HELP_SECTIONS[key]["title"]
    assert any(title in row for row in painted), f"title {title!r} not painted"


# --------------------------------------------------------------------------- #
# R-NAV-N1.13, R-WHELP.4.2 — the Reports dialog title row
# --------------------------------------------------------------------------- #


async def _open_reports(app, pilot):
    from s19_app.tui.screens import ReportViewerScreen

    app.set_focus(None)
    await pilot.press("t")
    await wait_until(pilot, lambda: isinstance(app.screen, ReportViewerScreen), "the Reports dialog did not open")
    await settle(pilot, 4)


def test_r_nav_n1_13_reports_dialog_paints_its_title_row(tmp_path, monkeypatch) -> None:
    """R-NAV-N1.13/1-3: at 120 x 34 the Reports dialog paints its title, its
    help chip and its folder chip, each with a nonzero region and non-blank
    painted text."""
    base = isolate_home(tmp_path, monkeypatch)

    async def _drive():
        app, _ = _project_app(base, folders=("reports",))
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            await _open_reports(app, pilot)
            screen = app.screen
            parts = {
                "title": screen.query_one(".db-screen-header .modal-title"),
                "help": screen.query_one("#window_help_reports"),
                "folder": screen.query_one("#open_folder_reports"),
            }
            return {
                name: (w.region.width, w.region.height, "".join(painted_rows(app, w)).strip() if w.region.area else "")
                for name, w in parts.items()
            }

    parts = asyncio.run(_drive())
    for name, (width, height, text) in parts.items():
        assert width > 0 and height > 0 and text, f"{name}: {(width, height, text)}"


def test_r_whelp_4_2_reports_help_chip_click_opens_the_reports_help(tmp_path, monkeypatch) -> None:
    """R-WHELP.4.2/1: a click on the Reports dialog help chip opens the help
    window of the Reports section, its title painted."""
    from s19_app.tui.window_help import WINDOW_HELP_SECTIONS, WindowHelpScreen

    base = isolate_home(tmp_path, monkeypatch)

    async def _drive():
        app, _ = _project_app(base, folders=("reports",))
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            await _open_reports(app, pilot)
            chip = app.screen.query_one("#window_help_reports")
            region = chip.region
            assert region.width > 0 and region.height > 0, f"the help chip is not painted: {region}"
            await pilot.click("#window_help_reports")
            await wait_until(pilot, lambda: isinstance(app.screen, WindowHelpScreen), "no help window opened")
            await settle(pilot, 2)
            strips = app.screen._compositor.render_strips()
            painted = ["".join(seg.text for seg in strip) for strip in strips]
            return app.screen.section_key, painted

    section, painted = asyncio.run(_drive())
    assert section == "reports"
    title = WINDOW_HELP_SECTIONS["reports"]["title"]
    assert any(title in row for row in painted)


# --------------------------------------------------------------------------- #
# R-CHIP-001.23 / .24 — an existence check that raises (E5 F-12)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "error",
    (PermissionError(13, "Permission denied"), OSError(5, "Input/output error")),
    ids=("eacces", "eio"),
)
def test_r_chip_001_23_existence_check_error_leaves_the_entry_dimmed(error, tmp_path, monkeypatch) -> None:
    """R-CHIP-001.23/1-2: the existence check of the Flow Builder target
    raises a file-system error on a window switch: the app keeps running, the
    Flow Builder window is active and the folder entry carries ``-dimmed``.
    (Before E5 F-12 the error left ``folder_entry_state`` and ended the app.)"""
    base = isolate_home(tmp_path, monkeypatch)
    PopenSpy(monkeypatch)
    real_exists = Path.exists
    raising = {"target": None}

    def exists(path_self, *args, **kwargs):
        if raising["target"] is not None and Path(path_self) == raising["target"]:
            raise error
        return real_exists(path_self, *args, **kwargs)

    async def _drive():
        app, project_dir = _project_app(base)
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            await show_window(app, pilot, "patch")
            raising["target"] = project_dir / FLOWS_SUBDIR
            monkeypatch.setattr(Path, "exists", exists)
            app.action_show_screen("flow")
            await settle(pilot, 6)
            entry = folder_entry(app)
            return app.is_running, app._active_screen_key, entry.has_class("-dimmed")

    try:
        outcome = asyncio.run(_drive())
    except Exception as exc:  # the app ended on the error: the defect
        outcome = ("raised", type(exc).__name__, str(exc))
    assert outcome == (True, "flow", True), outcome


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="mode 000 needs a POSIX non-root user")
def test_r_chip_001_24_press_with_an_unsearchable_project_reports_on_the_status(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.24/1: the project folder becomes unsearchable (mode 000)
    after the load; a click on the Flow Builder entry keeps the app running,
    writes a status starting ``Failed to create folder:`` and starts 0 file
    managers."""
    base = isolate_home(tmp_path, monkeypatch)
    spy = PopenSpy(monkeypatch)
    statuses = record_status(monkeypatch)
    locked = {"dir": None}

    async def _drive():
        app, project_dir = _project_app(base, folders=())
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            await show_window(app, pilot, "flow")
            spy.calls.clear()
            del statuses[:]
            locked["dir"] = project_dir
            project_dir.chmod(0)
            await click_entry(app, pilot)
            return app.is_running

    try:
        try:
            outcome = asyncio.run(_drive())
        except Exception as exc:  # the app ended on the error: the defect
            outcome = ("raised", type(exc).__name__, str(exc))
    finally:
        if locked["dir"] is not None:
            locked["dir"].chmod(0o755)
    assert outcome is True, outcome
    assert any(s.startswith("Failed to create folder:") for s in statuses), statuses
    assert spy.calls == [], spy.calls


# --------------------------------------------------------------------------- #
# R-CHIP-001.25 — control characters in a chip toast (E5 F-13)
# --------------------------------------------------------------------------- #

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


@pytest.mark.skipif(os.name != "posix", reason="symlink and control-byte folder names are POSIX here")
def test_r_chip_001_25_chip_toast_removes_control_characters(tmp_path, monkeypatch) -> None:
    """R-CHIP-001.25/1: ``flows`` links to a folder whose name holds ESC, BEL
    and an OSC 52 clipboard write; the refusal toast and its status line hold
    0 control characters and equal the R-CHIP-001.9 format with them removed,
    and 0 ESC bytes reach the painted strips at 120 x 34."""
    base = isolate_home(tmp_path, monkeypatch)
    spy = PopenSpy(monkeypatch)
    notes = NotifySpy(monkeypatch)
    statuses = record_status(monkeypatch)
    hostile = "evil\x1b]52;c;SEVMTE8=\x07\x1b[2J\x1b[31mRED"

    async def _drive():
        app, project_dir = _project_app(base, folders=())
        inside = project_dir / hostile
        inside.mkdir()
        os.symlink(inside, project_dir / FLOWS_SUBDIR, target_is_directory=True)
        async with app.run_test(size=SIZE_WIDE, tooltips=True, notifications=True) as pilot:
            await settle(pilot)
            await load_project(app)
            await show_window(app, pilot, "flow")
            spy.calls.clear()
            notes.posted.clear()
            del statuses[:]
            await click_entry(app, pilot)
            await wait_until(pilot, lambda: bool(painted_toasts(app)), "no toast painted", timeout=5.0)
            from textual.widgets._toast import Toast

            strips = [row for toast in app.screen.query(Toast) for row in painted_rows(app, toast)]
            return project_dir, strips

    project_dir, strips = asyncio.run(_drive())
    template = req_literals("R-CHIP-001.9")[0]
    head, tail = template.split("<target>")
    tail = tail.replace("<chip root name>", project_dir.name)
    expected = _CONTROL.sub("", head + str((project_dir / hostile).resolve()) + tail)
    posted = [n for n in notes.posted if n["message"].startswith(head)]
    assert spy.calls == [], spy.calls
    assert len(posted) == 1, notes.posted
    assert _CONTROL.findall(posted[0]["message"]) == [], repr(posted[0]["message"])
    assert posted[0]["message"] == expected, (posted[0]["message"], expected)
    assert expected in statuses, statuses
    assert not any("\x1b" in row or "\x07" in row for row in strips), strips
