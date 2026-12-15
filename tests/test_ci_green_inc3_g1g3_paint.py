"""CI-green inc-3, group G3 (stylesheet): the A2B Diff run-list layer, the
panel focus column, and the one-row shell re-measured.

Requirements traced here (rows of
``.dev-flow/2026-12-12-ci-green/inc-3/01-requirements.md``): R-DIFF-SCR.21,
R-DIFF-SCR.24, R-U1.24, R-U1.25, R-U1.26, R-NAV-N1.7.1, R-NAV-N1.7.2,
R-NAV-N1.7.3, R-NAV-N1.7.4.

Every observation is painted: the topmost widget at a cell
(``Screen.get_widget_at``, the compositor's own map), the colour painted in a
cell (``render_strips``), and the compositor regions. No CSS class or
declared style is read.
"""
from __future__ import annotations

import asyncio

import pytest

from s19_app.tui.app import S19TuiApp
from tests.b97_probes import painted_style
from tests.ci_green_inc3_probes import MAIN_WINDOWS, isolate_home, req_literals, settle, show_window
from tests.test_tui_diff_screen import (
    _B78_AT_SIZE,
    _B78_RUN_ENTRY,
    _B78_RUN_NOTE,
    _b78_drive_compare,
    _b78_run_index,
    _b78_run_list,
    _diff_result,
)

# --------------------------------------------------------------------------- #
# R-DIFF-SCR.24, R-DIFF-SCR.21 — the run list paints above the hex windows
# --------------------------------------------------------------------------- #


def _is_inside(widget, ancestor) -> bool:
    node = widget
    while node is not None:
        if node is ancestor:
            return True
        node = node.parent
    return False


def test_r_diff_scr_24_visible_run_rows_are_topmost(tmp_path, monkeypatch) -> None:
    """R-DIFF-SCR.24/1: with the overlay open on a 20-run compare at 132 x 44,
    20 of 20 visible run rows are the topmost widget at their second cell."""
    isolate_home(tmp_path, monkeypatch)
    runs = [(i * 0x100, i * 0x100 + 4, "changed") for i in range(20)]

    async def _after(app, pilot):
        await settle(pilot, 2)
        listing = _b78_run_list(app)
        viewport = listing.content_region
        visible, topmost, hits = 0, 0, []
        for item in listing.query(_B78_RUN_ENTRY):
            region = item.region
            if not viewport.contains_region(region):
                continue
            visible += 1
            widget, _ = app.screen.get_widget_at(region.x + 1, region.y)
            hits.append((item.id, type(widget).__name__, widget.id))
            if _is_inside(widget, item):
                topmost += 1
        return visible, topmost, hits

    visible, topmost, hits = _b78_drive_compare(tmp_path / "base", _B78_AT_SIZE, _diff_result(runs), after=_after)
    assert visible == len(runs), f"visible run rows {visible} of {len(runs)}"
    assert topmost == visible, f"topmost {topmost}/{visible}: {hits}"


def test_r_diff_scr_21_every_run_of_40_selected_by_a_click(tmp_path, monkeypatch) -> None:
    """R-DIFF-SCR.21/1-2: on a 40-run compare at 132 x 44 each run is selected
    by a real click (40/40), at least one run lay outside the list viewport
    before scrolling, and a click on a header line selects nothing."""
    isolate_home(tmp_path, monkeypatch)
    runs = [(i * 0x100, i * 0x100 + 4, "changed") for i in range(40)]

    async def _after(app, pilot):
        listing = _b78_run_list(app)
        app.set_focus(None)
        reached, off_viewport = [], 0
        for item in list(listing.query(_B78_RUN_ENTRY)):
            if not listing.content_region.contains_region(item.region):
                off_viewport += 1
            item.scroll_visible(animate=False)
            await pilot.pause()
            await pilot.pause()
            await pilot.click(item)
            await pilot.pause()
            reached.append(_b78_run_index(listing.highlighted_child))
        before_notes = _b78_run_index(listing.highlighted_child)
        notes = list(listing.query(_B78_RUN_NOTE))
        for note in notes:
            note.scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click(note)
            await pilot.pause()
        return reached, off_viewport, before_notes, _b78_run_index(listing.highlighted_child), len(notes)

    reached, off_viewport, before, after, n_notes = _b78_drive_compare(
        tmp_path / "base", _B78_AT_SIZE, _diff_result(runs), after=_after
    )
    assert reached == list(range(len(runs))), f"click order reached {reached}"
    assert off_viewport >= 1, "every run fit in the viewport: the scroll clause is untested"
    assert n_notes >= 1, "no header line to click"
    assert after == before, f"a header click moved the selection {before} -> {after}"


# --------------------------------------------------------------------------- #
# R-U1.24, R-U1.25, R-U1.26 — the focus column
# --------------------------------------------------------------------------- #

PANELS = {
    "patch": "patch_editor_panel",
    "check_editor": "check_editor_panel",
    "flow": "flow_panel",
    "flow_execution": "fx_panel",
}


def _hex(rgb) -> str:
    return "#%02x%02x%02x" % tuple(rgb)


def _first_child_x(panel) -> int:
    for child in panel.children:
        if child.display and child.region.width > 0:
            return child.region.x - panel.region.x
    raise AssertionError(f"#{panel.id} has no painted child")


def _column_glyph(app, panel) -> str:
    """The character painted in the panel's left column, on its middle row."""
    region = panel.region
    strips = app.screen._compositor.render_strips()
    row = strips[region.y + region.height // 2].crop(region.x, region.x + 1)
    return "".join(seg.text for seg in row)


def _column_colour(app, panel):
    """The colour painted in the panel's left column, on its middle row."""
    region = panel.region
    style = painted_style(app, region.x, region.y + region.height // 2)
    if style is None or style.color is None:
        return None
    return _hex(style.color.get_truecolor())


def _measure_panel(tmp_path, key: str, size):
    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await settle(pilot)
            await show_window(app, pilot, key)
            panel = app.query_one(f"#{PANELS[key]}")
            out = {}
            app.set_focus(panel)
            await settle(pilot, 3)
            assert app.focused is panel, f"focus did not take on #{panel.id}: {app.focused}"
            out["focused"] = (_first_child_x(panel), _column_colour(app, panel), _column_glyph(app, panel))
            app.set_focus(None)
            await settle(pilot, 3)
            assert app.focused is None
            out["unfocused"] = (_first_child_x(panel), _column_colour(app, panel), _column_glyph(app, panel))
            return out

    return asyncio.run(_drive())


_SIZES = pytest.mark.parametrize("size", [(80, 24), (120, 34)], ids=["80x24", "120x34"])
_KEYS = pytest.mark.parametrize("key", sorted(PANELS))


@_SIZES
@_KEYS
def test_r_u1_24_focus_column_keeps_the_first_child_in_place(key, size, tmp_path, monkeypatch) -> None:
    """R-U1.24/1-8: the first child's left edge is the same focused and
    unfocused, and the focus column paints the same glyph in both states."""
    base = isolate_home(tmp_path, monkeypatch)
    out = _measure_panel(base, key, size)
    assert out["focused"][0] == out["unfocused"][0], out
    assert out["focused"][2] == out["unfocused"][2] and out["focused"][2].strip(), out


@pytest.mark.parametrize("size", [(120, 34)], ids=["120x34"])
@_KEYS
def test_r_u1_25_focused_column_paints_the_accent(key, size, tmp_path, monkeypatch) -> None:
    """R-U1.25/1-4: the focused panel paints its focus column in the accent
    colour of the requirement row."""
    base = isolate_home(tmp_path, monkeypatch)
    out = _measure_panel(base, key, size)
    assert out["focused"][1] == req_literals("R-U1.25")[0].lower(), out


@pytest.mark.parametrize("size", [(120, 34)], ids=["120x34"])
@_KEYS
def test_r_u1_26_unfocused_column_paints_the_rule_colour(key, size, tmp_path, monkeypatch) -> None:
    """R-U1.26/1-4: the unfocused panel paints its focus column, the same
    border glyph as when focused, in the rule colour of the requirement row."""
    base = isolate_home(tmp_path, monkeypatch)
    out = _measure_panel(base, key, size)
    assert out["unfocused"][2] == out["focused"][2], out
    assert out["unfocused"][1] == req_literals("R-U1.26")[0].lower(), out


# --------------------------------------------------------------------------- #
# R-NAV-N1.7.1 .. R-NAV-N1.7.4 — the one-row shell
# --------------------------------------------------------------------------- #


def _shell(tmp_path, size):
    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await settle(pilot)
            bar = app.query_one("#n1_menubar")
            rail = app.query_one("#rail_slot")
            body = app.query_one("#workspace_body")
            return {
                "bar": (bar.region.y, bar.region.height),
                "rail": (rail.display, rail.region.width),
                "body_width": body.region.width,
            }

    return asyncio.run(_drive())


@pytest.mark.parametrize("size", [(80, 24), (136, 48)], ids=["80x24", "136x48"])
def test_r_nav_n1_7_1_menu_bar_one_row_at_the_top(size, tmp_path, monkeypatch) -> None:
    """R-NAV-N1.7.1/1-2: the menu bar paints one row high on row 0."""
    base = isolate_home(tmp_path, monkeypatch)
    assert _shell(base, size)["bar"] == (0, 1)


@pytest.mark.parametrize("size", [(80, 24), (120, 34), (136, 48)], ids=["80x24", "120x34", "136x48"])
def test_r_nav_n1_7_2_window_body_reclaims_the_width(size, tmp_path, monkeypatch) -> None:
    """R-NAV-N1.7.2/1-3: the window body paints at least the terminal width
    minus 4 columns."""
    base = isolate_home(tmp_path, monkeypatch)
    width = _shell(base, size)["body_width"]
    assert width >= size[0] - 4, f"body width {width} at {size}"


@pytest.mark.parametrize("size", [(80, 24), (136, 48)], ids=["80x24", "136x48"])
def test_r_nav_n1_7_4_no_activity_rail(size, tmp_path, monkeypatch) -> None:
    """R-NAV-N1.7.4/1-2: the activity rail is not displayed and paints no
    column."""
    base = isolate_home(tmp_path, monkeypatch)
    assert _shell(base, size)["rail"] == (False, 0)


def test_r_nav_n1_7_3_no_main_window_paints_a_title_row(tmp_path, monkeypatch) -> None:
    """R-NAV-N1.7.3/1: on each of the 13 main windows no title row of the
    main screen paints a region (the Reports dialog is a separate screen)."""
    base = isolate_home(tmp_path, monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=base)
        painted = {}
        async with app.run_test(size=(136, 48)) as pilot:
            await settle(pilot)
            for key in MAIN_WINDOWS:
                await show_window(app, pilot, key)
                rows = [h for h in app.screen.query(".db-screen-header") if h.region.area > 0]
                painted[key] = [(h.id, h.region) for h in rows]
        return painted

    painted = asyncio.run(_drive())
    assert len(painted) == 13
    assert {k: v for k, v in painted.items() if v} == {}, painted
