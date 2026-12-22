"""Batch-103 Inc 8b — acceptance tests of the staging sheet's grid, scroller, card and filter icon (E4, AT tester).

Cases: ``.dev-flow/2026-11-05-batch-103/inc-8b/02-test-cases-AT.md`` (AT-B103-I8B-1 ... AT-B103-I8B-8).
Requirements: ``01-requirements.md``. Requirement ids verified end to end here (one name per case row):
R-PE-DEF.33, R-PE-DEF.92, R-PE-DEF.93, R-PE-DEF.94, R-PE-DEF.95, R-PE-DEF.108, R-PE-DEF.113, R-PE-DEF.114.

Black-box. The real app (``S19TuiApp`` under Textual's pilot) loads the synthetic definitions case (DEFC, seed
20260001) through its own loaders; the operator route is driven by keys (Tab, Up/Down, Left/Right, Home/End,
Enter, typed characters) and the shipped widgets are read back through their ids. No product module of Inc 8b is
imported. The only ids read are the ones the requirements and the graph pin as the shipped surface:
``#patch_sheet_grid`` (the horizontal scroller, I-8b), ``#patch_sheet_body``, ``#patch_sheet_bar``,
``#patch_sheet_tail``, ``#patch_sheet_input`` and the picker's existing ``#patch_param_*`` ids.

Every expected number or card line is a key of ``evidence-e1/examples_inc8b-transcript.txt`` (the E1 examples,
loaded here and never retyped): ``G.*`` (grid widths, scrollbar, End position), ``E.card.*`` / ``B.card.*``
(cards), ``L.cell.float32_erased`` (the no-position Limits cell).

Controls (per file): the card test also asserts a number row (DISPLAY_0001) gets exactly one expanded line (no
card); the Home/End-in-the-formula-input test asserts the grid keeps a non-zero x it was given by End; the
size tests assert the scrollbar flag both ways (shown at 80 and 118, absent at 220).

Every test is RED on the base tree 48af05ff: the grid tests on the missing ``#patch_sheet_grid``, the card tests on
the missing frame, the icon test on the label ``Pick``, the NaN test on the base's own ValueError.
"""
from __future__ import annotations

import ast
import asyncio
import re
import sys
from pathlib import Path

import pytest
from rich.cells import cell_len
from textual.widgets import Button, Input

from s19_app.tui.app import S19TuiApp
from tests.support.b100_workers import settle_workers
from tests.support.timing import wait_until
from tests.test_b103_inc8b_bw import fitted_grid_width, fitted_widths, painted_widths

REPO_ROOT = Path(__file__).resolve().parent.parent
SYNTH_DIR = REPO_ROOT / "tools" / "synth"
if str(SYNTH_DIR) not in sys.path:
    sys.path.insert(0, str(SYNTH_DIR))

import make_release_case as gen  # noqa: E402

TRANSCRIPT = (
    REPO_ROOT / ".dev-flow" / "2026-11-05-batch-103" / "inc-8b" / "evidence-e1" / "examples_inc8b-transcript.txt"
)

SEED = 20260001
SIZE_80 = (80, 24)
SIZE_118 = (118, 54)
SIZE_220 = (220, 60)

SHEET = "#patch_sheet"
GRID = "#patch_sheet_grid"
BODY = "#patch_sheet_body"
BAR = "#patch_sheet_bar"
TAIL = "#patch_sheet_tail"
INPUT = "#patch_sheet_input"
FILTER = "#patch_param_filter"
INCLUDE = "#patch_param_include_button"
# The filter row's seven controls (R-PE-DEF.113/2, R-PICKER-CORRECT.020): filter, status, page prev / label / next,
# include, bulk.
FILTER_ROW = [
    "#patch_param_filter",
    "#patch_param_status",
    "#patch_param_page_prev_button",
    "#patch_param_page_label",
    "#patch_param_page_next_button",
    INCLUDE,
    "#patch_param_bulk_button",
]

MARKS = "▶●◆"

# The Tab ring of the app with the Patch Editor open and the sheet body focused, on the BASE revision 48af05ff,
# starting at the stop after the body (captured by this file's own base run, transcript in `E4-t8b-at.md`).
# R-PE-DEF.92/3: the scrollbar adds no stop to it.
BASE_TAB_ORDER: tuple = (
    "patch_sheet_input",
    "patch_tab_script",
    "patch_tab_inspector",
    "patch_tab_json",
    "patch_tab_checks",
    "patch_doc_file_select",
    "patch_doc_path_input",
    "patch_doc_load_button",
    "patch_doc_refresh_button",
    "patch_import_cdfx_button",
    "patch_doc_validate_button",
    "patch_doc_apply_button",
    "patch_doc_save_button",
    "rail_item_workspace",
    "rail_item_a2l",
    "rail_item_mac",
    "rail_item_map",
    "rail_item_issues",
    "rail_item_patch",
    "rail_item_check_editor",
    "rail_item_diff",
    "rail_item_flow",
    "rail_item_flow_execution",
    "rail_item_checks",
    "rail_item_crc_designer",
    "window_help_patch",
    "open_folder_patch",
    "patch_editor_panel",
    "patch_param_filter",
    "patch_param_include_button",
    "patch_param_bulk_button",
    "patch_sheet_body",
)

#: CI-green inc-2 (R-NAV-N1.7): the stops the N1 menu bar removes from the base ring: the rail is hidden
#: (``#rail_slot`` ``display: none``) and the screen header with its help and folder chips is hidden.
N1_HIDDEN_STOPS = tuple(s for s in BASE_TAB_ORDER if s.startswith("rail_item_")) + ("window_help_patch", "open_folder_patch")
#: R-PE-V2.9 / R-HYG.3: the right pane beside the sheet adds its three base inputs and its two buttons right after
#: the formula input (``#patch_sheet_input`` is the pane's Phys input).
V2_PANE_STOPS = ("v2_inp_dec", "v2_inp_hex", "v2_inp_utf", "v2_btn_stage", "v2_btn_revert")
#: R-PUX1-001: the staged-only filter toggle sits in ``#patch_param_controls`` right after ``#patch_param_bulk_button``.
PUX1_FILTER_STOPS = ("patch_staged_filter_button",)
#: R-PUX3-001: the Whole Bytes toggle sits in ``#patch_tabs`` right after ``#patch_tab_checks``.
PUX3_TAB_STOPS = ("patch_whole_bytes_button",)
#: R-PUX4-001: the Funnel toggle sits in ``#patch_tabs`` right after ``#patch_whole_bytes_button``.
PUX4_TAB_STOPS = ("patch_funnel_button",)


def n1_tab_order() -> tuple:
    """The base ring with the R-NAV-N1.7 stops removed, V2 pane stops, R-PUX3-001/R-PUX4-001 tab stops, and R-PUX1-001 filter stop."""
    ring = [s for s in BASE_TAB_ORDER if s not in N1_HIDDEN_STOPS]
    at = ring.index("patch_sheet_input") + 1
    ring = ring[:at] + list(V2_PANE_STOPS) + ring[at:]
    after_checks = ring.index("patch_tab_checks") + 1
    ring = ring[:after_checks] + list(PUX3_TAB_STOPS) + list(PUX4_TAB_STOPS) + ring[after_checks:]
    after_bulk = ring.index("patch_param_bulk_button") + 1
    return tuple(ring[:after_bulk]) + PUX1_FILTER_STOPS + tuple(ring[after_bulk:])


# --------------------------------------------------------------------------- #
# Examples (loaded, never retyped)
# --------------------------------------------------------------------------- #


def load_examples() -> dict:
    """``key = value`` lines of the E1 examples transcript; a value is a Python literal when it parses."""
    found: dict = {}
    for line in TRANSCRIPT.read_text(encoding="utf-8").splitlines():
        key, sep, raw = line.partition(" = ")
        if not sep:
            continue
        try:
            found[key] = ast.literal_eval(raw)
        except (ValueError, SyntaxError):
            found[key] = raw
    return found


EX = load_examples()


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def defc(tmp_path_factory):
    """The definitions case written by the shipped generator; its A2L text names the parameters."""
    out = tmp_path_factory.mktemp("defc")
    paths = gen.generate_definitions_case(out, SEED)
    text = paths["a2l"].read_text(encoding="utf-8")
    names = re.findall(r"/begin (?:CHARACTERISTIC|MEASUREMENT|AXIS_PTS) (\w+)", text)
    return {"a2l": paths["a2l"], "s19": paths["s19"], "names": names}


def _s3_with_erased_word(line: str) -> str:
    """The same S3 record with its first four data bytes replaced by ``FF FF FF FF`` and the checksum redone."""
    count = int(line[2:4], 16)
    body = bytearray(bytes.fromhex(line[2:-2]))  # count, address(4), data..., (checksum cut)
    body[5:9] = b"\xff\xff\xff\xff"
    checksum = (~sum(body)) & 0xFF
    assert body[0] == count
    return "S3" + body.hex().upper() + f"{checksum:02X}"


@pytest.fixture(scope="module")
def erased(tmp_path_factory, defc):
    """DEFC with DISPLAY_0001 read as a FLOAT32_IEEE word whose image bytes are erased flash, ``FF FF FF FF``
    (current NaN, `L.float32.FFFFFFFF` of the E1 examples; R-PE-DEF.114/1). Only the A2L's record layout of
    DISPLAY_0001 and the four image bytes at its address change; limits -40 ... 150 stay."""
    out = tmp_path_factory.mktemp("erased")
    a2l = defc["a2l"].read_text(encoding="utf-8")
    old_char = "VALUE 0x00800020 RL_S16 0 CM_DEF_LIN -40 150"
    assert a2l.count(old_char) == 1, "the DEFC generator no longer writes DISPLAY_0001 as expected"
    a2l = a2l.replace(old_char, "VALUE 0x00800020 RL_F32_ERASED 0 CM_DEF_LIN -40 150")
    layout = (
        "    /begin RECORD_LAYOUT RL_F32_ERASED\n"
        "      FNC_VALUES 1 FLOAT32_IEEE COLUMN_DIR DIRECT\n"
        "    /end RECORD_LAYOUT\n"
    )
    marker = "    /begin RECORD_LAYOUT RL_DEF_AXIS\n"
    assert a2l.count(marker) == 1
    a2l = a2l.replace(marker, layout + marker)
    s19_lines = defc["s19"].read_text(encoding="utf-8").splitlines()
    hit = [i for i, line in enumerate(s19_lines) if line.startswith("S325" + "00800020")]
    assert len(hit) == 1, "the DEFC image no longer has one S3 record at 0x00800020"
    s19_lines[hit[0]] = _s3_with_erased_word(s19_lines[hit[0]])
    a2l_path, s19_path = out / "definitions.a2l", out / "definitions.s19"
    a2l_path.write_text(a2l, encoding="utf-8", newline="\n")
    s19_path.write_text("\n".join(s19_lines) + "\n", encoding="utf-8", newline="\n")
    return {"a2l": a2l_path, "s19": s19_path, "names": defc["names"]}


# --------------------------------------------------------------------------- #
# Driver and readers
# --------------------------------------------------------------------------- #


def run(tmp_path: Path, case, body, *, size=SIZE_118):
    """Open the Patch Editor with ``case``'s A2L and image loaded through the app's loaders at ``size`` and
    return ``await body(app, pilot, panel)``."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await settle(pilot)
            app.load_a2l_from_path(Path(case["a2l"]))
            await settle_workers(pilot)
            assert app._compute_a2l_enriched_tags(), f"the A2L did not load: {list(app.log_lines)[-3:]}"
            await wait_until(
                pilot,
                lambda: not app._busy.runs,
                lambda: f"the A2L load's busy run never ended: {sorted(map(str, app._busy.runs))}",
            )
            app.load_from_path(Path(case["s19"]))
            for _ in range(100):
                if app.current_file is not None:
                    break
                await pilot.pause(0.05)
            assert app.current_file is not None, "the image did not load"
            app.action_show_screen("patch")
            await settle(pilot, 6)
            return await body(app, pilot, app.query_one("#patch_editor_panel"))

    return asyncio.run(_drive())


async def settle(pilot, rounds: int = 4) -> None:
    for _ in range(rounds):
        await pilot.pause()


async def wait_for(pilot, predicate, description: str, attempts: int = 150, delay: float = 0.02) -> None:
    """Bounded real-delay pump-until (the filter debounce needs wall time)."""
    for _ in range(attempts):
        await pilot.pause(delay)
        if predicate():
            return
    raise AssertionError(f"did not settle: {description}")


def need(root, selector: str, kind=None):
    """The one widget ``selector`` names, or a named assertion failure."""
    found = list(root.query(selector))
    assert len(found) == 1, f"{selector}: expected exactly 1 widget, found {len(found)}"
    if kind is not None:
        assert isinstance(found[0], kind), f"{selector}: expected {kind.__name__}, got {type(found[0]).__name__}"
    return found[0]


def plain(widget) -> str:
    """The painted plain text of a static-like widget."""
    rendered = widget.render()
    text = getattr(rendered, "plain", None)
    return text if text is not None else str(rendered)


def parse_rows(text: str, names) -> list[tuple[str, str, str]]:
    """(mark, parameter name, full line) of each sheet row in ``text``, in painted order; a name clipped with
    ``…`` is matched by its start against the A2L's names. Header, rule, detail and card lines match no name."""
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        mark = line[:2].ljust(2)
        if any(ch not in MARKS + " " for ch in mark):
            continue
        rest = line[2:]
        # CI-green inc-2 (R-PE-DEF.89): a name as wide as the fitted Parameter column touches its `│` gutter
        # (``MASK_FIELD_0001│VALUE`` at 118 columns), so the cell ends at the gutter, not at a space.
        cell = rest.split("│", 1)[0]
        token = cell.split()[0].split("…")[0] if cell.split() else ""
        if len(token) < 4:
            continue
        hits = [n for n in names if n.startswith(token)]
        if len(hits) == 1:
            rows.append((mark, hits[0], line))
    return rows


def cut_to(text: str, room: int) -> str:
    """The cut rule of CTX-PE-DEF: ``text`` whole when it fits ``room`` cells, else its longest start that fits
    ``room - 1`` cells and one ``…``."""
    if cell_len(text) <= room:
        return text
    out = ""
    for ch in text:
        if cell_len(out + ch) > room - 1:
            break
        out += ch
    return out + "…"


def body_rows(panel, names):
    """The painted rows, a name cut with ``…`` matched among the names of the sheet's page only (CI-green inc-2,
    R-PE-DEF.89: the fitted Parameter column cuts a name that a sibling off the page shares a start with, e.g.
    ``MASK_FIELD_000…`` is MASK_FIELD_0001 on the ``_0001`` page)."""
    page = set(page_names(panel))
    return parse_rows(plain(need(panel, BODY)), [n for n in names if n in page])


def row_names(panel, names) -> list[str]:
    return [name for _, name, _ in body_rows(panel, names)]


def page_names(panel) -> list[str]:
    """The names of the sheet's page rows, painted or not."""
    return [row.name for row in need(panel, SHEET).rows]


def selected(panel, names):
    """The one row carrying ``▶``, or None."""
    marked = [name for mark, name, _ in body_rows(panel, names) if mark[0] == "▶"]
    assert len(marked) <= 1, f"more than one selected row: {marked}"
    return marked[0] if marked else None


def row_line(panel, names, name: str) -> str:
    lines = [line for _, n, line in body_rows(panel, names) if n == name]
    assert len(lines) == 1, f"row {name}: expected one painted line, found {len(lines)}"
    return lines[0]


def expanded_lines(panel, names, name: str) -> list[str]:
    """The lines painted under ``name``'s row that belong to its expanded object (each starts ``  ┊``)."""
    lines = plain(need(panel, BODY)).splitlines()
    start = [i for i, line in enumerate(lines) if any(n == name for _, n, _ in parse_rows(line, [name]))]
    assert len(start) == 1, f"row {name}: expected one painted line, found {len(start)}"
    out = []
    for line in lines[start[0] + 1 :]:
        if not line.startswith("  ┊"):
            break
        out.append(line)
    return out


async def focus_filter_and_type(pilot, panel, text: str) -> None:
    need(panel, FILTER, Input).focus()
    await settle(pilot, 2)
    await pilot.press(*text)


async def tab_to(pilot, app, widget_id: str, limit: int = 25) -> None:
    """Move the focus with Tab, as the operator does, until ``widget_id`` holds it."""
    for _ in range(limit):
        if app.focused is not None and app.focused.id == widget_id:
            return
        await pilot.press("tab")
        await settle(pilot, 1)
    assert app.focused is not None and app.focused.id == widget_id, (
        f"Tab never reached #{widget_id} in {limit} presses; focus is on {getattr(app.focused, 'id', app.focused)!r}"
    )


async def open_sheet(
    pilot, app, panel, names, filter_text: str = "_0001", present: str = "DISPLAY_0001", absent: str = "CURVE_DEF_0002"
) -> list[str]:
    """Filter the picker, wait for the page (``present`` painted, ``absent`` gone), Tab to the sheet body; return
    the painted row order."""
    assert list(panel.query(BODY)), f"{BODY}: the staging sheet is not mounted in the Patch Editor"
    await focus_filter_and_type(pilot, panel, filter_text)
    # The page is read from the sheet's rows, not the painted lines: at 80x24 the selected ENUM_0001's card fills
    # the row window (room = body height - 3), so the other rows of the page are not painted (R-PE-DEF.81).
    await wait_for(
        pilot,
        lambda: bool(list(panel.query(BODY)))
        and present in page_names(panel)
        and absent not in page_names(panel),
        f"the sheet paints the page of filter {filter_text!r}",
    )
    await tab_to(pilot, app, "patch_sheet_body")
    return row_names(panel, names)


async def select_row(pilot, panel, names, target: str, limit: int = 30) -> None:
    """Press down (or up) on the sheet until ``target`` carries ``▶`` (the selected row is always painted)."""
    order = page_names(panel)
    assert target in order, f"{target} is not on the page {order}"
    for _ in range(limit):
        current = selected(panel, names)
        if current == target:
            return
        key = "down" if current is None or order.index(current) < order.index(target) else "up"
        await pilot.press(key)
        await settle(pilot, 2)
    assert selected(panel, names) == target, f"could not select {target}: selected {selected(panel, names)}"


# --------------------------------------------------------------------------- #
# AT-B103-I8B-1 / -2 / -3 — the grid fits the view: no scrollbar, End and Home move nothing, per width
# CI-green inc-2: R-PE-DEF.92 and R-PE-DEF.94 are withdrawn (the fitted grid of R-PE-DEF.89 equals the view at a view
# width of 48 or more, so there is no scroll range); these nodes now verify R-PE-DEF.89 and R-PE-DEF.93 and keep
# their batch-103 names. Home and End keep their bindings and move nothing (ruling on R-PE-DEF.94): the body keeps
# the focus and no scroller around the sheet moves, so the keys never reach the panel's scroller either.
# --------------------------------------------------------------------------- #


def _scrolled(sheet) -> list:
    """(id, x, y) of every scrolling ancestor of the sheet: a key that escaped the sheet would move one of them."""
    return [(a.id, a.scroll_x, a.scroll_y) for a in sheet.ancestors if hasattr(a, "max_scroll_y")]


def _scroll_chain(size, cols: int, tmp_path: Path, defc):
    """Open the sheet at ``size``; read the grid, press End, then Home, each time reading x right after the
    key (no pause), and the scrolling ancestors before and after."""

    async def body(app, pilot, panel):
        names = defc["names"]
        await open_sheet(pilot, app, panel, names)
        grid, sheet_body = need(panel, GRID), need(panel, BODY)
        sheet = need(panel, SHEET)
        before = (grid.scroll_x, grid.show_horizontal_scrollbar, grid.virtual_size.width)
        view = grid.scrollable_content_region.width
        gutter = grid.region.height - grid.scrollable_content_region.height
        body_height, grid_inner_height = sheet_body.region.height, grid.scrollable_content_region.height
        header = plain(sheet_body).splitlines()[0]
        around = _scrolled(sheet)
        await pilot.press("end")
        after_end = grid.scroll_x  # no wait, no pause
        await settle(pilot, 3)
        after_end_settled = grid.scroll_x
        focus_after_end = app.focused.id if app.focused is not None else None
        around_end = _scrolled(sheet)
        await pilot.press("home")
        after_home = grid.scroll_x
        await settle(pilot, 3)
        around_home = _scrolled(sheet)
        return dict(
            before=before, view=view, gutter=gutter, body_h=body_height, grid_h=grid_inner_height, header=header,
            after_end=after_end, settled=after_end_settled, after_home=after_home, focus=focus_after_end,
            around=(around, around_end, around_home),
        )

    return run(tmp_path, defc, body, size=size)


def _assert_fitted_and_still(r: dict, cols: int) -> None:
    """R-PE-DEF.89 + R-PE-DEF.93 + Variant F R-PF1-008 at one size, and End / Home moving nothing."""
    scroll_x, shown, virtual = r["before"]
    view = r["view"]
    assert view >= 30, (cols, view, "control: the Variant F R-PF1-008 / R-PE-DEF.93 domain")
    assert shown is False, (cols, shown, "R-PE-DEF.93: no horizontal scrollbar")
    assert virtual == fitted_grid_width(view) == view, (cols, virtual, view, "the fitted grid is the view")
    assert painted_widths(r["header"]) == fitted_widths(view), (cols, view, r["header"])
    assert r["gutter"] == 0 and r["body_h"] == r["grid_h"], (r["gutter"], r["body_h"], r["grid_h"], "no bar row")
    assert scroll_x == 0 and r["after_end"] == r["settled"] == r["after_home"] == 0, r
    assert r["focus"] == "patch_sheet_body", r["focus"]
    around, around_end, around_home = r["around"]
    assert around == around_end == around_home, (around, around_end, around_home, "End / Home reached a scroller")


def test_at_b103_i8b_1_grid_118x54_shows_scrollbar_end_goes_to_last_columns_home_back(tmp_path: Path, defc) -> None:
    """AT-B103-I8B-1 (US-103-05; R-PE-DEF.89, R-PE-DEF.93; was R-PE-DEF.92/1, R-PE-DEF.94/1, /2, /6, withdrawn).
    The operator reads every column at 118 columns without scrolling: the grid has the fitted widths of the view
    (measured V = 77: 15, 6, 12, 12, 6, 18), shows no scrollbar, the body fills the grid, and End then Home (body
    focused) leave x at 0 and every scroller around the sheet where it was, with the focus on the body."""
    r = _scroll_chain(SIZE_118, 118, tmp_path, defc)
    _assert_fitted_and_still(r, 118)


def test_at_b103_i8b_2_grid_80x24_shows_scrollbar_and_end_goes_to_last_columns(tmp_path: Path, defc) -> None:
    """AT-B103-I8B-2 (R-PE-DEF.89, R-PE-DEF.93; was R-PE-DEF.92/2, R-PE-DEF.94/3, withdrawn). At 80x24 (measured
    V = 50: 10, 5, 7, 7, 5, 8) every column is on screen with no scrollbar, and End / Home move nothing; at this size
    the panel itself scrolls (R-TUI-064.3), so a key that escaped the sheet would move it."""
    r = _scroll_chain(SIZE_80, 80, tmp_path, defc)
    _assert_fitted_and_still(r, 80)


def test_at_b103_i8b_3_grid_220x60_has_no_scrollbar_and_end_does_not_move(tmp_path: Path, defc) -> None:
    """AT-B103-I8B-3 (R-PE-DEF.89, R-PE-DEF.93/1; was also R-PE-DEF.94/4, withdrawn). At 220x60 (measured V = 145:
    35, 6, 27, 27, 6, 36) no scrollbar is drawn, the body takes every row of the grid, and End has nowhere to go
    (x stays 0): a scrollbar shown anyway would waste a row."""
    r = _scroll_chain(SIZE_220, 220, tmp_path, defc)
    _assert_fitted_and_still(r, 220)


def test_r_pe_def_94_6_end_and_home_move_the_grid_at_once_with_no_animation(tmp_path: Path, defc) -> None:
    """R-PE-DEF.93 (CI-green inc-2; was R-PE-DEF.94/6, withdrawn with the scroll range). End and Home pressed on the
    focused body at 118x54, read with no event-loop turn after each key and again after the loop settles: the grid's
    x is 0 every time and its scroll range is 0, so there is no position for an animation to slide to; the focus
    stays on the body. Replaces the call of the removed ``action_scroll_grid``, which the operator never calls."""

    async def body(app, pilot, panel):
        await open_sheet(pilot, app, panel, defc["names"])
        grid = need(panel, GRID)
        readings = [(grid.max_scroll_x, grid.scroll_x)]
        for key in ("end", "home", "end"):
            await pilot.press(key)
            at_once = grid.scroll_x
            await settle(pilot, 3)
            readings.append((key, at_once, grid.scroll_x, app.focused.id if app.focused is not None else None))
        return readings

    readings = run(tmp_path, defc, body)
    assert readings[0] == (0, 0), (readings[0], "no scroll range at the fitted width")
    for key, at_once, settled, focus in readings[1:]:
        assert at_once == settled == 0, (key, at_once, settled)
        assert focus == "patch_sheet_body", (key, focus)


def test_at_b103_i8b_4_home_end_in_the_formula_input_move_its_cursor_not_the_grid(tmp_path: Path, defc) -> None:
    """AT-B103-I8B-4 (R-PE-DEF.93; was R-PE-DEF.94/5, withdrawn). The operator is typing `25.5` and presses Home:
    the cursor goes to the start of the text and the grid stays at x 0 with no scroll range, then End moves the
    cursor to the end, still without scrolling. A sheet-level Home/End binding that wins over the input would leave
    the cursor where it was under the operator's typing (was: the grid first put at its last columns by End, which
    the fitted grid no longer has)."""

    async def body(app, pilot, panel):
        names = defc["names"]
        await open_sheet(pilot, app, panel, names)
        grid = need(panel, GRID)
        await select_row(pilot, panel, names, "DISPLAY_0001")
        await pilot.press("end")
        x_set = (grid.max_scroll_x, grid.scroll_x)
        await pilot.press("enter")
        await settle(pilot, 2)
        focus_in_input = app.focused.id if app.focused is not None else None
        await pilot.press(*"25.5")
        await settle(pilot, 2)
        field = need(panel, INPUT, Input)
        await pilot.press("home")
        after_home = (field.cursor_position, grid.scroll_x, field.value)
        await pilot.press("end")
        after_end = (field.cursor_position, grid.scroll_x)
        return x_set, focus_in_input, after_home, after_end

    x_set, focus_in_input, after_home, after_end = run(tmp_path, defc, body)
    assert x_set == (0, 0), (x_set, "no scroll range at the fitted width")
    assert focus_in_input == "patch_sheet_input", focus_in_input
    assert after_home == (0, 0, "25.5"), after_home
    assert after_end == (len("25.5"), 0), after_end


# --------------------------------------------------------------------------- #
# AT-B103-I8B-5 — Tab order and focus with the scrollbar shown
# --------------------------------------------------------------------------- #


def test_at_b103_i8b_5_scrollbar_adds_no_tab_stop_and_the_grid_never_holds_the_focus(tmp_path: Path, defc) -> None:
    """AT-B103-I8B-5 (R-NAV-N1.7, R-PE-DEF.93; was R-PE-DEF.92/3, withdrawn). The operator tabs through the Patch
    Editor: the stops are exactly the base revision's less the rail and the screen-header chips the N1 menu bar
    hides, plus the V2 pane's five controls after the formula input, the grid shows no horizontal scrollbar, and
    the grid is never the focused widget. A focusable grid (Textual's ScrollableContainer) would add a Tab stop
    the operator must press past and would steal the arrow keys that choose enum entries."""

    async def body(app, pilot, panel):
        names = defc["names"]
        await open_sheet(pilot, app, panel, names)
        grids = list(panel.query(GRID))
        shown = [g.show_horizontal_scrollbar for g in grids]
        seen: list = []
        await pilot.press("tab")
        await settle(pilot, 1)
        first = app.focused.id if app.focused is not None else None
        seen.append(first)
        for _ in range(60):
            await pilot.press("tab")
            await settle(pilot, 1)
            now = app.focused.id if app.focused is not None else None
            if now == first:
                break
            seen.append(now)
        return seen, shown

    seen, shown = run(tmp_path, defc, body)
    assert None not in seen, seen
    assert tuple(seen) == n1_tab_order(), (tuple(seen), "the base's Tab stops under the N1 menu bar")
    assert not any(s in seen for s in N1_HIDDEN_STOPS), seen
    assert shown == [False], (shown, "R-PE-DEF.93: the grid exists and shows no horizontal scrollbar")
    assert "patch_sheet_grid" not in seen, seen


# --------------------------------------------------------------------------- #
# AT-B103-I8B-6 — an enum row: the arrows choose, they do not scroll; Enter-less expand shows the card
# --------------------------------------------------------------------------- #


def test_at_b103_i8b_6_enum_row_shows_its_card_and_left_right_choose_without_scrolling(tmp_path: Path, defc) -> None:
    """AT-B103-I8B-6 (R-PE-DEF.108/1 and /4, R-PE-DEF.33/1 ... /3). Selecting ENUM_0001 opens its framed card
    after the definition line (`E.card.ENUM_0001.line0` ... `line3`, each cut to the view by the cut rule: `(●) 1
    IDLE`, `↔ choose · enter stage`); at 118×54 (CI-green inc-2: the fitted grid of R-PE-DEF.89 equals the view;
    was: a grid wider than the view, the row names now matched up to the `│` gutter) → moves the choice to
    `(●) 2 RUN` and ← back, and the grid's x stays 0 both times. The operator needs the arrows to choose an entry; if they scrolled the grid
    (the prototype's focusable scroller) the entry would not change. Control: a number row (DISPLAY_0001) gets
    exactly one expanded line and no card."""

    async def body(app, pilot, panel):
        names = defc["names"]
        await open_sheet(pilot, app, panel, names)
        grid = need(panel, GRID)
        await select_row(pilot, panel, names, "DISPLAY_0001")
        number_lines = expanded_lines(panel, names, "DISPLAY_0001")
        await select_row(pilot, panel, names, "ENUM_0001")
        start = expanded_lines(panel, names, "ENUM_0001")
        x0 = grid.scroll_x
        await pilot.press("right")
        await settle(pilot, 2)
        right = expanded_lines(panel, names, "ENUM_0001")
        x_right = grid.scroll_x
        await pilot.press("left")
        await settle(pilot, 2)
        left = expanded_lines(panel, names, "ENUM_0001")
        x_left = grid.scroll_x
        return number_lines, start, x0, right, x_right, left, x_left, grid.scrollable_content_region.width

    number_lines, start, x0, right, x_right, left, x_left, view = run(tmp_path, defc, body)
    # R-PE-DEF.108/4 (control): a number row has one expanded line and no frame
    assert len(number_lines) == 1 and not any(ch in number_lines[0] for ch in "╭╰"), number_lines
    # R-PE-DEF.108/1 + R-PE-DEF.33/1: the card, line by line, from the examples. CI-green inc-2 (R-PE-DEF.89):
    # the expanded object is painted to V cells (CTX-PE-DEF, max(G, V) = V), so a card line wider than the room
    # after the bar is cut by the cut rule (longest start, one `…`); was: the whole line on the 143-cell grid.
    room = view - cell_len("  ┊ ")
    card = [cut_to(EX[f"E.card.ENUM_0001.line{n}"].rstrip(), room) for n in range(4)]
    assert len(start) == 1 + len(card), (len(start), start)
    for want, got in zip(card, start[1:]):
        assert got.rstrip().endswith(want), (want, got)
    assert "(●) 1 IDLE" in start[2] and "↔ choose · enter stage" in start[3], start
    # R-PE-DEF.33/2 + /3: → chooses RUN, the grid does not scroll; ← chooses IDLE again
    assert "(●) 2 RUN" in right[2] and "(●) 1 IDLE" not in right[2], right
    assert "(●) 1 IDLE" in left[2] and "(●) 2 RUN" not in left[2], left
    assert x0 == x_right == x_left == 0, (x0, x_right, x_left)


def test_at_b103_i8b_7_mask_field_row_shows_the_bit_card(tmp_path: Path, defc) -> None:
    """AT-B103-I8B-7 (R-PE-DEF.108/2, reconciled for Variant F R-PF1-006): Selecting MASK_FIELD_0001
    shows the full 73-cell bit card once #v2_left_col clears 77 cols (at 160x54 where #v2_right_pane
    caps at max-width 68), and expands all 6 lines without crashing at 118x54."""

    async def body(app, pilot, panel):
        names = defc["names"]
        await open_sheet(pilot, app, panel, names)
        await select_row(pilot, panel, names, "MASK_FIELD_0001")
        return expanded_lines(panel, names, "MASK_FIELD_0001")

    lines_118 = run(tmp_path, defc, body, size=SIZE_118)
    assert len(lines_118) == 7, (len(lines_118), lines_118)
    assert "MASK_FIELD_0001" in lines_118[1], lines_118[1]
    for idx, label in ((2, "│ bit "), (3, "│ before "), (4, "│ mask "), (5, "│ after ")):
        assert label in lines_118[idx], (idx, label, lines_118[idx])
    lines = run(tmp_path, defc, body, size=(160, 54))
    card = [EX[f"B.card.MASK_FIELD_0001.line{n}"].rstrip() for n in range(6)]
    assert len(lines) == 1 + len(card), (len(lines), lines)
    cards = [line.rstrip() for line in lines[1:]]
    for n in (0, 3, 5):
        assert cards[n].endswith(card[n]), (n, card[n], cards[n])
    for n, label in ((1, "│ bit "), (2, "│ before "), (4, "│ after ")):
        assert label in cards[n], (n, label, cards[n])
        assert cards[n].endswith("│") and len(card[n]) == EX["B.card.MASK_FIELD_0001.width"], (n, cards[n])


# --------------------------------------------------------------------------- #
# AT-B103-I8B-8 — the filter icon, the formula bar width, a NaN row
# --------------------------------------------------------------------------- #


def test_at_b103_i8b_8_include_parameter_control_shows_the_filter_icon(tmp_path: Path, defc) -> None:
    """AT-B103-I8B-8 (R-PE-DEF.113/1 and /2). At 118×54 the Include parameter control of the filter row reads
    `▽ Pick`, so the operator sees it as the filter's action; at 80×24 every control of the filter row keeps a
    visible (non-zero) region, the icon not pushing one off the 80-cell row."""

    async def body(app, pilot, panel):
        await settle(pilot, 2)
        out = {}
        include = need(panel, INCLUDE, Button)
        out["label"] = str(include.label)
        out["regions"] = [
            (sel, need(panel, sel).region.width, need(panel, sel).region.height, need(panel, sel).region.right)
            for sel in FILTER_ROW
        ]
        out["panel_right"] = panel.region.right
        return out

    wide = run(tmp_path, defc, body, size=SIZE_118)
    narrow = run(tmp_path, defc, body, size=SIZE_80)
    assert wide["label"] == "▽ Pick", wide["label"]
    assert narrow["label"] == "▽ Pick", narrow["label"]
    assert len(narrow["regions"]) == 7, narrow["regions"]
    assert all(w > 0 and h > 0 for _, w, h, _ in narrow["regions"]), narrow["regions"]
    assert all(right <= narrow["panel_right"] for _, _, _, right in narrow["regions"]), narrow


@pytest.mark.parametrize("size", [SIZE_80, SIZE_118, SIZE_220], ids=["80x24", "118x54", "220x60"])
def test_at_b103_i8b_9_formula_bar_stays_inside_the_sheet_window_and_the_long_refusal_ends_in_an_ellipsis(
    tmp_path: Path, defc, size
) -> None:
    """AT-B103-I8B-9 (R-PE-DEF.95/1 ... /3, R-PE-DEF.41). Typing 300 `x` into the formula input of DISPLAY_0001
    shows a refusal tail that ends in `…`, and the formula bar is no wider than the sheet window at 80, 118 and
    220 columns, outside the scrolling grid (so it never has the grid's 143 cells and never scrolls away). The
    bar-outside-grid check is the part that needs the new scroller."""

    async def body(app, pilot, panel):
        names = defc["names"]
        await open_sheet(pilot, app, panel, names)
        grid, sheet, bar, tail = need(panel, GRID), need(panel, SHEET), need(panel, BAR), need(panel, TAIL)
        await select_row(pilot, panel, names, "DISPLAY_0001")
        await pilot.press("enter")
        await settle(pilot, 2)
        await pilot.press(*("x" * 300))
        await settle(pilot, 3)
        return {
            "inside_grid": grid in bar.ancestors,
            "bar_width": bar.region.width,
            "sheet_content_width": sheet.content_region.width,
            "bar_right": bar.region.right,
            "sheet_right": sheet.content_region.right,
            "tail": plain(tail),
        }

    out = run(tmp_path, defc, body, size=size)
    assert out["inside_grid"] is False, "the formula bar must sit outside the scrolling grid"
    assert out["bar_width"] <= out["sheet_content_width"], out
    assert out["bar_right"] <= out["sheet_right"], out
    assert out["tail"].rstrip().endswith("…"), out["tail"]


def test_at_b103_i8b_10_a_nan_current_value_paints_the_no_position_limits_cell_and_does_not_crash(
    tmp_path: Path, erased
) -> None:
    """AT-B103-I8B-10 (R-PE-DEF.114/1). DISPLAY_0001 read as a FLOAT32 word of erased flash (`FF FF FF FF`, current
    NaN) must not take the app down: the sheet paints the row and its Limits cell is the no-position form of the
    Definitions at the fitted Limits width (CI-green inc-2; was the V1 34-cell `L.cell.float32_erased`): `?` on
    track cell floor((t-1)/2), no `●`, `◆`, `◀` or `▶`, both while the row is selected and after the selection
    moved off it. On the base the track position of NaN is rounded and raises."""

    async def body(app, pilot, panel):
        names = erased["names"]
        await open_sheet(pilot, app, panel, names)
        selected_line = row_line(panel, names, "DISPLAY_0001")
        await select_row(pilot, panel, names, "ENUM_0001")
        unselected_line = row_line(panel, names, "DISPLAY_0001")
        return selected_line, unselected_line

    # CI-green inc-2 (R-PE-DEF.89, R-PE-DEF.104, R-PE-DEF.114): the V1 34-cell cell at a fixed offset is gone; the
    # Limits cell is the fitted column, read between its gutters in the painted header, and its expected text is
    # the no-position form of the Definitions built here for the painted width (limits -40 and 150 of the fixture).
    async def body_with_header(app, pilot, panel):
        selected_line, unselected_line = await body(app, pilot, panel)
        return plain(need(panel, BODY)).splitlines()[0], selected_line, unselected_line

    # Variant F (R-PF1-006): #v2_right_pane widens to 46% (capped at 68), so at 180x54 #v2_left_col
    # allocates >= 15 cells to Limits for the track form; 118x54 renders compact Limits without track markers.
    hdr_118, sel_118, unsel_118 = run(tmp_path, erased, body_with_header, size=SIZE_118)
    g118 = [i for i, ch in enumerate(hdr_118) if ch == "│"]
    assert len(g118) == 6 and hdr_118[g118[4] + 1 : g118[5]].strip() == "Limits", hdr_118
    for ln118 in (sel_118, unsel_118):
        lim118 = ln118[g118[4] + 1 : g118[5]]
        assert "DISPLAY_0001" in ln118 and "-40" in lim118 and "150" in lim118, (ln118, lim118)
        assert not any(g in lim118 for g in "●◆◀▶"), lim118
    header, selected_line, unselected_line = run(tmp_path, erased, body_with_header, size=(180, 54))
    gutters = [i for i, ch in enumerate(header) if ch == "│"]
    assert len(gutters) == 6, (header, "control: six columns, each closed by its gutter")
    start, end = gutters[4] + 1, gutters[5]
    assert header[start:end].strip() == "Limits", (header, start, end)
    width = end - start
    assert width >= 15, (width, "control: the Limits width takes the track form at 180 columns")
    assert erased["a2l"].read_text(encoding="utf-8").count("CM_DEF_LIN -40 150") == 1, "fixture limits moved"
    slot = 4 if width < 20 else 5 if width < 26 else 6
    track = width - 2 * slot - 2
    bar = ["├"] + ["─"] * (track - 2) + ["┤"]
    bar[(track - 1) // 2] = "?"
    want = "-40".rjust(slot) + " " + "".join(bar) + " " + "150".rjust(slot)
    for line in (selected_line, unselected_line):
        assert [i for i, ch in enumerate(line) if ch == "│"][:6] == gutters, (line, header, "row and header gutters")
        cell = line[start:end]
        assert cell == want, (cell, want)
        assert not any(g in cell for g in "●◆◀▶"), cell
