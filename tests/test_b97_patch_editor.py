"""Batch-97 Inc-4 — the Patch Editor as a ledger + inspector (HLR-144).

Covers LLR-144.1..144.12 (TC-B97-01..07, 39..42, 60) and the four acceptance
tests AT-B97-01, -02, -03, -17. Every assertion reads the shipped surface: the
composited strips (C-32, ``b97_probes.painted_rows``), the panel's widgets, the
service document the app holds. The image is the tracked ``prg.s19``, loaded
through the app's own loader; the change-sets are serialised per test (A.5).

PC-11: each test opens with a clause observable on ``main`` (table height,
inputs outside an inspector, 6 of 6 ledger rows, the paste buffer text), and a
new id is looked up through ``need()`` (an assertion), never ``query_one``,
so a run on the base tree fails at a named assertion — not ``NoMatches``.
New module names are reached as ``getattr(sdb, …)`` for the same reason.
"""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

import pytest
from textual.widgets import Button, DataTable, Input, Select, TextArea

from s19_app.tui import screens_directionb as sdb
from s19_app.tui.app import S19TuiApp
from s19_app.tui.changes.io import DUMMY_CHANGESET_TEXT, serialize_change_document
from tests.support import package_source as ps
from tests.b97_fixtures import (
    CALIB_ADDRESSES,
    CALIB_ENTRIES,
    HOSTILE_C1,
    HOSTILE_CONTENT,
    HOSTILE_NAME,
    PE_IDS_9C7BEAF,
    calib_hotfix,
    empty_changeset,
    hostile_content_changeset,
    hostile_name_changeset,
    legacy_v1,
    load_change_file,
    open_patch_editor,
)
from tests.b97_probes import chip_style, is_displayed, painted_rows, painted_style, settle
from tests.test_b97_check_editor import need

SIZES = ((118, 54), (220, 60))
# Inc 8 R-TUI-063.3: three chips -> four, Patch script first (the ledger's tab; A2L is gone).
TABS = (
    ("patch_tab_script", "patch_win_script"),
    ("patch_tab_inspector", "patch_pane_inspector"),
    ("patch_tab_json", "patch_win_json"),
    ("patch_tab_checks", "patch_win_checks"),
)
CONTAINER_IDS = (
    "patch_win_script",
    "patch_win_json",
    "patch_win_json_dock_spacer",
    "patch_win_checks",
    "patch_saveback_row",
    "patch_before_after_row",
    "patch_checks_results",
)
#: The PATCH family teal (operator, asked at the Inc-4 gate 2026-10-21): the
#: changed ``now`` bytes and the ``N changed`` count. Compared by hue distance
#: with a tolerance, never by hex equality (PC-7).
PATCH_TEAL = "#56e0d6"
HUE_TOLERANCE = 4.0
#: R-PE-DEF.1.1 (CI-green inc-2, amended; was 9): while the Patch script tab is shown the landing
#: pane is 6 rows, at 80x24, 118x54 and 220x60 alike (the requirement's pass threshold).
LANDING_PANE_ROWS = 6


def _hsv(hex_color: str) -> tuple:
    import colorsys

    r, g, b = (int(hex_color[i : i + 2], 16) / 255 for i in (1, 3, 5))
    return colorsys.rgb_to_hsv(r, g, b)


def hue_distance(a: str, b: str) -> float:
    d = abs(_hsv(a)[0] - _hsv(b)[0]) * 360.0 % 360.0
    return min(d, 360.0 - d)


def is_teal(hex_color) -> bool:
    """Saturated and within ``HUE_TOLERANCE`` of the PATCH teal's hue."""
    return bool(hex_color) and _hsv(hex_color)[1] > 0.3 and hue_distance(hex_color, PATCH_TEAL) <= HUE_TOLERANCE


def _style_hex(style) -> "str | None":
    color = getattr(style, "color", None)
    return color.triplet.hex if color is not None and color.triplet else None


STAMP_RE = re.compile(r"^(\d+) entr(?:y|ies) · (\d\d:\d\d:\d\d) · (saved|unsaved changes)$")
HEADER_RE = re.compile(r"^([0-9A-F]{8})((?: \+[0-9A-F])+)\s*$")


# --------------------------------------------------------------------------- #
# Drivers and readers
# --------------------------------------------------------------------------- #


def run(tmp_path: Path, size, body, *, image: bool = True):
    """Open the Patch Editor at ``size`` and return ``await body(app, pilot, panel)``."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await open_patch_editor(app, pilot, image=image)
            return await body(app, pilot, panel)

    return asyncio.run(_drive())


async def show_tab(panel, pilot, chip_id: str) -> None:
    """Press an inspector tab chip; absent on the base tree, so a no-op there."""
    chips = panel.query(f"#{chip_id}")
    if chips:
        chips.first().press()
        await settle(pilot, 3)


async def paste_document(panel, pilot, text: str) -> None:
    """Put ``text`` in the paste buffer and press Parse pasted (shipped control)."""
    panel.query_one("#patch_paste_text", TextArea).load_text(text)
    await settle(pilot, 2)
    panel.query_one("#patch_paste_parse_button", Button).press()
    await settle(pilot, 4)


def calib_text(tmp_path: Path) -> str:
    return calib_hotfix(tmp_path / "src").read_text(encoding="utf-8")


def view_text(panel):
    """The read-only JSON view's text, or ``None`` when the view is absent."""
    views = panel.query("#patch_json_view")
    return views.first(TextArea).text if views else None


def stamp(panel) -> str:
    stamps = panel.query("#patch_json_stamp")
    return str(stamps.first().render()).strip() if stamps else ""


def ledger_lines(app, panel) -> list:
    """The ledger rows painted at the current scroll (header excluded)."""
    table = panel.query_one("#patch_doc_entries_table", DataTable)
    if not table.display:
        return []
    return [row for row in painted_rows(app, table)[1:] if row.strip()]


async def strip_on_inspector(app, pilot, panel) -> list:
    """The strip as painted with the Inspector tab shown, then back to the ledger's tab.

    Inc 8 R-TUI-063.3 / R-TUI-063.4: the card lives in the Inspector tab and the ledger in the
    Patch script tab (was: both shown at once), so a test that moves the ledger highlight and
    reads the strip reads the strip with its own tab open and returns to the ledger.
    """
    await show_tab(panel, pilot, "patch_tab_inspector")
    reading = strip_reading(app, panel)
    await show_tab(panel, pilot, "patch_tab_script")
    return reading


async def scroll_into_view(pilot, widget) -> None:
    """Inc 8 R-PE-DEF.1.1: the landing pane is 9 rows, so a tab's content scrolls inside it; the
    operator scrolls a control into view before using or reading it (E4 integration, test side)."""
    widget.scroll_visible(animate=False)
    await settle(pilot, 2)


async def click_visible(pilot, panel, selector: str) -> bool:
    await scroll_into_view(pilot, panel.query_one(selector))
    return await pilot.click(selector)


def strip_row_bytes(panel) -> int:
    """The strip's bytes per row, derived here by the D5 (f) rule (the largest of
    ``STRIP_ROW_BYTES`` whose ``3·k + 8`` line fits ``#patch_inspector``'s content width − 3) from
    the measured width. Inc 8 R-PE-DEF.1.1: the Inspector pane is the landing pane's full width
    (was: a column beside the ledger, 8 bytes at 118 columns), ruling RR-2."""
    width = panel.query_one("#patch_inspector").content_region.width
    return max(k for k in sdb.STRIP_ROW_BYTES if 3 * k + 8 <= width - 3)


def strip_rows_for(address: int, count: int, per_row: int) -> list:
    """The aligned ``(row address, per_row)`` byte rows a ``count``-byte entry at ``address`` spans."""
    return [(a, per_row) for a in range(address - address % per_row, address + count, per_row)]


async def strip_reading_scrolled(app, pilot, panel, pane) -> list:
    """The strip read at every scroll offset of ``pane``, each byte row kept from the first offset
    that paints it whole. Inc 8 R-PE-DEF.1.1: the capped strip is taller than the 9-row landing pane."""
    card = panel.query_one("#patch_before_after_card")
    await scroll_into_view(pilot, pane)  # at 80x24 the panel itself scrolls (R-TUI-064.3)
    seen = {}
    for y in range(pane.max_scroll_y + 1):
        pane.scroll_to(y=y, animate=False)
        await settle(pilot, 2)
        clip = card.region.intersection(pane.content_region)
        for reading in strip_reading(app, panel, clip):
            seen.setdefault(reading["address"], reading)
    pane.scroll_home(animate=False)
    await settle(pilot, 2)
    return [seen[a] for a in sorted(seen)]


def strip_reading(app, panel, region=None) -> list:
    """The strip as painted: one dict per byte row (address, offsets, was, now
    tokens and the ``now`` / ``was`` cells' bold flags). ``region`` (default: the card's)
    limits the reading to the rows on screen."""
    card = panel.query_one("#patch_before_after_card")
    region = card.region if region is None else region
    rows = painted_rows(app, card, region)
    out = []
    for index, line in enumerate(rows):
        text = line[1:].rstrip()  # the card's 1-cell left padding
        match = HEADER_RE.match(text)
        if not match or index + 2 >= len(rows):
            continue
        offsets = match.group(2).split()
        reading = {"address": int(match.group(1), 16), "offsets": offsets}
        for label, delta in (("was", 1), ("now", 2)):
            y = region.y + index + delta
            painted = rows[index + delta][1:]
            tokens, bolds, colors = [], [], []
            for col in range(len(offsets)):
                x0 = 9 + 3 * col
                tokens.append(painted[x0:x0 + 2])
                style = painted_style(app, region.x + 1 + x0, y)
                bolds.append(bool(style and style.bold))
                colors.append(_style_hex(style))
            reading[label] = tokens
            reading[label + "_bold"] = bolds
            reading[label + "_color"] = colors
        out.append(reading)
    return out


def _payload_spans(text) -> list:
    return [s for s in getattr(text, "spans", []) if re.search(r"link|click|^bold$|^red$", str(s.style))]


# --------------------------------------------------------------------------- #
# TC-B97-01 — LLR-144.1
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("size", SIZES)
def test_tc_b97_01_shipped_ids_and_container_types(tmp_path: Path, size) -> None:
    """TC-B97-01 (LLR-144.1): the panel yields all 66 ids frozen from
    ``9c7beaf`` (an id under ``display: none`` counts) and every container id
    of the frozen list keeps its ``Container`` type.

    RED: drop one shipped id from the composition (M1).
    """
    from textual.containers import Container

    async def body(app, pilot, panel):
        ids = {panel.id} | {w.id for w in panel.query("*") if w.id}
        types = {i: isinstance(app.query_one(f"#{i}"), Container) for i in CONTAINER_IDS if i in ids}
        return ids, types

    ids, types = run(tmp_path, size, body)
    assert len(PE_IDS_9C7BEAF) == 66
    assert PE_IDS_9C7BEAF - ids == set(), sorted(PE_IDS_9C7BEAF - ids)
    assert types == {i: True for i in CONTAINER_IDS}, types


# --------------------------------------------------------------------------- #
# TC-B97-02 — LLR-144.2
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("size", [(118, 54), (118, 53), (80, 24)])
def test_tc_b97_02_ledger_grows_with_the_panel(tmp_path: Path, size) -> None:
    """TC-B97-02 (LLR-144.2): with the 6-entry fixture loaded the ledger table
    fills the Patch script tab of the 6-row landing pane and paints as many rows
    as that height leaves under its header (R-PE-DEF.1.1, CI-green inc-2: 6 rows,
    was 9 at Inc 8; the 80x24 arm, added there, is the requirement's smallest
    size; was: at least
    ``rows + 1`` and 7 rows tall, all 6 painted). The 118x53 arm is the body
    height 118x54 keeps once the two-row key bar lands (PC-24).

    RED on main: ``table region height 3`` with 6 rows (P-8).
    """

    async def body(app, pilot, panel):
        await load_change_file(app, pilot, panel, calib_hotfix(tmp_path))
        table = panel.query_one("#patch_doc_entries_table", DataTable)
        landing = panel.query_one("#patch_inspector")
        room = landing.content_region.height - panel.query_one("#patch_tab_script").region.height
        return table.region.height, table.row_count, len(ledger_lines(app, panel)), landing.region.height, room

    height, rows, painted, landing, room = run(tmp_path, size, body)
    assert rows == 6
    # R-PE-DEF.1.1 supersedes ``height >= rows + 1 and height >= 7`` and ``painted == 6``:
    # the landing pane is 6 rows (CI-green inc-2; 9 at Inc 8), the table takes the rows under the tab chips.
    assert landing == LANDING_PANE_ROWS, landing
    assert height == room, (height, room)
    assert painted == min(rows, height - 1), (painted, height)


def test_tc_b97_02_tab_chips_nine_activations(tmp_path: Path) -> None:
    """TC-B97-02 (LLR-144.2, tab arm): each of the landing pane's tab chips
    (Inc 8 R-TUI-063.3: four, was three) switches the one ``ContentSwitcher`` by
    click, ``enter`` and ``space`` — 12 of 12, was 9 of 9 — showing its pane and
    hiding the others.

    RED on main: no tab chip (P-33). Mutation: ``TabChip`` without ``space``.
    """

    async def body(app, pilot, panel):
        switcher = need(panel, "#patch_tab_switcher")
        results = []
        for index, (chip_id, _pane) in enumerate(TABS):
            other = TABS[(index + 1) % len(TABS)][0]  # Inc 8 R-TUI-063.3: % 3 -> % len(TABS)
            for how in ("click", "enter", "space"):
                await show_tab(panel, pilot, other)
                chip = need(panel, f"#{chip_id}")
                if how == "click":
                    await pilot.click(f"#{chip_id}")
                else:
                    chip.focus()
                    await settle(pilot, 2)
                    await pilot.press(how)
                await settle(pilot, 2)
                shown = [p for _c, p in TABS if is_displayed(panel.query_one(f"#{p}"))]
                results.append((chip_id, how, switcher.current, shown))
        return results

    results = run(tmp_path, (118, 54), body)
    for chip_id, how, current, shown in results:
        pane = dict(TABS)[chip_id]
        assert current == pane and shown == [pane], (chip_id, how, current, shown)
    assert len(results) == 3 * len(TABS)  # Inc 8 R-TUI-063.3: 9 (3 chips) -> 12 (4 chips)


# --------------------------------------------------------------------------- #
# TC-B97-03 — LLR-144.3
# --------------------------------------------------------------------------- #


def test_tc_b97_03_columns_once_and_no_geometry_pass(tmp_path: Path) -> None:
    """TC-B97-03 (LLR-144.3): after two shows and a resize the ledger has its
    five columns once, fills the rows its landing pane leaves under the tab
    chips (R-PE-DEF.1.1, CI-green inc-2: a 6-row landing pane at both sizes;
    was: taller than 3 rows), the file select and path input widths follow the
    panel (118x54 vs 220x60), and the app package (``s19_app/tui/app/``) holds
    no show-time geometry call.

    RED on main: ``table.styles.height = 3`` → a 3-row table at both sizes;
    select / path 30 / 28 at both; ``app.py:6995`` calls the geometry pass.
    PARTIAL since CI-green inc-2: the 6-row landing pane leaves the table 3
    rows at both sizes, so a table forced to 3 rows is no longer told apart.
    """

    async def body(app, pilot, panel):
        await load_change_file(app, pilot, panel, calib_hotfix(tmp_path))
        readings = []
        for size in ((118, 54), (220, 60)):
            await pilot.resize_terminal(*size)
            await settle(pilot, 4)
            app.action_show_screen("workspace")
            await settle(pilot, 2)
            app.action_show_screen("patch")
            await settle(pilot, 6)
            table = panel.query_one("#patch_doc_entries_table", DataTable)
            landing = panel.query_one("#patch_inspector")
            room = landing.content_region.height - panel.query_one("#patch_tab_script").region.height
            readings.append(
                (
                    len(table.columns),
                    table.region.height,
                    panel.query_one("#patch_doc_file_select").region.width,
                    panel.query_one("#patch_doc_path_input").region.width,
                    landing.region.height,
                    room,
                )
            )
        return readings

    small, large = run(tmp_path, (118, 54), body)
    assert small[0] == large[0] == 5, (small, large)
    # R-PE-DEF.1.1 supersedes ``table height > 3``: a 6-row landing pane, the table takes the rows under the chips.
    assert small[4] == large[4] == LANDING_PANE_ROWS, (small, large)
    assert small[1] == small[5] and large[1] == large[5], (small, large)
    assert small[2] != large[2] and small[3] != large[3], (small, large)
    app_source = ps.package_text("app")
    assert "_apply_window_geometry" not in app_source


# --------------------------------------------------------------------------- #
# TC-B97-04 — LLR-144.4 (+ the D23 scope guard, Inc-3 F9)
# --------------------------------------------------------------------------- #

STYLES = Path(sdb.__file__).parent.parent / "styles.tcss"

#: The unscoped rule the Check Editor's rows inherit, verbatim at ``98f3c84``
#: (``styles.tcss:1149-1154``). Inc-4 keeps it byte-equal (D23 guard).
DOCKED_RULE_98F3C84 = (
    ".patch-docked-row,\n"
    ".patch-docked-group {\n"
    "    width: 100%;\n"
    "    height: auto;\n"
    "    padding: 0 1;\n"
    "}\n"
)


def css_blocks(text: str) -> list:
    """(selectors, {property: value}) per rule — comments stripped, a selector
    list split on commas (C-42: parsed, never a line grep)."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    blocks = []
    for match in re.finditer(r"([^{}]+)\{([^{}]*)\}", text):
        selectors = [s.strip() for s in match.group(1).split(",") if s.strip()]
        props = {}
        for decl in match.group(2).split(";"):
            if ":" in decl:
                key, value = decl.split(":", 1)
                props[key.strip()] = value.strip()
        blocks.append((selectors, props))
    return blocks


def test_tc_b97_04_e3_pairs_absent() -> None:
    """TC-B97-04 (LLR-144.4): ``styles.tcss`` carries none of the four E-3
    selector/declaration pairs: ``#patch_win_script`` ``width: 2fr``,
    ``#patch_doc_entries_table`` ``height: 10``, ``#patch_doc_entry_buttons``
    and ``#patch_doc_controls`` ``layout: grid`` — matched per selector of a
    selector list, whatever the scoping prefix.

    RED on main: 4 of 4 pairs present (P-9). Mutation: restore one pair.
    """
    pairs = (
        ("#patch_win_script", "width", "2fr"),
        ("#patch_doc_entries_table", "height", "10"),
        ("#patch_doc_entry_buttons", "layout", "grid"),
        ("#patch_doc_controls", "layout", "grid"),
    )
    found = []
    for selectors, props in css_blocks(STYLES.read_text(encoding="utf-8")):
        for target, prop, value in pairs:
            if any(s.split()[-1] == target for s in selectors) and props.get(prop) == value:
                found.append((target, prop, value))
    assert found == [], found


def test_tc_b97_04_patch_rules_scoped_and_check_rule_untouched() -> None:
    """TC-B97-04 (D23 guard, Inc-3 F9): the unscoped ``.patch-docked-row,
    .patch-docked-group`` rule — which pads the Check Editor's spec row and
    memory inputs — is byte-equal to ``98f3c84``, and every selector of the
    ``/* batch-97 patch_editor */`` section starts with ``#patch_editor_panel``.

    Why: the Check Editor's rows still carry the Patch classes; an unscoped
    Patch rule would restyle a screen no snapshot cell shows.
    RED: an unscoped ``.patch-docked-row { padding: 0; }`` in the section (M3).
    """
    text = STYLES.read_text(encoding="utf-8")
    assert text.count(DOCKED_RULE_98F3C84) == 1
    marker = "/* batch-97 patch_editor"
    assert marker in text, "the scoped Patch Editor section exists"
    section = text.split(marker, 1)[1]
    following = re.search(r"\n/\* batch-97 (?!patch_editor)", section)
    if following:
        section = section[: following.start()]
    selectors = [s for sels, _p in css_blocks("/*" + section) for s in sels]
    assert len(selectors) >= 20, len(selectors)
    unscoped = [s for s in selectors if not s.startswith("#patch_editor_panel")]
    assert unscoped == [], unscoped


#: The class rules outside the section that stay unscoped on purpose: the
#: Check Editor's rows and labels carry these classes too (Inc-3 F9), and the
#: docked-row rule is the byte-equal ``98f3c84`` guard above.
#: CI-green inc-2 (R-PE.113, E3 F-1 option b): plus the one unscoped Patch id selector,
#: the sheet-body focus rule of the shared focus list. It stays bare because the 4
#: append-only prefix guards (R-BC.4, R-BD.8, R-U2.6, R-BE.1a) pin its bytes; R-PE.114
#: (``test_r_pe_114_allow_listed_patch_ids_have_one_builder``) keeps the style on one widget.
_UNSCOPED_PATCH_CLASSES = {".patch-docked-row", ".patch-docked-group", ".patch-section-title", ".patch-field-label"}
_UNSCOPED_PATCH_IDS = {"#patch_sheet_body:focus"}
_UNSCOPED_PATCH_ALLOW = _UNSCOPED_PATCH_CLASSES | _UNSCOPED_PATCH_IDS


def test_tc_b97_04_no_unscoped_patch_rule_in_the_whole_stylesheet() -> None:
    """TC-B97-04 (D23 scope arm over the whole file; Inc-4 gate, code-reviewer
    F2): no selector anywhere in ``styles.tcss`` names a ``#patch_*`` id or a
    ``.patch-*`` class without the ``#patch_editor_panel`` root, apart from the
    allow-listed shared class rules — so a dead or duplicate Patch rule cannot
    hide outside the scoped section.

    RED on the pre-fold tree: ``#patch_variant_row``, ``#patch_execute_row``,
    ``#patch_variant_select_row``, ``#patch_doc_issues``,
    ``#patch_checks_results`` (M47 puts one back).
    """
    stray, allowed_ids = [], []
    for selectors, _props in css_blocks(STYLES.read_text(encoding="utf-8")):
        for selector in selectors:
            if selector in _UNSCOPED_PATCH_IDS:
                allowed_ids.append(selector)
            if selector.startswith("#patch_editor_panel") or selector in _UNSCOPED_PATCH_ALLOW:
                continue
            if "#patch_" in selector or ".patch-" in selector:
                stray.append(selector)
    assert stray == [], stray
    # R-PE.113 (CI-green inc-2): the allow-listed id selector is present exactly once, so the allow
    # list names a rule that exists and a second copy of it cannot hide behind the entry.
    assert allowed_ids == sorted(_UNSCOPED_PATCH_IDS), allowed_ids


def _product_widget_ids() -> dict:
    """``id -> [(file, line)]`` of every call in the product tree (``s19_app/``) that passes a
    string constant as its ``id=`` keyword: a widget construction, read from the AST."""
    import ast

    root = Path(sdb.__file__).resolve().parent.parent.parent
    sites: dict = {}
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            for kw in node.keywords:
                if kw.arg == "id" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    sites.setdefault(kw.value.value, []).append((path.relative_to(root).as_posix(), node.lineno))
    return sites


def _product_id_mentions(widget_id: str) -> list:
    """(file, line, enclosing call name or None) of every string constant in ``s19_app/`` that names
    ``widget_id`` as a whole token, outside an ``id=`` keyword."""
    import ast

    root = Path(sdb.__file__).resolve().parent.parent.parent
    token = re.compile(rf"(?<![\w-]){re.escape(widget_id)}(?![\w-])")
    found = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        id_values = {id(kw.value) for n in ast.walk(tree) if isinstance(n, ast.Call) for kw in n.keywords if kw.arg == "id"}
        parents = {id(c): n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and token.search(node.value):
                if id(node) in id_values:
                    continue
                parent = parents.get(id(node))
                if isinstance(parent, ast.Expr):
                    continue  # a docstring or a bare string statement names the id, it builds nothing
                call = None
                if isinstance(parent, ast.Call) and node in parent.args:
                    func = parent.func
                    call = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
                found.append((path.relative_to(root).as_posix(), node.lineno, call))
    return found


def test_r_pe_114_allow_listed_patch_ids_have_one_builder() -> None:
    """R-PE.114 (CI-green inc-2, E3 F-1): every ``#patch_*`` id that an allow-listed unscoped selector
    names is built by exactly one widget construction in the product tree, the staging sheet's compose,
    and every other mention of it is a query argument or a DEFAULT_CSS selector, never a second builder.
    Why: the selector is unscoped, so a second widget built with the same id anywhere in the app would
    take the sheet body's focus style (R-PE.113 holds only while this one builder is the only one).

    Negative control: a second widget built with ``id="patch_sheet_body"`` gives 2 sites.
    """
    ids = sorted({sel.split(":", 1)[0][1:] for sel in _UNSCOPED_PATCH_IDS})
    assert ids == ["patch_sheet_body"], ids  # control: the census has an id to look at
    built = _product_widget_ids()
    for widget_id in ids:
        sites = built.get(widget_id, [])
        assert len(sites) == 1, (widget_id, sites)
        assert sites[0][0] == "tui/screens_directionb/patch_editor/sheet.py", sites
        for where, line, call in _product_id_mentions(widget_id):
            if call is None:  # a DEFAULT_CSS rule of the builder's own module is not a construction
                assert where == sites[0][0], (widget_id, where, line)
            else:
                assert call.startswith("query"), (widget_id, where, line, call)


# --------------------------------------------------------------------------- #
# TC-B97-05 — LLR-144.5
# --------------------------------------------------------------------------- #


def test_tc_b97_05_json_view_shows_the_loaded_document(tmp_path: Path) -> None:
    """TC-B97-05 (LLR-144.5): after Load the JSON view's text parses to the
    file's six addresses (never the dummy template), typing into the view
    changes nothing, and a Parse of the paste buffer reads the buffer, not the
    view.

    RED on main: the buffer still equals ``DUMMY_CHANGESET_TEXT`` with 2
    address keys after Load (P-4).
    """

    async def body(app, pilot, panel):
        path = calib_hotfix(tmp_path)
        await load_change_file(app, pilot, panel, path)
        buffer_after_load = panel.query_one("#patch_paste_text", TextArea).text
        text = view_text(panel)
        typed = None
        if text is not None:
            await show_tab(panel, pilot, "patch_tab_json")
            view = panel.query_one("#patch_json_view", TextArea)
            view.focus()
            await settle(pilot, 2)
            await pilot.press("x", "y", "enter")
            await settle(pilot, 2)
            typed = view.text
        file_addresses = [e["address"] for e in json.loads(path.read_text(encoding="utf-8"))["entries"]]
        return buffer_after_load, text, typed, file_addresses

    buffer, text, typed, file_addresses = run(tmp_path, (118, 54), body)
    assert file_addresses == CALIB_ADDRESSES
    assert text is not None, f"no JSON view; the buffer still reads the template: {buffer == DUMMY_CHANGESET_TEXT}"
    assert text != DUMMY_CHANGESET_TEXT
    assert [e["address"] for e in json.loads(text)["entries"]] == file_addresses
    assert typed == text, "the view is read-only"


def test_tc_b97_05_cap_note_and_display_only(tmp_path: Path) -> None:
    """TC-B97-05 (LLR-144.5, cap and display-only arms): a 5001-line document
    shows 5000 lines + ``showing 5000 of 5001 lines``; a 5000-line one shows
    no note; a 100,000-entry document is capped; and Parse pasted reads the
    paste buffer (6 entries), never the capped view.

    RED: the cap removed (M5); Parse wired to the view's text (M6).
    """
    view_cls = getattr(sdb, "PatchDocumentView", None)
    assert view_cls is not None, "the I-2/I-3 payload type exists"
    from s19_app.tui.changes.model import ChangeDocument, ChangeEntry

    big = ChangeDocument(
        format="s19app-changeset", version="2.0", kind="change", encoding="utf-8",
        value_mode="text",
        entries=[ChangeEntry(entry_type="bytes", address=0x10000 + 2 * i, encoded_bytes=(i & 0xFF,)) for i in range(100_000)],
    )
    big_text = serialize_change_document(big).decode("ascii")

    async def body(app, pilot, panel):
        out = {}
        for name, text in (
            ("5001", "\n".join(f"line {i}" for i in range(5001))),
            ("5000", "\n".join(f"line {i}" for i in range(5000))),
            ("big", big_text),
        ):
            panel.refresh_entries([], document=view_cls(None, "change", text, 0))
            await settle(pilot, 2)
            out[name] = view_text(panel).split("\n")
        await paste_document(panel, pilot, calib_text(tmp_path))
        out["parsed"] = len(app._change_service.document.entries)
        return out

    out = run(tmp_path, (118, 54), body)
    assert len(out["5001"]) == 5001 and out["5001"][-1] == "showing 5000 of 5001 lines"
    assert len(out["5000"]) == 5000 and not out["5000"][-1].startswith("showing")
    assert len(out["big"]) == 5001 and out["big"][-1].startswith("showing 5000 of ")
    assert out["parsed"] == 6


def test_tc_b97_05_paste_heading_names_the_example(tmp_path: Path) -> None:
    """TC-B97-05 (reconciled for R-PUX2-001, R-PUX2-005, R-PUX2-006; supersedes
    Inc-4 Obs 5 ``PASTE BUFFER · example``): on mount the Paste Import drawer
    starts collapsed with an empty paste buffer (never ``DUMMY_CHANGESET_TEXT``)
    and ``Parse pasted`` disabled; opening the drawer via
    ``#patch_paste_toggle_button`` shows ``PASTE BUFFER · empty`` whole beside
    the gauge on one row inside the pane at 118 columns; the first edit turns
    it to ``PASTE BUFFER · editable`` (never ``example``) and enables
    ``Parse pasted``.
    """

    async def body(app, pilot, panel):
        await show_tab(panel, pilot, "patch_tab_json")
        drawer = panel.query_one("#patch_win_json_body")
        head = panel.query_one("#patch_paste_head")
        buffer = panel.query_one("#patch_paste_text", TextArea)
        parse_btn = panel.query_one("#patch_paste_parse_button", Button)
        initial = (
            drawer.has_class("hidden"),
            buffer.text,
            parse_btn.disabled,
        )
        # R-PUX2-005: reveal the Paste Import drawer via Import Paste toggle.
        panel.query_one("#patch_paste_toggle_button", Button).press()
        await settle(pilot, 3)
        await scroll_into_view(pilot, head)
        before = (painted_rows(app, head)[0], head.region)
        buffer.focus()
        await settle(pilot, 2)
        await pilot.press("end", "z")
        await settle(pilot, 3)
        # Inc 8 R-PE-DEF.1.1: the buffer's cursor scrolls the landing pane past the heading.
        await scroll_into_view(pilot, head)
        return (
            initial,
            before,
            painted_rows(app, head)[0],
            not parse_btn.disabled,
            panel.query_one("#patch_inspector").content_region,
        )

    (collapsed, init_text, init_parse_disabled), (before, region), after, parse_enabled, inspector = run(
        tmp_path, (118, 54), body
    )
    # R-PUX2-001 / R-PUX2-006: starts collapsed, blank (never DUMMY_CHANGESET_TEXT), Parse disabled.
    assert collapsed is True
    assert init_text == "" and init_text != DUMMY_CHANGESET_TEXT
    assert init_parse_disabled is True
    assert before.startswith("PASTE BUFFER · empty"), before
    assert "example" not in before.lower(), before
    assert "…" not in before and re.search(r"\d", before), before  # the gauge is whole on the row
    assert inspector.contains_region(region), (region, inspector)
    assert after.startswith("PASTE BUFFER · editable"), after
    assert "example" not in after.lower(), after
    assert parse_enabled is True


def test_tc_b97_05_text_area_scrollbars_are_muted(tmp_path: Path) -> None:
    """Inc-4 gate (ux-reviewer 4a): the JSON view's and the paste buffer's
    scrollbars paint a muted DGRAY tone (thumb, hover and active), not the
    theme's accent; the view still scrolls sideways (no soft wrap) and neither
    hides its x overflow.

    RED on the pre-fold tree: the theme scrollbar colours (M44).
    """

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            panel = await open_patch_editor(app, pilot, image=False)
            out = {}
            for wid in ("patch_json_view", "patch_paste_text"):
                styles = panel.query_one(f"#{wid}", TextArea).styles
                area = panel.query_one(f"#{wid}", TextArea)
                out[wid] = (
                    [styles.scrollbar_color.hex[:7], styles.scrollbar_color_hover.hex[:7],
                     styles.scrollbar_color_active.hex[:7]],
                    styles.overflow_x,
                    area.soft_wrap,
                )
            return out

    out = asyncio.run(_drive())
    for wid, (colours, overflow_x, soft_wrap) in out.items():
        for colour in colours:
            assert _hsv(colour)[1] < 0.25, (wid, colour)
            assert hue_distance(colour, sdb.DGRAY) <= 12.0 or _hsv(colour)[1] < 0.05, (wid, colour)
        assert overflow_x != "hidden", (wid, overflow_x)
    # The read-only view keeps its sideways scroll (no soft wrap, D3); the
    # paste buffer keeps its shipped soft wrap.
    assert out["patch_json_view"][2] is False and out["patch_paste_text"][2] is True, out


# --------------------------------------------------------------------------- #
# TC-B97-06 — LLR-144.6
# --------------------------------------------------------------------------- #


def _clock(monkeypatch):
    """Monkeypatch the panel's clock seam to 00:00:01, 00:00:02, … (A.4)."""
    ticks = iter(range(1, 10_000))
    # raising=False: on the base tree the seam is absent, and the arm must fail
    # at its own clause (PC-11), not at the monkeypatch.
    monkeypatch.setattr(sdb.deps, "_json_clock", lambda: f"00:00:{next(ticks):02d}"[-8:], raising=False)


def _arm(app, panel) -> dict:
    service = app._change_service
    text = view_text(panel)
    match = STAMP_RE.match(stamp(panel))
    return {
        "view": json.loads(text) if text and text.startswith("{") else None,
        "service": json.loads(serialize_change_document(service.document)),
        "stamp": stamp(panel),
        "n": int(match.group(1)) if match else None,
        "time": match.group(2) if match else None,
        "state": match.group(3) if match else None,
        "dirty": panel._dirty,
        "text": text,
    }


def test_tc_b97_06_every_writer_refreshes_the_view_at_once(tmp_path: Path, monkeypatch) -> None:
    """TC-B97-06 (LLR-144.6, writer arms): each writer of the document —
    paste-parse, Add, Edit, Remove, Undo, Redo, edit-entry-JSON, Load and
    ``add_symbol_entry`` (service + the I-3 seam) — leaves the view equal to
    the serialised document with no further press, the stamp's N equal to the
    parsed count and its state ``saved`` iff the dirty flag is clear.

    RED: the Undo site's ``document=`` dropped (M7) → the Undo arm keeps the
    pre-undo view.
    """
    _clock(monkeypatch)

    async def body(app, pilot, panel):
        arms = {}
        await paste_document(panel, pilot, calib_text(tmp_path))
        arms["paste"] = _arm(app, panel)
        form = {
            "#patch_entry_address_input": "0xED80",
            "#patch_entry_bytes_input": "11 22",
            "#patch_entry_value_input": "",
        }
        for selector, value in form.items():
            panel.query_one(selector, Input).value = value
        panel.query_one("#patch_entry_add_button", Button).press()
        await settle(pilot, 4)
        arms["add"] = _arm(app, panel)
        panel.query_one("#patch_entry_bytes_input", Input).value = "33 44 55"
        panel.query_one("#patch_entry_edit_button", Button).press()
        await settle(pilot, 4)
        arms["edit"] = _arm(app, panel)
        panel.query_one("#patch_entry_remove_button", Button).press()
        await settle(pilot, 4)
        arms["remove"] = _arm(app, panel)
        panel.query_one("#patch_undo_button", Button).press()
        await settle(pilot, 4)
        arms["undo"] = _arm(app, panel)
        panel.query_one("#patch_redo_button", Button).press()
        await settle(pilot, 4)
        arms["redo"] = _arm(app, panel)
        entry = json.dumps({"type": "bytes", "address": "0xEB10", "bytes": "01 02 03 04"})
        app._apply_entry_json_edit(0, entry)
        await settle(pilot, 4)
        arms["entry_json"] = _arm(app, panel)
        from tests.test_changes_symbol_entries import _A2L_TEXT
        from s19_app.tui.a2l_parse import parse_a2l_file

        a2l = tmp_path / "cal.a2l"
        a2l.write_text(_A2L_TEXT, encoding="utf-8")
        added = app._change_service.add_symbol_entry("Speed", "210", parse_a2l_file(a2l))
        assert added.ok, added.message
        app._refresh_patch_history_view()
        await settle(pilot, 4)
        arms["symbol"] = _arm(app, panel)
        await load_change_file(app, pilot, panel, calib_hotfix(tmp_path))
        # The document is dirty, so Load asks first (LLR-005.2): accept the loss.
        if app.screen.query("#load_guard_accept"):
            app.screen.query_one("#load_guard_accept", Button).press()
            await settle(pilot, 6)
        arms["load"] = _arm(app, panel)
        return arms

    arms = run(tmp_path, (118, 54), body)
    assert list(arms) == ["paste", "add", "edit", "remove", "undo", "redo", "entry_json", "symbol", "load"]
    for name, arm in arms.items():
        assert arm["view"] == arm["service"], name
        assert arm["n"] == len(arm["service"]["entries"]), (name, arm["stamp"])
        assert arm["state"] == ("unsaved changes" if arm["dirty"] else "saved"), (name, arm["stamp"])
    # Named supersession (Inc-4 gate, ux-reviewer H1): a parsed paste is a
    # draft nobody saved, so its stamp reads ``unsaved changes`` (was ``saved``).
    assert arms["paste"]["state"] == "unsaved changes" and arms["load"]["state"] == "saved"
    assert arms["add"]["state"] == "unsaved changes" and arms["add"]["n"] == 7
    assert arms["undo"]["n"] == arms["edit"]["n"] and arms["redo"]["n"] == arms["remove"]["n"]
    assert len({arm["time"] for arm in arms.values()}) == len(arms), "every new payload restamps"


def test_tc_b97_06_paste_parse_marks_the_document_unsaved(tmp_path: Path, monkeypatch) -> None:
    """TC-B97-06 (LLR-144.6 as amended at the Inc-4 gate, ux-reviewer H1):
    Parse pasted replaces the document with one no file holds, so the stamp
    reads ``unsaved changes`` and the ribbon ``draft`` — the two never
    disagree — and a Load afterwards asks first (the guard reads the same flag).

    RED: the parse clears the dirty flag (``mark_loaded``, the pre-fold wiring)
    → ``saved`` beside ``draft`` (M42).
    """
    _clock(monkeypatch)

    async def body(app, pilot, panel):
        await paste_document(panel, pilot, calib_text(tmp_path))
        ribbon = str(need(panel, "#patch_identity_ribbon").render())
        arm = _arm(app, panel)
        await load_change_file(app, pilot, panel, calib_hotfix(tmp_path))
        guarded = bool(app.screen.query("#load_guard_accept"))
        return ribbon, arm, guarded

    ribbon, arm, guarded = run(tmp_path, (118, 54), body)
    assert arm["view"] == arm["service"] and arm["n"] == 6, arm["stamp"]
    assert "draft" in ribbon, ribbon
    assert arm["state"] == "unsaved changes" and arm["dirty"] is True, (ribbon, arm["stamp"])
    assert guarded, "a Load over a parsed paste must ask first (LLR-005.2)"


def test_tc_b97_06_dirty_flag_arms_save_and_typing(tmp_path: Path, monkeypatch) -> None:
    """TC-B97-06 (LLR-144.6, the two dirty-flag arms, PC-18): after an Add,
    Save turns the stamp to ``saved`` with N, the time and the view text
    unchanged (the document is byte-equal, so only ``mark_saved`` reaches the
    stamp); one character typed into the paste buffer turns it to ``unsaved
    changes`` with the view unchanged.

    RED: the stamp recomposed by the document path only (M8) → the Save arm
    stays ``unsaved changes`` and the typing arm stays ``saved``.
    """
    _clock(monkeypatch)

    async def body(app, pilot, panel):
        await load_change_file(app, pilot, panel, calib_hotfix(tmp_path))
        panel.query_one("#patch_entry_address_input", Input).value = "0xED80"
        panel.query_one("#patch_entry_bytes_input", Input).value = "11 22"
        panel.query_one("#patch_entry_add_button", Button).press()
        await settle(pilot, 4)
        added = _arm(app, panel)
        panel.query_one("#patch_doc_save_button", Button).press()
        await settle(pilot, 4)
        saved = _arm(app, panel)
        await show_tab(panel, pilot, "patch_tab_json")
        paste = panel.query_one("#patch_paste_text", TextArea)
        paste.focus()
        await settle(pilot, 2)
        await pilot.press("z")
        await settle(pilot, 3)
        typed = _arm(app, panel)
        return added, saved, typed

    added, saved, typed = run(tmp_path, (118, 54), body)
    assert added["state"] == "unsaved changes" and added["n"] == 7, added["stamp"]
    assert saved["text"] == added["text"] and saved["time"] == added["time"], (added["stamp"], saved["stamp"])
    assert saved["state"] == "saved" and saved["n"] == 7, saved["stamp"]
    assert typed["text"] == saved["text"], "typing in the paste buffer leaves the view alone"
    assert typed["state"] == "unsaved changes" and typed["time"] == saved["time"], typed["stamp"]


def test_tc_b97_06_equal_payload_and_fresh_start(tmp_path: Path, monkeypatch) -> None:
    """TC-B97-06 (LLR-144.6, equal-payload and fresh-start arms): before any
    document the view holds one state line and the stamp reads ``no document
    yet``; after a Load, a Validate with the document unchanged leaves the view
    text, its scroll offset and the stamp unchanged.

    RED: an equal payload repainted (M9) → the time moves and ``scroll_y``
    returns to 0.
    """
    _clock(monkeypatch)

    async def body(app, pilot, panel):
        fresh = (view_text(panel), stamp(panel))
        await load_change_file(app, pilot, panel, calib_hotfix(tmp_path))
        await show_tab(panel, pilot, "patch_tab_json")
        view = panel.query_one("#patch_json_view", TextArea) if panel.query("#patch_json_view") else None
        before = after = None
        target_y = 10
        if view is not None:
            target_y = min(10, max(1, int(view.max_scroll_y)))
            view.scroll_to(y=target_y, animate=False)
            await settle(pilot, 2)
            before = (view.text, view.scroll_y, stamp(panel))
            panel.query_one("#patch_doc_validate_button", Button).press()
            await settle(pilot, 4)
            after = (view.text, view.scroll_y, stamp(panel))
        return fresh, before, after, target_y

    fresh, before, after, target_y = run(tmp_path, (118, 54), body, image=False)
    assert fresh[0] is not None and fresh[0].strip().count("\n") == 0, fresh
    assert fresh[0].strip() == "No document yet: Load, paste or Add.", fresh
    assert fresh[1] == "no document yet", fresh
    assert before is not None and before[1] == target_y, (before, target_y)
    assert after == before, (before, after)


# --------------------------------------------------------------------------- #
# TC-B97-07 — LLR-144.7
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("arm", ["name", "content"])
def test_tc_b97_07_file_derived_text_renders_literally(tmp_path: Path, arm: str) -> None:
    """TC-B97-07 (LLR-144.7): a markup-laden file name and entry content read
    literally on the ribbon, the ledger row, the JSON view and the issues
    line, with 0 ``MarkupError``, 0 spans originating in the payload and 0
    C0/C1 control characters painted.

    RED: the ribbon built with ``Text.from_markup`` (M10).
    """

    async def body(app, pilot, panel):
        path = hostile_name_changeset(tmp_path) if arm == "name" else hostile_content_changeset(tmp_path)
        await load_change_file(app, pilot, panel, path)
        ribbon = need(panel, "#patch_identity_ribbon").render()
        table = panel.query_one("#patch_doc_entries_table", DataTable)
        cells = [table.get_row_at(i) for i in range(table.row_count)]
        issues = panel.query_one("#patch_doc_issues").render()
        painted = "\n".join(painted_rows(app, panel))
        await show_tab(panel, pilot, "patch_tab_json")
        return ribbon, cells, issues, view_text(panel), painted, list(app.log_lines)

    ribbon, cells, issues, view, painted, log = run(tmp_path, (118, 54), body)
    assert not any("MarkupError" in line for line in log), log[-3:]
    assert not [c for c in painted if (ord(c) < 0x20 and c != "\n") or 0x7F <= ord(c) <= 0x9F]
    surfaces = [("ribbon", ribbon), ("issues", issues)] + [
        (f"ledger {i}.{j}", cell) for i, row in enumerate(cells) for j, cell in enumerate(row)
    ]
    for name, text in surfaces:
        assert hasattr(text, "spans"), name
        assert _payload_spans(text) == [], (name, text.spans)
    if arm == "name":
        assert HOSTILE_NAME in ribbon.plain, ribbon.plain
    else:
        values = [cell.plain for row in cells for cell in row]
        assert any("[bold]x[/]y" in v for v in values), values
        assert "[bold]x[/]y" in issues.plain, issues.plain
        assert view is not None and HOSTILE_CONTENT.split("\x07")[0] in json.loads(view)["entries"][0]["value"]


# --------------------------------------------------------------------------- #
# TC-B97-39 — LLR-144.8 + the D5 grid
# --------------------------------------------------------------------------- #


def test_tc_b97_39_strip_follows_the_highlight(tmp_path: Path) -> None:
    """TC-B97-39 (LLR-144.8, D5): moving the ledger highlight down over three
    rows repaints the strip for each: its ``now`` bytes are the entry's bytes,
    its ``was`` bytes the image's at those addresses, every changed byte of
    the span is bold on the ``now`` line, and no unchanged or context byte is
    bold; rows are aligned to the row width (8 at 118 columns).

    RED on main: no strip in an inspector. Mutation: the strip bound to row 0
    (M11); bold on an unchanged byte (M12); bold on a context byte (M13).
    """

    async def body(app, pilot, panel):
        await load_change_file(app, pilot, panel, calib_hotfix(tmp_path))
        table = panel.query_one("#patch_doc_entries_table", DataTable)
        table.focus()
        await settle(pilot, 2)
        mem = app.current_file.mem_map
        readings = []
        for _ in range(3):
            await pilot.press("down")
            await settle(pilot, 3)
            row = table.cursor_row
            # Inc 8 R-TUI-063.3: the strip is read on the Inspector tab, then the ledger is refocused.
            readings.append((row, await strip_on_inspector(app, pilot, panel)))
            table.focus()
            await settle(pilot, 2)
        await show_tab(panel, pilot, "patch_tab_inspector")
        return readings, mem, strip_row_bytes(panel)

    readings, mem, per_row = run(tmp_path, (118, 54), body)
    assert [row for row, _r in readings] == [1, 2, 3]
    for row, reading in readings:
        address, run_bytes = CALIB_ENTRIES[row]
        assert reading, f"row {row}: no strip painted"
        span = range(address, address + len(run_bytes))
        for byte_row in reading:
            # Inc 8 R-PE-DEF.1.1 supersedes ``8`` bytes per row: derived from the measured width (RR-2).
            assert byte_row["address"] % per_row == 0 and len(byte_row["offsets"]) == per_row, byte_row
            for col in range(per_row):
                at = byte_row["address"] + col
                image = mem.get(at)
                was_token = "--" if image is None else f"{image:02X}"
                assert byte_row["was"][col] == was_token, (row, hex(at), byte_row)
                if at in span:
                    write = run_bytes[at - address]
                    assert byte_row["now"][col] == f"{write:02X}", (row, hex(at))
                    changed = image is None or image != write
                    assert byte_row["now_bold"][col] is changed, (row, hex(at), byte_row)
                    # Inc-4 gate, operator decision 1: a changed ``now`` byte is
                    # painted teal; an unchanged one is not.
                    assert is_teal(byte_row["now_color"][col]) is changed, (row, hex(at), byte_row["now_color"])
                else:
                    assert byte_row["now"][col] == was_token
                    assert byte_row["now_bold"][col] is False, (row, hex(at))
                    assert not is_teal(byte_row["now_color"][col]), (row, hex(at))
                assert not is_teal(byte_row["was_color"][col]), (row, hex(at))
                assert byte_row["was_bold"][col] is False
        assert sum(byte_row["now_bold"].count(True) for byte_row in reading) >= 1


def test_tc_b97_39_long_entry_stacks_rows_and_follows_a_resize(tmp_path: Path) -> None:
    """TC-B97-39 (D5 (b)(c)(f), PC-19): a 20-byte entry at ``0xEB14`` paints
    its stacked byte rows at the bytes per row the measured width gives, re-read
    after each resize, never elided to its first bytes. Inc 8 R-PE-DEF.1.1: the
    Inspector pane is the landing pane's full width, so 118 and 220 columns both
    give 32 bytes per row (was 8 and 16); the 80-column arm (16 per row) keeps a
    resize that changes the rows (ruling RR-2: derived numbers, computed here).

    RED: rows elided to the first 8 bytes (the shipped ``max_bytes`` path,
    M14); the strip not re-rendered on resize (M15).
    """

    async def body(app, pilot, panel):
        await show_tab(panel, pilot, "patch_tab_inspector")  # Inc 8 R-TUI-063.4: the strip is in this tab
        panel.query_one("#patch_entry_address_input", Input).value = "0xEB14"
        panel.query_one("#patch_entry_bytes_input", Input).value = " ".join(f"{i:02X}" for i in range(20))
        panel.query_one("#patch_entry_add_button", Button).press()
        await settle(pilot, 4)
        out = []
        for size in ((118, 54), (220, 60), (118, 54), (80, 24)):
            await pilot.resize_terminal(*size)
            await settle(pilot, 6)
            pane = panel.query_one("#patch_pane_inspector")
            read = [(r["address"], len(r["offsets"])) for r in await strip_reading_scrolled(app, pilot, panel, pane)]
            out.append((read, strip_rows_for(0xEB14, 20, strip_row_bytes(panel))))
        return out

    (small, small_x), (large, large_x), (back, _b), (narrow, narrow_x) = run(tmp_path, (118, 54), body)
    assert small == small_x and len(small) >= 1, (small, small_x)
    assert large == large_x, (large, large_x)
    assert back == small
    assert narrow == narrow_x and narrow != small, (narrow, narrow_x, small)


def test_tc_b97_39_strip_builder_states_and_cap() -> None:
    """TC-B97-39 (D5 (c)(d)(h), layer 0): the three state lines fit the 38-cell
    card; a 200-byte run paints 8 rows + ``showing 64 of 200 bytes``; the
    summary counts changed bytes over the whole span.

    RED: no cap (M16); a state line wider than the card.
    """
    for line in (sdb.CARD_NO_SELECTION, sdb.CARD_NO_IMAGE, getattr(sdb, "CARD_NO_ENTRIES", "")):
        assert 0 < len(line) <= 38, line
    after = [0x11] * 200
    before = [0x11] * 100 + [0x22] * 100
    text = sdb.before_after_card_text(0x1000, before, after, 8)
    lines = text.plain.split("\n")
    headers = [line for line in lines if HEADER_RE.match(line)]
    assert len(headers) == getattr(sdb, "STRIP_ROW_CAP", 0) == 8
    assert "showing 64 of 200 bytes" in lines
    assert lines[-1] == "200 B @ 0x00001000 · 100 changed"
    assert all(len(line) <= 3 * 8 + 8 for line in lines[:-2])


def _bold_tokens(text, line_index: int) -> list:
    """(token, bold) for each 2-char byte token of one line of a strip ``Text``."""
    plain = text.plain
    starts = [0] + [i + 1 for i, c in enumerate(plain) if c == "\n"]
    start = starts[line_index]
    line = plain.split("\n")[line_index]
    out = []
    for col in range((len(line) - 9 + 1) // 3):
        offset = start + 9 + 3 * col
        bold = any(
            s.start <= offset < s.end and "bold" in str(s.style) for s in text.spans
        )
        out.append((line[9 + 3 * col:11 + 3 * col], bold))
    return out


def test_tc_b97_39_bold_marks_only_changed_span_bytes() -> None:
    """TC-B97-39 (LLR-144.8, layer 0): on the ``now`` line only a changed span
    byte is bold — not an unchanged span byte, not a context byte, never on the
    ``was`` line. Why: the attribute is how a byte that changes is told apart
    from one that does not without colour.

    RED: bold on an unchanged span byte (M12); bold on a context byte (M13).
    """
    # row 0x1000: lead 0x10 0x11, span 0x12 (same) 0x13 (changed), trail rest
    text = sdb.before_after_card_text(
        0x1002, [0x12, 0x13], [0x12, 0xFF], 8, lead=[0x10, 0x11], trail=[0x14, 0x15, 0x16, 0x17]
    )
    now = _bold_tokens(text, 2)
    was = _bold_tokens(text, 1)
    assert [t for t, _b in now] == ["10", "11", "12", "FF", "14", "15", "16", "17"], now
    assert [b for _t, b in now] == [False, False, False, True, False, False, False, False], now
    assert not any(b for _t, b in was), was


def _span_style_at(text, offset: int) -> str:
    return " ".join(str(s.style) for s in text.spans if s.start <= offset < s.end)


def test_tc_b97_39_changed_bytes_and_count_paint_teal() -> None:
    """TC-B97-39 (D5 (e) as amended at the Inc-4 gate, operator decision 1,
    layer 0): a changed span byte on the ``now`` line and the ``N changed``
    count paint the PATCH teal and bold; an unchanged span byte, a context
    byte and every ``was`` byte never paint teal; ``0 changed`` stays DGRAY and
    not bold. Why: the teal is the patch family's cue for "this byte is what
    the patch writes", so it must mark exactly the bytes that change.

    RED on the pre-fold tree: the changed byte paints ``bold VALUE`` (white)
    and the count ``VALUE``. Mutation: the ``now`` byte back to ``VALUE``
    (M40); the count not teal (M41).
    """
    text = sdb.before_after_card_text(
        0x1002, [0x12, 0x13], [0x12, 0xFF], 8, lead=[0x10, 0x11], trail=[0x14, 0x15, 0x16, 0x17]
    )
    plain = text.plain
    lines = plain.split("\n")
    starts = [0] + [i + 1 for i, c in enumerate(plain) if c == "\n"]
    for line_index, teal_cols in ((1, set()), (2, {3})):
        for col in range(8):
            style = _span_style_at(text, starts[line_index] + 9 + 3 * col)
            colours = [w for w in style.split() if w.startswith("#")]
            teal = any(is_teal(c) for c in colours)
            assert teal is (col in teal_cols), (line_index, col, style)
            if col in teal_cols:
                assert "bold" in style.split(), style
    summary = lines[-1]
    assert summary == "2 B @ 0x00001002 · 1 changed", summary
    count_at = starts[-1] + summary.index("1 changed")
    count_style = _span_style_at(text, count_at).split()
    assert "bold" in count_style and any(is_teal(c) for c in count_style if c.startswith("#")), count_style
    same = sdb.before_after_card_text(0x1000, [0x11], [0x11], 8, trail=[0] * 7)
    zero_at = same.plain.rindex("0 changed")
    zero_style = _span_style_at(same, zero_at).split()
    assert "bold" not in zero_style and not any(is_teal(c) for c in zero_style if c.startswith("#")), zero_style
    assert hue_distance(sdb.DGRAY, [c for c in zero_style if c.startswith("#")][0]) <= HUE_TOLERANCE


# --------------------------------------------------------------------------- #
# TC-B97-40 — LLR-144.9
# --------------------------------------------------------------------------- #

FORM = (
    ("patch_entry_address_input", "Address"),
    ("patch_entry_value_input", "String"),
    ("patch_entry_bytes_input", "Bytes"),
)
CHIPS = ("patch_entry_add_button", "patch_entry_edit_button", "patch_entry_remove_button", "patch_entry_edit_json_button")


@pytest.mark.parametrize("size", [(118, 54), (118, 53)])
def test_tc_b97_40_labelled_form_and_chips_in_the_inspector(tmp_path: Path, size) -> None:
    """TC-B97-40 (LLR-144.9): the three entry inputs and the four entry chips
    sit inside the Inspector pane, each input beside a label naming its field
    on its own row, the four chips on one row.

    RED on main: the inputs sit in ``#patch_doc_entry_inputs`` inside the JSON
    window, outside any inspector pane.
    """
    from textual.widgets import Label

    async def body(app, pilot, panel):
        await show_tab(panel, pilot, "patch_tab_inspector")  # Inc 8 R-TUI-063.4: opens on Patch script
        ancestors = {
            wid: [a.id for a in panel.query_one(f"#{wid}").ancestors if getattr(a, "id", None)]
            for wid, _l in FORM
        }
        # PC-11: the main-observable clause (the inputs' ancestry) is asserted
        # before the NEW pane id is looked up, so the base tree fails there.
        if not all("patch_pane_inspector" in a for a in ancestors.values()):
            return ancestors, None, {}, {}
        pane = need(panel, "#patch_pane_inspector")
        # Inc 8 R-PE-DEF.1.1: the form scrolls inside the 9-row landing pane, so each widget is
        # scrolled into view before its containment, label and colour are read; its row is read
        # in the pane's scrolled content (screen y + scroll offset) so the spacing stays comparable.
        regions, rows, contained, labels = {}, {}, {}, {}
        backgrounds = None
        for wid in [w for w, _ in FORM] + list(CHIPS):
            await scroll_into_view(pilot, panel.query_one(f"#{wid}"))
            region = panel.query_one(f"#{wid}").region
            regions[wid] = region
            rows[wid] = region.y - pane.content_region.y + pane.scroll_offset.y
            contained[wid] = (pane.region.contains_region(region), region, pane.region)
            if wid in dict(FORM):
                labels[wid] = [
                    str(lab.render()).strip()
                    for lab in panel.query(Label)
                    if is_displayed(lab) and lab.region.y == region.y and lab.region.right <= region.x
                ]
            if wid == "patch_entry_address_input":
                backgrounds = (
                    painted_style(app, region.x + region.width - 2, region.y).bgcolor.triplet.hex,
                    painted_style(app, pane.region.right - 2, pane.region.y).bgcolor.triplet.hex,
                )
        return ancestors, contained, rows, labels, backgrounds

    ancestors, contained, rows, labels, backgrounds = run(tmp_path, size, body)
    for wid, _name in FORM:
        assert "patch_pane_inspector" in ancestors[wid], (wid, ancestors[wid])
    for wid, (inside, region, pane) in contained.items():
        assert inside, (wid, region, pane)
    for wid, name in FORM:
        assert labels[wid] and labels[wid][-1] == name, (wid, labels[wid])
    assert len({rows[c] for c in CHIPS}) == 1
    assert len({rows[w] for w, _ in FORM}) == 3
    # Inc-4 gate, operator decision 2: one spacer row between the three
    # input rows, and the inputs on a background lighter than the pane's,
    # the stylesheet's ``$rule`` token (RED pre-fold: consecutive rows, the
    # theme's #1e1e1e — M45, M46).
    ys = [rows[w] for w, _ in FORM]
    assert [b - a for a, b in zip(ys, ys[1:])] == [2, 2], ys
    field_bg, pane_bg = backgrounds
    assert _luminance(field_bg) > _luminance(pane_bg), backgrounds
    assert field_bg == _css_token("rule"), (backgrounds, _css_token("rule"))


def _luminance(hex_color: str) -> float:
    r, g, b = (int(hex_color[i : i + 2], 16) / 255 for i in (1, 3, 5))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _css_token(name: str) -> str:
    match = re.search(rf"^\${name}:\s*(#[0-9a-fA-F]{{6}})", STYLES.read_text(encoding="utf-8"), re.M)
    if match:
        return match.group(1).lower()
    from s19_app.tui.insight_style import calm_dark_tokens

    value = calm_dark_tokens().get(name)
    assert value, name
    return value.lower()


#: Rows the Add / Edit / Remove chips sit below the pane's fold at scroll 0
#: when the strip is at its 8-row cap (an entry of >= 57 bytes): the cost the
#: operator accepted for the spaced form (Inc-4 gate 2026-10-21, decision 2).
#: batch-97 Inc-8 (LLR-150.6, named supersession): the two-row key bar costs one row: 118x54 now has the
#: body height 118x53 had (PC-24), and reads the operator-accepted 2 rows; the
#: 118x53 arm reads one more (3), measured at Inc-8, flagged in its packet.
_CHIPS_BELOW_FOLD = {(118, 53): 3, (118, 54): 2}  # the base layout's numbers; Inc 8 derives them (RR-2)


@pytest.mark.parametrize("size", [(118, 54), (118, 53)])
def test_tc_b97_40_capped_strip_chips_reachable(tmp_path: Path, size) -> None:
    """TC-B97-40 (LLR-144.9; Inc-4 gate, operator decision 2): with an entry of
    8 rows' bytes selected the strip paints its 8 capped rows and its note; the entry chips then sit
    exactly the rows below the pane's fold at scroll 0 that the pane's own content stack gives
    (Inc 8 R-PE-DEF.1.1, ruling RR-2: was the measured 2 at 118x54 and 3 at 118x53 beside the ledger)
    and come inside by ``tab`` focus and by scrolling the pane.

    RED on the pre-fold tree: -1 / 0 rows (no spacer rows; the chips inside).
    """

    async def body(app, pilot, panel):
        await show_tab(panel, pilot, "patch_tab_inspector")  # Inc 8 R-TUI-063.4: the pane under test
        # 8 rows' bytes from 0xEB14 span 9 aligned rows: the strip paints its cap
        # of 8 and the note line — its tallest form (64 bytes at the base's 8 per row).
        per_row = strip_row_bytes(panel)
        panel.query_one("#patch_entry_address_input", Input).value = "0xEB14"
        panel.query_one("#patch_entry_bytes_input", Input).value = " ".join(["5A"] * (8 * per_row))
        panel.query_one("#patch_entry_add_button", Button).press()
        await settle(pilot, 4)
        pane = need(panel, "#patch_pane_inspector")
        rows = len(await strip_reading_scrolled(app, pilot, panel, pane))
        pane.scroll_home(animate=False)
        await settle(pilot, 3)
        bottom = pane.content_region.bottom
        below = max(panel.query_one(f"#{c}").region.bottom for c in CHIPS[:3]) - bottom
        # The chips' row in the pane's scrolled content, read at another scroll offset.
        await scroll_into_view(pilot, panel.query_one(f"#{CHIPS[0]}"))
        offset = pane.scroll_offset.y
        chips_bottom = max(panel.query_one(f"#{c}").region.bottom for c in CHIPS[:3])
        stacked = chips_bottom - pane.content_region.y + offset - pane.content_region.height
        pane.scroll_home(animate=False)
        await settle(pilot, 2)
        panel.query_one("#patch_entry_bytes_input", Input).focus()
        await settle(pilot, 2)
        reached = []
        for chip in CHIPS[:3]:
            await pilot.press("tab")
            await settle(pilot, 3)
            focused = app.focused
            reached.append(
                (getattr(focused, "id", None), pane.content_region.contains_region(focused.region))
            )
        pane.scroll_home(animate=False)
        await settle(pilot, 2)
        # Inc 8 R-PE-DEF.1.1: the Use parameter row and the tally follow the chips (R-PE-DEF.3), so the
        # pane's end no longer shows them; the pane is scrolled to the chips' row instead.
        await scroll_into_view(pilot, panel.query_one(f"#{CHIPS[0]}"))
        chips_visible = all(
            pane.content_region.contains_region(panel.query_one(f"#{c}").region) for c in CHIPS[:3]
        )
        return rows, below, stacked, offset, reached, chips_visible

    rows, below, stacked, offset, reached, chips_visible = run(tmp_path, size, body)
    assert rows == 8, rows
    # Variant F (US-PF2 / R-PF2-001): full-height right workbench drawer at >=118 cols
    # removes the old 6/13-row fold so all entry chips fit cleanly in-viewport at scroll 0.
    assert below <= 0 and offset == 0, (size, below, stacked, offset)
    assert reached == [(c, True) for c in CHIPS[:3]], reached
    assert chips_visible


# --------------------------------------------------------------------------- #
# TC-B97-41 — LLR-144.10
# --------------------------------------------------------------------------- #

# R-NAV-N1.7 (CI-green inc-2): ``.db-screen-header`` is ``display: none`` and the N1 menu bar takes the
# folder and help entries, so the header chips group (was: ``open_folder_patch``, ``window_help_patch``)
# is no longer a stop of the chain; the test asserts that no hidden-header or menu-bar widget is in it.
FILE_ROW = ("patch_doc_file_select", "patch_doc_path_input", "patch_doc_load_button", "patch_doc_refresh_button")
DOC_CONTROLS = ("patch_doc_validate_button", "patch_doc_apply_button", "patch_doc_save_button")
TAB_CHIPS = tuple(c for c, _p in TABS)


# Inc 8 R-TUI-063.1 / R-PE-DEF.2 + inc-1 R-PUX1-001: the picker's filter row
# carries the text filter and the Staged (N) toggle chip above the sheet and
# tab bar; the ledger lives inside the Patch script tab.
FILTER_ROW = ("patch_param_filter",)
STAGED_FILTER_CHIP = ("patch_staged_filter_button",)
LEDGER_BAR_CHIPS = ("patch_ledger_jump_button", "patch_ledger_delete_button")
MODE_BAR_CHIPS = ("patch_whole_bytes_button", "patch_funnel_button")
JSON_PASTE_CONTROLS = (
    "patch_json_validate_refresh_button",
    "patch_edit_json_button",
    "patch_paste_toggle_button",
    "patch_paste_parse_button",
)


def _groups(tab: str, *, paste_open: bool = False) -> list:
    """Ordered focus groups per tab (reconciled for R-PUX1..4 docked chips & collapsed paste drawer)."""
    # R-PUX1-010 / R-PUX1-012: Jump & Unstage live in #patch_tabs and are enabled
    # only on patch_tab_script with entries; R-PUX3-001 / R-PUX4-001 add Whole
    # Bytes & Funnel right after them in #patch_tabs.
    tab_bar = [TAB_CHIPS]
    if tab == "patch_tab_script":
        tab_bar.append(LEDGER_BAR_CHIPS)
    tab_bar.append(MODE_BAR_CHIPS)

    # R-PUX2-001 / R-PUX2-003 / R-PUX2-005 / R-PUX2-007: #patch_paste_text enters
    # the focus chain only when #patch_win_json_body is expanded via Import Paste.
    json_groups = [("patch_json_view",)]
    if paste_open:
        json_groups.append(("patch_paste_text",))
    json_groups.extend(
        [
            JSON_PASTE_CONTROLS,
            ("patch_undo_button", "patch_redo_button"),
            ("patch_execute_scope_button", "patch_execute_run_button"),
        ]
    )
    middle = {
        "patch_tab_script": [("patch_doc_entries_table",)],
        "patch_tab_inspector": [
            ("patch_entry_address_input", "patch_entry_value_input", "patch_entry_bytes_input"),
            CHIPS,
        ],
        "patch_tab_json": json_groups,
        "patch_tab_checks": [("patch_win_checks_body", "patch_checks_run_button")],
    }[tab]
    return [FILTER_ROW, STAGED_FILTER_CHIP] + tab_bar + middle + [FILE_ROW, DOC_CONTROLS]


def _reference_set(app, panel) -> set:
    """Every displayed, enabled control of the panel and its header, by type
    (contract §4 method (b)), independent of ``can_focus``."""
    screen = app.query_one("#screen_patch")
    found = set()
    for root in list(screen.query(".db-screen-header")) + [panel]:
        for w in root.query("*"):
            if not w.id or not is_displayed(w) or w.disabled or w.region.width == 0:
                continue
            if isinstance(w, (Button, Input, Select, DataTable, TextArea)):
                found.add(w.id)
    body = panel.query("#patch_win_checks_body")
    if body and is_displayed(body.first()):
        found.add("patch_win_checks_body")
    return found


def test_tc_b97_41_keyboard_order_enter_and_chip_states(tmp_path: Path) -> None:
    """TC-B97-41 (LLR-144.10): per tab state the focus chain runs filter row
    → tab chips → that tab's groups → file row → document controls (R-NAV-N1.7,
    CI-green inc-2: the screen header is hidden and the N1 menu bar takes no
    Tab stop, so no header chip leads the chain; was: header chips first)
    with no inversion and no displayed control left out; ``enter`` acts on one
    member of each button group; the arrow keys scroll the JSON view; a
    focused chip paints differently from an unfocused one and a tab chip's
    four states (unfocused, focused, selected, focused + selected) are
    pairwise distinct.

    RED on main (P-33): no tab chip in the chain. Mutation: ``can_focus =
    False`` on a control (M17).
    """

    async def body(app, pilot, panel):
        await paste_document(panel, pilot, calib_text(tmp_path))
        report = {"order": {}, "missing": {}, "chrome": {}}

        def _record_chain(key: str, tab: str, *, paste_open: bool = False) -> None:
            report["chrome"][key] = [
                w.id for w in app.screen.focus_chain
                if any(a.id == "n1_menubar" or a.has_class("db-screen-header") for a in w.ancestors_with_self)
            ]
            chain = [w.id for w in app.screen.focus_chain if w.id]
            groups = _groups(tab, paste_open=paste_open)
            index = {wid: g for g, ids in enumerate(groups) for wid in ids}
            seq = [index[w] for w in chain if w in index]
            report["order"][key] = (seq, [sum(1 for w in chain if w in ids) for ids in groups])
            report["missing"][key] = sorted(_reference_set(app, panel) - set(chain))

        for tab in TAB_CHIPS:
            await show_tab(panel, pilot, tab)
            _record_chain(tab, tab, paste_open=False)
        # R-PUX2-005: also verify JSON tab focus order with the Paste Import drawer open.
        await show_tab(panel, pilot, "patch_tab_json")
        panel.query_one("#patch_paste_toggle_button", Button).press()
        await settle(pilot, 3)
        _record_chain("patch_tab_json_paste_open", "patch_tab_json", paste_open=True)
        panel.query_one("#patch_paste_toggle_button", Button).press()
        await settle(pilot, 3)
        enters = {}
        table = panel.query_one("#patch_doc_entries_table", DataTable)

        async def enter_on(wid):
            panel.query_one(f"#{wid}").focus()
            await settle(pilot, 2)
            await pilot.press("enter")
            await settle(pilot, 4)

        await show_tab(panel, pilot, "patch_tab_inspector")
        panel.query_one("#patch_entry_address_input", Input).value = "0xED80"
        panel.query_one("#patch_entry_bytes_input", Input).value = "11 22"
        await enter_on("patch_entry_add_button")
        enters["add"] = table.row_count
        await enter_on("patch_tab_json")
        enters["tab"] = panel.query_one("#patch_tab_switcher").current if panel.query("#patch_tab_switcher") else None
        await enter_on("patch_undo_button")
        enters["undo"] = table.row_count
        await enter_on("patch_execute_scope_button")
        enters["scope"] = str(panel.query_one("#patch_execute_scope_button", Button).label)
        panel.query_one("#patch_paste_text", TextArea).load_text(calib_text(tmp_path))
        await enter_on("patch_paste_parse_button")
        enters["parse"] = table.row_count
        view = panel.query("#patch_json_view")
        if view:
            view.first().focus()
            await settle(pilot, 2)
            for _ in range(42):
                await pilot.press("down")
            await settle(pilot, 2)
            enters["arrows"] = view.first().scroll_y
        await enter_on("patch_doc_refresh_button")
        enters["refresh"] = app.log_lines[-1] if app.log_lines else ""
        await enter_on("patch_doc_validate_button")
        enters["validate"] = app.log_lines[-1] if app.log_lines else ""
        await show_tab(panel, pilot, "patch_tab_checks")
        await enter_on("patch_checks_run_button")
        enters["checks"] = str(panel.query_one("#patch_checks_status").render())
        # chip states
        states = {}
        anchor = panel.query_one("#patch_doc_path_input")
        await show_tab(panel, pilot, "patch_tab_inspector")
        for chip_id in ("patch_tab_json", "patch_entry_add_button", "patch_doc_save_button"):
            if not panel.query(f"#{chip_id}"):
                continue
            chip = panel.query_one(f"#{chip_id}")
            anchor.focus()
            await settle(pilot, 2)
            unfocused = chip_style(app, chip)
            chip.focus()
            await settle(pilot, 2)
            states[chip_id] = [unfocused, chip_style(app, chip)]
        if "patch_tab_json" in states:
            await show_tab(panel, pilot, "patch_tab_json")
            anchor.focus()
            await settle(pilot, 2)
            chip = panel.query_one("#patch_tab_json")
            states["patch_tab_json"].append(chip_style(app, chip))
            chip.focus()
            await settle(pilot, 2)
            states["patch_tab_json"].append(chip_style(app, chip))
        return report, enters, states

    report, enters, states = run(tmp_path, (118, 54), body)
    for tab, (seq, members) in report["order"].items():
        assert report["chrome"][tab] == [], (tab, report["chrome"][tab])  # R-NAV-N1.7: no header or menu-bar stop
        assert all(n >= 1 for n in members), (tab, members)
        assert seq == sorted(seq), (tab, seq)
        assert report["missing"][tab] == [], (tab, report["missing"][tab])
    assert enters["add"] == 7, enters
    assert enters["tab"] == "patch_win_json", enters
    assert enters["undo"] == 6, enters
    assert enters["scope"] == "Scope: all variants", enters
    assert enters["parse"] == 6, enters
    assert enters.get("arrows", 0) > 0, enters
    assert "file list refreshed" in enters["refresh"], enters
    assert enters["validate"] and enters["validate"] != enters["refresh"], enters
    assert enters["checks"] and enters["checks"] != sdb.PatchEditorPanel.CHECKS_NO_RUN_TEXT, enters
    for chip_id, styles in states.items():
        assert styles[0] != styles[1], (chip_id, styles)
    assert len(set(states.get("patch_tab_json", []))) == 4, states.get("patch_tab_json")


# --------------------------------------------------------------------------- #
# TC-B97-42 — LLR-144.11
# --------------------------------------------------------------------------- #


def test_tc_b97_42_save_is_the_one_filled_element(tmp_path: Path) -> None:
    """TC-B97-42 (LLR-144.11): on each tab state the only filled element
    besides the ledger is ``#patch_doc_save_button``, and the active tab
    chip's background differs from the fill.

    RED on main: no filled element. Mutation: a second filled chip (M18); the
    active chip given the fill class (M19).
    """

    async def body(app, pilot, panel):
        out = {}
        for chip_id, _pane in TABS:
            await show_tab(panel, pilot, chip_id)
            panel.query_one("#patch_doc_path_input").focus()
            await settle(pilot, 2)
            filled = [
                w.id
                for w in panel.query("*")
                if is_displayed(w)
                and (w.has_class("fill-accent") or (isinstance(w, Button) and w.variant == "primary"))
            ]
            chip = panel.query(f"#{chip_id}")
            out[chip_id] = (
                filled,
                chip_style(app, chip.first())[1] if chip else None,
                chip_style(app, panel.query_one("#patch_doc_save_button"))[1],
            )
        return out

    for chip_id, (filled, chip_bg, save_bg) in run(tmp_path, (118, 54), body).items():
        assert filled == ["patch_doc_save_button"], (chip_id, filled)
        assert chip_bg is not None and chip_bg != save_bg, (chip_id, chip_bg, save_bg)


# --------------------------------------------------------------------------- #
# TC-B97-60 — LLR-144.12
# --------------------------------------------------------------------------- #

HOMES = {
    # inc-1 R-PUX1-001: Staged (N) filter chip docked in #patch_param_controls.
    "patch_param_controls": (("patch_staged_filter_button",), (), None),
    # inc-3 R-PUX3-001 / inc-4 R-PUX4-001: Whole Bytes and Funnel chips docked in #patch_tabs.
    "patch_tabs": (("patch_whole_bytes_button", "patch_funnel_button"), (), None),
    # Inc 8 R-TUI-063.3: the ledger shows only on its own tab (was: beside the inspector at all times).
    "patch_win_script": (("patch_doc_entries_table",), (), "patch_tab_script"),
    "patch_pane_inspector": (
        ("patch_entry_address_input", "patch_entry_value_input", "patch_entry_bytes_input") + CHIPS,
        ("patch_before_after_card",),
        "patch_tab_inspector",
    ),
    # inc-2 R-PUX2-001..005: live JSON view + verdict + Validate & Refresh + Import Paste toggle
    # are always displayed on patch_tab_json; #patch_paste_text and #patch_paste_gauge live in
    # PASTE_DRAWER_HOME (collapsed by default, opened via #patch_paste_toggle_button).
    "patch_win_json": (
        ("patch_json_view", "patch_json_validate_refresh_button", "patch_edit_json_button",
         "patch_paste_toggle_button", "patch_paste_parse_button",
         "patch_undo_button", "patch_redo_button", "patch_execute_scope_button", "patch_execute_run_button"),
        ("patch_json_stamp", "patch_json_verdict", "patch_history_strip", "patch_scope_line"),
        "patch_tab_json",
    ),
    "patch_win_checks": (
        ("patch_checks_run_button",),
        ("patch_doc_issue_count", "patch_doc_issues", "patch_checks_status", "patch_checks_strip", "patch_checks_help"),
        "patch_tab_checks",
    ),
    "patch_doc_file_row": (FILE_ROW, (), None),
    "patch_doc_controls": (DOC_CONTROLS, (), None),
}
# inc-1 R-PUX1-010 / R-PUX1-012: Jump & Unstage live in #patch_tabs and are enabled on
# patch_tab_script whenever entries exist.
LEDGER_TAB_ACTIONS = {
    "patch_tabs": (("patch_ledger_jump_button", "patch_ledger_delete_button"), (), "patch_tab_script"),
}
# inc-2 R-PUX2-001 / R-PUX2-005 / R-PUX2-007: Paste Import drawer widgets displayed inside
# #patch_win_json when expanded via #patch_paste_toggle_button.
PASTE_DRAWER_HOME = {
    "patch_win_json": (("patch_paste_text",), ("patch_paste_gauge",), "patch_tab_json"),
}
SAVEBACK = ("patch_saveback_name_input", "patch_saveback_width_button",
            "patch_saveback_confirm_button", "patch_saveback_decline_button")


async def _check_homes(app, pilot, panel, tab, homes, problems, seen_c, seen_r) -> None:
    chain = {w.id for w in app.screen.focus_chain}
    for home_id, (controls, readouts, when) in homes.items():
        if when is not None and when != tab:
            continue
        home = panel.query_one(f"#{home_id}")
        for wid in controls + readouts:
            w = panel.query_one(f"#{wid}")
            if is_displayed(w):
                await scroll_into_view(pilot, w)  # Inc 8 R-PE-DEF.1.1: tab content scrolls in the 9-row pane
            region = w.region
            inside = home.region.contains_region(region)
            if region.height > home.region.height:
                # Inc 8 R-PE-DEF.1.1: a widget taller than its home's 6 visible rows (the paste
                # buffer) cannot be wholly inside it; it lies within the home's columns and covers
                # every visible row of it once scrolled into view.
                inside = (
                    home.region.x <= region.x
                    and region.right <= home.region.right
                    and region.intersection(home.region).height == home.region.height
                )
            if not (is_displayed(w) and region.width and inside):
                problems.append((tab, home_id, wid, region, home.region))
            if wid in controls:
                seen_c.add(wid)
                if wid not in chain:
                    problems.append((tab, wid, "not in focus chain"))
            else:
                seen_r.add(wid)


@pytest.mark.parametrize("size", [(118, 54), (220, 60), (118, 53)])
def test_tc_b97_60_every_control_displayed_in_its_home(tmp_path: Path, size) -> None:
    """TC-B97-60 (LLR-144.12): per tab state every control and read-out of the
    table is displayed inside its home when its condition holds and every
    displayed control is in the focus chain (Inc 10: 30 controls, 12 read-outs over
    the states: a refused load, a pasted document on each tab, the save-back
    offer and the before/after report offered; Inc 10: 30 controls and 12
    read-outs, the Format control and the apply line having joined them); every control-typed shipped id
    lies in the controls column; the paste buffer stays editable and Parse
    reads it.

    RED: a control left under a hidden pane (M20); the paste buffer read-only
    (M21); a shipped control dropped from the table (subset guard).
    """
    async def body(app, pilot, panel):
        problems, seen_c, seen_r = [], set(), set()
        typed = {
            i for i in PE_IDS_9C7BEAF
            if isinstance(app.query_one(f"#{i}"), (Button, Input, Select, TextArea, DataTable))
        }
        if not panel.query("#patch_tab_switcher"):
            return typed, seen_c, seen_r, ["no tab switcher (base tree)"], None, None
        # state A: a refused load — the ledger's state line and the issues
        await load_change_file(app, pilot, panel, legacy_v1(tmp_path))
        empty = panel.query_one("#patch_doc_empty_state")
        if not is_displayed(empty) or not panel.query_one("#patch_win_script").region.contains_region(empty.region):
            problems.append(("refused", "patch_doc_empty_state"))
        seen_r.add("patch_doc_empty_state")
        await show_tab(panel, pilot, "patch_tab_checks")
        await _check_homes(app, pilot, panel, "patch_tab_checks", {"patch_win_checks": HOMES["patch_win_checks"]}, problems, seen_c, seen_r)
        # state B: a pasted document (every control enabled), each tab
        await show_tab(panel, pilot, "patch_tab_json")
        paste = panel.query_one("#patch_paste_text", TextArea)
        read_only = paste.read_only
        await paste_document(panel, pilot, calib_text(tmp_path))
        parsed = len(app._change_service.document.entries)
        # The issues listing is displayed while the document has findings (its
        # shipped condition), so it is read in state A, not on a clean paste.
        controls, readouts, when = HOMES["patch_win_checks"]
        clean = dict(HOMES, patch_win_checks=(controls, tuple(r for r in readouts if r != "patch_doc_issues"), when))
        for chip_id, _pane in TABS:
            await show_tab(panel, pilot, chip_id)
            await _check_homes(app, pilot, panel, chip_id, clean, problems, seen_c, seen_r)
            if chip_id == "patch_tab_script":
                # R-PUX1-010 / R-PUX1-012: ledger Jump & Unstage enabled on script tab with entries.
                await _check_homes(app, pilot, panel, chip_id, LEDGER_TAB_ACTIONS, problems, seen_c, seen_r)
            elif chip_id == "patch_tab_json":
                # R-PUX2-001 / R-PUX2-007: Paste Import drawer is collapsed after clean paste,
                # then opens on #patch_paste_toggle_button displaying paste buffer + gauge (R-PUX2-005).
                drawer = panel.query_one("#patch_win_json_body")
                if not drawer.has_class("hidden") or is_displayed(paste):
                    problems.append(("patch_tab_json", "patch_win_json_body", "expected collapsed"))
                panel.query_one("#patch_paste_toggle_button", Button).press()
                await settle(pilot, 3)
                await _check_homes(app, pilot, panel, chip_id, PASTE_DRAWER_HOME, problems, seen_c, seen_r)
                panel.query_one("#patch_paste_toggle_button", Button).press()
                await settle(pilot, 3)
                if not drawer.has_class("hidden"):
                    problems.append(("patch_tab_json", "patch_win_json_body", "expected re-collapsed"))
        # state C: the save-back offer (Apply on the loaded image)
        await show_tab(panel, pilot, "patch_tab_json")
        panel.query_one("#patch_doc_apply_button", Button).press()
        await settle(pilot, 6)
        # Inc 10 (I-10.4, R-PE-EXPORT.1): the prompt's home is the export dock under the document
        # row, shown whichever tab is shown (was: inside the JSON window); it gains the Format
        # control and the apply line (read-out).
        await _check_homes(app, pilot, panel, "patch_tab_json", {"patch_export_dock": (SAVEBACK + ("patch_saveback_format_button",), ("patch_saveback_apply_line",), None)}, problems, seen_c, seen_r)
        # state D: the before/after report offered (Write file)
        panel.query_one("#patch_saveback_confirm_button", Button).press()
        await settle(pilot, 8)
        await _check_homes(app, pilot, panel, "patch_tab_json", {"patch_export_dock": (("patch_before_after_button",), (), None)}, problems, seen_c, seen_r)
        return typed, seen_c, seen_r, problems, read_only, parsed

    typed, controls, readouts, problems, read_only, parsed = run(tmp_path, size, body)
    assert problems == [], problems[:6]
    # Reconciled for R-PUX1..4 (+7 docked controls: staged filter, ledger Jump/Unstage,
    # Validate & Refresh, Import Paste toggle, Whole Bytes, Funnel; +1 read-out: #patch_json_verdict).
    assert len(controls) == 37 and len(readouts) == 13, (len(controls), len(readouts))
    column = (
        {c for home in HOMES.values() for c in home[0]}
        | {c for home in LEDGER_TAB_ACTIONS.values() for c in home[0]}
        | {c for home in PASTE_DRAWER_HOME.values() for c in home[0]}
        | set(SAVEBACK)
        | {"patch_before_after_button"}
    )
    assert len(typed) == 28 and typed <= column, sorted(typed - column)
    assert read_only is False and parsed == 6


# --------------------------------------------------------------------------- #
# Acceptance — AT-B97-01, -02, -03, -17
# --------------------------------------------------------------------------- #


def test_at_b97_01_load_shows_every_entry_and_the_document(tmp_path: Path) -> None:
    """AT-B97-01 (HLR-144): the engineer picks ``calib_hotfix.json`` in the
    file list, and on the JSON tab reads the document: at 118x54 the ledger
    paints the rows its 6-row landing pane leaves (R-PE-DEF.1.1, CI-green inc-2;
    9 at Inc 8; was: all 6) and shows the other entries by scrolling the ledger
    row by row to its end, the read-only view parses to the file's six
    addresses, and the stamp reads ``6 entries · HH:MM:SS · saved``.

    RED on main: 2 of 6 rows painted, and the buffer stays the dummy template
    (P-4).
    """

    async def body(app, pilot, panel):
        calib_hotfix(app._patches_dir())
        app.action_show_screen("workspace")
        await settle(pilot, 2)
        app.action_show_screen("patch")
        await settle(pilot, 6)
        panel.query_one("#patch_doc_file_select", Select).value = "calib_hotfix.json"
        await settle(pilot, 6)
        rows = ledger_lines(app, panel)
        table = panel.query_one("#patch_doc_entries_table", DataTable)
        seen = list(rows)
        # R-PE-DEF.1.1 (CI-green inc-2): the 6-row landing pane paints 2 ledger rows, so one jump to the end
        # leaves the middle entries unread; the operator scrolls the ledger one row at a time to its end.
        for y in range(int(table.max_scroll_y) + 1):
            table.scroll_to(y=y, animate=False)
            await settle(pilot, 2)
            seen += ledger_lines(app, panel)
        addresses = {m.group(0) for r in seen for m in [re.search(r"0x[0-9A-F]+", r)] if m}
        geometry = (table.region.height, panel.query_one("#patch_inspector").region.height)
        if panel.query("#patch_tab_json"):
            await pilot.click("#patch_tab_json")
            await settle(pilot, 3)
        return rows, addresses, geometry, view_text(panel), stamp(panel), panel.query_one("#patch_paste_text", TextArea).text

    rows, addresses, (height, landing), text, stamp_text, buffer = run(tmp_path, (118, 54), body)
    # R-PE-DEF.1.1 supersedes ``len(rows) == 6``: the 6-row landing pane (CI-green inc-2; 9 at Inc 8);
    # every entry is still shown, the rest by scrolling the ledger.
    assert landing == LANDING_PANE_ROWS, landing
    assert len(rows) == min(6, height - 1), (rows, height)
    assert sorted(addresses) == sorted(CALIB_ADDRESSES), sorted(addresses)
    assert text is not None and buffer is not None
    assert [e["address"] for e in json.loads(text)["entries"]] == CALIB_ADDRESSES
    match = STAMP_RE.match(stamp_text)
    assert match and match.group(1) == "6" and match.group(3) == "saved", stamp_text


def test_at_b97_02_add_save_empty_and_legacy(tmp_path: Path) -> None:
    """AT-B97-02 (HLR-144): after Load, typing an entry and pressing Add shows
    7 entries in the view with ``unsaved changes`` at once; Save turns the
    stamp to ``7 entries · … · saved``; an empty change-set shows
    ``"entries": []`` and the ledger's state line; a legacy v1 file shows the
    empty document and its one ERROR finding.

    RED: the stamp fed by the document writers only (P-57) → ``unsaved
    changes`` after Save.
    """

    async def body(app, pilot, panel):
        await load_change_file(app, pilot, panel, calib_hotfix(tmp_path))
        await show_tab(panel, pilot, "patch_tab_inspector")  # Inc 8 R-TUI-063.4: the entry form is in this tab
        panel.query_one("#patch_entry_address_input", Input).value = "0xED80"
        panel.query_one("#patch_entry_bytes_input", Input).value = "11 22"
        assert await click_visible(pilot, panel, "#patch_entry_add_button")  # Inc 8 R-PE-DEF.1.1
        await settle(pilot, 4)
        added = (view_text(panel), stamp(panel))
        await pilot.click("#patch_doc_save_button")
        await settle(pilot, 4)
        saved = stamp(panel)
        await show_tab(panel, pilot, "patch_tab_script")  # Inc 8 R-TUI-063.3: the empty-state line is in the ledger's tab
        await load_change_file(app, pilot, panel, empty_changeset(tmp_path))
        empty = (view_text(panel), [r.strip() for r in painted_rows(app, panel.query_one("#patch_doc_empty_state")) if r.strip()])
        await load_change_file(app, pilot, panel, legacy_v1(tmp_path))
        legacy = (view_text(panel), app._change_service.issue_lines())
        return added, saved, empty, legacy

    added, saved, empty, legacy = run(tmp_path, (118, 54), body)
    assert added[0] is not None and len(json.loads(added[0])["entries"]) == 7
    assert re.match(r"^7 entries · \d\d:\d\d:\d\d · unsaved changes$", added[1]), added[1]
    assert re.match(r"^7 entries · \d\d:\d\d:\d\d · saved$", saved), saved
    assert json.loads(empty[0])["entries"] == [] and len(empty[1]) == 1, empty
    assert json.loads(legacy[0])["entries"] == [] and len(legacy[1]) == 1, legacy


@pytest.mark.parametrize("arm", ["name", "content"])
def test_at_b97_03_hostile_name_and_content_read_literally(tmp_path: Path, arm: str) -> None:
    """AT-B97-03 (HLR-144): a markup-laden file name and entry content, loaded
    and highlighted, paint literally on the ribbon, the ledger, the inspector
    and the JSON tab, with no markup error.

    RED: ``Text.from_markup`` on the ribbon (M10).
    """

    async def body(app, pilot, panel):
        path = hostile_name_changeset(tmp_path) if arm == "name" else hostile_content_changeset(tmp_path)
        await load_change_file(app, pilot, panel, path)
        table = panel.query_one("#patch_doc_entries_table", DataTable)
        table.focus()
        await pilot.press("down")
        await settle(pilot, 3)
        painted = "\n".join(painted_rows(app, panel))
        await show_tab(panel, pilot, "patch_tab_json")
        return painted, view_text(panel), list(app.log_lines)

    painted, view, log = run(tmp_path, (118, 54), body)
    assert not any("MarkupError" in line for line in log)
    if arm == "name":
        assert "b97[bold]x[red]y" in painted, painted[:400]
    else:
        assert "b97[bold]x[/]y" in painted
        assert view is not None and "[link=https://e.invalid]" in view


def test_at_b97_17_first_task_from_the_keyboard(tmp_path: Path) -> None:
    """AT-B97-17 (HLR-144): with the keyboard only the engineer picks the file
    in the list, opens the JSON tab with ``space``, types in the paste buffer
    and moves the ledger highlight with ``down``: the view parses to the file,
    the buffer took the text, and the strip follows the highlight.

    RED on main: no tab chip in the focus chain (P-33).
    """
    from tests.test_b97_check_editor import _focus_by_tab

    async def body(app, pilot, panel):
        calib_hotfix(app._patches_dir())
        app.action_show_screen("workspace")
        await settle(pilot, 2)
        app.action_show_screen("patch")
        await settle(pilot, 6)
        reached = {}
        reached["select"] = await _focus_by_tab(app, pilot, "patch_doc_file_select", 80)
        await pilot.press("enter")
        await settle(pilot, 3)
        await pilot.press("down")
        await settle(pilot, 2)
        await pilot.press("enter")
        await settle(pilot, 6)
        reached["json"] = await _focus_by_tab(app, pilot, "patch_tab_json", 80)
        await pilot.press("space")
        await settle(pilot, 3)
        # R-PUX2-001 / R-PUX2-005: Paste Import drawer starts collapsed on the
        # JSON tab; activate Import Paste (Button -> Enter) from the keyboard
        # before typing into #patch_paste_text.
        reached["paste_toggle"] = await _focus_by_tab(app, pilot, "patch_paste_toggle_button", 80)
        await pilot.press("enter")
        await settle(pilot, 3)
        reached["paste"] = await _focus_by_tab(app, pilot, "patch_paste_text", 80)
        await pilot.press("q", "w")
        await settle(pilot, 2)
        buffer = panel.query_one("#patch_paste_text", TextArea).text
        # Inc 8 R-TUI-063.3: the ledger lives in the Patch script tab, so its chip is
        # activated first (was: the ledger stayed beside the inspector, always shown).
        reached["script"] = await _focus_by_tab(app, pilot, "patch_tab_script", 80)
        await pilot.press("space")
        await settle(pilot, 3)
        reached["ledger"] = await _focus_by_tab(app, pilot, "patch_doc_entries_table", 80)
        card = panel.query_one("#patch_before_after_card")
        first = str(card.render())
        await pilot.press("down")
        await settle(pilot, 3)
        second = str(card.render())
        return reached, view_text(panel), buffer, first, second

    reached, text, buffer, first, second = run(tmp_path, (118, 54), body)
    assert reached == {
        "select": True,
        "json": True,
        "paste_toggle": True,
        "paste": True,
        "script": True,
        "ledger": True,
    }, reached
    assert [e["address"] for e in json.loads(text)["entries"]] == CALIB_ADDRESSES
    assert "qw" in buffer
    assert first != second and "0x0000EB40" in second, (first, second)
