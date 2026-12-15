"""List-aware record filtering tests across Patch/Check, A2L Compare, CDFX Import, MAC Compare.

Verifies R-LIST-FLT.1 .. R-LIST-FLT.9 (batch 2026-12-07-compare-cdfx-reports Inc 8):
- TC-LIST-FLT-01: Pure list-matching semantics (order, dedup, exact-case priority, fallback, secondary keys).
- TC-LIST-FLT-02: Patch Editor `#patch_param_filter` multiline paste, list filtering on StagingSheet, Esc clear.
- TC-LIST-FLT-03: Check Editor `#check_param_filter` multiline paste and list filtering.
- TC-LIST-FLT-04: A2L Compare `#a2l_cmp_search` multiline paste + risk-tier chip intersection.
- TC-LIST-FLT-05: CDFX Import `#cdfx_imp_search` multiline paste by symbol and feature_ref + category chip.
- TC-LIST-FLT-06: MAC Compare `#mac_cmp_search` single-term, multiline paste, status chip, layout fit.
- TC-LIST-FLT-07: Patch Editor `Add list` modal `Filter sheet` action (`#bulk_param_filter_button`),
  empty/missing hostile refusal, Check Editor negative control, and R-PICKER-CORRECT.015 preservation.
"""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from textual import events
from textual.widgets import Button, DataTable, Input, Static, TextArea

from s19_app.tui.a2l_parameter_picker import (
    ListFilterInput,
    filter_names_by_query,
    filter_rows_by_query,
)
from s19_app.tui.app import S19TuiApp
from s19_app.tui.os_clipboard_input import OsClipboardInput
from tests.support.b100_workers import settle_workers
from tests.support.timing import wait_until
from tests.test_b103_picker_editor import FULL_IMAGE, _write_editor_a2l, _write_s19


def _plain(renderable) -> str:
    return renderable.plain if hasattr(renderable, "plain") else str(renderable)


# ---------------------------------------------------------------------------
# TC-LIST-FLT-01 — Pure list-aware query matcher (R-LIST-FLT.1, R-LIST-FLT.2)
# ---------------------------------------------------------------------------


def test_tc_list_flt_01_pure_list_query_semantics() -> None:
    """TC-LIST-FLT-01 (R-LIST-FLT.1, R-LIST-FLT.2): pure list matching rules."""
    names = ["Alpha", "Beta", "Gamma", "foo", "Foo", "Delta_01"]

    # Empty / whitespace preserves all names in original order.
    assert filter_names_by_query(names, "") == names
    assert filter_names_by_query(names, "   ") == names

    # Single token preserves case-insensitive substring behavior.
    assert filter_names_by_query(names, "del") == ["Delta_01"]
    assert filter_names_by_query(names, "foo") == ["foo", "Foo"]

    # Multi-token (comma, semicolon, newline, spaces) matches in pasted order, deduplicates, skips misses.
    assert filter_names_by_query(names, "Gamma, Alpha") == ["Gamma", "Alpha"]
    assert filter_names_by_query(names, "Gamma\nAlpha; Beta   Gamma") == [
        "Gamma",
        "Alpha",
        "Beta",
    ]
    assert filter_names_by_query(names, "Delta_01, MISSING_X, Alpha") == [
        "Delta_01",
        "Alpha",
    ]

    # Exact case preferred when both cases exist; case-insensitive fallback otherwise.
    assert filter_names_by_query(names, "Foo, gamma") == ["Foo", "Gamma"]
    assert filter_names_by_query(names, "foo, BETA") == ["foo", "Beta"]

    # All-missing multi-token list returns empty.
    assert filter_names_by_query(names, "NOPE_1, NOPE_2") == []

    # Secondary-key support (e.g. CDFX feature_ref).
    items = [
        {"name": "S_A", "feat": "FEAT_1"},
        {"name": "S_B", "feat": "FEAT_2"},
        {"name": "S_C", "feat": "FEAT_1"},
    ]
    matched_by_feat = filter_rows_by_query(
        items,
        "FEAT_2\nFEAT_1",
        primary_key=lambda it: it["name"],
        secondary_keys=lambda it: (it["feat"],),
    )
    assert [it["name"] for it in matched_by_feat] == ["S_B", "S_A", "S_C"]


# ---------------------------------------------------------------------------
# TC-LIST-FLT-02 — Patch Editor filter input & StagingSheet (R-LIST-FLT.1/.3/.4)
# ---------------------------------------------------------------------------


def test_tc_list_flt_02_patch_editor_list_filter_and_esc(tmp_path: Path) -> None:
    """TC-LIST-FLT-02 (R-LIST-FLT.1, R-LIST-FLT.3, R-LIST-FLT.4)."""
    a2l = _write_editor_a2l(tmp_path)
    s19 = _write_s19(tmp_path / "img.s19", FULL_IMAGE)

    async def drive():
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.load_a2l_from_path(a2l, copy=False)
            await settle_workers(pilot)
            await wait_until(
                pilot,
                lambda: not app._busy.runs,
                lambda: f"the A2L load's busy run never ended: {sorted(map(str, app._busy.runs))}",
            )
            app.load_from_path(s19)
            await settle_workers(pilot)
            app.action_show_screen("patch")
            await pilot.pause()
            await pilot.pause()

            panel = app.query_one("#patch_editor_panel")
            picker = panel._a2l_picker
            sheet = panel._sheet
            flt = panel.query_one("#patch_param_filter", Input)

            assert isinstance(flt, ListFilterInput)
            assert isinstance(flt, OsClipboardInput)
            initial_count = len(picker.visible_params)
            assert initial_count >= 5

            # Multiline paste with duplicate and reverse order
            flt.focus()
            flt.post_message(events.Paste("VB4\nARR12\nVB4"))
            await pilot.pause()
            await pilot.pause()

            assert flt.value == "VB4, ARR12, VB4"
            assert picker.visible_params == ["VB4", "ARR12"]
            assert [r.name for r in sheet.rows] == ["VB4", "ARR12"]

            # Esc clears list text back to empty and restores all rows
            await pilot.press("escape")
            await pilot.pause()
            await pilot.pause()

            assert flt.value == ""
            assert len(picker.visible_params) == initial_count
            assert len(sheet.rows) == initial_count

            # Single-substring filtering remains intact
            flt.value = "ARR"
            await pilot.pause()
            await pilot.pause()
            assert picker.visible_params == ["ARR12"]
            assert [r.name for r in sheet.rows] == ["ARR12"]

    asyncio.run(drive())


# ---------------------------------------------------------------------------
# TC-LIST-FLT-03 — Check Editor filter input (R-LIST-FLT.1, R-LIST-FLT.4)
# ---------------------------------------------------------------------------


def test_tc_list_flt_03_check_editor_list_filter(tmp_path: Path) -> None:
    """TC-LIST-FLT-03 (R-LIST-FLT.1, R-LIST-FLT.4)."""
    a2l = _write_editor_a2l(tmp_path)

    async def drive():
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.load_a2l_from_path(a2l, copy=False)
            await settle_workers(pilot)
            app.action_show_screen("check_editor")
            await pilot.pause()
            await pilot.pause()

            panel = app.query_one("#check_editor_panel")
            flt = panel.query_one("#check_param_filter", Input)
            assert isinstance(flt, ListFilterInput)

            flt.focus()
            flt.post_message(events.Paste("MAP10\nTXT5\nARR12"))
            await pilot.pause()
            await pilot.pause()

            assert flt.value == "MAP10, TXT5, ARR12"
            assert panel._picker.visible_params == ["MAP10", "TXT5", "ARR12"]
            table = panel.query_one("#check_param_table", DataTable)
            assert table.row_count == 3

    asyncio.run(drive())


# ---------------------------------------------------------------------------
# TC-LIST-FLT-04 — A2L Compare list filter (R-LIST-FLT.1, R-LIST-FLT.5)
# ---------------------------------------------------------------------------


def _write_simple_a2l(path: Path, entries: list[tuple[str, str]]) -> Path:
    blocks = [
        "ASAP2_VERSION 1 71",
        '/begin PROJECT P ""',
        '  /begin MODULE M ""',
        '    /begin RECORD_LAYOUT RL_U16',
        '      FNC_VALUES 1 UWORD ROW_DIR DIRECT',
        '    /end RECORD_LAYOUT',
        '    /begin COMPU_METHOD CM_ID "" IDENTICAL "%.3" ""',
        '    /end COMPU_METHOD',
    ]
    for name, addr in entries:
        blocks += [
            f'    /begin CHARACTERISTIC {name} "" VALUE {addr} RL_U16 0 CM_ID 0 65535',
            "    /end CHARACTERISTIC",
        ]
    blocks += ["  /end MODULE", "/end PROJECT", ""]
    path.write_text("\n".join(blocks), encoding="utf-8")
    return path


def test_tc_list_flt_04_a2l_compare_list_filter(tmp_path: Path) -> None:
    """TC-LIST-FLT-04 (R-LIST-FLT.1, R-LIST-FLT.5)."""
    a2l_a = _write_simple_a2l(
        tmp_path / "a.a2l",
        [("SYM_SAME", "0x1000"), ("SYM_MOVED", "0x2000"), ("SYM_OTHER", "0x3000")],
    )
    a2l_b = _write_simple_a2l(
        tmp_path / "b.a2l",
        [("SYM_SAME", "0x1000"), ("SYM_MOVED", "0x2010"), ("SYM_OTHER", "0x3020")],
    )

    async def drive():
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("diff")
            await pilot.pause()
            await pilot.click("#diff_mode_a2l")
            await pilot.pause()

            app.query_one("#a2l_cmp_path_a", OsClipboardInput).value = str(a2l_a)
            app.query_one("#a2l_cmp_path_b", OsClipboardInput).value = str(a2l_b)
            await pilot.click("#a2l_cmp_run_button")
            await pilot.pause()
            await pilot.pause()

            search = app.query_one("#a2l_cmp_search", Input)
            assert isinstance(search, ListFilterInput)
            panel = app.query_one("#a2l_compare_panel")
            assert len(panel._visible_rows) == 3

            # Multiline paste narrows to listed symbols in pasted order
            search.focus()
            search.post_message(events.Paste("SYM_MOVED\nSYM_SAME"))
            await pilot.pause()
            await pilot.pause()

            assert search.value == "SYM_MOVED, SYM_SAME"
            assert [r.name for r in panel._visible_rows] == ["SYM_MOVED", "SYM_SAME"]

            # Intersect with Diffs chip -> SYM_SAME drops out, SYM_MOVED stays
            await pilot.click("#a2l_cmp_f_diffs")
            await pilot.pause()
            assert [r.name for r in panel._visible_rows] == ["SYM_MOVED"]

    asyncio.run(drive())


# ---------------------------------------------------------------------------
# TC-LIST-FLT-05 — CDFX Import list filter (R-LIST-FLT.1, R-LIST-FLT.6)
# ---------------------------------------------------------------------------


_SAMPLE_CDFX = """<?xml version="1.0" encoding="UTF-8"?>
<MSRSW>
  <SHORT-NAME>TestCdfx</SHORT-NAME>
  <CATEGORY>CDF20</CATEGORY>
  <SW-SYSTEMS>
    <SW-SYSTEM>
      <SHORT-NAME>ECU</SHORT-NAME>
      <SW-INSTANCE-SPEC>
        <SW-INSTANCE-TREE>
          <SHORT-NAME>Tree</SHORT-NAME>
          <CATEGORY>VCD</CATEGORY>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_A</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-FEATURE-REF>FEAT_ALPHA</SW-FEATURE-REF>
            <SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_B</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-FEATURE-REF>FEAT_BETA</SW-FEATURE-REF>
            <SW-VALUE-CONT><SW-VALUES-PHYS><V>2</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_C</SHORT-NAME>
            <CATEGORY>ASCII</CATEGORY>
            <SW-FEATURE-REF>FEAT_GAMMA</SW-FEATURE-REF>
            <SW-VALUE-CONT><SW-VALUES-PHYS><VT>HELLO</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
        </SW-INSTANCE-TREE>
      </SW-INSTANCE-SPEC>
    </SW-SYSTEM>
  </SW-SYSTEMS>
</MSRSW>
"""


def test_tc_list_flt_05_cdfx_import_list_filter(tmp_path: Path) -> None:
    """TC-LIST-FLT-05 (R-LIST-FLT.1, R-LIST-FLT.6)."""
    a2l = _write_simple_a2l(
        tmp_path / "cal.a2l",
        [("CAL_A", "0x1000"), ("CAL_B", "0x2000"), ("CAL_C", "0x3000")],
    )
    cdfx = tmp_path / "cal.cdfx"
    cdfx.write_text(_SAMPLE_CDFX, encoding="utf-8")

    async def drive():
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.load_a2l_from_path(a2l, copy=False)
            await settle_workers(pilot)
            app.action_show_screen("patch")
            await pilot.pause()
            await pilot.click("#patch_import_cdfx_button")
            await pilot.pause()

            app.query_one("#cdfx_imp_path", OsClipboardInput).value = str(cdfx)
            await pilot.click("#cdfx_imp_load_button")
            await pilot.pause(0.1)

            search = app.query_one("#cdfx_imp_search", Input)
            assert isinstance(search, ListFilterInput)
            panel = app.query_one("#cdfx_import_panel")
            assert len(panel._visible_rows) == 3, str(
                panel.query_one("#cdfx_imp_status", Static).content
            )

            # Paste symbol list
            search.focus()
            search.post_message(events.Paste("CAL_C\nCAL_A"))
            await pilot.pause()
            await pilot.pause()

            assert search.value == "CAL_C, CAL_A"
            assert [it.short_name for it in panel._visible_rows] == ["CAL_C", "CAL_A"]

            # Paste feature_ref list
            search.value = ""
            await pilot.pause()
            search.post_message(events.Paste("FEAT_GAMMA; FEAT_BETA"))
            await pilot.pause()
            await pilot.pause()
            assert [it.short_name for it in panel._visible_rows] == ["CAL_C", "CAL_B"]

            # Intersect with VALUE category chip -> CAL_C (ASCII) excluded, CAL_B stays
            await pilot.click("#cdfx_imp_cat_value")
            await pilot.pause()
            assert [it.short_name for it in panel._visible_rows] == ["CAL_B"]

    asyncio.run(drive())


# ---------------------------------------------------------------------------
# TC-LIST-FLT-06 — MAC Compare list filter (R-LIST-FLT.1, R-LIST-FLT.7)
# ---------------------------------------------------------------------------


def test_tc_list_flt_06_mac_compare_list_filter(tmp_path: Path) -> None:
    """TC-LIST-FLT-06 (R-LIST-FLT.1, R-LIST-FLT.7)."""
    mac_a = tmp_path / "base.mac"
    mac_b = tmp_path / "cand.mac"
    mac_a.write_text(
        "SYM_A=0x1000\nSYM_B=0x2000\nSYM_C=0x3000\n",
        encoding="utf-8",
    )
    mac_b.write_text(
        "SYM_A=0x1000\nSYM_B=0x2010\nSYM_C=0x3020\n",
        encoding="utf-8",
    )

    async def drive(size: tuple[int, int]):
        app = S19TuiApp(base_dir=tmp_path / f"app_{size[0]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            app.action_show_screen("diff")
            await pilot.pause()
            await pilot.click("#diff_mode_mac")
            await pilot.pause()

            app.query_one("#mac_cmp_path_a", OsClipboardInput).value = str(mac_a)
            app.query_one("#mac_cmp_path_b", OsClipboardInput).value = str(mac_b)
            await pilot.click("#mac_cmp_run_button")
            await pilot.pause()
            await pilot.pause()

            panel = app.query_one("#mac_compare_panel")
            search = panel.query_one("#mac_cmp_search", Input)
            assert isinstance(search, ListFilterInput)
            assert isinstance(search, OsClipboardInput)
            assert search.region.width > 0 and search.region.height > 0
            assert search.region.right <= size[0]

            # Single substring filter
            search.value = "SYM_B"
            await pilot.pause()
            assert [r.name for r in panel._visible_rows] == ["SYM_B"]
            assert panel.query_one("#mac_cmp_table_a", DataTable).row_count == 1
            assert panel.query_one("#mac_cmp_table_b", DataTable).row_count == 1

            # Multiline paste list filter in pasted order
            search.focus()
            search.post_message(events.Paste("SYM_C\nSYM_A"))
            await pilot.pause()
            await pilot.pause()
            assert search.value == "SYM_C, SYM_A"
            assert [r.name for r in panel._visible_rows] == ["SYM_C", "SYM_A"]
            assert panel.query_one("#mac_cmp_table_a", DataTable).row_count == 2
            assert panel.query_one("#mac_cmp_table_b", DataTable).row_count == 2

            # Intersect with Moved chip -> SYM_A (unchanged) excluded, SYM_C stays
            await pilot.click("#mac_cmp_f_moved")
            await pilot.pause()
            assert [r.name for r in panel._visible_rows] == ["SYM_C"]

    asyncio.run(drive((120, 40)))
    asyncio.run(drive((80, 24)))


# ---------------------------------------------------------------------------
# TC-LIST-FLT-07 — Patch Editor `Add list` modal `Filter sheet` (R-LIST-FLT.8/.9)
# ---------------------------------------------------------------------------


def test_tc_list_flt_07_patch_add_list_filter_sheet_action(tmp_path: Path) -> None:
    """TC-LIST-FLT-07 (R-LIST-FLT.8, R-LIST-FLT.9, R-PICKER-CORRECT.015 control)."""
    a2l = _write_editor_a2l(tmp_path)
    s19 = _write_s19(tmp_path / "img.s19", FULL_IMAGE)

    async def drive():
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.load_a2l_from_path(a2l, copy=False)
            await settle_workers(pilot)
            await wait_until(
                pilot,
                lambda: not app._busy.runs,
                lambda: f"the A2L load's busy run never ended: {sorted(map(str, app._busy.runs))}",
            )
            app.load_from_path(s19)
            await settle_workers(pilot)
            app.action_show_screen("patch")
            await pilot.pause()
            await pilot.pause()

            panel = app.query_one("#patch_editor_panel")
            picker = panel._a2l_picker
            sheet = panel._sheet
            flt = panel.query_one("#patch_param_filter", Input)

            # Open Add list modal from Patch Editor
            panel.query_one("#patch_param_bulk_button", Button).press()
            await pilot.pause()
            await pilot.pause()
            modal = app.screen
            filter_btn = modal.query_one("#bulk_param_filter_button", Button)
            assert str(filter_btn.label) == "Filter sheet"

            # (a) Empty input -> stays open, paints exact no-match line, filter untouched
            modal.query_one("#bulk_param_text", TextArea).text = " ,;\n "
            filter_btn.press()
            await pilot.pause()
            assert app.screen is modal
            assert _plain(modal.query_one("#bulk_param_summary", Static).render()) == (
                "No listed parameters found."
            )
            assert flt.value == ""

            # (b) All-missing with hostile markup -> stays open, literal markup-safe summary
            modal.query_one("#bulk_param_text", TextArea).text = "[red]NOPE[/red]\nOTHER"
            filter_btn.press()
            await pilot.pause()
            assert app.screen is modal
            summary = _plain(modal.query_one("#bulk_param_summary", Static).render())
            assert "Matched 0" in summary and "[red]NOPE[/red]" in summary
            assert flt.value == ""

            # (c) Valid mixed list -> sets #patch_param_filter, updates StagingSheet,
            #     leaves picked_params & doc untouched, dismisses modal.
            modal.query_one("#bulk_param_text", TextArea).text = "VB4\nMISSING_1\nARR12"
            filter_btn.press()
            await pilot.pause()
            await pilot.pause()

            assert app.screen is not modal
            assert flt.value == "VB4, ARR12"
            assert picker.visible_params == ["VB4", "ARR12"]
            assert [r.name for r in sheet.rows] == ["VB4", "ARR12"]
            assert picker.picked_params == []
            assert not panel.is_dirty

            # (d) Negative control: Check Editor Add list modal omits #bulk_param_filter_button
            app.action_show_screen("check_editor")
            await pilot.pause()
            check = app.query_one("#check_editor_panel")
            check.query_one("#check_param_bulk_button", Button).press()
            await pilot.pause()
            await pilot.pause()
            check_modal = app.screen
            assert list(check_modal.query("#bulk_param_filter_button")) == []
            check_modal.query_one("#bulk_param_close_button", Button).press()
            await pilot.pause()

    asyncio.run(drive())
