"""Acceptance tests for Patch Editor Variant F inc-2 (US-PF2: Right Workbench Drawer & Focus Overlay)."""
from __future__ import annotations

import asyncio
import json
import unicodedata
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Tuple

import pytest
from rich.cells import cell_len
from rich.text import Text
from textual.widgets import Button, ContentSwitcher, DataTable, Input, Static, TextArea

from s19_app.tui.app import S19TuiApp
from s19_app.tui.screens_directionb.patch_editor.panel import PatchEditorPanel
from s19_app.tui.screens_directionb.patch_editor.shared import BeforeAfterCard


S19_FIXTURE = (
    "S00600004844521B\n"
    "S11301000010002000300040DEADBEEF0050006055\n"
    "S11301100102030405060708090A0B0C0D0E0F1053\n"
    "S9030000FC\n"
)

A2L_FIXTURE = """ASAP2_VERSION 1 71
/begin PROJECT DEMO ""
  /begin MODULE M1 ""
    /begin RECORD_LAYOUT RL_UWORD
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_SCALE "" RAT_FUNC "%6.2" "rpm" COEFFS 0 2 0 0 0 1 /end COMPU_METHOD
    /begin CHARACTERISTIC CAL_RPM_LIM "Engine speed limit" VALUE 0x0100 RL_UWORD 0 CM_SCALE 0 5000
      BYTE_ORDER MSB_LAST
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_TORQ_OFF "Torque offset" VALUE 0x0102 RL_UWORD 0 CM_SCALE 0 5000
      BYTE_ORDER MSB_LAST
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""

SAMPLE_CHANGE_DOC = json.dumps(
    {
        "schema_version": 2,
        "encoding": "ascii",
        "entries": [
            {"type": "bytes", "address": "0x0100", "bytes": "10 00", "symbol": "CAL_RPM_LIM"},
            {"type": "bytes", "address": "0x0102", "bytes": "20 00", "symbol": "CAL_TORQ_OFF"},
            {"type": "bytes", "address": "0x0104", "bytes": "30 00"},
            {"type": "bytes", "address": "0x0106", "bytes": "40 00"},
            {"type": "bytes", "address": "0x0108", "bytes": "DE AD BE EF"},
        ],
    },
    indent=2,
)


def _write_fixtures(tmp_path: Path, *, include_a2l: bool = True) -> dict[str, Path]:
    from s19_app.tui.changes.io import serialize_change_document
    from s19_app.tui.changes.model import ChangeDocument, ChangeEntry

    s19 = tmp_path / "ecu_demo.s19"
    s19.write_text(S19_FIXTURE, encoding="utf-8")
    out: dict[str, Path] = {"s19": s19}
    if include_a2l:
        a2l = tmp_path / "ecu_demo.a2l"
        a2l.write_text(A2L_FIXTURE, encoding="utf-8")
        out["a2l"] = a2l
    doc = ChangeDocument(
        format="s19app-changeset",
        version="2.0",
        kind="change",
        encoding="utf-8",
        value_mode="text",
        entries=[
            ChangeEntry(entry_type="bytes", address=0x0100, encoded_bytes=(0x10, 0x00)),
            ChangeEntry(entry_type="bytes", address=0x0102, encoded_bytes=(0x20, 0x00)),
            ChangeEntry(entry_type="bytes", address=0x0104, encoded_bytes=(0x30, 0x00)),
            ChangeEntry(entry_type="bytes", address=0x0106, encoded_bytes=(0x40, 0x00)),
            ChangeEntry(entry_type="bytes", address=0x0108, encoded_bytes=(0xDE, 0xAD, 0xBE, 0xEF)),
        ],
    )
    chg = tmp_path / "demo_patch.json"
    chg.write_bytes(serialize_change_document(doc))
    out["chg"] = chg
    return out


async def _boot_patch(
    app: S19TuiApp,
    pilot: Any,
    paths: dict[str, Path],
    *,
    load_doc: bool = True,
) -> PatchEditorPanel:
    await pilot.pause()
    if "a2l" in paths:
        app.load_a2l_from_path(paths["a2l"])
        for _ in range(80):
            if app._compute_a2l_enriched_tags() and not app._busy.runs:
                break
            await pilot.pause(0.02)
    app.load_from_path(paths["s19"])
    for _ in range(80):
        if app.current_file is not None and not app._busy.runs:
            break
        await pilot.pause(0.02)
    app.action_show_screen("patch")
    for _ in range(5):
        await pilot.pause()
    panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
    if load_doc and "chg" in paths:
        panel.query_one("#patch_doc_path_input", Input).value = str(paths["chg"])
        panel.query_one("#patch_doc_load_button", Button).press()
        for _ in range(8):
            await pilot.pause()
    return panel


def _plain(widget: Static) -> str:
    rendered = widget.render()
    return rendered.plain if isinstance(rendered, Text) else str(rendered)


def _is_displayed(widget: Any) -> bool:
    return bool(
        widget.is_mounted
        and widget.display
        and widget.region.area > 0
        and not any(
            anc.has_class("hidden") or not anc.display
            for anc in widget.ancestors_with_self
        )
    )


def test_pf2_001_workspace_split_default_stack_and_height(tmp_path: Path) -> None:
    """R-PF2-001: #patch_workspace_split wraps sheet & inspector preserving default 6-row Patch script stack."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            split = panel.query_one("#patch_workspace_split")
            sheet_win = panel.query_one("#patch_sheet_win")
            insp = panel.query_one("#patch_inspector")
            table = panel.query_one("#patch_doc_entries_table", DataTable)
            bc = panel.query_one("#patch_drawer_breadcrumb")
            return {
                "sheet_parent": sheet_win.parent.id,
                "insp_parent": insp.parent.id,
                "insp_h": insp.region.height,
                "sheet_above_insp": sheet_win.region.bottom <= insp.region.y,
                "table_displayed": _is_displayed(table),
                "drawer_open": split.has_class("-drawer-open"),
                "overlay_open": panel.has_class("-overlay-open"),
                "bc_displayed": _is_displayed(bc),
            }

    res = asyncio.run(_run())
    assert res["sheet_parent"] == "patch_workspace_split"
    assert res["insp_parent"] == "patch_workspace_split"
    assert res["insp_h"] == 6
    assert res["sheet_above_insp"] is True
    assert res["table_displayed"] is True
    assert res["drawer_open"] is False
    assert res["overlay_open"] is False
    assert res["bc_displayed"] is False


@pytest.mark.parametrize(
    "size,expect_wide,expect_compact",
    [
        ((120, 34), False, True),
        ((200, 44), True, False),
    ],
)
def test_pf2_002_right_drawer_geometry_zero_overflow_and_lands_in_title(
    tmp_path: Path,
    size: Tuple[int, int],
    expect_wide: bool,
    expect_compact: bool,
) -> None:
    """R-PF2-002: >=120 cols opens side-by-side full-height right drawer with zero overflow, hidden #v2_right_pane, and LANDS IN title."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            split = panel.query_one("#patch_workspace_split")
            sheet_win = panel.query_one("#patch_sheet_win")
            insp = panel.query_one("#patch_inspector")
            right_pane = panel.query_one("#v2_right_pane")
            left_col = panel.query_one("#v2_left_col")
            tabs_out: dict[str, Any] = {}
            for chip_id in ("patch_tab_inspector", "patch_tab_json", "patch_tab_checks"):
                panel.query_one(f"#{chip_id}", Button).press()
                for _ in range(4):
                    await pilot.pause()
                tabs_out[chip_id] = {
                    "drawer_open": split.has_class("-drawer-open"),
                    "drawer_wide": split.has_class("-drawer-wide"),
                    "drawer_compact": split.has_class("-drawer-compact"),
                    "overlay_open": panel.has_class("-overlay-open"),
                    "expanded": insp.has_class("-expanded"),
                    "side_by_side": sheet_win.region.right <= insp.region.x,
                    "no_right_overflow": insp.region.right <= split.region.right,
                    "full_height": insp.region.height == split.region.height and insp.region.height > 13,
                    "right_pane_hidden": not _is_displayed(right_pane),
                    "left_col_fills_sheet": left_col.region.width >= sheet_win.content_region.width - 2,
                    "border_title": str(insp.border_title),
                }
            return tabs_out

    res = asyncio.run(_run())
    for chip_id, data in res.items():
        assert data["drawer_open"] is True, (size, chip_id, data)
        assert data["drawer_wide"] is expect_wide, (size, chip_id, data)
        assert data["drawer_compact"] is expect_compact, (size, chip_id, data)
        assert data["overlay_open"] is False, (size, chip_id, data)
        assert data["expanded"] is True, (size, chip_id, data)
        assert data["side_by_side"] is True, (size, chip_id, data)
        assert data["no_right_overflow"] is True, (size, chip_id, data)
        assert data["full_height"] is True, (size, chip_id, data)
        assert data["right_pane_hidden"] is True, (size, chip_id, data)
        assert data["left_col_fills_sheet"] is True, (size, chip_id, data)
        assert data["border_title"] == "LANDS IN", (size, chip_id, data)


@pytest.mark.parametrize("size", [(80, 24), (104, 30)])
def test_pf2_003_focus_overlay_geometry_focus_rehome_and_mode_switches(
    tmp_path: Path,
    size: Tuple[int, int],
) -> None:
    """R-PF2-003: <120 cols opens full-height focus overlay hiding #patch_sheet_win, keeping #patch_filter_row, rehoming focus, and exiting overlay before Funnel/RawTarget."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            sheet_win = panel.query_one("#patch_sheet_win")
            filter_row = panel.query_one("#patch_filter_row")
            insp = panel.query_one("#patch_inspector")
            split = panel.query_one("#patch_workspace_split")

            panel.query_one("#patch_sheet_body").focus()
            await pilot.pause()
            panel._show_tab("patch_tab_inspector")
            for _ in range(4):
                await pilot.pause()

            focused_after_open = app.focused
            focus_inside_hidden_sheet = focused_after_open is not None and any(
                anc is sheet_win for anc in focused_after_open.ancestors_with_self
            )
            overlay_snap = {
                "overlay_open": panel.has_class("-overlay-open"),
                "drawer_open": split.has_class("-drawer-open"),
                "sheet_hidden": not _is_displayed(sheet_win),
                "filter_visible": _is_displayed(filter_row),
                "insp_full_h": insp.region.height >= 14,
                "focus_out_of_sheet": not focus_inside_hidden_sheet,
                "focus_in_panel": focused_after_open is not None
                and any(anc is panel for anc in focused_after_open.ancestors_with_self),
            }

            panel.query_one("#patch_funnel_button", Button).press()
            for _ in range(4):
                await pilot.pause()
            funnel_snap = {
                "overlay_closed": not panel.has_class("-overlay-open"),
                "sheet_visible": _is_displayed(sheet_win),
                "funnel_visible": _is_displayed(panel.query_one("#patch_funnel_pane")),
            }

            panel.action_toggle_funnel_studio(from_button=True)
            for _ in range(3):
                await pilot.pause()
            panel._show_tab("patch_tab_json")
            for _ in range(3):
                await pilot.pause()
            panel.action_toggle_raw_target(from_button=True)
            for _ in range(4):
                await pilot.pause()
            raw_snap = {
                "overlay_closed": not panel.has_class("-overlay-open"),
                "sheet_visible": _is_displayed(sheet_win),
                "raw_visible": _is_displayed(panel.query_one("#patch_raw_target_pane")),
            }
            return {"overlay": overlay_snap, "funnel": funnel_snap, "raw": raw_snap}

    res = asyncio.run(_run())
    assert res["overlay"] == {
        "overlay_open": True,
        "drawer_open": False,
        "sheet_hidden": True,
        "filter_visible": True,
        "insp_full_h": True,
        "focus_out_of_sheet": True,
        "focus_in_panel": True,
    }, (size, res["overlay"])
    assert res["funnel"] == {
        "overlay_closed": True,
        "sheet_visible": True,
        "funnel_visible": True,
    }, (size, res["funnel"])
    assert res["raw"] == {
        "overlay_closed": True,
        "sheet_visible": True,
        "raw_visible": True,
    }, (size, res["raw"])


@pytest.mark.parametrize("size", [(80, 24), (118, 54)])
def test_pf2_004_default_script_tab_keeps_6_row_ledger_and_sheet_height(
    tmp_path: Path,
    size: Tuple[int, int],
) -> None:
    """R-PF2-004: Patch script tab keeps 6-row inspector, visible ledger table, and >=12-row sheet across 80x24 and 118x54."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            insp = panel.query_one("#patch_inspector")
            sheet_win = panel.query_one("#patch_sheet_win")
            switcher = panel.query_one("#patch_tab_switcher", ContentSwitcher)
            table = panel.query_one("#patch_doc_entries_table", DataTable)
            return {
                "insp_h": insp.region.height,
                "sheet_h": sheet_win.region.height,
                "switcher_visible": _is_displayed(switcher),
                "table_visible": _is_displayed(table),
                "row_count": table.row_count,
            }

    res = asyncio.run(_run())
    assert res["insp_h"] == 6, (size, res)
    assert res["sheet_h"] >= 12, (size, res)
    assert res["switcher_visible"] is True, (size, res)
    assert res["table_visible"] is True, (size, res)
    assert res["row_count"] == 5, (size, res)


def test_pf2_005_breadcrumb_escape_priority_click_return_and_narrow_drawer_tabs(
    tmp_path: Path,
) -> None:
    """R-PF2-005: Breadcrumb shows Esc+VIEW first, closes on click & Escape (preserving Funnel & S19-only RawTarget), and keeps #patch_tabs unclipped at 120x34."""
    paths = _write_fixtures(tmp_path)

    async def _run_a2l_drawer() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            insp = panel.query_one("#patch_inspector")
            bc = panel.query_one("#patch_drawer_breadcrumb", Static)
            switcher = panel.query_one("#patch_tab_switcher", ContentSwitcher)

            panel.query_one("#patch_tab_inspector", Button).press()
            for _ in range(4):
                await pilot.pause()

            bc_displayed = _is_displayed(bc)
            bc_text = _plain(bc)
            panel.query_one("#patch_sheet_body").focus()
            await pilot.pause()
            await pilot.press("down")
            for _ in range(3):
                await pilot.pause()
            bc_after_down = _plain(bc)
            await pilot.press("up")
            for _ in range(3):
                await pilot.pause()

            tabs_bar = panel.query_one("#patch_tabs")
            clipped_tabs = []
            for child in tabs_bar.children:
                if _is_displayed(child):
                    if child.region.right > insp.content_region.right:
                        clipped_tabs.append((child.id, child.region, insp.content_region))
            jump_hidden = not _is_displayed(panel.query_one("#patch_ledger_jump_button"))
            del_hidden = not _is_displayed(panel.query_one("#patch_ledger_delete_button"))

            await pilot.click("#patch_drawer_breadcrumb")
            for _ in range(4):
                await pilot.pause()
            after_click_tab = switcher.current

            panel.query_one("#patch_tab_json", Button).press()
            for _ in range(4):
                await pilot.pause()
            panel.query_one("#patch_json_view", TextArea).focus()
            await pilot.pause()
            await pilot.press("escape")
            for _ in range(4):
                await pilot.pause()
            after_json_view_esc = switcher.current

            panel.query_one("#patch_tab_json", Button).press()
            for _ in range(4):
                await pilot.pause()
            panel.query_one("#patch_paste_toggle_button", Button).press()
            for _ in range(3):
                await pilot.pause()
            panel.query_one("#patch_paste_text", TextArea).focus()
            await pilot.pause()
            await pilot.press("escape")
            for _ in range(4):
                await pilot.pause()
            after_paste_esc = switcher.current

            panel.query_one("#patch_tab_inspector", Button).press()
            for _ in range(3):
                await pilot.pause()
            panel.action_toggle_funnel_studio(from_button=True)
            for _ in range(3):
                await pilot.pause()
            await pilot.press("escape")
            for _ in range(4):
                await pilot.pause()
            funnel_closed_first = (
                not panel._funnel_studio_open
                and switcher.current == "patch_pane_inspector"
            )
            await pilot.press("escape")
            for _ in range(4):
                await pilot.pause()
            drawer_closed_second = switcher.current == "patch_win_script"

            return {
                "bc_displayed": bc_displayed,
                "bc_text": bc_text,
                "bc_after_down": bc_after_down,
                "clipped_tabs": clipped_tabs,
                "jump_hidden": jump_hidden,
                "del_hidden": del_hidden,
                "after_click_tab": after_click_tab,
                "after_json_view_esc": after_json_view_esc,
                "after_paste_esc": after_paste_esc,
                "funnel_closed_first": funnel_closed_first,
                "drawer_closed_second": drawer_closed_second,
            }

    async def _run_s19_only() -> dict[str, Any]:
        s19_only_paths = _write_fixtures(tmp_path / "s19only", include_a2l=False)
        out_s19: dict[str, Any] = {}
        for sz_key, sz in (("drawer", (120, 34)), ("overlay", (80, 24))):
            app = S19TuiApp(base_dir=tmp_path / "s19only")
            async with app.run_test(size=sz) as pilot:
                panel = await _boot_patch(app, pilot, s19_only_paths)
                raw_before = panel._raw_target_active()
                panel.query_one("#patch_tab_json", Button).press()
                for _ in range(4):
                    await pilot.pause()
                panel.query_one("#patch_json_view", TextArea).focus()
                await pilot.pause()
                await pilot.press("escape")
                for _ in range(4):
                    await pilot.pause()
                out_s19[sz_key] = {
                    "raw_before": raw_before,
                    "raw_after": panel._raw_target_active(),
                    "tab_after": panel.query_one("#patch_tab_switcher", ContentSwitcher).current,
                    "focused_non_none": app.focused is not None,
                }
        return out_s19

    async def _run_overlay_funnel_escape_and_tab_widths() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            switcher = panel.query_one("#patch_tab_switcher", ContentSwitcher)
            panel.action_toggle_funnel_studio(from_button=True)
            for _ in range(3):
                await pilot.pause()
            panel.query_one("#patch_tab_inspector", Button).press()
            for _ in range(4):
                await pilot.pause()
            overlay_over_funnel = panel.has_class("-overlay-open") and panel._funnel_studio_open
            await pilot.press("escape")
            for _ in range(4):
                await pilot.pause()
            esc1 = (not panel.has_class("-overlay-open")) and switcher.current == "patch_win_script" and panel._funnel_studio_open
            await pilot.press("escape")
            for _ in range(4):
                await pilot.pause()
            esc2 = not panel._funnel_studio_open

            for r in panel._entry_rows[:2]:
                r.funnel_var = "VAR_X"
            clip_checks: dict[str, list[Any]] = {}
            for sz in ((93, 30), (120, 34), (150, 34), (160, 34)):
                await pilot.resize_terminal(*sz)
                panel.query_one("#patch_tab_inspector", Button).press()
                for _ in range(4):
                    await pilot.pause()
                insp = panel.query_one("#patch_inspector")
                tabs_bar = panel.query_one("#patch_tabs")
                clip_checks[f"{sz[0]}x{sz[1]}"] = [
                    (c.id, c.region.right, insp.content_region.right)
                    for c in tabs_bar.children
                    if _is_displayed(c) and c.region.right > insp.content_region.right
                ]
            return {
                "overlay_over_funnel": overlay_over_funnel,
                "esc1": esc1,
                "esc2": esc2,
                "clip_checks": clip_checks,
            }

    (tmp_path / "s19only").mkdir()
    a2l_res = asyncio.run(_run_a2l_drawer())
    assert a2l_res["bc_displayed"] is True
    assert a2l_res["bc_text"].find("(Esc)") >= 0, a2l_res["bc_text"]
    assert a2l_res["bc_text"].find("INSPECTOR") > a2l_res["bc_text"].find("(Esc)"), a2l_res["bc_text"]
    assert "CAL_RPM_LIM" in a2l_res["bc_text"], a2l_res["bc_text"]
    assert a2l_res["bc_text"].find("INSPECTOR") < a2l_res["bc_text"].find("CAL_RPM_LIM")
    assert "CAL_TORQ_OFF" in a2l_res["bc_after_down"], a2l_res["bc_after_down"]
    assert a2l_res["clipped_tabs"] == [], a2l_res["clipped_tabs"]
    assert a2l_res["jump_hidden"] is True
    assert a2l_res["del_hidden"] is True
    assert a2l_res["after_click_tab"] == "patch_win_script"
    assert a2l_res["after_json_view_esc"] == "patch_win_script"
    assert a2l_res["after_paste_esc"] == "patch_win_script"
    assert a2l_res["funnel_closed_first"] is True
    assert a2l_res["drawer_closed_second"] is True

    s19_res = asyncio.run(_run_s19_only())
    for sz_key, item in s19_res.items():
        assert item["raw_before"] is True, (sz_key, item)
        assert item["raw_after"] is True, f"{sz_key}: Escape must not destroy S19-only auto-RawTarget"
        assert item["tab_after"] == "patch_win_script", (sz_key, item)
        assert item["focused_non_none"] is True, (sz_key, item)

    ov_res = asyncio.run(_run_overlay_funnel_escape_and_tab_widths())
    assert ov_res["overlay_over_funnel"] is True, ov_res
    assert ov_res["esc1"] is True, ov_res
    assert ov_res["esc2"] is True, ov_res
    for key, clips in ov_res["clip_checks"].items():
        assert clips == [], (key, clips)


@pytest.mark.parametrize(
    "size,expected_per_row",
    [
        ((80, 24), 16),
        ((104, 30), 16),
        ((120, 34), 8),
        ((200, 44), 16),
    ],
)
def test_pf2_006_inspector_zero_scroll_adaptive_card_and_ledger_protection(
    tmp_path: Path,
    size: Tuple[int, int],
    expected_per_row: int,
) -> None:
    """R-PF2-006: Across 4 breakpoints, Inspector has max_scroll_y==0, adaptive BeforeAfterCard bytes/row with zero wrap, 3-row inputs, and protected ledger widths."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            table = panel.query_one("#patch_doc_entries_table", DataTable)
            before_value_col_w = table.ordered_columns[2].width

            panel.query_one("#patch_tab_inspector", Button).press()
            for _ in range(6):
                await pilot.pause()

            pane = panel.query_one("#patch_pane_inspector")
            card = panel.query_one("#patch_before_after_card", BeforeAfterCard)
            inputs = panel.query_one("#patch_doc_entry_inputs")
            tally = panel.query_one("#patch_doc_tally", Static)
            card_text = _plain(card)
            card_lines = card_text.splitlines()
            max_line_cells = max((cell_len(ln) for ln in card_lines), default=0)
            card_w = card.content_region.width
            strip_bytes = panel._live_strip_bytes()
            max_scroll_y = pane.max_scroll_y
            inputs_h = inputs.region.height
            tally_h = tally.region.height

            panel.query_one("#patch_tab_script", Button).press()
            for _ in range(5):
                await pilot.pause()
            after_value_col_w = table.ordered_columns[2].width

            return {
                "max_scroll_y": max_scroll_y,
                "inputs_h": inputs_h,
                "tally_h": tally_h,
                "strip_bytes": strip_bytes,
                "card_w": card_w,
                "max_line_cells": max_line_cells,
                "before_col_w": before_value_col_w,
                "after_col_w": after_value_col_w,
            }

    res = asyncio.run(_run())
    assert res["max_scroll_y"] == 0, (size, res)
    assert res["inputs_h"] == 3, (size, res)
    if size[1] < 30:
        assert res["tally_h"] == 1, (size, res)
    assert res["strip_bytes"] == expected_per_row, (size, res)
    assert res["max_line_cells"] <= res["card_w"], (size, res)
    assert res["after_col_w"] == res["before_col_w"], (size, res)


@pytest.mark.parametrize(
    "size,min_json_h,expect_compact_labels",
    [
        ((80, 24), 4, False),
        ((104, 30), 8, False),
        ((120, 34), 12, True),
        ((200, 44), 22, False),
    ],
)
def test_pf2_007_json_drawer_dom_parents_verdict_scope_zero_clip_and_height(
    tmp_path: Path,
    size: Tuple[int, int],
    min_json_h: int,
    expect_compact_labels: bool,
) -> None:
    """R-PF2-007: JSON tab keeps verdict height 1, DOM parents intact, scope line visible, compact Validate/Parse labels in narrow drawer, zero button clip, and generous JSON view height."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            panel.query_one("#patch_tab_json", Button).press()
            for _ in range(5):
                await pilot.pause()

            win_json = panel.query_one("#patch_win_json")
            verdict = panel.query_one("#patch_json_verdict", Static)
            stamp = panel.query_one("#patch_json_stamp", Static)
            hist_strip = panel.query_one("#patch_history_strip", Static)
            hist_ctrl = panel.query_one("#patch_history_controls")
            exec_row = panel.query_one("#patch_execute_row")
            scope_line = panel.query_one("#patch_scope_line", Static)
            json_view = panel.query_one("#patch_json_view", TextArea)
            val_btn = panel.query_one("#patch_json_validate_refresh_button", Button)
            parse_btn = panel.query_one("#patch_paste_parse_button", Button)
            paste_ctrls = panel.query_one("#patch_paste_controls")

            clipped_btns = []
            for btn in paste_ctrls.query(Button):
                if _is_displayed(btn) and btn.region.right > win_json.content_region.right:
                    clipped_btns.append((btn.id, btn.region, win_json.content_region))

            child_order = [
                c.id for c in win_json.children
                if c.id in ("patch_history_strip", "patch_history_controls")
            ]
            return {
                "verdict_ok": _is_displayed(verdict) and verdict.region.height == 1,
                "stamp_displayed": _is_displayed(stamp),
                "hist_strip_parent": hist_strip.parent.id,
                "hist_ctrl_parent": hist_ctrl.parent.id,
                "exec_row_parent": exec_row.parent.id,
                "scope_parent": scope_line.parent.id,
                "scope_displayed": _is_displayed(scope_line) and scope_line.region.width > 0,
                "hist_order": child_order,
                "json_h": json_view.region.height,
                "val_label": str(val_btn.label),
                "parse_label": str(parse_btn.label),
                "clipped_btns": clipped_btns,
            }

    res = asyncio.run(_run())
    assert res["verdict_ok"] is True, (size, res)
    assert res["stamp_displayed"] is True, (size, res)
    assert res["hist_strip_parent"] == "patch_win_json"
    assert res["hist_ctrl_parent"] == "patch_win_json"
    assert res["exec_row_parent"] == "patch_win_json"
    assert res["scope_parent"] == "patch_execute_row"
    assert res["scope_displayed"] is True, (size, res)
    assert res["hist_order"] == ["patch_history_strip", "patch_history_controls"]
    assert res["json_h"] >= min_json_h, (size, res)
    assert res["clipped_btns"] == [], (size, res)
    if expect_compact_labels:
        assert res["val_label"] == "Validate", res
        assert res["parse_label"] == "Parse", res
    else:
        assert res["val_label"] == "Validate & Refresh", res
        assert res["parse_label"] == "Parse pasted", res


@pytest.mark.parametrize(
    "payload,expected_sub",
    [
        ("\x1b[31m[bold]SYM_CSI\x1b[0m", "[bold]SYM_CSI"),
        ("\x1b]0;evil\x07SYM_OSC", "SYM_OSC"),
        ("\x1bP1$rBAD\x1b\\SYM_DCS", "SYM_DCS"),
        ("A\u202e\u2066\u200b\u3164\u2800\uffa0e\u0301\u20ddB", "AeB"),
        ("日" * 50, "日" * 20),
        ("\x1b]0;UNTERM_OSC", ""),
        ("\x1bP1$rUNTERM_DCS", ""),
        ("\x9d0;UNTERM_C1", ""),
        ("\x1b(BSYM_CHARSET", "SYM_CHARSET"),
        ("\u2800" * 200 + "REAL_SYM", "REAL_SYM"),
    ],
)
def test_pf2_008_breadcrumb_hostile_symbol_and_address_scrub(
    tmp_path: Path,
    payload: str,
    expected_sub: str,
) -> None:
    """R-PF2-008: Breadcrumb symbol scrubber strips CSI/OSC/DCS/unterminated/bidi/fillers/Mn/Me, bounds <=40 cells, rejects bool/negative addresses, and renders valid hex address + literal Text."""
    from s19_app.tui.screens_directionb.patch_editor.panel import _scrub_breadcrumb_symbol

    cleaned = _scrub_breadcrumb_symbol(payload, max_cells=40)
    assert cell_len(cleaned) <= 40
    assert "\x1b" not in cleaned
    assert "UNTERM" not in cleaned
    if expected_sub:
        assert expected_sub in cleaned
    else:
        assert cleaned == ""
    for ch in cleaned:
        cat = unicodedata.category(ch)
        assert cat not in ("Cc", "Cf", "Zl", "Zp", "Mn", "Me", "Mc", "Co", "Cs"), (payload, ch, cat)
        assert ch not in ("\u3164", "\u2800", "\u115f", "\u1160", "\uffa0")

    if not expected_sub:
        return

    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(200, 44)) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            panel.query_one("#patch_tab_inspector", Button).press()
            for _ in range(4):
                await pilot.pause()

            fake_row_bool = SimpleNamespace(
                name=payload,
                definition=SimpleNamespace(address=True),
            )
            fake_row_neg = SimpleNamespace(
                name=payload,
                definition=SimpleNamespace(address=-4),
            )
            fake_row_ok = SimpleNamespace(
                name=payload,
                definition=SimpleNamespace(address=0x1234),
            )
            orig_row_fn = panel._sheet._row
            panel._sheet._row = lambda: fake_row_bool
            panel._refresh_drawer_breadcrumb()
            bc = panel.query_one("#patch_drawer_breadcrumb", Static)
            text_bool = _plain(bc)

            panel._sheet._row = lambda: fake_row_neg
            panel._refresh_drawer_breadcrumb()
            text_neg = _plain(bc)

            panel._sheet._row = lambda: fake_row_ok
            panel._refresh_drawer_breadcrumb()
            text_ok = _plain(bc)
            panel._sheet._row = orig_row_fn
            return {
                "text_bool": text_bool,
                "text_neg": text_neg,
                "text_ok": text_ok,
            }

    res = asyncio.run(_run())
    assert expected_sub[:12] in res["text_bool"], res
    assert "\x1b" not in res["text_bool"]
    assert "0x1" not in res["text_bool"]
    assert "0x-" not in res["text_neg"]
    assert "(0x1234)" in res["text_ok"], res


def test_pf2_resize_drawer_to_overlay_transition_and_unmounted_safety(tmp_path: Path) -> None:
    """R-PF2-002/003: Resizing live transitions drawer <-> overlay cleanly and unmounted __new__ stays safe."""
    unmounted = PatchEditorPanel.__new__(PatchEditorPanel)
    assert unmounted._viewport_size() == (0, 0)
    assert unmounted._is_workbench_drawer_or_overlay_open() is False

    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            split = panel.query_one("#patch_workspace_split")
            panel.query_one("#patch_tab_json", Button).press()
            for _ in range(4):
                await pilot.pause()
            at_120 = (
                split.has_class("-drawer-open"),
                split.has_class("-drawer-wide"),
                panel.has_class("-overlay-open"),
            )

            panel.query_one("#patch_sheet_body").focus()
            await pilot.pause()
            await pilot.resize_terminal(104, 30)
            for _ in range(5):
                await pilot.pause()
            at_104 = (
                split.has_class("-drawer-open"),
                split.has_class("-drawer-wide"),
                panel.has_class("-overlay-open"),
            )
            focused_after_resize = app.focused is not None
            await pilot.press("escape")
            for _ in range(4):
                await pilot.pause()
            esc_closed_after_resize = (
                panel.query_one("#patch_tab_switcher", ContentSwitcher).current
                == "patch_win_script"
            )
            panel.query_one("#patch_tab_json", Button).press()
            for _ in range(4):
                await pilot.pause()

            await pilot.resize_terminal(200, 44)
            for _ in range(5):
                await pilot.pause()
            at_200 = (
                split.has_class("-drawer-open"),
                split.has_class("-drawer-wide"),
                panel.has_class("-overlay-open"),
            )
            return {
                "at_120": at_120,
                "at_104": at_104,
                "focused_after_resize": focused_after_resize,
                "esc_closed_after_resize": esc_closed_after_resize,
                "at_200": at_200,
            }

    res = asyncio.run(_run())
    assert res["at_120"] == (True, False, False), res
    assert res["at_104"] == (False, False, True), res
    assert res["focused_after_resize"] is True, res
    assert res["esc_closed_after_resize"] is True, res
    assert res["at_200"] == (True, True, False), res
