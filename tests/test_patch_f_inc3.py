"""Acceptance tests for Patch Editor Variant F inc-3 (US-PF3: Compact Chrome, Polaris Deck, Input Caps, Funnel Stack, 4-BP Gate)."""
from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any, Tuple

import pytest
from rich.text import Text
from textual.widgets import Button, DataTable, Input, Static, TextArea

from s19_app.tui.app import S19TuiApp
from s19_app.tui.screens_directionb.patch_editor.panel import FunnelPane, PatchEditorPanel
from tests.b97_probes import painted_rows
from tests.test_patch_f_inc2 import _boot_patch, _is_displayed, _plain, _write_fixtures


_POLARIS_ALLOW_RE = re.compile(r"^[◆ ·A-Za-z0-9+/]+$")


def test_pf3_001_cdfx_bar_hidden_live_button_in_file_row_and_doc_controls(tmp_path: Path) -> None:
    """R-PF3-001: #patch_cdfx_bar stays display=False (0 rows) even after close, #patch_import_cdfx_button lives in #patch_doc_file_line2 bubbling to app, and #patch_doc_controls keeps exact 3 buttons."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            bar = app.query_one("#patch_cdfx_bar")
            btn = app.query_one("#patch_import_cdfx_button", Button)
            cdfx_panel = app.query_one("#cdfx_import_panel")
            controls = panel.query_one("#patch_doc_controls")

            init_bar_h = bar.region.height
            init_bar_disp = bar.display
            init_bar_btns = len(list(bar.query(Button)))
            btn_parent = btn.parent.id
            doc_ctrl_ids = [b.id for b in controls.query(Button)]
            all_cdfx_btns = len(list(app.query("#patch_import_cdfx_button")))

            await pilot.click("#patch_import_cdfx_button")
            for _ in range(4):
                await pilot.pause()
            opened_cdfx = (not cdfx_panel.has_class("hidden")) and panel.has_class("hidden")

            await pilot.click("#cdfx_imp_close_button")
            for _ in range(4):
                await pilot.pause()
            closed_cdfx = cdfx_panel.has_class("hidden") and (not panel.has_class("hidden"))
            bar_h_after_close = bar.region.height
            bar_disp_after_close = bar.display

            return {
                "init_bar_h": init_bar_h,
                "init_bar_disp": init_bar_disp,
                "init_bar_btns": init_bar_btns,
                "btn_parent": btn_parent,
                "doc_ctrl_ids": doc_ctrl_ids,
                "all_cdfx_btns": all_cdfx_btns,
                "opened_cdfx": opened_cdfx,
                "closed_cdfx": closed_cdfx,
                "bar_h_after_close": bar_h_after_close,
                "bar_disp_after_close": bar_disp_after_close,
            }

    res = asyncio.run(_run())
    assert res["init_bar_h"] == 0 and res["init_bar_disp"] is False, res
    assert res["init_bar_btns"] == 0, res
    assert res["btn_parent"] == "patch_doc_file_line2", res
    assert res["all_cdfx_btns"] == 1, res
    assert res["doc_ctrl_ids"] == [
        "patch_doc_validate_button",
        "patch_doc_apply_button",
        "patch_doc_save_button",
    ], res
    assert res["opened_cdfx"] is True, res
    assert res["closed_cdfx"] is True, res
    assert res["bar_h_after_close"] == 0 and res["bar_disp_after_close"] is False, res


@pytest.mark.parametrize(
    "size,expect_hidden",
    [
        ((80, 24), True),
        ((104, 30), True),
        ((120, 34), False),
        ((200, 44), False),
    ],
)
def test_pf3_002_legend_auto_hides_below_34_rows_and_shows_at_34_plus(
    tmp_path: Path,
    size: Tuple[int, int],
    expect_hidden: bool,
) -> None:
    """R-PF3-002: -compact-chrome hides #patch_legend below 34 rows and displays it at >=34 rows."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            legend = panel.query_one("#patch_legend")
            return {
                "compact_chrome": panel.has_class("-compact-chrome"),
                "legend_displayed": _is_displayed(legend),
                "legend_h": legend.region.height,
            }

    res = asyncio.run(_run())
    assert res["compact_chrome"] is expect_hidden, (size, res)
    assert res["legend_displayed"] is (not expect_hidden), (size, res)
    if expect_hidden:
        assert res["legend_h"] == 0, (size, res)
    else:
        assert res["legend_h"] >= 1, (size, res)


@pytest.mark.parametrize("size", [(80, 24), (118, 34), (120, 34), (200, 44)])
def test_pf3_003_polaris_dirty_deck_live_count_and_zero_ellipsis(
    tmp_path: Path,
    size: Tuple[int, int],
) -> None:
    """R-PF3-003: Clean document shows 5 shortcuts without -f-dirty; dirty document shows bold -f-dirty Polaris count updating live with zero ellipsis."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await _boot_patch(app, pilot, paths, load_doc=False)
            hints = panel.query_one("#patch_pipeline_hints", Static)

            clean_dirty_cls = hints.has_class("-f-dirty")
            clean_painted = painted_rows(app, hints)[0].strip()

            panel._dirty = True
            panel._refresh_dirty_indicator()
            await pilot.pause()
            dirty_zero_cls = hints.has_class("-f-dirty")
            dirty_zero_painted = painted_rows(app, hints)[0].strip()

            panel.mark_saved()
            await pilot.pause()
            panel.query_one("#patch_doc_path_input", Input).value = str(paths["chg"])
            panel.query_one("#patch_doc_load_button", Button).press()
            for _ in range(8):
                await pilot.pause()
            panel._dirty = True
            panel._refresh_dirty_indicator()
            await pilot.pause()
            dirty_five_painted = painted_rows(app, hints)[0].strip()

            panel.refresh_entries(panel._entry_rows[:2])
            await pilot.pause()
            dirty_two_painted = painted_rows(app, hints)[0].strip()

            panel.mark_saved()
            await pilot.pause()
            after_save_cls = hints.has_class("-f-dirty")

            return {
                "clean_dirty_cls": clean_dirty_cls,
                "clean_painted": clean_painted,
                "dirty_zero_cls": dirty_zero_cls,
                "dirty_zero_painted": dirty_zero_painted,
                "dirty_five_painted": dirty_five_painted,
                "dirty_two_painted": dirty_two_painted,
                "after_save_cls": after_save_cls,
            }

    res = asyncio.run(_run())
    assert res["clean_dirty_cls"] is False, (size, res)
    assert "…" not in res["clean_painted"], (size, res)
    if size[0] >= 118:
        for tok in ("Alt+V", "Alt+A", "Alt+W", "Alt+J", "Alt+R"):
            assert tok in res["clean_painted"], (size, tok, res)
    else:
        assert "Alt+V/A/W/J" in res["clean_painted"] and "Alt+R" in res["clean_painted"], (size, res)

    assert res["dirty_zero_cls"] is True, (size, res)
    assert "◆ unsaved" in res["dirty_zero_painted"] and "0 unsaved" not in res["dirty_zero_painted"], (size, res)
    assert "…" not in res["dirty_zero_painted"], (size, res)

    assert "◆ 5 unsaved" in res["dirty_five_painted"] and "Alt+J" in res["dirty_five_painted"], (size, res)
    assert "…" not in res["dirty_five_painted"], (size, res)
    assert "◆ 2 unsaved" in res["dirty_two_painted"] and "Alt+J" in res["dirty_two_painted"], (size, res)
    assert "…" not in res["dirty_two_painted"], (size, res)
    assert res["after_save_cls"] is False, (size, res)


@pytest.mark.parametrize("size", [(200, 44), (220, 44)])
def test_pf3_004_ultrawide_input_width_caps(tmp_path: Path, size: Tuple[int, int]) -> None:
    """R-PF3-004: Address inputs cap <=18 and value/bytes/filter/raw-value inputs cap <=72 on ultrawide viewports."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, tuple[int, Any]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            out: dict[str, tuple[int, Any]] = {}

            pf = panel.query_one("#patch_param_filter", Input)
            out["patch_param_filter"] = (pf.region.width, pf.styles.max_width)

            panel.query_one("#patch_tab_inspector", Button).press()
            for _ in range(4):
                await pilot.pause()
            for sel in (
                "patch_entry_address_input",
                "patch_entry_value_input",
                "patch_entry_bytes_input",
            ):
                inp = panel.query_one(f"#{sel}", Input)
                out[sel] = (inp.region.width, inp.styles.max_width)

            panel.query_one("#patch_tab_script", Button).press()
            for _ in range(3):
                await pilot.pause()
            panel._raw_target_manual = True
            panel._raw_target_override = True
            panel._sync_raw_target_mode()
            for _ in range(4):
                await pilot.pause()
            for sel in ("patch_raw_addr_input", "patch_raw_value_input"):
                inp = panel.query_one(f"#{sel}", Input)
                out[sel] = (inp.region.width, inp.styles.max_width)
            return out

    res = asyncio.run(_run())
    for sel in ("patch_entry_address_input", "patch_raw_addr_input"):
        w, mw = res[sel]
        assert 0 < w <= 18, (size, sel, w, mw)
        assert mw is not None and mw.value == 18, (size, sel, mw)
    for sel in (
        "patch_entry_value_input",
        "patch_entry_bytes_input",
        "patch_param_filter",
        "patch_raw_value_input",
    ):
        w, mw = res[sel]
        assert 0 < w <= 72, (size, sel, w, mw)
        assert mw is not None and mw.value == 72, (size, sel, mw)


@pytest.mark.parametrize("size,open_drawer", [((80, 24), False), ((120, 34), True)])
def test_pf3_005_funnel_compact_var_label_literal_and_zero_clip(
    tmp_path: Path,
    size: Tuple[int, int],
    open_drawer: bool,
) -> None:
    """R-PF3-005: Compact/narrow closed Funnel button renders literal ${VAR} / ${VAR}(N) with zero right clip."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            if open_drawer:
                panel.query_one("#patch_tab_inspector", Button).press()
                for _ in range(4):
                    await pilot.pause()
            insp = panel.query_one("#patch_inspector")
            fb = panel.query_one("#patch_funnel_button", Button)
            lbl0 = str(fb.label)
            painted0 = painted_rows(app, fb)[0].strip()
            clip0 = fb.region.right > insp.content_region.right

            for r in panel._entry_rows[:2]:
                r.funnel_var = "BOOST_LIM"
            panel._sync_funnel_button()
            for _ in range(3):
                await pilot.pause()
            lbl2 = str(fb.label)
            painted2 = painted_rows(app, fb)[0].strip()
            clip2 = fb.region.right > insp.content_region.right
            return {
                "lbl0": lbl0,
                "painted0": painted0,
                "clip0": clip0,
                "lbl2": lbl2,
                "painted2": painted2,
                "clip2": clip2,
            }

    res = asyncio.run(_run())
    assert res["lbl0"] == "${VAR}" and "${VAR}" in res["painted0"] and res["clip0"] is False, (size, res)
    assert res["lbl2"] == "${VAR}(2)" and "${VAR}(2)" in res["painted2"] and res["clip2"] is False, (size, res)


def test_pf3_006_funnel_narrow_stack_zero_overflow_back_pill_and_resize(tmp_path: Path) -> None:
    """R-PF3-006: FunnelPane stacks vertically <96 cols with -funnel-compact-dock zero overflow, visible empty state, protected back pill, and clean 80x24 <-> 120x34 resize."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            panel = await _boot_patch(app, pilot, paths, load_doc=False)
            panel.action_toggle_funnel_studio(from_button=True)
            for _ in range(5):
                await pilot.pause()
            fp = panel.query_one("#patch_funnel_pane", FunnelPane)
            left = fp.query_one("#patch_funnel_left")
            right = fp.query_one("#patch_funnel_right")
            empty = fp.query_one("#patch_funnel_empty")
            back_pill = fp.query_one("#patch_funnel_pill_back", Static)
            send_pill = fp.query_one("#patch_funnel_pill_send", Static)
            sheet_win = panel.query_one("#patch_sheet_win")

            empty_at_80 = {
                "narrow_stack": fp.has_class("-narrow-stack"),
                "compact_dock": panel.has_class("-funnel-compact-dock"),
                "vertical": left.region.bottom <= right.region.y,
                "empty_visible_h": empty.region.height,
                "back_text": _plain(back_pill).strip(),
                "back_w": back_pill.region.width,
                "max_scroll_y": fp.max_scroll_y,
                "send_inside": sheet_win.content_region.contains_region(send_pill.region),
            }

            panel.query_one("#patch_doc_path_input", Input).value = str(paths["chg"])
            panel.query_one("#patch_doc_load_button", Button).press()
            for _ in range(8):
                await pilot.pause()
            populated_scroll_80 = fp.max_scroll_y

            await pilot.resize_terminal(120, 34)
            for _ in range(6):
                await pilot.pause()
            table = fp.query_one("#patch_funnel_entries_table", DataTable)
            at_120 = {
                "narrow_stack": fp.has_class("-narrow-stack"),
                "compact_dock": panel.has_class("-funnel-compact-dock"),
                "horizontal": left.region.right <= right.region.x,
                "back_text": _plain(back_pill).strip(),
                "max_scroll_x": table.max_scroll_x,
            }
            return {
                "empty_at_80": empty_at_80,
                "populated_scroll_80": populated_scroll_80,
                "at_120": at_120,
            }

    res = asyncio.run(_run())
    e80 = res["empty_at_80"]
    assert e80["narrow_stack"] is True, e80
    assert e80["compact_dock"] is True, e80
    assert e80["vertical"] is True, e80
    assert e80["empty_visible_h"] >= 1, e80
    assert e80["back_text"] == "← Sheet" and e80["back_w"] >= 9, e80
    assert e80["max_scroll_y"] == 0, e80
    assert e80["send_inside"] is True, e80
    assert res["populated_scroll_80"] == 0, res
    a120 = res["at_120"]
    assert a120["narrow_stack"] is False, a120
    assert a120["compact_dock"] is False, a120
    assert a120["horizontal"] is True, a120
    assert a120["back_text"] == "← Back to Sheet (Esc)", a120
    assert a120["max_scroll_x"] == 0, a120


@pytest.mark.parametrize(
    "size,min_json_h",
    [
        ((80, 24), 5),
        ((104, 30), 10),
        ((120, 34), 12),
        ((200, 44), 22),
    ],
)
def test_pf3_007_four_breakpoint_five_view_variant_f_gate(
    tmp_path: Path,
    size: Tuple[int, int],
    min_json_h: int,
) -> None:
    """R-PF3-007: Automated 4-breakpoint x 5-view Variant F acceptance gate."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await _boot_patch(app, pilot, paths)

            # View 1: Staging Sheet — complete 4-base originals & zero clipped action buttons
            mat = panel.query_one("#v2_diff_matrix", Static)
            mat_txt = _plain(mat)
            pane = panel.query_one("#v2_right_pane")
            staging_clipped = [
                b.id
                for b in panel.query("#v2_btns Button")
                if _is_displayed(b) and b.region.right > pane.content_region.right
            ]

            # View 2: Inspector — max_scroll_y == 0
            panel.query_one("#patch_tab_inspector", Button).press()
            for _ in range(5):
                await pilot.pause()
            insp_scroll = panel.query_one("#patch_pane_inspector").max_scroll_y
            insp = panel.query_one("#patch_inspector")
            insp_tab_clips = [
                c.id
                for c in panel.query_one("#patch_tabs").children
                if _is_displayed(c) and c.region.right > insp.content_region.right
            ]

            # View 3: Live JSON — generous lines & zero clipped buttons
            panel.query_one("#patch_tab_json", Button).press()
            for _ in range(5):
                await pilot.pause()
            win_json = panel.query_one("#patch_win_json")
            json_h = panel.query_one("#patch_json_view", TextArea).region.height
            json_clips = [
                b.id
                for b in panel.query("#patch_paste_controls Button")
                if _is_displayed(b) and b.region.right > win_json.content_region.right
            ]

            # View 4: Whole-Bytes Type-Over
            panel.query_one("#patch_tab_script", Button).press()
            for _ in range(3):
                await pilot.pause()
            panel.action_toggle_raw_target(from_button=True)
            for _ in range(4):
                await pilot.pause()
            raw_visible = _is_displayed(panel.query_one("#patch_raw_target_pane"))

            # View 5: Funnel Studio
            panel.action_toggle_funnel_studio(from_button=True)
            for _ in range(5):
                await pilot.pause()
            fp = panel.query_one("#patch_funnel_pane", FunnelPane)
            funnel_ok = _is_displayed(fp) and fp.max_scroll_y == 0

            return {
                "mat_has_ellipsis": "…" in mat_txt,
                "mat_has_orig": "2048.00" in mat_txt and "4096" in mat_txt and "00 10" in mat_txt,
                "staging_clipped": staging_clipped,
                "insp_scroll": insp_scroll,
                "insp_tab_clips": insp_tab_clips,
                "json_h": json_h,
                "json_clips": json_clips,
                "raw_visible": raw_visible,
                "funnel_ok": funnel_ok,
            }

    res = asyncio.run(_run())
    assert res["mat_has_ellipsis"] is False, (size, res)
    assert res["mat_has_orig"] is True, (size, res)
    assert res["staging_clipped"] == [], (size, res)
    assert res["insp_scroll"] == 0, (size, res)
    assert res["insp_tab_clips"] == [], (size, res)
    assert res["json_h"] >= min_json_h, (size, res)
    assert res["json_clips"] == [], (size, res)
    assert res["raw_visible"] is True, (size, res)
    assert res["funnel_ok"] is True, (size, res)


@pytest.mark.parametrize(
    "hostile_path",
    [
        "\x1b[31mEVIL_CSI.json",
        "\x1b]0;EVIL_OSC\x07p.json",
        "dir/\u202eEVIL_BIDI.json",
        "[red]EVIL_MARKUP[/red].json",
    ],
)
def test_pf3_008_polaris_hints_hostile_path_isolation(tmp_path: Path, hostile_path: str) -> None:
    """R-PF3-008: Hostile file paths/identities never enter #patch_pipeline_hints; painted text matches strict allow-list."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            panel._identity = (hostile_path, "change")
            panel.query_one("#patch_doc_path_input", Input).value = hostile_path
            panel._dirty = True
            panel._refresh_dirty_indicator()
            await pilot.pause()
            hints = panel.query_one("#patch_pipeline_hints", Static)
            raw_txt = _plain(hints)
            painted = painted_rows(app, hints)[0].strip()
            return {"raw": raw_txt, "painted": painted}

    res = asyncio.run(_run())
    assert "EVIL" not in res["raw"] and "EVIL" not in res["painted"], res
    assert "\x1b" not in res["raw"] and "\u202e" not in res["raw"], res
    assert res["painted"].startswith("◆ 5 unsaved"), res
    assert _POLARIS_ALLOW_RE.match(res["painted"]), f"unexpected chars in {res['painted']!r}"
