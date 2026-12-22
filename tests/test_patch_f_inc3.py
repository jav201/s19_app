"""Acceptance tests for Patch Editor Variant F inc-3 (US-PF3: Compact Chrome, Polaris Deck, Input Caps, Funnel Stack, 4-BP Gate)."""
from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any, Tuple

import pytest
from textual.widgets import Button, DataTable, Input, Static, TextArea

from s19_app.tui.app import S19TuiApp
from s19_app.tui.screens_directionb.patch_editor.panel import FunnelPane
from tests.b97_probes import painted_rows
from tests.test_patch_f_inc2 import _boot_patch, _is_displayed, _plain, _write_fixtures


_POLARIS_ALLOW_RE = re.compile(r"^[◆ ·A-Za-z0-9+/]+$")


def _funnel_geometry_ok(fp: FunnelPane, sheet_win: Any) -> tuple[bool, list[str]]:
    issues: list[str] = []
    if fp.max_scroll_y != 0:
        issues.append(f"max_scroll_y={fp.max_scroll_y}")
    for sel in (
        "#patch_funnel_step2_head",
        "#patch_funnel_var_row",
        "#patch_funnel_mode_row",
        "#patch_funnel_guards",
        "#patch_funnel_step3_row",
        "#patch_funnel_emit_preview",
        "#patch_funnel_pill_back",
        "#patch_funnel_pill_send",
    ):
        w = fp.query_one(sel)
        if not _is_displayed(w) or w.region.height <= 0 or w.region.width <= 0:
            issues.append(f"hidden:{sel}:{w.region}")
        elif not fp.content_region.contains_region(w.region):
            issues.append(f"out_of_fp:{sel}:{w.region}!<{fp.content_region}")
        elif not sheet_win.content_region.contains_region(w.region):
            issues.append(f"out_of_sheet:{sel}:{w.region}!<{sheet_win.content_region}")
    return (len(issues) == 0, issues)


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
        ((120, 33), True),
        ((120, 34), False),
        ((200, 44), False),
    ],
)
def test_pf3_002_legend_auto_hides_below_34_rows_and_shows_at_34_plus(
    tmp_path: Path,
    size: Tuple[int, int],
    expect_hidden: bool,
) -> None:
    """R-PF3-002: -compact-chrome hides #patch_legend below 34 rows and displays it at >=34 rows, including live resize across 33 <-> 34."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await _boot_patch(app, pilot, paths)
            legend = panel.query_one("#patch_legend")
            out: dict[str, Any] = {
                "compact_chrome": panel.has_class("-compact-chrome"),
                "legend_displayed": _is_displayed(legend),
                "legend_h": legend.region.height,
            }
            if size == (120, 34):
                await pilot.resize_terminal(120, 33)
                for _ in range(4):
                    await pilot.pause()
                out["resized_33_hidden"] = panel.has_class("-compact-chrome") and not _is_displayed(legend)
                await pilot.resize_terminal(120, 34)
                for _ in range(4):
                    await pilot.pause()
                out["resized_34_shown"] = (not panel.has_class("-compact-chrome")) and _is_displayed(legend)
            return out

    res = asyncio.run(_run())
    assert res["compact_chrome"] is expect_hidden, (size, res)
    assert res["legend_displayed"] is (not expect_hidden), (size, res)
    if expect_hidden:
        assert res["legend_h"] == 0, (size, res)
    else:
        assert res["legend_h"] >= 1, (size, res)
    if size == (120, 34):
        assert res["resized_33_hidden"] is True, res
        assert res["resized_34_shown"] is True, res


@pytest.mark.parametrize("size", [(80, 24), (104, 30), (118, 34), (120, 34), (200, 44)])
def test_pf3_003_polaris_dirty_deck_live_count_and_zero_ellipsis(
    tmp_path: Path,
    size: Tuple[int, int],
) -> None:
    """R-PF3-003: Clean document shows 5 shortcuts without -f-dirty; dirty document shows bold -f-dirty Polaris count updating live across mutations and resizes with zero ellipsis."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await _boot_patch(app, pilot, paths, load_doc=False)
            hints = panel.query_one("#patch_pipeline_hints", Static)

            clean_dirty_cls = hints.has_class("-f-dirty")
            clean_painted = painted_rows(app, hints)[0].strip()

            panel.note_unstaged()
            await pilot.pause()
            dirty_zero_cls = hints.has_class("-f-dirty")
            dirty_zero_painted = painted_rows(app, hints)[0].strip()

            panel.mark_saved()
            await pilot.pause()
            panel.query_one("#patch_doc_path_input", Input).value = str(paths["chg"])
            panel.query_one("#patch_doc_load_button", Button).press()
            for _ in range(8):
                await pilot.pause()
            panel.query_one("#patch_sheet_input", Input).value = "2100.0"
            panel.query_one("#v2_btn_stage", Button).press()
            for _ in range(6):
                await pilot.pause()
            dirty_five_painted = painted_rows(app, hints)[0].strip()

            panel.refresh_entries(panel._entry_rows[:2])
            await pilot.pause()
            dirty_two_painted = painted_rows(app, hints)[0].strip()

            resized_dirty_ok = True
            if size == (200, 44):
                await pilot.resize_terminal(80, 24)
                for _ in range(4):
                    await pilot.pause()
                p80 = painted_rows(app, hints)[0].strip()
                await pilot.resize_terminal(200, 44)
                for _ in range(4):
                    await pilot.pause()
                p200 = painted_rows(app, hints)[0].strip()
                resized_dirty_ok = (
                    "◆ 2 unsaved" in p80
                    and "…" not in p80
                    and "◆ 2 unsaved · Alt+J Save · Alt+V Val · Alt+A Apply · Alt+W Write · Alt+R Raw" in p200
                    and "…" not in p200
                )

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
                "resized_dirty_ok": resized_dirty_ok,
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

    assert "◆ 5 unsaved" in res["dirty_five_painted"] and "Alt+J Save" in res["dirty_five_painted"], (size, res)
    assert "…" not in res["dirty_five_painted"], (size, res)
    if size == (200, 44):
        assert (
            res["dirty_five_painted"]
            == "◆ 5 unsaved · Alt+J Save · Alt+V Val · Alt+A Apply · Alt+W Write · Alt+R Raw"
        ), res
    assert "◆ 2 unsaved" in res["dirty_two_painted"] and "Alt+J Save" in res["dirty_two_painted"], (size, res)
    assert "…" not in res["dirty_two_painted"], (size, res)
    assert res["resized_dirty_ok"] is True, (size, res)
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


@pytest.mark.parametrize(
    "size,open_drawer",
    [
        ((80, 24), False),
        ((118, 34), True),
        ((120, 34), True),
        ((176, 34), True),
    ],
)
def test_pf3_005_funnel_compact_var_label_literal_and_zero_clip(
    tmp_path: Path,
    size: Tuple[int, int],
    open_drawer: bool,
) -> None:
    """R-PF3-005: Compact/narrow closed Funnel button renders literal ${VAR} / ${VAR}(N) up to 32 bound vars with zero right clip."""
    paths = _write_fixtures(tmp_path)

    class _BoundStub:
        def __init__(self, idx: int) -> None:
            self.funnel_var = f"VAR_{idx}"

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
            samples: dict[int, dict[str, Any]] = {}
            for count in (0, 2, 10, 32):
                if count <= len(panel._entry_rows):
                    for idx, r in enumerate(panel._entry_rows):
                        r.funnel_var = f"BOOST_{idx}" if idx < count else None
                else:
                    panel._entry_rows = [_BoundStub(i) for i in range(count)]
                panel._sync_funnel_button()
                for _ in range(3):
                    await pilot.pause()
                samples[count] = {
                    "lbl": str(fb.label),
                    "painted": painted_rows(app, fb)[0].strip(),
                    "clip": fb.region.right > insp.content_region.right,
                }
            return samples

    res = asyncio.run(_run())
    for count, want in ((0, "${VAR}"), (2, "${VAR}(2)"), (10, "${VAR}(10)"), (32, "${VAR}(32)")):
        s = res[count]
        assert s["lbl"] == want and want in s["painted"] and s["clip"] is False, (size, count, s)


def test_pf3_006_funnel_narrow_stack_zero_overflow_back_pill_and_resize(tmp_path: Path) -> None:
    """R-PF3-006: FunnelPane stacks <96 cols across all 4 breakpoints + tall narrow + wide-short tabs, widens stacked columns, fits non-vacuously, and survives bidirectional resize."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            panel = await _boot_patch(app, pilot, paths, load_doc=False)
            panel.action_toggle_funnel_studio(from_button=True)
            for _ in range(6):
                await pilot.pause()
            fp = panel.query_one("#patch_funnel_pane", FunnelPane)
            left = fp.query_one("#patch_funnel_left")
            right = fp.query_one("#patch_funnel_right")
            empty = fp.query_one("#patch_funnel_empty")
            back_pill = fp.query_one("#patch_funnel_pill_back", Static)
            sheet_win = panel.query_one("#patch_sheet_win")
            geo_empty_ok, geo_empty_issues = _funnel_geometry_ok(fp, sheet_win)

            empty_at_80 = {
                "narrow_stack": fp.has_class("-narrow-stack"),
                "compact_dock": panel.has_class("-funnel-compact-dock"),
                "vertical": left.region.bottom <= right.region.y,
                "empty_visible_h": empty.region.height,
                "back_text": _plain(back_pill).strip(),
                "back_w": back_pill.region.width,
                "geo_ok": geo_empty_ok,
                "geo_issues": geo_empty_issues,
            }

            panel.query_one("#patch_doc_path_input", Input).value = str(paths["chg"])
            panel.query_one("#patch_doc_load_button", Button).press()
            for _ in range(8):
                await pilot.pause()
            geo_pop_ok, geo_pop_issues = _funnel_geometry_ok(fp, sheet_win)
            stacked_target_w = fp._col_widths[1]

            await pilot.resize_terminal(90, 44)
            for _ in range(6):
                await pilot.pause()
            tall_left_h = left.region.height

            await pilot.resize_terminal(104, 30)
            for _ in range(6):
                await pilot.pause()
            geo_104_ok, geo_104_issues = _funnel_geometry_ok(fp, sheet_win)
            at_104 = {
                "narrow_stack": fp.has_class("-narrow-stack"),
                "horizontal": left.region.right <= right.region.x,
                "geo_ok": geo_104_ok,
                "geo_issues": geo_104_issues,
            }

            await pilot.resize_terminal(120, 34)
            for _ in range(6):
                await pilot.pause()
            table = fp.query_one("#patch_funnel_entries_table", DataTable)
            geo_120_ok, geo_120_issues = _funnel_geometry_ok(fp, sheet_win)
            at_120 = {
                "narrow_stack": fp.has_class("-narrow-stack"),
                "compact_dock": panel.has_class("-funnel-compact-dock"),
                "horizontal": left.region.right <= right.region.x,
                "back_text": _plain(back_pill).strip(),
                "max_scroll_x": table.max_scroll_x,
                "geo_ok": geo_120_ok,
                "geo_issues": geo_120_issues,
            }

            await pilot.resize_terminal(200, 44)
            for _ in range(6):
                await pilot.pause()
            geo_200_ok, geo_200_issues = _funnel_geometry_ok(fp, sheet_win)
            at_200 = {
                "narrow_stack": fp.has_class("-narrow-stack"),
                "horizontal": left.region.right <= right.region.x,
                "target_w": fp._col_widths[1],
                "geo_ok": geo_200_ok,
                "geo_issues": geo_200_issues,
            }

            await pilot.resize_terminal(118, 30)
            for _ in range(5):
                await pilot.pause()
            panel.query_one("#patch_tab_json", Button).press()
            for _ in range(5):
                await pilot.pause()
            json_at_118x30 = {
                "compact_dock": panel.has_class("-funnel-compact-dock"),
                "switcher_h": panel.query_one("#patch_tab_switcher").region.height,
                "json_h": panel.query_one("#patch_json_view", TextArea).region.height,
            }

            panel.query_one("#patch_tab_script", Button).press()
            for _ in range(4):
                await pilot.pause()
            panel.query_one("#patch_doc_entries_table").focus()
            await pilot.pause()
            await pilot.resize_terminal(80, 24)
            for _ in range(6):
                await pilot.pause()
            geo_rev_ok, geo_rev_issues = _funnel_geometry_ok(fp, sheet_win)
            rev_80 = {
                "narrow_stack": fp.has_class("-narrow-stack"),
                "compact_dock": panel.has_class("-funnel-compact-dock"),
                "target_w": fp._col_widths[1],
                "focused_id": app.focused.id if app.focused is not None else None,
                "geo_ok": geo_rev_ok,
                "geo_issues": geo_rev_issues,
            }

            return {
                "empty_at_80": empty_at_80,
                "geo_pop_ok": geo_pop_ok,
                "geo_pop_issues": geo_pop_issues,
                "stacked_target_w": stacked_target_w,
                "tall_left_h": tall_left_h,
                "at_104": at_104,
                "at_120": at_120,
                "at_200": at_200,
                "json_at_118x30": json_at_118x30,
                "rev_80": rev_80,
            }

    res = asyncio.run(_run())
    e80 = res["empty_at_80"]
    assert e80["narrow_stack"] is True and e80["compact_dock"] is True, e80
    assert e80["vertical"] is True and e80["empty_visible_h"] >= 1, e80
    assert e80["back_text"] == "← Sheet" and e80["back_w"] >= 9, e80
    assert e80["geo_ok"] is True, e80
    assert res["geo_pop_ok"] is True, res["geo_pop_issues"]
    assert res["stacked_target_w"] >= 25, res
    assert res["tall_left_h"] >= 12, res
    assert res["at_104"]["narrow_stack"] is False and res["at_104"]["horizontal"] is True and res["at_104"]["geo_ok"] is True, res["at_104"]
    a120 = res["at_120"]
    assert a120["narrow_stack"] is False and a120["compact_dock"] is False and a120["horizontal"] is True, a120
    assert a120["back_text"] == "← Back to Sheet (Esc)" and a120["max_scroll_x"] == 0 and a120["geo_ok"] is True, a120
    a200 = res["at_200"]
    assert a200["narrow_stack"] is False and a200["horizontal"] is True and a200["target_w"] >= 30 and a200["geo_ok"] is True, a200
    j118 = res["json_at_118x30"]
    assert j118["compact_dock"] is False and j118["switcher_h"] > 0 and j118["json_h"] > 0, j118
    r80 = res["rev_80"]
    assert r80["narrow_stack"] is True and r80["compact_dock"] is True and r80["target_w"] >= 25 and r80["geo_ok"] is True, r80
    assert r80["focused_id"] is not None, r80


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
    """R-PF3-007: Automated 4-breakpoint x 5-view Variant F acceptance gate with non-vacuous geometry and clip checks."""
    paths = _write_fixtures(tmp_path)

    async def _run() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            panel = await _boot_patch(app, pilot, paths)

            mat = panel.query_one("#v2_diff_matrix", Static)
            mat_txt = _plain(mat)
            pane = panel.query_one("#v2_right_pane")
            staging_clipped = [
                b.id
                for b in panel.query("#v2_btns Button")
                if _is_displayed(b) and b.region.right > pane.content_region.right
            ]
            chrome_clipped = [
                b.id
                for b in panel.query("#patch_doc_file_row Button, #patch_doc_controls Button")
                if _is_displayed(b) and b.region.right > panel.content_region.right
            ]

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

            panel.query_one("#patch_tab_script", Button).press()
            for _ in range(3):
                await pilot.pause()
            panel.action_toggle_raw_target(from_button=True)
            for _ in range(4):
                await pilot.pause()
            raw_pane = panel.query_one("#patch_raw_target_pane")
            raw_pill_clips = [
                p.id
                for p in raw_pane.query(".raw-pill")
                if _is_displayed(p) and not raw_pane.content_region.contains_region(p.region)
            ]
            raw_ok = _is_displayed(raw_pane) and raw_pane.max_scroll_y == 0 and raw_pill_clips == []

            panel.action_toggle_funnel_studio(from_button=True)
            for _ in range(6):
                await pilot.pause()
            fp = panel.query_one("#patch_funnel_pane", FunnelPane)
            sheet_win = panel.query_one("#patch_sheet_win")
            funnel_ok, funnel_issues = _funnel_geometry_ok(fp, sheet_win)

            return {
                "mat_has_ellipsis": "…" in mat_txt,
                "mat_has_orig": "2048.00" in mat_txt and "4096" in mat_txt and "00 10" in mat_txt,
                "staging_clipped": staging_clipped,
                "chrome_clipped": chrome_clipped,
                "insp_scroll": insp_scroll,
                "insp_tab_clips": insp_tab_clips,
                "json_h": json_h,
                "json_clips": json_clips,
                "raw_ok": raw_ok,
                "raw_pill_clips": raw_pill_clips,
                "funnel_ok": _is_displayed(fp) and funnel_ok,
                "funnel_issues": funnel_issues,
            }

    res = asyncio.run(_run())
    assert res["mat_has_ellipsis"] is False, (size, res)
    assert res["mat_has_orig"] is True, (size, res)
    assert res["staging_clipped"] == [], (size, res)
    assert res["chrome_clipped"] == [], (size, res)
    assert res["insp_scroll"] == 0, (size, res)
    assert res["insp_tab_clips"] == [], (size, res)
    assert res["json_h"] >= min_json_h, (size, res)
    assert res["json_clips"] == [], (size, res)
    assert res["raw_ok"] is True, (size, res)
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
            panel.note_unstaged()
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
