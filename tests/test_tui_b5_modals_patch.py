"""Behavioral acceptance tests for TUI Design 0.8.0 Batch 5 (US-TB5-1..4)."""

from __future__ import annotations

import array
import asyncio
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

import pytest
from textual.containers import VerticalScroll
from textual.geometry import Region
from textual.widgets import Button, Input, Label, ListItem, ListView, Select, SelectionList, Static, TextArea

from s19_app.tui.a2l_definition import Definition, Limits
from s19_app.tui.a2l_parameter_picker import A2LParameterPicker
from s19_app.tui.app import S19TuiApp
from s19_app.tui.definition_bench import BENCH_PASTE_MAX_CHARS, BenchState, BenchValues, Grid
from s19_app.tui.models import LoadedFile
from s19_app.tui.screens import (
    BulkParameterAddScreen,
    ChangeSetJsonScreen,
    ConfirmDiscardScreen,
    ConfirmQuestionScreen,
    ConfirmWriteResult,
    ConfirmWriteScreen,
    EntryJsonScreen,
    FileRefCandidate,
    FileRefChooserScreen,
    FlowBlockEditScreen,
    LegendScreen,
    LoadDialog,
    LoadFlowScreen,
    LoadRow,
    OperationsScreen,
    ReportViewerScreen,
    SaveFlowScreen,
    SavePreview,
    SaveProjectScreen,
    SelectVariantScreen,
)
from s19_app.tui.screens_directionb.patch_editor.bench_paste_modal import BenchPasteModal
from s19_app.tui.screens_directionb.shared import LoadGuardScreen
from s19_app.tui.services.flow_model import ExternalStepBlock, ReportBlock, SourceBlock
from s19_app.tui.window_help import WindowHelpScreen

FOUR_SIZES: Tuple[Tuple[int, int], ...] = (
    (80, 24),
    (104, 30),
    (120, 34),
    (200, 44),
)

from s19_app.tui import screens as _tui_screens_mod

_TUI_DIR = Path(_tui_screens_mod.__file__).resolve().parent
_STYLES_TCSS = _TUI_DIR / "styles.tcss"
_B5_CSS_MARKER = "/* === TUI Design 0.8.0 Batch 5"


def _dummy_loaded(tmp_path: Path) -> LoadedFile:
    p = tmp_path / "sample.s19"
    p.write_text("S0030000FC\nS9030000FC\n", encoding="utf-8")
    return LoadedFile(
        path=p,
        file_type="s19",
        mem_map={0x1000: 0xAA, 0x1001: 0xBB},
        row_bases=[0x1000],
        ranges=[(0x1000, 0x1001)],
        range_validity=[True],
        errors=[],
        a2l_path=None,
        a2l_data=None,
    )


def _paint_rows(widget) -> List[str]:
    crop = Region(0, 0, widget.region.width, widget.region.height)
    lines = widget.render_lines(crop)
    return ["".join(seg.text for seg in strip) for strip in lines]


def _make_save_project(
    *, with_assignments: bool = True
) -> SaveProjectScreen:
    preview = SavePreview(
        where=(("Folder", "projects/demo"),),
        rows=("demo.s19 (2 bytes)",),
        plan=None,
        refused=False,
    )
    variants = [("v1", "Variant A"), ("v2", "Variant B")] if with_assignments else None
    candidates = ["a.s19", "b.s19"] if with_assignments else None
    return SaveProjectScreen(
        preview=lambda _name: preview,
        confirm=lambda _name, _plan: None,
        initial_name="demo",
        variants=variants,
        candidate_files=candidates,
    )


def _assert_buttons_contained(screen, dialog_id: str, button_ids: Tuple[str, ...], width: int, height: int) -> None:
    dlg = screen.query_one(f"#{dialog_id}")
    assert dlg.region.x >= 0 and dlg.region.right <= width, f"{dialog_id} X OOB @ {width}x{height}: {dlg.region}"
    assert dlg.region.y >= 0 and dlg.region.bottom <= height, f"{dialog_id} Y OOB @ {width}x{height}: {dlg.region}"
    for bid in button_ids:
        btn = screen.query_one(f"#{bid}", Button)
        assert btn.region.height == 1, f"{bid} height={btn.region.height} != 1 @ {width}x{height}"
        assert btn.region.x >= dlg.region.x, f"{bid} left-clipped @ {width}x{height}"
        assert btn.region.right <= dlg.region.right, f"{bid} right-clipped @ {width}x{height}: btn={btn.region} dlg={dlg.region}"
        assert btn.region.bottom <= dlg.region.bottom, f"{bid} bottom-clipped @ {width}x{height}"


# ---------------------------------------------------------------------------
# R-TB5.1: 1-row compact modal buttons, narrow 92% regime, visible button focus
# ---------------------------------------------------------------------------


def test_r_tb5_1_modal_compact_buttons_and_narrow_zero_clip(tmp_path: Path) -> None:
    async def _run() -> None:
        loaded = _dummy_loaded(tmp_path)
        rpt = tmp_path / "report_01.md"
        rpt.write_text("# Demo Report\n\nBody paragraph line.\n", encoding="utf-8")

        cases = [
            (
                "ConfirmWrite",
                lambda: ConfirmWriteScreen(),
                "load_dialog",
                ("confirm_write_width", "confirm_write_ok", "confirm_write_cancel"),
            ),
            (
                "ReportViewer",
                lambda: ReportViewerScreen("demo", [rpt], filter_names=("filt.json",)),
                "report_dialog",
                ("report_generate", "report_close"),
            ),
            (
                "Operations",
                lambda: OperationsScreen([("crc", "CRC"), ("noop", "No-op")], loaded),
                "operations_dialog",
                ("operations_execute", "operations_close"),
            ),
            (
                "BulkParameterAdd",
                lambda: BulkParameterAddScreen(A2LParameterPicker(), show_filter_action=True),
                "bulk_param_dialog",
                ("bulk_param_include_button", "bulk_param_filter_button", "bulk_param_close_button"),
            ),
            (
                "LoadFlow",
                lambda: LoadFlowScreen(["flow_a", "flow_b"], tmp_path),
                "load_dialog",
                ("flow_import", "flow_load_ok", "flow_load_cancel"),
            ),
        ]

        for w, h in FOUR_SIZES:
            app = S19TuiApp()
            async with app.run_test(size=(w, h)) as pilot:
                for label, factory, dlg_id, btn_ids in cases:
                    screen = factory()
                    app.push_screen(screen)
                    await pilot.pause()
                    _assert_buttons_contained(screen, dlg_id, btn_ids, w, h)
                    dlg = screen.query_one(f"#{dlg_id}")
                    if w < 96:
                        assert dlg.has_class("-modal-narrow"), f"{label} missing -modal-narrow @ {w}x{h}"
                    else:
                        assert not dlg.has_class("-modal-narrow"), f"{label} kept -modal-narrow @ {w}x{h}"
                    app.pop_screen()
                    await pilot.pause()

        # Verify ConfirmWrite painted Cancel text unchopped, dynamic resize, and primary focus cue
        app = S19TuiApp()
        async with app.run_test(size=(120, 34)) as pilot:
            screen = ConfirmWriteScreen()
            app.push_screen(screen)
            await pilot.pause()
            dlg = screen.query_one("#load_dialog")
            assert not dlg.has_class("-modal-narrow")
            ok_btn = screen.query_one("#confirm_write_ok", Button)
            cancel_btn = screen.query_one("#confirm_write_cancel", Button)
            cancel_btn.focus()
            await pilot.pause()
            cancel_foc_bg = cancel_btn.styles.background
            unfocused_bg = ok_btn.styles.background
            ok_btn.focus()
            await pilot.pause()
            focused_bg = ok_btn.styles.background
            assert focused_bg != unfocused_bg, "Primary .modal-confirm button needs distinct focus surface cue"
            assert cancel_btn.styles.background != cancel_foc_bg, "Secondary .modal-buttons Button needs distinct focus surface cue"

            await pilot.resize_terminal(80, 24)
            await pilot.pause()
            assert dlg.has_class("-modal-narrow") and dlg.has_class("-modal-short")
            _assert_buttons_contained(
                screen,
                "load_dialog",
                ("confirm_write_width", "confirm_write_ok", "confirm_write_cancel"),
                80,
                24,
            )
            assert "Cancel" in "".join(_paint_rows(cancel_btn))

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# R-TB5.2: Non-edge dialog heights, ReportViewer dock, Operations row, SaveProject scroll
# ---------------------------------------------------------------------------


def test_r_tb5_2_modal_edge_clearance_docks_and_save_project_scroll(tmp_path: Path) -> None:
    async def _run() -> None:
        loaded = _dummy_loaded(tmp_path)
        rpt = tmp_path / "report_01.md"
        rpt.write_text("# Heading\n\nLine 1\nLine 2\nLine 3\n", encoding="utf-8")

        # 1. Edge-to-edge height bounds across all 4 sizes
        height_cases = [
            ("LoadFlow", lambda: LoadFlowScreen([f"f_{i}" for i in range(25)], tmp_path), "load_dialog"),
            ("EntryJson", lambda: EntryJsonScreen('{"a": 1}\n' * 30), "entry_json_dialog"),
            ("LoadGuard", lambda: LoadGuardScreen(), "load_guard_dialog"),
            ("WindowHelp", lambda: WindowHelpScreen("patch"), "window_help_dialog"),
        ]
        for w, h in FOUR_SIZES:
            app = S19TuiApp()
            async with app.run_test(size=(w, h)) as pilot:
                for label, factory, dlg_id in height_cases:
                    screen = factory()
                    app.push_screen(screen)
                    await pilot.pause()
                    dlg = screen.query_one(f"#{dlg_id}")
                    assert dlg.region.height < h, f"{label} collided vertically ({dlg.region.height} >= {h}) @ {w}x{h}"
                    assert dlg.region.height <= int(h * 0.90) + 1, f"{label} > 90% height @ {w}x{h}: {dlg.region}"
                    if label == "LoadGuard":
                        assert dlg.region.height <= 14, f"LoadGuard stretched ({dlg.region.height} > 14) @ {w}x{h}"
                        _assert_buttons_contained(
                            screen,
                            "load_guard_dialog",
                            ("load_guard_accept", "load_guard_cancel"),
                            w,
                            h,
                        )
                    app.pop_screen()
                    await pilot.pause()

        # 2. ReportViewer unified bottom dock + readable compact inputs + Select open at 80x24
        app = S19TuiApp()
        async with app.run_test(size=(80, 24)) as pilot:
            screen = ReportViewerScreen(
                "demo",
                [rpt],
                filter_names=("alpha.json", "beta.json"),
                filter_path_text="filter.json",
            )
            app.push_screen(screen)
            await pilot.pause()
            dlg = screen.query_one("#report_dialog")
            md_scroll = screen.query_one("#report_markdown_scroll")
            flt_row = screen.query_one("#report_filter_row")
            btns = screen.query_one("#reportviewer_buttons")
            flt_path = screen.query_one("#report_filter_path", Input)
            ctx_inp = screen.query_one("#report_context_bytes", Input)
            flt_sel = screen.query_one("#report_filter_select", Select)
            assert md_scroll.region.height >= 4, f"ReportViewer markdown crushed: {md_scroll.region}"
            assert flt_row.region.bottom <= btns.region.y, f"AT-056a2 overlap: row={flt_row.region} btns={btns.region}"
            assert flt_row.region.bottom <= dlg.region.bottom and btns.region.bottom <= dlg.region.bottom
            assert flt_path.content_region.height == 1, f"Compact filter path clipped: {flt_path.content_region}"
            assert ctx_inp.content_region.height == 1, f"Compact context bytes clipped: {ctx_inp.content_region}"
            assert "filter.json" in "".join(_paint_rows(flt_path))
            assert ctx_inp.value in "".join(_paint_rows(ctx_inp))
            flt_sel.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert flt_sel.expanded is True
            await pilot.press("escape")
            await pilot.pause()

        # 3. Operations compact config row + in-viewport hex scroll + child display toggles at 80x24
        app = S19TuiApp()
        async with app.run_test(size=(80, 24)) as pilot:
            screen = OperationsScreen([("crc", "CRC"), ("noop", "No-op")], loaded)
            app.push_screen(screen)
            await pilot.pause()
            dlg = screen.query_one("#operations_dialog")
            hex_scroll = screen.query_one("#operation_result_hex_scroll")
            cfg_row = screen.query_one("#operation_config_row")
            cfg_path = screen.query_one("#operation_config_path", Input)
            cfg_load = screen.query_one("#operation_config_load", Button)
            cfg_path.value = "cfg.json"
            await pilot.pause()
            assert cfg_row.display is True and cfg_path.display is True and cfg_load.display is True
            assert cfg_path.content_region.height == 1 and "cfg.json" in "".join(_paint_rows(cfg_path))
            assert cfg_load.region.height == 1
            assert hex_scroll.region.bottom <= dlg.region.bottom
            assert hex_scroll.region.bottom <= 24
            assert hex_scroll.region.height >= 4, f"Operations hex scroll crushed: {hex_scroll.region}"
            ops_list = screen.query_one("#operations_list", ListView)
            ops_list.index = 1
            await pilot.pause()
            assert cfg_row.display is False
            assert cfg_path.display is False
            assert cfg_load.display is False

        # 4. SaveProject scrollable #save_body, exact 6-Tab order, DEFAULT_CSS == "", bounded 200x44, compact without assignments
        assert SaveProjectScreen.__dict__.get("DEFAULT_CSS", "") == ""
        assert SaveProjectScreen.AUTO_FOCUS == "#project_name"
        app = S19TuiApp()
        async with app.run_test(size=(80, 24)) as pilot:
            screen = _make_save_project(with_assignments=True)
            app.push_screen(screen)
            await pilot.pause()
            box = screen.query_one("#save_box")
            body = screen.query_one("#save_body", VerticalScroll)
            btns = screen.query_one("#saveproject_buttons")
            pname = screen.query_one("#project_name")
            where = screen.query_one("#save_where")
            assert pname.parent is box and where.parent is box, "#project_name and #save_where must stay outside #save_body"
            assert body.can_focus is False
            assert body.region.y >= box.region.y and body.region.bottom <= btns.region.y
            assert body.max_scroll_y > 0, "#save_body must scroll variant lists at 80x24"
            assert app.focused is not None and app.focused.id == "project_name"
            visited: List[str] = []
            for _ in range(6):
                await pilot.press("tab")
                await pilot.pause()
                assert app.focused is not None and app.focused.id is not None
                visited.append(app.focused.id)
                if app.focused.id in ("assign_batch", "assign_0", "assign_1"):
                    reg = app.focused.region
                    assert reg.y < body.region.bottom and reg.bottom > body.region.y
            assert visited == [
                "save_summary",
                "assign_batch",
                "assign_0",
                "assign_1",
                "save_ok",
                "save_cancel",
            ]

        app = S19TuiApp()
        async with app.run_test(size=(200, 44)) as pilot:
            s_with = _make_save_project(with_assignments=True)
            app.push_screen(s_with)
            await pilot.pause()
            assert s_with.query_one("#save_box").region.height <= 30, "SaveProject with assignments exceeded 30-row cap at 200x44"
            s_with.dismiss(None)
            await pilot.pause()
            s_without = _make_save_project(with_assignments=False)
            app.push_screen(s_without)
            await pilot.pause()
            assert not s_without.query_one("#save_box").has_class("-has-assignments")
            assert s_without.query_one("#save_box").region.height <= 20

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# R-TB5.3: Dual-channel :focus cues, Legend height preservation, FileRefChooser 3-way focus
# ---------------------------------------------------------------------------


def test_r_tb5_3_modal_dual_channel_focus_and_file_ref_initial_focus(tmp_path: Path) -> None:
    async def _run() -> None:
        loaded = _dummy_loaded(tmp_path)
        rpt = tmp_path / "report_01.md"
        rpt.write_text("# Report\n\nBody.\n", encoding="utf-8")

        proj_cand = FileRefCandidate(label="images/a.s19", ref="images/a.s19", origin="project", source=None)
        ext_file = tmp_path / "ext_temp.s19"
        ext_file.write_text("S0030000FC\nS9030000FC\n", encoding="utf-8")
        temp_cand = FileRefCandidate(label="temp/ext_temp.s19", ref="temp/ext_temp.s19", origin="temp", source=ext_file)
        proj_root = tmp_path / "proj"
        proj_root.mkdir()

        # Case A: read-only project candidate first -> focuses #file_ref_pick_0
        app = S19TuiApp()
        async with app.run_test(size=(80, 24)) as pilot:
            screen = FileRefChooserScreen([proj_cand, temp_cand], proj_root)
            app.push_screen(screen)
            await pilot.pause()
            assert app.focused is not None and app.focused.id == "file_ref_pick_0"
            pick0 = screen.query_one("#file_ref_pick_0", Button)
            foc_bg, foc_style = pick0.styles.background, str(pick0.styles.text_style)
            pane = screen.query_one("#file_ref_candidates", VerticalScroll)
            reg_before = pane.region
            content_before = pane.content_region
            pick0_before = pick0.region
            unfoc_border = pane.styles.border
            pane.focus()
            await pilot.pause()
            assert (
                pick0.styles.background != foc_bg
                and "bold" in str(foc_style)
                and "underline" in str(foc_style)
            ), "FileRef candidate button lacks dual-channel focus"
            assert pane.region == reg_before, f"#file_ref_candidates shifted on focus: {reg_before} -> {pane.region}"
            assert pane.content_region == content_before, f"#file_ref_candidates content shifted on focus: {content_before} -> {pane.content_region}"
            assert pick0.region == pick0_before, f"#file_ref_pick_0 shifted on focus: {pick0_before} -> {pick0.region}"
            assert pane.styles.border != unfoc_border
            assert pane.styles.background_tint.a > 0

        # Case B: importable candidate first -> focuses #file_ref_candidates; stray Enter triggers 0 imports
        app = S19TuiApp()
        async with app.run_test(size=(104, 30)) as pilot:
            screen = FileRefChooserScreen([temp_cand], proj_root)
            import_calls: List[Path] = []
            orig_import = screen._import_source

            def _spy_import(src: Path):
                import_calls.append(src)
                return orig_import(src)

            screen._import_source = _spy_import  # type: ignore[method-assign]
            app.push_screen(screen)
            await pilot.pause()
            assert app.focused is not None and app.focused.id == "file_ref_candidates", "Importable FileRefChooser must focus candidates scroll pane"
            await pilot.press("enter")
            await pilot.pause()
            assert import_calls == [], f"Stray Enter triggered _import_source: {import_calls}"
            assert not (proj_root / "external").exists(), "Stray Enter copied an external file on open!"

        # Case C: empty candidates -> fallback to #flow_external_path_input
        app = S19TuiApp()
        async with app.run_test(size=(120, 34)) as pilot:
            screen = FileRefChooserScreen([], proj_root)
            app.push_screen(screen)
            await pilot.pause()
            assert app.focused is not None and app.focused.id == "flow_external_path_input", "Empty FileRefChooser must focus external path input"

        # 2. Legend dual-channel focus cues without increasing pane heights or key scroll at 120x30
        app = S19TuiApp()
        async with app.run_test(size=(120, 30)) as pilot:
            screen = LegendScreen(sections=("mac",), view_key="mac")
            app.push_screen(screen)
            await pilot.pause()
            card = screen.query_one("#legend_card_pane")
            key = screen.query_one("#legend_key_pane")
            assert key.max_scroll_y == 0
            card_h0, key_h0 = card.region.height, key.region.height
            card_b0, card_bg0 = card.styles.border_left, card.styles.background
            key_b0, key_bg0 = key.styles.border_left, key.styles.background
            card.focus()
            await pilot.pause()
            assert card.styles.border_left != card_b0 and card.styles.background != card_bg0
            assert card.region.height == card_h0
            key.focus()
            await pilot.pause()
            assert key.styles.border_left != key_b0 and key.styles.background != key_bg0
            assert key.region.height == key_h0 and key.max_scroll_y == 0

        # 3. ReportViewer, Operations, SaveProject dual-channel focus cues (border + tint) + 0-row shift on lists
        app = S19TuiApp()
        async with app.run_test(size=(120, 34)) as pilot:
            s_rpt = ReportViewerScreen("demo", [rpt])
            app.push_screen(s_rpt)
            await pilot.pause()
            rl = s_rpt.query_one("#report_list")
            rl_c0 = rl.content_region
            for wid in ("#report_markdown_scroll", "#report_declared_regions"):
                w = s_rpt.query_one(wid)
                b0 = w.styles.border
                w.focus()
                await pilot.pause()
                assert w.styles.border != b0 and w.styles.background_tint.a > 0, f"{wid} lacks dual-channel focus"
            rl.focus()
            await pilot.pause()
            assert rl.content_region == rl_c0, "#report_list shifted content on focus"

        app = S19TuiApp()
        async with app.run_test(size=(120, 34)) as pilot:
            s_ops = OperationsScreen([("crc", "CRC")], loaded)
            app.push_screen(s_ops)
            await pilot.pause()
            ol = s_ops.query_one("#operations_list")
            ol_c0 = ol.content_region
            for wid in ("#operation_result_hex_scroll", "#operation_config"):
                w = s_ops.query_one(wid)
                b0 = w.styles.border
                w.focus()
                await pilot.pause()
                assert w.styles.border != b0 and w.styles.background_tint.a > 0, f"{wid} lacks dual-channel focus"
            ol.focus()
            await pilot.pause()
            assert ol.content_region == ol_c0, "#operations_list shifted content on focus"

        app = S19TuiApp()
        async with app.run_test(size=(120, 34)) as pilot:
            s_save = _make_save_project(with_assignments=True)
            app.push_screen(s_save)
            await pilot.pause()
            sel = s_save.query_one("#assign_batch", SelectionList)
            b0 = sel.styles.border
            sel.focus()
            await pilot.pause()
            assert sel.styles.border != b0 and sel.styles.background_tint.a > 0

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# R-TB5.4: Wide 120x34 & 200x44 <= 72ch caps, Calm Dark hygiene, tui_lint --strict
# ---------------------------------------------------------------------------


def test_r_tb5_4_modal_wide_input_caps_and_strict_css_lint(tmp_path: Path) -> None:
    async def _run() -> None:
        loaded = _dummy_loaded(tmp_path)
        rpt = tmp_path / "report_01.md"
        rpt.write_text("# Report\n", encoding="utf-8")

        for w, h in ((120, 34), (200, 44)):
            checks = [
                (
                    "LoadDialog",
                    lambda: LoadDialog(
                        mode="path",
                        highlight=None,
                        rows=lambda: [],
                        verdict=lambda _c: None,
                        preview=lambda _c: [],
                    ),
                    ("#load_path",),
                ),
                ("SaveProject", lambda: _make_save_project(with_assignments=False), ("#project_name",)),
                ("SaveFlow", lambda: SaveFlowScreen("my_flow"), ("#flow_save_name",)),
                (
                    "FlowBlockEdit(source)",
                    lambda: FlowBlockEditScreen(0, SourceBlock(image_ref="a.s19"), [], tmp_path),
                    ("#flow_edit_ref",),
                ),
                (
                    "FlowBlockEdit(external_step)",
                    lambda: FlowBlockEditScreen(0, ExternalStepBlock(), [], tmp_path),
                    ("#flow_edit_ext_instruction", "#flow_edit_ext_log", "#flow_edit_ext_output"),
                ),
                (
                    "FlowBlockEdit(report)",
                    lambda: FlowBlockEditScreen(0, ReportBlock(title="Summary"), [], tmp_path),
                    ("#flow_edit_rpt_title",),
                ),
                (
                    "Operations",
                    lambda: OperationsScreen([("crc", "CRC")], loaded),
                    ("#operation_config_path",),
                ),
                (
                    "ReportViewer",
                    lambda: ReportViewerScreen("demo", [rpt], filter_names=("f.json",)),
                    ("#report_filter_path",),
                ),
            ]
            app = S19TuiApp()
            async with app.run_test(size=(w, h)) as pilot:
                for label, factory, selectors in checks:
                    screen = factory()
                    app.push_screen(screen)
                    await pilot.pause()
                    for sel in selectors:
                        inp = screen.query_one(sel, Input)
                        assert inp.region.width <= 72, f"{label} {sel} stretched to {inp.region.width} > 72 @ {w}x{h}"
                    app.pop_screen()
                    await pilot.pause()

    asyncio.run(_run())

    # Static CSS hygiene on Batch 5 tail (always runs even in CI)
    css_text = _STYLES_TCSS.read_text(encoding="utf-8")
    assert "\r" not in css_text, "CRLF found in styles.tcss"
    marker_pos = css_text.find(_B5_CSS_MARKER)
    assert marker_pos != -1, "Batch 5 CSS section marker missing in styles.tcss"
    b5_css = css_text[marker_pos:]
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", b5_css), "Raw hex color found in Batch 5 CSS"
    assert not re.search(r"light", b5_css, re.IGNORECASE), "'light' substring found in Batch 5 CSS (including comments)"
    no_comments = re.sub(r"/\*.*?\*/", "", b5_css, flags=re.S)
    for block in no_comments.split("}"):
        if "{" not in block:
            continue
        header = block.split("{", 1)[0]
        for selector in header.split(","):
            ids = re.findall(r"#[a-zA-Z0-9_-]+", selector)
            assert len(ids) <= 1, f"TUI-CSS-03 multi-ID selector in Batch 5 CSS: {selector.strip()!r}"

    lint_script = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"
    if not lint_script.is_file():
        if os.environ.get("CI"):
            pytest.skip(f"External tui_lint.py not available in CI ({lint_script})")
        pytest.fail(f"Required tui_lint.py not found at {lint_script}")
    proc = subprocess.run(
        [sys.executable, str(lint_script), "--strict", str(_TUI_DIR)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"tui_lint --strict failed:\n{proc.stdout}\n{proc.stderr}"


def _make_bench_paste_modal(*, initial_text: str = "") -> BenchPasteModal:
    defn = Definition(
        name="CAL_MAP",
        section="CHARACTERISTIC",
        char_type="MAP",
        kind="number",
        address=0x1000,
        byte_length=2,
        datatype="UWORD",
        byte_order="little",
        bit_mask=None,
        bit_mask_text=None,
        conversion_type="LINEAR",
        method_name="CM_LINEAR_1",
        display_format=None,
        decimals=1,
        unit="rpm",
        limits=Limits(0.0, 65535.0, "0", "65535"),
        extended_limits=None,
        enum_table=None,
        enum_entries=(),
        default_text=None,
        coeffs_linear=(1.0, 0.0),
        coeffs=None,
        compu_tab_ref=None,
        shared_with=None,
        refusal=None,
        shape=(2, 2),
        element_count=4,
        index_mode="COLUMN_DIR",
        values_offset=0,
        record_layout="RL_U16",
    )
    grid = Grid(mode="map", nx=2, ny=2, count=4, layout="COLUMN_DIR")
    vals = BenchValues(numbers=array.array("d", [1.0, 2.0, 3.0, 4.0]), texts=None, missing=frozenset())
    return BenchPasteModal("CAL_MAP", defn, grid, vals, BenchState(), initial_text=initial_text)


# ---------------------------------------------------------------------------
# R-TB5.5: Safe confirm defaults (ConfirmDiscard, ConfirmWrite) & Verb+Noun copy
# ---------------------------------------------------------------------------


def test_r_tb5_5_safe_confirm_defaults_and_verb_noun_copy() -> None:
    async def _run() -> None:
        app = S19TuiApp()
        async with app.run_test(size=(104, 30)) as pilot:
            # 1. ConfirmDiscard: safe default focus on #flow_discard_cancel with primary modal-confirm, Enter -> False
            got: list = []
            s_disc = ConfirmDiscardScreen("nightly")
            app.push_screen(s_disc, got.append)
            await pilot.pause()
            assert app.focused is not None and app.focused.id == "flow_discard_cancel", "ConfirmDiscard must default focus to safe cancel"
            ok_b = s_disc.query_one("#flow_discard_ok", Button)
            can_b = s_disc.query_one("#flow_discard_cancel", Button)
            assert can_b.has_class("modal-confirm"), "Safe Keep flow button must carry primary emphasis"
            assert not ok_b.has_class("modal-confirm"), "Destructive Discard button must not carry primary emphasis"
            assert str(ok_b.label) == "Discard edits (y)"
            assert str(can_b.label) == "Keep flow (n)"
            await pilot.press("enter")
            await pilot.pause()
            assert got == [False], "Stray Enter on ConfirmDiscard must NOT discard edits"

            # ConfirmDiscard direct y / n / escape
            got_y: list = []
            app.push_screen(ConfirmDiscardScreen("nightly"), got_y.append)
            await pilot.pause()
            await pilot.press("y")
            await pilot.pause()
            assert got_y == [True], "y on ConfirmDiscard must confirm discard"

            got_n: list = []
            app.push_screen(ConfirmDiscardScreen("nightly"), got_n.append)
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            assert got_n == [False], "n on ConfirmDiscard must keep flow"

            got_esc: list = []
            app.push_screen(ConfirmDiscardScreen("nightly"), got_esc.append)
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            assert got_esc == [False], "escape on ConfirmDiscard must keep flow"

            # 2. ConfirmWrite: safe cancel focus, Verb+Noun copy, w cycles width, y confirms with chosen width, n cancels
            cw_enter: list = []
            s_cw = ConfirmWriteScreen()
            app.push_screen(s_cw, cw_enter.append)
            await pilot.pause()
            assert app.focused is not None and app.focused.id == "confirm_write_cancel", "ConfirmWrite must default focus to safe cancel"
            assert str(s_cw.query_one("#confirm_write_ok", Button).label) == "Write CRC (y)"
            assert str(s_cw.query_one("#confirm_write_cancel", Button).label) == "Cancel (n)"
            await pilot.press("enter")
            await pilot.pause()
            assert cw_enter == [ConfirmWriteResult(False, 32)], "Stray Enter on ConfirmWrite must cancel safely"

            cw_wy: list = []
            s_cw2 = ConfirmWriteScreen()
            app.push_screen(s_cw2, cw_wy.append)
            await pilot.pause()
            await pilot.press("w")
            await pilot.pause()
            assert "16 bytes/line" in str(s_cw2.query_one("#confirm_write_width", Button).label)
            await pilot.press("y")
            await pilot.pause()
            assert cw_wy == [ConfirmWriteResult(True, 16)], "w then y on ConfirmWrite must confirm with width=16"

            cw_n: list = []
            app.push_screen(ConfirmWriteScreen(), cw_n.append)
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            assert cw_n == [ConfirmWriteResult(False, 32)], "n on ConfirmWrite must cancel safely"

            cw_esc: list = []
            app.push_screen(ConfirmWriteScreen(), cw_esc.append)
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            assert cw_esc == [ConfirmWriteResult(False, 32)], "escape on ConfirmWrite must cancel safely"

            # 3. Verb+Noun labels on ChangeSetJson & EntryJson
            s_cs = ChangeSetJsonScreen("{}")
            app.push_screen(s_cs)
            await pilot.pause()
            assert str(s_cs.query_one("#changeset_json_confirm", Button).label) == "Apply JSON (alt+s)"
            assert str(s_cs.query_one("#changeset_json_cancel", Button).label) == "Cancel (esc)"
            app.pop_screen()
            await pilot.pause()

            s_ej = EntryJsonScreen("{}")
            app.push_screen(s_ej)
            await pilot.pause()
            assert str(s_ej.query_one("#entry_json_confirm", Button).label) == "Apply entry (alt+s)"
            assert str(s_ej.query_one("#entry_json_cancel", Button).label) == "Cancel (esc)"
            app.pop_screen()
            await pilot.pause()

    asyncio.run(_run())
    # Preserve R-A2L-REFRESH.020 standing canon copy in app/file_load.py untouched
    fl_text = (_TUI_DIR / "app" / "file_load.py").read_text(encoding="utf-8")
    assert '"Replace project A2L?", body, "Yes (y)", "No (n)"' in fl_text


# ---------------------------------------------------------------------------
# R-TB5.6: Direct modal hotkeys & typing isolation across 10 modals
# ---------------------------------------------------------------------------


def test_r_tb5_6_direct_modal_hotkeys_and_typing_isolation(tmp_path: Path) -> None:
    async def _run() -> None:
        loaded = _dummy_loaded(tmp_path)
        rpt = tmp_path / "report_01.md"
        rpt.write_text("# Report\n", encoding="utf-8")

        app = S19TuiApp()
        async with app.run_test(size=(104, 30)) as pilot:
            # 1. ChangeSetJson: plain typing works, alt+s submits
            got_cs: list = []
            s_cs = ChangeSetJsonScreen("{}")
            app.push_screen(s_cs, got_cs.append)
            await pilot.pause()
            await pilot.press("y", "n", "s")
            await pilot.pause()
            assert app.screen is s_cs, "Plain letters must not dismiss ChangeSetJsonScreen"
            await pilot.press("alt+s")
            await pilot.pause()
            assert len(got_cs) == 1 and "yns" in got_cs[0]

            # 2. EntryJson: alt+s submits from TextArea
            got_ej: list = []
            s_ej = EntryJsonScreen('{"type":"bytes"}')
            app.push_screen(s_ej, got_ej.append)
            await pilot.pause()
            await pilot.press("alt+s")
            await pilot.pause()
            assert got_ej == ['{"type":"bytes"}']

            # 3. SaveFlow: typing normal letters including y/n/s works, alt+s submits
            got_sf: list = []
            s_sf = SaveFlowScreen("")
            app.push_screen(s_sf, got_sf.append)
            await pilot.pause()
            await pilot.press("s", "y", "n", "c")
            await pilot.pause()
            assert s_sf.query_one("#flow_save_name", Input).value == "sync"
            assert app.screen is s_sf
            await pilot.press("alt+s")
            await pilot.pause()
            assert got_sf == ["sync"]

            # 4. LoadFlow: alt+l loads highlighted flow, alt+i invokes _import_external
            got_lf: list = []
            s_lf = LoadFlowScreen(["flow_a", "flow_b"], tmp_path)
            app.push_screen(s_lf, got_lf.append)
            await pilot.pause()
            await pilot.press("alt+l")
            await pilot.pause()
            assert got_lf == ["flow_a"]

            import_hits: list[bool] = []
            s_lf2 = LoadFlowScreen(["flow_a"], tmp_path)
            s_lf2._import_external = lambda: import_hits.append(True)  # type: ignore[method-assign]
            app.push_screen(s_lf2)
            await pilot.pause()
            await pilot.press("alt+i")
            await pilot.pause()
            assert import_hits == [True], "alt+i on LoadFlowScreen must invoke _import_external"
            app.pop_screen()
            await pilot.pause()

            # 5. FileRefChooser: alt+i invokes _submit_external_import (paints refusal on blank path)
            s_fr = FileRefChooserScreen([], tmp_path)
            app.push_screen(s_fr)
            await pilot.pause()
            await pilot.press("alt+i")
            await pilot.pause()
            assert s_fr.query_one("#file_ref_status", Static).display is True
            app.pop_screen()
            await pilot.pause()

            # 6. SelectVariant: Enter and alt+a activate highlighted variant
            got_sv1: list = []
            s_sv1 = SelectVariantScreen("proj", [("v1", "fw_a.s19"), ("v2", "fw_b.s19")], 0)
            app.push_screen(s_sv1, got_sv1.append)
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert got_sv1 == ["v1"], "Enter on SelectVariantScreen must activate highlighted variant"

            got_sv2: list = []
            s_sv2 = SelectVariantScreen("proj", [("v1", "fw_a.s19"), ("v2", "fw_b.s19")], 1)
            app.push_screen(s_sv2, got_sv2.append)
            await pilot.pause()
            await pilot.press("alt+a")
            await pilot.pause()
            assert got_sv2 == ["v2"], "alt+a on SelectVariantScreen must activate highlighted variant"

            # 7. BulkParameterAdd: alt+i includes matches, alt+f filters sheet (inert when show_filter_action=False)
            s_bp = BulkParameterAddScreen(A2LParameterPicker(), show_filter_action=True)
            inc_hits: list[bool] = []
            flt_hits: list[bool] = []
            s_bp._apply_list = lambda: inc_hits.append(True)  # type: ignore[method-assign]
            s_bp._apply_filter_list = lambda: flt_hits.append(True)  # type: ignore[method-assign]
            app.push_screen(s_bp)
            await pilot.pause()
            await pilot.press("alt+i")
            await pilot.pause()
            await pilot.press("alt+f")
            await pilot.pause()
            assert inc_hits == [True] and flt_hits == [True]
            app.pop_screen()
            await pilot.pause()

            s_bp_nof = BulkParameterAddScreen(A2LParameterPicker(), show_filter_action=False)
            nof_hits: list[bool] = []
            s_bp_nof._apply_filter_list = lambda: nof_hits.append(True)  # type: ignore[method-assign]
            app.push_screen(s_bp_nof)
            await pilot.pause()
            await pilot.press("alt+f")
            await pilot.pause()
            assert nof_hits == [], "alt+f must be inert when show_filter_action is False"
            app.pop_screen()
            await pilot.pause()

            # 8. ReportViewer: alt+g invokes _generate_report, posts GenerateRequested cleanly, and dismisses
            s_rv = ReportViewerScreen("demo", [rpt])
            posted_msgs: list = []
            orig_post = app.post_message

            def _capture_post(msg):
                if isinstance(msg, ReportViewerScreen.GenerateRequested):
                    posted_msgs.append(msg)
                    return True
                return orig_post(msg)

            app.post_message = _capture_post  # type: ignore[method-assign]
            try:
                app.push_screen(s_rv)
                await pilot.pause()
                await pilot.press("alt+g")
                await pilot.pause()
            finally:
                app.post_message = orig_post  # type: ignore[method-assign]
            assert app.screen is not s_rv, "alt+g with valid context bytes must generate and dismiss ReportViewerScreen"
            assert len(posted_msgs) == 1 and posted_msgs[0].context_bytes >= 0

            # 9. Operations: alt+x invokes _execute_selected, alt+w is inert while #operations_write is disabled
            s_op = OperationsScreen([("crc", "CRC"), ("noop", "No-op")], loaded)
            exec_hits: list[bool] = []
            write_hits: list[bool] = []
            s_op._execute_selected = lambda: exec_hits.append(True)  # type: ignore[method-assign]
            s_op._on_write_pressed = lambda: write_hits.append(True)  # type: ignore[method-assign]
            app.push_screen(s_op)
            await pilot.pause()
            await pilot.press("alt+w")
            await pilot.pause()
            assert write_hits == [], "alt+w must NOT fire while #operations_write is disabled"
            await pilot.press("alt+x")
            await pilot.pause()
            assert exec_hits == [True], "alt+x must invoke _execute_selected"
            # Enable write button and verify alt+w now dispatches _on_write_pressed
            s_op.query_one("#operations_write", Button).disabled = False
            await pilot.pause()
            await pilot.press("alt+w")
            await pilot.pause()
            assert write_hits == [True], "alt+w must invoke _on_write_pressed once enabled"
            app.pop_screen()
            await pilot.pause()

            # 10. LoadGuard: safe cancel focus, Enter -> False, y -> True, n -> False
            lg_ent: list = []
            app.push_screen(LoadGuardScreen(), lg_ent.append)
            await pilot.pause()
            assert app.focused is not None and app.focused.id == "load_guard_cancel"
            await pilot.press("enter")
            await pilot.pause()
            assert lg_ent == [False]

            lg_y: list = []
            app.push_screen(LoadGuardScreen(), lg_y.append)
            await pilot.pause()
            await pilot.press("y")
            await pilot.pause()
            assert lg_y == [True]

            lg_n: list = []
            app.push_screen(LoadGuardScreen(), lg_n.append)
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
            assert lg_n == [False], "n on LoadGuard must cancel safely"

            lg_esc: list = []
            app.push_screen(LoadGuardScreen(), lg_esc.append)
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            assert lg_esc == [False], "escape on LoadGuard must cancel safely"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# R-TB5.7: Uniform 1-row .modal-keybar across 14 modals + BenchPasteModal hygiene
# ---------------------------------------------------------------------------


def test_r_tb5_7_uniform_modal_keybars_and_bench_paste_hygiene(tmp_path: Path) -> None:
    async def _run() -> None:
        loaded = _dummy_loaded(tmp_path)
        rpt = tmp_path / "report_01.md"
        rpt.write_text("# Report\n\nBody.\n", encoding="utf-8")

        modals = [
            ("ChangeSetJson", lambda: ChangeSetJsonScreen("{}"), "changeset_json_dialog", "changeset_json_buttons", "changeset_json_keybar", "Alt+S"),
            ("EntryJson", lambda: EntryJsonScreen("{}"), "entry_json_dialog", "entry_json_buttons", "entry_json_keybar", "Alt+S"),
            ("BulkParameterAdd", lambda: BulkParameterAddScreen(A2LParameterPicker(), show_filter_action=True), "bulk_param_dialog", "bulk_param_buttons", "bulk_param_keybar", "Alt+I"),
            ("SaveFlow", lambda: SaveFlowScreen("my_flow"), "load_dialog", "flowsave_buttons", "save_flow_keybar", "Alt+S"),
            ("LoadFlow", lambda: LoadFlowScreen(["flow_a"], tmp_path), "load_dialog", "loadflow_buttons", "load_flow_keybar", "Alt+L"),
            ("FileRefChooser", lambda: FileRefChooserScreen([], tmp_path), "file_ref_dialog", "file_ref_cancel", "file_ref_keybar", "Alt+I"),
            ("ConfirmDiscard", lambda: ConfirmDiscardScreen("nightly"), "load_dialog", "flowdiscard_buttons", "confirm_discard_keybar", "Discard"),
            ("SelectVariant", lambda: SelectVariantScreen("proj", [("v1", "a.s19")], 0), "load_dialog", "selectvariant_buttons", "select_variant_keybar", "Alt+A"),
            ("Legend(mac)", lambda: LegendScreen(sections=("mac",), view_key="mac"), "legend_dialog", "legend_buttons", "legend_keybar", "Tab"),
            ("Legend(map)", lambda: LegendScreen(view_key="map"), "legend_dialog", "legend_buttons", "legend_keybar", "Scroll"),
            ("ReportViewer", lambda: ReportViewerScreen("demo", [rpt], filter_names=("f.json",)), "report_dialog", "reportviewer_buttons", "report_keybar", "Alt+G"),
            ("ConfirmWrite", lambda: ConfirmWriteScreen(), "load_dialog", "confirm_write_buttons", "confirm_write_keybar", "Width"),
            ("Operations", lambda: OperationsScreen([("crc", "CRC")], loaded), "operations_dialog", "operations_buttons", "operations_keybar", "Alt+X"),
            ("LoadGuard", lambda: LoadGuardScreen(), "load_guard_dialog", "load_guard_buttons", "load_guard_keybar", "Accept"),
            ("BenchPasteModal", lambda: _make_bench_paste_modal(), "bench_paste_dialog", "bench_paste_footer", "bench_paste_keybar", "Alt+T"),
        ]

        for w, h in ((80, 24), (104, 30), (120, 34), (200, 44)):
            app = S19TuiApp()
            async with app.run_test(size=(w, h)) as pilot:
                for label, factory, dlg_id, btns_id, kb_id, kb_token in modals:
                    scr = factory()
                    app.push_screen(scr)
                    await pilot.pause()
                    dlg = scr.query_one(f"#{dlg_id}")
                    kb = scr.query_one(f"#{kb_id}", Static)
                    kb_text = str(kb.render())
                    assert kb.has_class("modal-keybar"), f"{label} missing .modal-keybar"
                    assert kb_token in kb_text and "Esc" in kb_text, f"{label} keybar missing {kb_token!r}/Esc: {kb_text!r}"
                    assert kb.region.height == 1, f"{label} keybar height={kb.region.height} != 1 @ {w}x{h}"
                    assert dlg.region.contains_region(kb.region), f"{label} keybar OOB @ {w}x{h}: kb={kb.region} dlg={dlg.region}"
                    btns = scr.query_one(f"#{btns_id}")
                    assert btns.region.bottom <= kb.region.y, (
                        f"{label} buttons overlap keybar @ {w}x{h}: btns={btns.region} kb={kb.region}"
                    )
                    if label == "Legend(mac)" and (w, h) == (80, 24):
                        assert scr.query_one("#legend_card_pane").region.height >= 2, "Legend AT-217 card height < 2 @ 80x24"
                    if label == "ReportViewer":
                        md = scr.query_one("#report_markdown_scroll")
                        row = scr.query_one("#report_filter_row")
                        rbtns = scr.query_one("#reportviewer_buttons")
                        assert md.region.height >= 4, f"ReportViewer md height {md.region.height} < 4 @ {w}x{h}"
                        assert row.region.bottom <= rbtns.region.y, f"ReportViewer AT-056a2 overlap @ {w}x{h}"
                        assert "? Help" in str(kb.render()) and "F1" not in str(kb.render())
                    if label == "Operations":
                        hx = scr.query_one("#operation_result_hex_scroll")
                        assert hx.region.height >= 4, f"Operations hex height {hx.region.height} < 4 @ {w}x{h}"
                        assert hx.region.bottom <= dlg.region.bottom
                    if label == "LoadGuard":
                        assert dlg.region.height <= 14, f"LoadGuard height {dlg.region.height} > 14 @ {w}x{h}"
                    if label == "Legend(map)":
                        assert "Tab" not in str(kb.render()) and "Scroll" in str(kb.render())
                    if label == "BenchPasteModal":
                        mode_txt = str(scr.query_one("#bench_paste_mode", Static).render())
                        assert "[" not in mode_txt and "]" not in mode_txt, f"Passive brackets left in #bench_paste_mode: {mode_txt!r}"
                    app.pop_screen()
                    await pilot.pause()

        # Verify BenchPasteModal keeps oversized submit disabled & ConfirmQuestionScreen direct children untouched
        app = S19TuiApp()
        async with app.run_test(size=(120, 30)) as pilot:
            bp = _make_bench_paste_modal(initial_text="1\t2\n" * (BENCH_PASTE_MAX_CHARS // 3))
            app.push_screen(bp)
            await pilot.pause()
            assert bp.query_one("#bench_paste_insert", Button).disabled is True
            app.pop_screen()
            await pilot.pause()

            # Legend AT-216 @ 120x30
            leg = LegendScreen(sections=("mac",), view_key="mac")
            app.push_screen(leg)
            await pilot.pause()
            assert leg.query_one("#legend_key_pane").max_scroll_y == 0
            app.pop_screen()
            await pilot.pause()

            # ConfirmQuestionScreen direct children preserved untouched
            cq = ConfirmQuestionScreen("Title", "Body", "Replace (y)", "Cancel (n)")
            app.push_screen(cq)
            await pilot.pause()
            assert [w.id for w in cq.query("#confirm_box > *")] == [
                "confirm_title",
                "confirm_body",
                "confirm_buttons",
            ]

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# R-TB5.8: Inline error recovery + focus + zero shift + Operations Write CRC hint
# ---------------------------------------------------------------------------


def test_r_tb5_8_inline_error_recovery_focus_and_write_precondition(tmp_path: Path) -> None:
    async def _run() -> None:
        loaded = _dummy_loaded(tmp_path)
        rpt = tmp_path / "report_01.md"
        rpt.write_text("# Report\n", encoding="utf-8")

        app = S19TuiApp()
        async with app.run_test(size=(80, 24)) as pilot:
            # 1. SaveFlow blank submit: stays open, paints #flow_save_error, focuses #flow_save_name, 0 height shift, auto-clears
            s_sf = SaveFlowScreen("   ")
            app.push_screen(s_sf)
            await pilot.pause()
            dlg = s_sf.query_one("#load_dialog")
            err = s_sf.query_one("#flow_save_error", Static)
            assert err.region.height == 1 and str(err.render()).strip() == ""
            h0 = dlg.region.height
            # Focus Cancel button first so we prove submit MOVES focus back to #flow_save_name
            s_sf.query_one("#flow_save_cancel", Button).focus()
            await pilot.pause()
            s_sf.query_one("#flow_save_ok", Button).press()
            await pilot.pause()
            assert app.screen is s_sf, "Blank SaveFlow submit must keep modal open"
            assert "Enter a flow name" in str(err.render()), f"Missing SaveFlow inline error: {str(err.render())!r}"
            assert app.focused is not None and app.focused.id == "flow_save_name", "Blank SaveFlow submit must focus #flow_save_name"
            assert dlg.region.height == h0, f"SaveFlow dialog height shifted on inline error: {h0} -> {dlg.region.height}"
            s_sf.query_one("#flow_save_name", Input).value = "valid_flow"
            await pilot.pause()
            assert str(err.render()).strip() == "", "SaveFlow inline error must clear on valid edit"
            app.pop_screen()
            await pilot.pause()

            # 2. ReportViewer non-integer & negative context bytes: stays open, paints #report_context_error, focuses #report_context_bytes, 0 shift, filter-path edit preserves error, context edit clears error
            s_rv = ReportViewerScreen("demo", [rpt])
            app.push_screen(s_rv)
            await pilot.pause()
            rdlg = s_rv.query_one("#report_dialog")
            rerr = s_rv.query_one("#report_context_error", Static)
            assert rerr.region.height == 1 and str(rerr.render()).strip() == ""
            rh0 = rdlg.region.height
            ctx_inp = s_rv.query_one("#report_context_bytes", Input)
            flt_inp = s_rv.query_one("#report_filter_path", Input)

            for bad in ("abc", "-4"):
                ctx_inp.value = bad
                await pilot.pause()
                s_rv.query_one("#report_close", Button).focus()
                await pilot.pause()
                s_rv.query_one("#report_generate", Button).press()
                await pilot.pause()
                assert app.screen is s_rv, f"Invalid context bytes {bad!r} must keep ReportViewer open"
                assert "non-negative integer" in str(rerr.render()), f"Missing ReportViewer inline error for {bad!r}"
                assert app.focused is not None and app.focused.id == "report_context_bytes", "Invalid context bytes must focus #report_context_bytes"
                assert rdlg.region.height == rh0, "ReportViewer height shifted on inline error"

            # Editing unrelated #report_filter_path must NOT clear #report_context_error
            flt_inp.value = "other.json"
            await pilot.pause()
            assert "non-negative integer" in str(rerr.render()), "Editing #report_filter_path cleared #report_context_error"
            # Editing #report_context_bytes clears #report_context_error
            ctx_inp.value = "16"
            await pilot.pause()
            assert str(rerr.render()).strip() == "", "Editing #report_context_bytes must clear #report_context_error"
            app.pop_screen()
            await pilot.pause()

            # 3. Operations Write CRC disabled precondition hint in #operations_keybar (disabled -> enabled -> config error -> non-CRC)
            s_op = OperationsScreen([("crc", "CRC"), ("noop", "No-op")], loaded)
            app.push_screen(s_op)
            await pilot.pause()
            okb = s_op.query_one("#operations_keybar", Static)
            assert "run Execute first" in str(okb.render()), f"Missing Write CRC precondition hint: {str(okb.render())!r}"
            # Simulate passing check enabling Write CRC
            s_op.query_one("#operations_write", Button).disabled = False
            s_op._sync_write_keybar()
            await pilot.pause()
            assert "run Execute first" not in str(okb.render()) and "Alt+W Write CRC" in str(okb.render())
            # Break config and execute -> disables Write CRC and restores precondition hint
            s_op.query_one("#operation_config", TextArea).text = "{bad json"
            await pilot.pause()
            s_op._execute_selected()
            await pilot.pause()
            assert s_op.query_one("#operations_write", Button).disabled is True
            assert "run Execute first" in str(okb.render()), "Config error must restore Write CRC precondition hint"
            # Switch to non-CRC row -> keybar omits Write CRC
            s_op.query_one("#operations_list", ListView).index = 1
            await pilot.pause()
            assert "Write CRC" not in str(okb.render())

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# R-TB5.9: ViewerSettingsScreen modal focus, Enter & 1/2/3 apply, keybar & bounds
# ---------------------------------------------------------------------------


def test_r_tb5_9_viewer_settings_modal_focus_apply_keys_and_keybar() -> None:
    ViewerSettingsScreen = getattr(_tui_screens_mod, "ViewerSettingsScreen", None)
    assert ViewerSettingsScreen is not None, "ViewerSettingsScreen class missing in s19_app.tui.screens"

    async def _run() -> None:
        state = {
            "hex_rows_page_size": 50,
            "a2l_tags_page_size": 100,
            "mac_records_page_size": 3,  # unlisted custom value tests fallback cycling
        }
        applied: list[tuple[str, int]] = []

        def _apply(name: str, val: int) -> None:
            state[name] = val
            applied.append((name, val))

        for w, h in FOUR_SIZES:
            app = S19TuiApp()
            async with app.run_test(size=(w, h)) as pilot:
                scr = ViewerSettingsScreen(
                    current_limits=lambda: dict(state),
                    options=(25, 50, 100, 150, 200),
                    on_apply=_apply,
                )
                app.push_screen(scr)
                await pilot.pause()
                dlg = scr.query_one("#viewer_settings_dialog")
                lv = scr.query_one("#settings_menu_list", ListView)
                btns = scr.query_one("#settings_buttons")
                kb = scr.query_one("#settings_keybar", Static)
                assert app.focused is lv, f"ViewerSettingsScreen must focus #settings_menu_list @ {w}x{h}"
                assert dlg.region.x >= 0 and dlg.region.right <= w and dlg.region.y >= 0 and dlg.region.bottom <= h
                assert btns.region.bottom <= kb.region.y, f"#settings_buttons overlaps #settings_keybar @ {w}x{h}"
                assert kb.region.height == 1, f"#settings_keybar must stay single-row @ {w}x{h}, got {kb.region.height}"
                assert kb.region.bottom <= dlg.region.bottom, f"#settings_keybar clipped by #viewer_settings_dialog @ {w}x{h}"
                kb_painted = "".join(_paint_rows(kb))
                assert "Esc Close" in kb_painted, f"#settings_keybar truncated Esc Close @ {w}x{h}: {kb_painted!r}"
                assert len(lv.children) == 15, f"Expected 15 pre-built rows, got {len(lv.children)}"
                app.pop_screen()
                await pilot.pause()

        # Live Enter apply + 1/2/3 cycling (including unlisted custom value 3 -> 25) + synchronous in-place [*] refresh + Esc & Close
        app = S19TuiApp()
        async with app.run_test(size=(104, 30)) as pilot:
            scr = ViewerSettingsScreen(
                current_limits=lambda: dict(state),
                options=(25, 50, 100, 150, 200),
                on_apply=_apply,
            )
            app.push_screen(scr)
            await pilot.pause()
            lv = scr.query_one("#settings_menu_list", ListView)
            assert lv.index == 0
            # Enter on row 0 ("Hex rows: 25") applies 25 and refreshes synchronously without changing row count or index
            await pilot.press("enter")
            await pilot.pause()
            assert state["hex_rows_page_size"] == 25, "Enter on row 0 must apply Hex rows: 25"
            assert len(lv.children) == 15 and lv.index == 0
            row0_lbl = lv.children[0].query_one("Label")
            assert getattr(row0_lbl, "_render_markup", True) is False, "Row Label must set markup=False (C-17)"
            row0_text = str(row0_lbl.render())
            assert "[*] Hex rows: 25" in row0_text, f"Active marker missing after Enter: {row0_text!r}"
            # Verify C-17 literal markup preservation behaviorally on a row Label
            row0_lbl.update("[bold]literal[/bold]")
            assert str(row0_lbl.render()) == "[bold]literal[/bold]", "Row Label must render brackets literally (C-17)"
            scr.refresh_rows()

            def _row_texts() -> list[str]:
                return [str(it.query_one("Label").render()) for it in lv.children]

            # Press 1 -> cycles Hex rows 25 -> 50; press 2 -> A2L tags 100 -> 150; press 3 -> unlisted MAC 3 -> 25
            await pilot.press("1")
            await pilot.pause()
            assert state["hex_rows_page_size"] == 50, "Key 1 must cycle hex_rows_page_size 25 -> 50"
            texts_after_1 = _row_texts()
            assert any("[*] Hex rows: 50" in t for t in texts_after_1) and any("[ ] Hex rows: 25" in t for t in texts_after_1), (
                f"Live [*] refresh missing after key 1: {texts_after_1!r}"
            )
            await pilot.press("2")
            await pilot.pause()
            assert state["a2l_tags_page_size"] == 150, "Key 2 must cycle a2l_tags_page_size 100 -> 150"
            assert any("[*] A2L tags: 150" in t for t in _row_texts()), "Live [*] refresh missing after key 2"
            await pilot.press("3")
            await pilot.pause()
            assert state["mac_records_page_size"] == 25, "Key 3 must cycle unlisted mac_records_page_size 3 -> 25"
            assert any("[*] MAC rows: 25" in t for t in _row_texts()), "Live [*] refresh missing after key 3"

            # Unlisted limit above max (500 -> 25) and non-int/bool current fallback (-> 25)
            state["mac_records_page_size"] = 500
            await pilot.press("3")
            await pilot.pause()
            assert state["mac_records_page_size"] == 25, "Unlisted > max limit must wrap to options[0]"
            state["mac_records_page_size"] = "not-an-int"  # type: ignore[assignment]
            await pilot.press("3")
            await pilot.pause()
            assert state["mac_records_page_size"] == 25, "Non-int limit must fall back to options[0]"

            # Reject unknown attr and boolean payload safely
            applied_before = len(applied)
            scr.action_cycle_setting("not_a_real_setting")
            bool_item = ListItem(Label("bad", markup=False))
            bool_item.data = ("hex_rows_page_size", True)
            scr.on_list_view_selected(ListView.Selected(lv, bool_item, 0))
            assert len(applied) == applied_before, "Unknown attr or bool payload must be rejected"

            # Esc dismisses cleanly
            await pilot.press("escape")
            await pilot.pause()
            assert app.screen is not scr, "Escape must dismiss ViewerSettingsScreen"

            # Empty options=() renders cleanly and ignores cycle key without crashing
            scr_empty = ViewerSettingsScreen(
                current_limits=lambda: dict(state),
                options=(),
                on_apply=_apply,
            )
            app.push_screen(scr_empty)
            await pilot.pause()
            assert len(scr_empty.query_one("#settings_menu_list", ListView).children) == 0
            await pilot.press("1")
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            assert app.screen is not scr_empty

            # Close button dismisses cleanly
            scr2 = ViewerSettingsScreen(
                current_limits=lambda: dict(state),
                options=(25, 50, 100),
                on_apply=_apply,
            )
            app.push_screen(scr2)
            await pilot.pause()
            scr2.query_one("#settings_close", Button).press()
            await pilot.pause()
            assert app.screen is not scr2, "Close button must dismiss ViewerSettingsScreen"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# R-TB5.10: In-flow #settings_menu removed, idempotent push, mutual exclusion, 0 new attrs
# ---------------------------------------------------------------------------


def test_r_tb5_10_settings_promotion_idempotency_exclusivity_and_invariants() -> None:
    ViewerSettingsScreen = getattr(_tui_screens_mod, "ViewerSettingsScreen", None)
    assert ViewerSettingsScreen is not None, "ViewerSettingsScreen class missing in s19_app.tui.screens"

    assert len(S19TuiApp.BINDINGS) == 42, f"Expected 42 S19TuiApp.BINDINGS, got {len(S19TuiApp.BINDINGS)}"
    # Safe unmounted call to _update_settings_menu must not raise ScreenStackError
    unmounted = S19TuiApp()
    unmounted._update_settings_menu()

    async def _run() -> None:
        from s19_app.tui.command_bar import CommandBar

        app = S19TuiApp()
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            attrs_before = set(app.__dict__.keys())
            assert list(app.query("#settings_menu")) == [], "Legacy in-flow #settings_menu must be removed from S19TuiApp.compose"

            # Open via top menu Work -> #n1_act_viewer_settings (tests dropdown close without focus theft)
            await pilot.press("alt+1")
            await pilot.pause()
            app.query_one("#n1_act_viewer_settings", Button).press()
            await pilot.pause()
            assert isinstance(app.screen, ViewerSettingsScreen), "#n1_act_viewer_settings must push ViewerSettingsScreen"
            assert not app.query_one("#n1_dropdown").has_class("-open"), "#n1_dropdown must close behind ViewerSettingsScreen"
            assert app.focused is not None and app.focused.id == "settings_menu_list", "Focus must stay on #settings_menu_list after dropdown closes"

            # Idempotent repeated open pushes 0 duplicates (even if another modal sits on top)
            app.action_open_settings_menu()
            await pilot.pause()
            assert sum(isinstance(s, ViewerSettingsScreen) for s in app.screen_stack) == 1
            app.push_screen(LegendScreen(sections=("mac",), view_key="mac"))
            await pilot.pause()
            app.action_open_settings_menu()
            await pilot.pause()
            assert sum(isinstance(s, ViewerSettingsScreen) for s in app.screen_stack) == 1, (
                "Stack-wide idempotence must reject duplicate ViewerSettingsScreen under another modal"
            )
            app.pop_screen()
            await pilot.pause()

            # Ctrl+K / action_focus_palette dismisses ViewerSettingsScreen and opens Command Palette with focus
            app.action_focus_palette()
            await pilot.pause()
            assert len(app.screen_stack) == 1 and not any(isinstance(s, ViewerSettingsScreen) for s in app.screen_stack), (
                "action_focus_palette must dismiss ViewerSettingsScreen"
            )
            cmd_bar = app.query_one(CommandBar)
            assert cmd_bar.palette_is_open is True, "action_focus_palette must open Command Palette after dismissing ViewerSettingsScreen"
            assert app.focused is not None and app.focused in cmd_bar.query(Input), (
                "Command Palette input must hold focus after dismissing ViewerSettingsScreen"
            )

            # Opening ViewerSettingsScreen while palette is open closes palette
            app.action_open_settings_menu()
            await pilot.pause()
            assert isinstance(app.screen, ViewerSettingsScreen)
            assert app.query_one(CommandBar).palette_is_open is False, "Opening ViewerSettingsScreen must close Command Palette"

            # Opening top dropdown while ViewerSettingsScreen is open dismisses ViewerSettingsScreen
            app._toggle_top_menu_group("inspect")
            await pilot.pause()
            assert not any(isinstance(s, ViewerSettingsScreen) for s in app.screen_stack), (
                "Opening top dropdown must dismiss ViewerSettingsScreen"
            )
            # Direct action_open_settings_menu while dropdown is open closes dropdown behind modal
            app.action_open_settings_menu()
            await pilot.pause()
            assert isinstance(app.screen, ViewerSettingsScreen)
            assert not app.query_one("#n1_dropdown").has_class("-open"), (
                "Direct action_open_settings_menu must close open #n1_dropdown behind modal"
            )
            await pilot.press("escape")
            await pilot.pause()

            # _toggle_settings_menu opens then closes cleanly
            app._toggle_settings_menu()
            await pilot.pause()
            assert isinstance(app.screen, ViewerSettingsScreen)
            app._toggle_settings_menu()
            await pilot.pause()
            assert not any(isinstance(s, ViewerSettingsScreen) for s in app.screen_stack)

            # Opening/closing ViewerSettingsScreen adds zero new S19TuiApp instance attributes
            assert set(app.__dict__.keys()) == attrs_before

            # Verify live apply while modal is open updates S19TuiApp setting + refreshes via _update_settings_menu
            app.action_open_settings_menu()
            await pilot.pause()
            prev_hex = app.hex_rows_page_size
            await pilot.press("1")
            await pilot.pause()
            assert app.hex_rows_page_size != prev_hex, "Key 1 inside live ViewerSettingsScreen must apply hex_rows_page_size"
            # Verify _update_settings_menu() hook refreshes open modal rows when changed externally
            target_a2l = 50 if app.a2l_tags_page_size != 50 else 100
            app.a2l_tags_page_size = target_a2l
            app._update_settings_menu()
            lv_live = app.screen.query_one("#settings_menu_list", ListView)
            live_texts = [str(it.query_one("Label").render()) for it in lv_live.children]
            assert any(f"[*] A2L tags: {target_a2l}" in t for t in live_texts), (
                "_update_settings_menu hook must refresh open ViewerSettingsScreen"
            )
            await pilot.press("escape")
            await pilot.pause()

            # Zero new S19TuiApp instance attributes introduced beyond existing class-level setting defaults
            added_attrs = set(app.__dict__.keys()) - attrs_before
            assert added_attrs <= {"hex_rows_page_size", "a2l_tags_page_size", "mac_records_page_size"}, (
                f"Unexpected new S19TuiApp attributes introduced: {added_attrs}"
            )
            for k in added_attrs:
                assert hasattr(S19TuiApp, k)

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# R-TB5.11: Zero menubar shove (y==0) & zero Hex/Files pane collapse across 4 sizes
# ---------------------------------------------------------------------------


def test_r_tb5_11_viewer_settings_zero_menubar_shove_and_pane_preservation(tmp_path: Path) -> None:
    ViewerSettingsScreen = getattr(_tui_screens_mod, "ViewerSettingsScreen", None)
    assert ViewerSettingsScreen is not None, "ViewerSettingsScreen class missing in s19_app.tui.screens"
    s19_path = tmp_path / "demo.s19"
    s19_path.write_text(
        "S00600004844521B\n"
        "S1130000000102030405060708090A0B0C0D0E0F74\n"
        "S1130010101112131415161718191A1B1C1D1E1F64\n"
        "S9030000FC\n",
        encoding="utf-8",
    )

    async def _run() -> None:
        for w, h in FOUR_SIZES:
            app = S19TuiApp(base_dir=tmp_path)
            async with app.run_test(size=(w, h)) as pilot:
                await pilot.pause()
                app.load_selected_file(s19_path)
                await pilot.pause()
                base = app.screen_stack[0]
                mb_before = base.query_one("#n1_menubar").region
                hex_before = base.query_one("#hex_scroll").region
                files_before = base.query_one("#files_list").region
                assert mb_before.y == 0 and hex_before.height > 0 and files_before.height > 0

                app.action_open_settings_menu()
                await pilot.pause()
                assert isinstance(app.screen, ViewerSettingsScreen)
                mb_after = base.query_one("#n1_menubar").region
                hex_after = base.query_one("#hex_scroll").region
                files_after = base.query_one("#files_list").region
                dlg = app.screen.query_one("#viewer_settings_dialog")

                assert mb_after.y == 0, f"#n1_menubar shoved to y={mb_after.y} @ {w}x{h}"
                assert hex_after.height == hex_before.height and hex_after.height > 0, (
                    f"#hex_scroll collapsed/shifted @ {w}x{h}: {hex_before} -> {hex_after}"
                )
                assert files_after.height == files_before.height and files_after.height > 0, (
                    f"#files_list collapsed/shifted @ {w}x{h}: {files_before} -> {files_after}"
                )
                assert dlg.region.x >= 0 and dlg.region.right <= w and dlg.region.y >= 0 and dlg.region.bottom <= h
                assert dlg.region.width <= w, f"Dialog width exceeded viewport @ {w}x{h}: {dlg.region.width} > {w}"
                if w >= 104:
                    assert dlg.region.width <= 72, f"Wide modal cap exceeded @ {w}x{h}: width={dlg.region.width}"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# R-TB5.12: 28->29 dialog reachability census, 0 orphans, 0 new imports, CSS hygiene
# ---------------------------------------------------------------------------


def test_r_tb5_12_viewer_settings_census_reachability_and_css_hygiene() -> None:
    from tests.test_b101_reach_and_reports_escape import census_sources

    pkg_root = _TUI_DIR.parent
    sources = {
        p.relative_to(pkg_root.parent).as_posix(): p.read_text(encoding="utf-8")
        for p in sorted(pkg_root.rglob("*.py"))
        if "__pycache__" not in p.parts
    }
    census = census_sources(sources)
    assert "ViewerSettingsScreen" in census.dialogs, "ViewerSettingsScreen missing from dialog census"
    assert len(census.dialogs) == 29, f"Expected 29 dialogs in census (28->29), got {len(census.dialogs)}"
    assert census.dialogs_without_opener == [], f"Orphaned dialogs found in census: {census.dialogs_without_opener}"

    # Verify Inc 3 CSS block exists and obeys hygiene (0 raw hex, 0 light, <=1 #id)
    css_text = _STYLES_TCSS.read_text(encoding="utf-8")
    inc3_marker = "/* === TUI Design 0.8.0 Batch 5 Inc 3:"
    assert inc3_marker in css_text, "Batch 5 Inc 3 CSS block missing"
    inc3_css = css_text[css_text.index(inc3_marker):]
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", inc3_css)
    assert not re.search(r"light", inc3_css, re.IGNORECASE)
    no_comments = re.sub(r"/\*.*?\*/", "", inc3_css, flags=re.S)
    for block in no_comments.split("}"):
        if "{" not in block:
            continue
        for sel in block.split("{", 1)[0].split(","):
            assert len(re.findall(r"#[a-zA-Z0-9_-]+", sel)) <= 1, f"TUI-CSS-03 violation: {sel!r}"
