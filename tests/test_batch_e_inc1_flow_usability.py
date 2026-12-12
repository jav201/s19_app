"""Batch E Inc 1 — Flow Builder Modals & Click-to-Select Usability Tests (US-BE-1).

Covers R-BE.1a..R-BE.5 with live Textual compositor painted-row assertions at
80x24, 120x30, and 136x48 plus security/containment and static hygiene guards.
"""
from __future__ import annotations

import ast
import asyncio
import os
import re
import shutil
import sys
from pathlib import Path

import pytest
from textual.containers import VerticalScroll
from textual.widgets import Button, DataTable, Input, Label, ListView, Select, Static

from s19_app.tui import flow_screens as fs
from s19_app.tui import insight_style
from s19_app.tui import screens as scr
from s19_app.tui import workspace as ws
from s19_app.tui.app import S19TuiApp
from s19_app.tui.services.flow_model import (
    A2BBlock,
    A2BInputBinding,
    A2B_INPUT_FILE,
    BLOCK_A2B,
    BLOCK_CHECK,
    BLOCK_CRC,
    BLOCK_EXTERNAL_STEP,
    BLOCK_PATCH,
    BLOCK_REPORT,
    BLOCK_SOURCE,
    BLOCK_WRITE_OUT,
    CHECK_GATING_ADVISORY,
    EXTERNAL_MODE_MANUAL,
    EXTERNAL_MODE_TERMINAL,
    REPORT_FMT_MD,
    CheckBlock,
    CrcBlock,
    ExternalStepBlock,
    Flow,
    PatchBlock,
    ReportBlock,
    SourceBlock,
    WriteOutBlock,
)
from s19_app.tui.services import flow_persistence_service as fps
from tests.b97_fixtures import EXAMPLES_DIR, flow_project, open_flow_builder
from tests.b97_probes import hue_matches, painted_rows, settle, span_colours

REPO_ROOT = Path(__file__).resolve().parents[1]
STYLES_PATH = REPO_ROOT / "s19_app/tui/styles.tcss"
BASE_INC1_COMMIT = "b9b4e7752"


def _painted(app: S19TuiApp, widget) -> str:
    return "\n".join(painted_rows(app, widget))


def _make_all_8_blocks() -> list:
    return [
        SourceBlock(image_ref="prg.s19", file_type="s19"),
        PatchBlock(change_doc_ref="patches/cal.json"),
        CheckBlock(check_doc_ref="checks/base.chk.json", gating=CHECK_GATING_ADVISORY),
        CrcBlock(config_ref="crc.json"),
        WriteOutBlock(output_name="out_patched.s19", fmt="s19"),
        A2BBlock(
            image_a=A2BInputBinding(A2B_INPUT_FILE, "prg.s19"),
            image_b=A2BInputBinding(A2B_INPUT_FILE, "alt.s19"),
        ),
        ExternalStepBlock(
            mode=EXTERNAL_MODE_TERMINAL,
            instruction="sign_ecu --in out.s19",
            log_ref="sign.log",
            output_path="signed.s19",
        ),
        ReportBlock(report_format=REPORT_FMT_MD, title="Sprint Summary"),
    ]


@pytest.mark.parametrize("size", [(80, 24), (120, 30), (136, 48)], ids=["80x24", "120x30", "136x48"])
def test_r_be_1a_all_8_block_kinds_inputs_paint_visibly(tmp_path: Path, size: tuple[int, int]) -> None:
    """R-BE.1a/1: Every Input in FlowBlockEditScreen paints visible prefilled text across all 8 kinds."""

    async def _run() -> None:
        blocks = _make_all_8_blocks()
        wire_blocks = fps.flow_to_dict(Flow(name="all8", blocks=blocks))["blocks"]
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            for idx, blk in enumerate(blocks):
                modal = scr.FlowBlockEditScreen(idx, blk, wire_blocks, project_dir)
                app.push_screen(modal)
                await settle(pilot, 3)
                inputs = [w for w in modal.query(Input) if w.display]
                assert inputs, f"{blk.kind}: no visible Inputs"
                for inp in inputs:
                    assert inp.content_size.height >= 1, (
                        f"{size} {blk.kind} #{inp.id}: content height collapsed ({inp.content_size})"
                    )
                    val = inp.value
                    if val:
                        probe = val[:6]
                        rows = painted_rows(app, inp)
                        joined = "\n".join(rows)
                        assert probe in joined, (
                            f"{size} {blk.kind} #{inp.id}: prefilled {probe!r} not painted; got {rows!r}"
                        )
                modal.dismiss(None)
                await settle(pilot, 2)

    asyncio.run(_run())


def test_r_be_1b_external_step_mode_updates_label_and_placeholder(tmp_path: Path) -> None:
    """R-BE.1b/1: ExternalStepBlock edit modal syncs instruction label & placeholder on open and mode toggle."""

    async def _run() -> None:
        blk = ExternalStepBlock(
            mode=EXTERNAL_MODE_MANUAL,
            instruction="flash ECU with bench tool",
            log_ref="bench.log",
            output_path="flashed.s19",
        )
        wire = fps.flow_to_dict(Flow(name="ext", blocks=[blk]))["blocks"]
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            modal = scr.FlowBlockEditScreen(0, blk, wire, project_dir)
            app.push_screen(modal)
            await settle(pilot, 3)

            lbl = modal.query_one(".flow-edit-ext-instruction-label", Label)
            inp = modal.query_one("#flow_edit_ext_instruction", Input)
            assert str(lbl.render()).strip() == "instruction"
            assert inp.placeholder == "what the human does"

            sel = modal.query_one("#flow_edit_ext_mode", Select)
            sel.value = EXTERNAL_MODE_TERMINAL
            await settle(pilot, 2)
            assert str(lbl.render()).strip() == "command"
            assert inp.placeholder == "the exact command run outside the app"

            sel.value = EXTERNAL_MODE_MANUAL
            await settle(pilot, 2)
            assert str(lbl.render()).strip() == "instruction"
            assert inp.placeholder == "what the human does"

            modal.dismiss(None)
            await settle(pilot, 2)

    asyncio.run(_run())


@pytest.mark.parametrize("size", [(80, 24), (120, 30), (136, 48)], ids=["80x24", "120x30", "136x48"])
def test_r_be_2a_file_ref_chooser_scrollable_and_unclipped_20_files(tmp_path: Path, size: tuple[int, int]) -> None:
    """R-BE.2a/1: FileRefChooserScreen with 20 files scrolls candidates while keeping external input, Import, status, Cancel visible."""

    async def _run() -> None:
        cands = [
            scr.FileRefCandidate(label=f"file_{i:02d}.s19", ref=f"file_{i:02d}.s19", origin="project")
            for i in range(20)
        ]
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            modal = scr.FileRefChooserScreen(cands, project_dir)
            app.push_screen(modal)
            await settle(pilot, 3)

            scroll_box = modal.query_one("#file_ref_candidates", VerticalScroll)
            assert scroll_box.region.height >= 4, f"{size}: candidates scroll box too short: {scroll_box.region}"

            ext_inp = modal.query_one("#flow_external_path_input", Input)
            ext_inp.value = "C:/demo/ext.s19"
            await settle(pilot, 2)
            ext_btn = modal.query_one("#flow_external_import", Button)
            cancel_btn = modal.query_one("#file_ref_cancel", Button)

            assert ext_inp.content_size.height >= 1, f"{size}: external input clipped {ext_inp.content_size}"
            assert "demo" in _painted(app, ext_inp), f"{size}: external input text not painted (focused)"
            # Verify input stays unclipped when unfocused as well (M2a)
            cancel_btn.focus()
            await settle(pilot, 1)
            assert ext_inp.content_size.height >= 1, f"{size}: external input clipped when unfocused"
            assert "demo" in _painted(app, ext_inp), f"{size}: external input text not painted (unfocused)"
            assert "Import" in _painted(app, ext_btn), f"{size}: Import button clipped"
            assert "Cancel" in _painted(app, cancel_btn), f"{size}: Cancel button clipped"
            assert ext_inp.region.bottom <= cancel_btn.region.y, (
                f"{size}: external row {ext_inp.region} overlaps Cancel {cancel_btn.region}"
            )

            # Trigger refusal status line and confirm zero overlap with Cancel
            ext_inp.value = ""
            ext_btn.press()
            await settle(pilot, 2)
            status = modal.query_one("#file_ref_status", Static)
            assert status.display is True
            assert "empty" in _painted(app, status).lower()
            assert status.region.bottom <= cancel_btn.region.y, (
                f"{size}: status {status.region} overlaps Cancel {cancel_btn.region}"
            )

            modal.dismiss(None)
            await settle(pilot, 2)

    asyncio.run(_run())


def test_r_be_2b_file_ref_chooser_enter_submits_external_import(tmp_path: Path) -> None:
    """R-BE.2b/1: Pressing Enter in #flow_external_path_input imports valid external file and refuses empty/missing inline."""
    ext_file = tmp_path / "ext_source.s19"
    shutil.copyfile(EXAMPLES_DIR / "prg.s19", ext_file)
    dismissed: list = []

    async def _run() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)

            modal = scr.FileRefChooserScreen([], project_dir)
            app.push_screen(modal, lambda res: dismissed.append(res))
            await settle(pilot, 3)

            ext_inp = modal.query_one("#flow_external_path_input", Input)
            ext_inp.focus()
            await settle(pilot, 1)
            await pilot.press("enter")
            await settle(pilot, 2)
            assert type(app.screen).__name__ == "FileRefChooserScreen"
            assert "empty" in _painted(app, modal.query_one("#file_ref_status", Static)).lower()

            ext_inp.value = str(ext_file)
            await settle(pilot, 1)
            await pilot.press("enter")
            await settle(pilot, 3)
            assert type(app.screen).__name__ != "FileRefChooserScreen"
            assert (project_dir / "external" / "ext_source.s19").is_file()

    asyncio.run(_run())
    assert len(dismissed) == 1
    assert dismissed[0] == scr.FileRefChoice(ref="external/ext_source.s19", origin="external")


def test_r_be_2c_project_patches_checks_and_workarea_patches_candidates(tmp_path: Path) -> None:
    """R-BE.2c/1: Chooser lists project patches/ & checks/ and workarea/patches/; Flow cards classify patches/ as project."""

    async def _run() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            (project_dir / "patches").mkdir(exist_ok=True)
            (project_dir / "checks").mkdir(exist_ok=True)
            (project_dir / "patches" / "cal.json").write_text("{}", encoding="utf-8")
            (project_dir / "checks" / "base.chk.json").write_text("{}", encoding="utf-8")
            wa_patches = app.workarea / ws.WORKAREA_PATCHES
            wa_patches.mkdir(parents=True, exist_ok=True)
            (wa_patches / "wa_cal.json").write_text("{}", encoding="utf-8")

            cands = app._flow_ref_candidates(project_dir)
            proj_refs = {c.ref for c in cands if c.origin == "project"}
            assert "patches/cal.json" in proj_refs
            assert "checks/base.chk.json" in proj_refs
            temp_cands = [c for c in cands if c.origin == "temp" and c.label == "patches/wa_cal.json"]
            assert len(temp_cands) == 1 and temp_cands[0].source == wa_patches / "wa_cal.json"

            # Pure classifier classifies patches/ and checks/ directly from project_root
            assert fs.resolve_flow_ref_source("patches/cal.json", project_dir, (), ()) == "project"
            assert fs.resolve_flow_ref_source("checks/base.chk.json", project_dir, (), ()) == "project"

            # Flow Builder card paints "↳ project: patches/cal.json"
            panel = await open_flow_builder(app, pilot)
            panel.set_blocks(Flow(name="sub", blocks=[PatchBlock(change_doc_ref="patches/cal.json")]))
            await settle(pilot, 2)
            plain = panel.query_one("#flow_pipeline", Static).render().plain
            assert "project: patches/cal.json" in plain, plain

    asyncio.run(_run())


def test_r_be_2d_symlinked_patches_checks_omitted_safely(tmp_path: Path) -> None:
    """R-BE.2d/1: Symlinked patches/ file, symlinked checks/ subdir, and symlinked workarea/patches/ are omitted cleanly."""
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.json"
    secret.write_text("{}", encoding="utf-8")

    async def _run() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            (project_dir / "patches").mkdir(exist_ok=True)
            (project_dir / "patches" / "good.json").write_text("{}", encoding="utf-8")
            try:
                os.symlink(secret, project_dir / "patches" / "evil_link.json")
                os.symlink(outside, project_dir / "checks")
                wa_patches = app.workarea / ws.WORKAREA_PATCHES
                if wa_patches.exists():
                    shutil.rmtree(wa_patches)
                os.symlink(outside, wa_patches)
            except OSError as exc:
                if sys.platform.startswith("win"):
                    pytest.skip(f"symlinks unavailable on Windows: {exc}")
                raise

            names = app._flow_project_file_names(project_dir)
            assert "patches/good.json" in names
            assert "patches/evil_link.json" not in names
            assert not any(n.startswith("checks/") for n in names)

            cands = app._flow_ref_candidates(project_dir)
            assert not any("evil_link.json" in c.label or "secret.json" in c.label for c in cands)
            assert fs.resolve_flow_ref_source("patches/evil_link.json", project_dir, (), ()) == "missing"
            assert fs.resolve_flow_ref_source("checks/secret.json", project_dir, (), ()) == "missing"

    asyncio.run(_run())


def test_r_be_3a_report_matrix_checkboxes_paint_literally_and_zero_upstream(tmp_path: Path) -> None:
    """R-BE.3a/1: ReportBlock DataTable cells visibly paint literal [x] and [ ]; 0-upstream handles Toggle cleanly."""

    async def _run() -> None:
        blocks = [
            SourceBlock(image_ref="prg.s19", file_type="s19"),
            CheckBlock(check_doc_ref="checks/base.chk.json", gating=CHECK_GATING_ADVISORY),
            ReportBlock(report_format=REPORT_FMT_MD),
        ]
        wire = fps.flow_to_dict(Flow(name="rpt", blocks=blocks))["blocks"]
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            modal = scr.FlowBlockEditScreen(2, blocks[2], wire, project_dir)
            app.push_screen(modal)
            await settle(pilot, 3)

            matrix = modal.query_one("#flow_edit_rpt_matrix", DataTable)
            painted = _painted(app, matrix)
            assert "[x]" in painted, f"[x] checkboxes stripped by markup:\n{painted}"
            assert "[ ]" in painted, f"[ ] checkboxes missing:\n{painted}"
            # Verify column 0 (In) AND active facet cells all paint literal [x] (not just one column)
            row0_cells = [str(c) for c in matrix.get_row_at(0)]
            assert row0_cells[0] == "[x]" and painted.count("[x]") >= 5, (
                f"Expected In column + facet [x] checkboxes painted; got row0={row0_cells!r}\n{painted}"
            )
            # Also verify column 0 specifically paints [x] on the first data row in compositor
            data_rows = [r for r in painted_rows(app, matrix) if "#1" in r]
            assert data_rows and data_rows[0].lstrip().startswith("[x]"), (
                f"Column 0 [x] missing in painted data row: {data_rows!r}"
            )
            modal.dismiss(None)
            await settle(pilot, 2)

            # 0 upstream blocks
            solo = [ReportBlock(report_format=REPORT_FMT_MD)]
            solo_wire = fps.flow_to_dict(Flow(name="solo", blocks=solo))["blocks"]
            modal0 = scr.FlowBlockEditScreen(0, solo[0], solo_wire, project_dir)
            app.push_screen(modal0)
            await settle(pilot, 3)
            assert modal0.query_one("#flow_edit_rpt_matrix", DataTable).row_count == 0
            modal0.query_one("#flow_edit_toggle_cell", Button).press()
            await settle(pilot, 1)
            modal0.dismiss(None)
            await settle(pilot, 2)

    asyncio.run(_run())


def test_r_be_3b_report_feeder_and_contract_preserve_newlines_and_scrub_hostile(tmp_path: Path) -> None:
    """R-BE.3b/1: #flow_edit_rpt_feeder & #flow_edit_rpt_contract preserve newlines and scrub C0/markup literally."""
    # Direct hostile test on pure helper
    helper = getattr(scr, "_safe_multiline_text", None)
    assert helper is not None, "_safe_multiline_text helper missing"
    hostile = helper(["line1\x1b[31m\x07", "[bold red]line2[/]"])
    assert hostile.spans == []
    assert "\x1b" not in hostile.plain and "\x07" not in hostile.plain
    assert hostile.plain.splitlines() == ["line1[31m", "[bold red]line2[/]"]

    async def _run() -> None:
        blocks = [
            SourceBlock(image_ref="prg.s19", file_type="s19"),
            CheckBlock(check_doc_ref="checks/base.chk.json", gating=CHECK_GATING_ADVISORY),
            ReportBlock(report_format=REPORT_FMT_MD, title="[bold red]Hostile[/]\x1b[31m"),
        ]
        wire = fps.flow_to_dict(Flow(name="rpt", blocks=blocks))["blocks"]
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            modal = scr.FlowBlockEditScreen(2, blocks[2], wire, project_dir)
            app.push_screen(modal)
            await settle(pilot, 3)

            feeder_lines = [r for r in painted_rows(app, modal.query_one("#flow_edit_rpt_feeder", Static)) if r.strip()]
            contract_lines = [r for r in painted_rows(app, modal.query_one("#flow_edit_rpt_contract", Static)) if r.strip()]
            assert len(feeder_lines) >= 4, f"Feeder collapsed newlines: {feeder_lines!r}"
            assert len(contract_lines) >= 6, f"Contract collapsed newlines: {contract_lines!r}"

            title_val = modal.query_one("#flow_edit_rpt_title", Input).value
            assert "\x1b" not in title_val and "[bold red]Hostile[/]" in title_val
            modal.dismiss(None)
            await settle(pilot, 2)

    asyncio.run(_run())


def test_r_be_3c_report_presets_unclipped_120x30_and_reachable_80x24(tmp_path: Path) -> None:
    """R-BE.3c/1: ReportBlock presets fit unclipped (max_scroll_x==0) with 0 feeder wrap at 120x30 and stay reachable at 80x24."""
    blocks = [
        SourceBlock(image_ref="prg.s19", file_type="s19"),
        PatchBlock(change_doc_ref="patches/cal.json"),
        CheckBlock(check_doc_ref="checks/base.chk.json", gating=CHECK_GATING_ADVISORY),
        ReportBlock(report_format=REPORT_FMT_MD),
    ]
    wire = fps.flow_to_dict(Flow(name="rpt", blocks=blocks))["blocks"]

    async def _run_120() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            modal = scr.FlowBlockEditScreen(3, blocks[3], wire, project_dir)
            app.push_screen(modal)
            await settle(pilot, 3)

            presets = modal.query_one("#flow_edit_rpt_presets")
            assert presets.max_scroll_x == 0, f"Presets overflow at 120x30: max_scroll_x={presets.max_scroll_x}"
            painted_presets = _painted(app, presets)
            for lbl in ("All Auto", "Checks Only", "Exec Summary", "Toggle Cell"):
                assert lbl in painted_presets, f"{lbl!r} clipped at 120x30: {painted_presets!r}"
            feeder_rows = painted_rows(app, modal.query_one("#flow_edit_rpt_feeder", Static))
            assert any("#1" in r and "LOAD" in r and "──▶" in r for r in feeder_rows), (
                f"Feeder line wrapped at 120x30: {feeder_rows!r}"
            )
            modal.dismiss(None)
            await settle(pilot, 2)

    async def _run_80() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            modal = scr.FlowBlockEditScreen(3, blocks[3], wire, project_dir)
            app.push_screen(modal)
            await settle(pilot, 3)

            presets = modal.query_one("#flow_edit_rpt_presets")
            assert presets.scrollable_content_region.height >= 1, (
                f"Presets collapsed to height 0 at 80x24: {presets.scrollable_content_region}"
            )
            modal.query_one("#flow_edit_preset_checks_only", Button).press()
            await settle(pilot, 2)
            assert "2/3" in _painted(app, modal.query_one("#flow_edit_rpt_contract", Static))
            modal.dismiss(None)
            await settle(pilot, 2)

    asyncio.run(_run_120())
    asyncio.run(_run_80())


def test_r_be_4a_clickable_pipeline_cards_single_double_scroll_and_hostile_pick(tmp_path: Path) -> None:
    """R-BE.4a/1: Clicking #flow_pipeline cards selects/highlights/edits; scrolled/cable/empty/hostile pick stay safe."""
    # Pure geometry helper checks
    idx_fn = getattr(fs, "pipeline_card_index_at", None)
    assert idx_fn is not None, "pipeline_card_index_at missing"
    assert idx_fn(0, 3, 24, 0) == 0
    assert idx_fn(23, 3, 24, 0) == 0
    assert idx_fn(24, 3, 24, 0) is None  # cable
    assert idx_fn(28, 3, 24, 0) == 1
    assert idx_fn(-1, 3, 24, 0) is None
    assert idx_fn(10, 0, 24, 0) is None

    async def _run() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await settle(pilot)
            await flow_project(app)
            panel = await open_flow_builder(app, pilot)

            # Clicking empty pipeline is a no-op
            pipeline = panel.query_one("#flow_pipeline", Static)
            await pilot.click("#flow_pipeline", offset=(2, 0))
            await settle(pilot, 2)
            assert panel.query_one("#flow_pick", Input).value == ""

            blocks = [
                SourceBlock(image_ref="prg.s19", file_type="s19"),
                PatchBlock(change_doc_ref="cal.json"),
                WriteOutBlock(output_name="out.s19", fmt="s19"),
            ]
            panel.set_blocks(Flow(name="click_test", blocks=blocks))
            await settle(pilot, 2)
            assert not panel.is_dirty

            card_w = panel._card_w
            cable_w = fs.CABLE_W + (1 if panel._spare > 0 else 0)
            card2_x = card_w + cable_w + 3
            cable_x = card_w + 1

            # Cable click is a no-op
            await pilot.click("#flow_pipeline", offset=(cable_x, 1))
            await settle(pilot, 2)
            assert panel.query_one("#flow_pick", Input).value == ""

            # Single click on card #2 selects without dirtying or using WAITING_HUMAN hue
            await pilot.click("#flow_pipeline", offset=(card2_x, 1))
            await settle(pilot, 2)
            assert panel.query_one("#flow_pick", Input).value == "2"
            assert "selected block #2" in panel.query_one("#flow_clip_status", Static).render().plain
            assert not panel.is_dirty
            strips = [r for r in span_colours(app, pipeline) if r.source == "strip"]
            assert not [r for r in strips if hue_matches(r.fg, insight_style.WAITING_HUMAN)]

            # Hostile #flow_pick values never crash or mark dirty
            pick_inp = panel.query_one("#flow_pick", Input)
            pick_inp.value = "²"
            await settle(pilot, 1)
            pick_inp.value = "9" * 4301
            await settle(pilot, 1)
            assert not panel.is_dirty

            # Double-click on card #2 opens FlowBlockEditScreen for block #2
            await pilot.click("#flow_pipeline", offset=(card2_x, 1), times=2)
            await settle(pilot, 3)
            assert type(app.screen).__name__ == "FlowBlockEditScreen"
            assert "EDIT BLOCK #2" in _painted(app, app.screen)
            app.screen.dismiss(None)
            await settle(pilot, 2)

    async def _run_scrolled() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await settle(pilot)
            await flow_project(app)
            panel = await open_flow_builder(app, pilot)
            blocks = [SourceBlock(image_ref=f"img{i}.s19", file_type="s19") for i in range(6)]
            panel.set_blocks(Flow(name="wide6", blocks=blocks))
            await settle(pilot, 2)

            scroller = panel.query_one("#flow_pipeline_scroll")
            card_w = panel._card_w
            # Compute card 5 (index 4) start x
            x_card5 = sum(card_w + fs.CABLE_W + (1 if j < panel._spare else 0) for j in range(4))
            scroller.scroll_to(x=x_card5, animate=False, immediate=True)
            await settle(pilot, 2)
            assert scroller.scroll_x > 0
            # Click inside visible region of card #5 accounting for clamped scroll_x + frame border/padding
            vis_x = int(x_card5 - scroller.scroll_x) + 4
            await pilot.click("#flow_pipeline_scroll", offset=(vis_x, 2))
            await settle(pilot, 2)
            assert panel.query_one("#flow_pick", Input).value == "5"

    asyncio.run(_run())
    asyncio.run(_run_scrolled())


def test_r_be_4b_block_label_palette_80x24_and_fx_set_row(tmp_path: Path) -> None:
    """R-BE.4b/1: Clip row reads 'block #'; palette has content height>=1 at 80x24 and height==1 at 118x54; #fx_set_row unclipped."""

    async def _run_narrow() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await settle(pilot)
            await flow_project(app)
            panel = await open_flow_builder(app, pilot)

            labels = [str(w.render()).strip() for w in panel.query("#flow_clip_row Label")]
            assert "block #" in labels and "copy block #" not in labels, labels

            palette = panel.query_one("#flow_palette")
            assert palette.scrollable_content_region.height >= 1, (
                f"#flow_palette collapsed at 80x24: {palette.scrollable_content_region}"
            )
            rpt_chip = panel.query_one(f"#flow_palette_{BLOCK_REPORT}", Button)
            rpt_chip.scroll_visible(animate=False)
            await settle(pilot, 2)
            assert "REPORT" in _painted(app, rpt_chip)
            rpt_chip.press()
            await settle(pilot, 2)
            assert rpt_chip.has_class("chip-selected")

            # Check Flow Execution #fx_set_row at 80x24 with a long set name
            app.action_show_screen("flow_execution")
            await settle(pilot, 3)
            fx_panel = app.query_one("#fx_panel")
            fx_panel.set_available_sets(["daily_release_chain_set_v2_long_name"])
            await settle(pilot, 2)
            fx_row = fx_panel.query_one("#fx_set_row")
            fx_sel = fx_panel.query_one("#fx_set_select", Select)
            assert fx_row.region.height >= fx_sel.region.height, (
                f"#fx_set_row ({fx_row.region}) clips #fx_set_select ({fx_sel.region})"
            )

    async def _run_wide() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            await flow_project(app)
            panel = await open_flow_builder(app, pilot)
            palette = panel.query_one("#flow_palette")
            assert palette.region.height == 1, f"#flow_palette grew unexpectedly at 118x54: {palette.region}"

    asyncio.run(_run_narrow())
    asyncio.run(_run_wide())


def test_r_be_5_load_and_save_flow_enter_preserves_single_click(tmp_path: Path) -> None:
    """R-BE.5/1: LoadFlowScreen Enter dismisses while single-click stays open; SaveFlowScreen Enter submits non-empty only."""

    async def _run() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)

            # 1. LoadFlowScreen: focus on #flow_list, Enter dismisses
            got_load: list = []
            scr_load = scr.LoadFlowScreen(["alpha", "beta"], project_dir)
            app.push_screen(scr_load, lambda v: got_load.append(v))
            await settle(pilot, 3)
            assert app.focused is scr_load.query_one("#flow_list", ListView)
            await pilot.press("enter")
            await settle(pilot, 2)
            assert got_load == ["alpha"]

            # 2. LoadFlowScreen: single-click highlights WITHOUT dismissing (preserves test_b99_*)
            got_click: list = []
            scr_click = scr.LoadFlowScreen(["alpha", "beta"], project_dir)
            app.push_screen(scr_click, lambda v: got_click.append(v))
            await settle(pilot, 3)
            items = list(scr_click.query("#flow_list ListItem"))
            second_item = items[1]
            await pilot.click(second_item)
            await settle(pilot, 2)
            assert type(app.screen).__name__ == "LoadFlowScreen", "Single-click must not dismiss LoadFlowScreen"
            scr_click.query_one("#flow_load_ok", Button).press()
            await settle(pilot, 2)
            assert got_click == ["beta"]

            # 3. LoadFlowScreen: 0 flows + Enter stays open safely
            scr_empty = scr.LoadFlowScreen([], project_dir)
            app.push_screen(scr_empty)
            await settle(pilot, 2)
            await pilot.press("enter")
            await settle(pilot, 2)
            assert type(app.screen).__name__ == "LoadFlowScreen"
            scr_empty.dismiss(None)
            await settle(pilot, 2)

            # 4. SaveFlowScreen: focus on #flow_save_name, whitespace stays open, valid submits on Enter
            got_save: list = []
            scr_save = scr.SaveFlowScreen("my_flow")
            app.push_screen(scr_save, lambda v: got_save.append(v))
            await settle(pilot, 3)
            name_inp = scr_save.query_one("#flow_save_name", Input)
            assert app.focused is name_inp
            name_inp.value = "   "
            await settle(pilot, 1)
            await pilot.press("enter")
            await settle(pilot, 2)
            assert type(app.screen).__name__ == "SaveFlowScreen"

            name_inp.value = "  cal_release  "
            await settle(pilot, 1)
            await pilot.press("enter")
            await settle(pilot, 2)
            assert got_save == ["cal_release"]

    asyncio.run(_run())


def test_r_be_inc1_static_hygiene_and_css_guards() -> None:
    """R-BE.1a..R-BE.5: Append-only styles.tcss after b9b4e7752, zero hex/light/stray flow selectors, Py3.11 AST clean."""
    import subprocess
    from tests.test_batch_c_focus_and_css import _extract_flow_edit_rpt_modal_ids, _stray_flow_selectors

    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "show", f"{BASE_INC1_COMMIT}:s19_app/tui/styles.tcss"],
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    base_norm = proc.stdout.decode("utf-8").replace("\r\n", "\n")
    cur_norm = STYLES_PATH.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert cur_norm.startswith(base_norm), f"styles.tcss lines 1..5515 must stay byte-identical to {BASE_INC1_COMMIT}"
    tail = cur_norm[len(base_norm) :]
    assert "#block_edit_dialog .flow-edit-line Input" in tail
    assert re.search(r"#[0-9a-fA-F]{6}\b", tail) is None, f"Raw 6-hex literal in tail: {tail!r}"
    assert re.search(r"light", tail, re.I) is None, f"'light' substring forbidden in tail: {tail!r}"
    assert _stray_flow_selectors(cur_norm, _extract_flow_edit_rpt_modal_ids()) == []

    # Pure Python 3.11 AST check (no nested quotes or backslashes inside f-string expressions)
    for rel in (
        "s19_app/tui/screens.py",
        "s19_app/tui/flow_screens.py",
        "s19_app/tui/app/flow.py",
        "tests/test_batch_e_inc1_flow_usability.py",
    ):
        src = (REPO_ROOT / rel).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=rel, feature_version=(3, 11))
        assert tree is not None
