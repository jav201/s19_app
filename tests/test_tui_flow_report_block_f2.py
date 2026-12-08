"""Batch 2026-12-08-flow-report-block Inc 3 — Flow Builder F2 Auto-Wired Facet Matrix UI tests.

Covers strict EARS requirements R-FLOW-RPTB.17..R-FLOW-RPTB.22 under US-FLOW-RPT-3.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from textual.widgets import Button, DataTable, Input, Select, Static

from s19_app.tui import flow_screens as fs
from s19_app.tui.app import S19TuiApp
from s19_app.tui.screens import FlowBlockEditScreen
from s19_app.tui.services.flow_model import (
    BLOCK_REPORT,
    REPORT_FMT_BOTH,
    REPORT_FMT_HTML,
    REPORT_PRESET_CHECKS_ONLY,
    CheckBlock,
    PatchBlock,
    ReportBlock,
    SourceBlock,
)
from s19_app.tui.window_help import WINDOW_HELP_SECTIONS
from tests.b97_fixtures import flow_project, open_flow_builder
from tests.b97_probes import clipped_overflow, is_displayed, painted_rows, settle


def _run_builder(tmp_path: Path, body, *, size=(118, 54)):
    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            panel = await open_flow_builder(app, pilot)
            await settle(pilot, 2)
            return await body(app, pilot, panel, project_dir)

    return asyncio.run(_drive())


async def _wait_modal(app, pilot, cls_name: str, attempts: int = 120):
    for _ in range(attempts):
        await pilot.pause()
        if type(app.screen).__name__ == cls_name:
            return app.screen
    raise AssertionError(f"{cls_name} did not open")


async def _wait_modal_closed(app, pilot, cls_name: str, attempts: int = 120):
    for _ in range(attempts):
        await pilot.pause()
        if type(app.screen).__name__ != cls_name:
            return
    raise AssertionError(f"{cls_name} did not close")


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.17 — 8th palette chip (≡ REPORT) & contextual add controls
# --------------------------------------------------------------------------- #

def test_r_flow_rptb_17_report_palette_chip_and_contextual_add_controls(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.17/1: #flow_palette_report is 8th unclipped chip showing only report add controls."""
    kinds = [k for _lbl, k in fs.FlowBuilderPanel._KIND_OPTIONS]
    assert len(kinds) == 8
    assert kinds[-1] == BLOCK_REPORT

    async def body(app, pilot, panel, project_dir):
        overflow = [w.id or type(w).__name__ for w in clipped_overflow(panel)]
        assert overflow == [], f"palette/panel overflow at 118x54: {overflow}"

        chip = panel.query_one("#flow_palette_report", Button)
        assert "≡ REPORT" in str(chip.label)
        chip.press()
        await settle(pilot, 2)

        assert chip.has_class("chip-selected")
        assert is_displayed(panel.query_one("#flow_report_format", Select))
        assert is_displayed(panel.query_one("#flow_report_preset", Select))
        assert is_displayed(panel.query_one("#flow_report_title", Input))

        # Every non-report add control is hidden.
        for other_id in (
            "flow_ref",
            "flow_browse",
            "flow_gating",
            "flow_ref_a",
            "flow_ref_b",
            "flow_ext_mode",
            "flow_ext_instruction",
            "flow_ext_log",
            "flow_ext_output",
        ):
            assert not is_displayed(panel.query_one(f"#{other_id}")), other_id

    _run_builder(tmp_path, body)


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.18 — + Add builds configured ReportBlock & refuses NUL title
# --------------------------------------------------------------------------- #

def test_r_flow_rptb_18_add_report_block_applies_format_preset_title_and_nul_guard(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.18/1: + Add creates ReportBlock with format/preset/title; NUL refuses cleanly."""

    async def body(app, pilot, panel, project_dir):
        panel._blocks = [
            SourceBlock("prg.s19"),
            PatchBlock("calib_hotfix.json"),
            CheckBlock("baseline.chk.json"),
        ]
        panel._refresh_blocks()
        await settle(pilot, 2)

        panel.query_one("#flow_palette_report", Button).press()
        await settle(pilot, 2)

        # Hostile NUL in title refuses without mutating chain.
        panel.query_one("#flow_report_title", Input).value = "bad\x00title"
        panel.query_one("#flow_add", Button).press()
        await settle(pilot, 2)
        assert len(panel.current_flow.blocks) == 3
        notice = "\n".join(painted_rows(app, panel.query_one("#flow_wiring_notice")))
        assert "NUL" in notice

        # Valid configuration with Checks Only preset + HTML format + title.
        panel.query_one("#flow_report_format", Select).value = REPORT_FMT_HTML
        panel.query_one("#flow_report_preset", Select).value = REPORT_PRESET_CHECKS_ONLY
        panel.query_one("#flow_report_title", Input).value = "Safety Gate Audit"
        panel.query_one("#flow_add", Button).press()
        await settle(pilot, 2)

        blocks = list(panel.current_flow.blocks)
        assert len(blocks) == 4
        rpt = blocks[-1]
        assert isinstance(rpt, ReportBlock)
        assert rpt.report_format == REPORT_FMT_HTML
        assert rpt.excluded_blocks == (1,)  # Patch (#2) excluded by Checks Only
        assert rpt.title == "Safety Gate Audit"
        assert panel.query_one("#flow_report_title", Input).value == ""

    _run_builder(tmp_path, body)


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.19 — Live auto-wired ≡ REPORT card on #flow_pipeline
# --------------------------------------------------------------------------- #

def test_r_flow_rptb_19_pipeline_card_renders_live_upstream_count_and_format() -> None:
    """R-FLOW-RPTB.19/1: pipeline_text paints N/M upstream, format, scrubbed title, and output target."""
    blocks = [
        SourceBlock("prg.s19"),
        PatchBlock("p.json"),
        CheckBlock("c.json"),
        ReportBlock(
            report_format=REPORT_FMT_BOTH,
            excluded_blocks=(1,),
            title="Gate [bold]Title",
        ),
    ]
    rendered = fs.pipeline_text(blocks, 24).plain
    assert "≡ REPORT" in rendered
    assert "2/3 upstream" in rendered
    assert "BOTH" in rendered
    assert "Gate [bold]Title" in rendered
    assert "md+.html" in rendered


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.20 & R-FLOW-RPTB.21 — 3-Zone F2 Facet Matrix modal & live editing
# --------------------------------------------------------------------------- #

def test_r_flow_rptb_20_edit_modal_mounts_three_zone_f2_facet_matrix(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.20/1: editing ReportBlock opens 3-zone F2 Auto-Wired Facet Matrix modal."""

    async def body(app, pilot, panel, project_dir):
        panel._blocks = [
            SourceBlock("prg.s19"),
            CheckBlock("baseline.chk.json"),
            ReportBlock(report_format=REPORT_FMT_BOTH, title="Initial Audit"),
        ]
        panel._refresh_blocks()
        await settle(pilot, 2)

        panel.query_one("#flow_pick", Input).value = "3"
        panel.query_one("#flow_edit", Button).press()
        modal = await _wait_modal(app, pilot, "FlowBlockEditScreen")
        await settle(pilot, 2)

        assert isinstance(modal, FlowBlockEditScreen)
        feeder = modal.query_one("#flow_edit_rpt_feeder", Static)
        matrix = modal.query_one("#flow_edit_rpt_matrix", DataTable)
        contract = modal.query_one("#flow_edit_rpt_contract", Static)
        fmt_sel = modal.query_one("#flow_edit_rpt_format", Select)
        title_in = modal.query_one("#flow_edit_rpt_title", Input)

        assert is_displayed(feeder)
        assert is_displayed(matrix)
        assert is_displayed(contract)
        assert matrix.row_count == 2
        assert fmt_sel.value == REPORT_FMT_BOTH
        assert title_in.value == "Initial Audit"
        assert "2/2" in str(contract.render())

        modal.query_one("#flow_edit_cancel", Button).press()
        await _wait_modal_closed(app, pilot, "FlowBlockEditScreen")

    _run_builder(tmp_path, body)


def test_r_flow_rptb_21_facet_toggles_and_presets_save_into_flow_preserving_state(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.21/1: toggling inclusion & facets + Save updates only ReportBlock and preserves state."""

    async def body(app, pilot, panel, project_dir):
        s0 = SourceBlock("prg.s19")
        p1 = PatchBlock("calib_hotfix.json")
        c2 = CheckBlock("baseline.chk.json")
        r3 = ReportBlock()
        panel._blocks = [s0, p1, c2, r3]
        panel._funnel = [("BOOST", "AA")]
        panel._clipboard = {"kind": "source", "image_ref": "prg.s19", "file_type": "s19"}
        panel._dirty = False
        panel._refresh_blocks()
        await settle(pilot, 2)

        panel.query_one("#flow_pick", Input).value = "4"
        panel.query_one("#flow_edit", Button).press()
        modal = await _wait_modal(app, pilot, "FlowBlockEditScreen")
        await settle(pilot, 2)

        # 1. Press Checks Only preset -> excludes Patch (#2, index 1).
        modal.query_one("#flow_edit_preset_checks_only", Button).press()
        await settle(pilot, 2)
        feeder_txt = str(modal.query_one("#flow_edit_rpt_feeder", Static).render())
        assert "×" in feeder_txt  # excluded feeder mark on #2 PATCH
        assert "2/3" in str(modal.query_one("#flow_edit_rpt_contract", Static).render())

        # 2. Move cursor to Check row (row 2 -> block index 2) & toggle Bytes facet (col index 5) off!
        matrix = modal.query_one("#flow_edit_rpt_matrix", DataTable)
        matrix.move_cursor(row=2, column=5)
        modal.action_toggle_matrix_cell()
        await settle(pilot, 2)

        # 3. Set format=Both and custom title, then Save.
        modal.query_one("#flow_edit_rpt_format", Select).value = REPORT_FMT_BOTH
        modal.query_one("#flow_edit_rpt_title", Input).value = "Edited Check Matrix"
        modal.query_one("#flow_edit_save", Button).press()
        await _wait_modal_closed(app, pilot, "FlowBlockEditScreen")
        await settle(pilot, 2)

        blocks = list(panel.current_flow.blocks)
        assert blocks[0] == s0 and blocks[1] == p1 and blocks[2] == c2
        saved_rpt = blocks[3]
        assert isinstance(saved_rpt, ReportBlock)
        assert saved_rpt.report_format == REPORT_FMT_BOTH
        assert saved_rpt.excluded_blocks == (1,)
        assert (2, "bytes", False) in saved_rpt.facet_overrides
        assert saved_rpt.title == "Edited Check Matrix"
        assert panel.is_dirty is True
        assert list(panel.current_flow.funnel) == [("BOOST", "AA")]
        assert panel._clipboard == {"kind": "source", "image_ref": "prg.s19", "file_type": "s19"}

    _run_builder(tmp_path, body)


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.22 — End-to-end Check-Only UI build + Run + Help discoverability
# --------------------------------------------------------------------------- #

def test_r_flow_rptb_22_check_only_ui_build_and_run_writes_report_and_help_covers_controls(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.22/1: Check-Only flow built via UI palette + Run writes MD & HTML check verdicts; help covers controls."""
    steps_blob = "\n".join(WINDOW_HELP_SECTIONS["flow"]["steps"])
    for prefix in ("REPORT —", "format —", "preset —", "report title —"):
        assert prefix in steps_blob, f"missing {prefix!r} in Flow Builder help"

    async def body(app, pilot, panel, project_dir):
        chk_file = project_dir / "ui_gate.chk.json"
        chk_file.write_text(
            json.dumps(
                {
                    "format": "s19app-changeset",
                    "version": "2.0",
                    "kind": "check",
                    "encoding": "utf-8",
                    "value_mode": "text",
                    "entries": [
                        {"type": "bytes", "address": "0x1000", "bytes": "01"},
                    ],
                }
            ),
            encoding="utf-8",
        )

        # 1. Add LOAD
        panel.query_one("#flow_palette_source", Button).press()
        await settle(pilot, 1)
        panel.query_one("#flow_ref", Input).value = "prg.s19"
        panel.query_one("#flow_add", Button).press()
        await settle(pilot, 1)

        # 2. Add CHECK (0 PATCH blocks!)
        panel.query_one("#flow_palette_check", Button).press()
        await settle(pilot, 1)
        panel.query_one("#flow_ref", Input).value = "ui_gate.chk.json"
        panel.query_one("#flow_add", Button).press()
        await settle(pilot, 1)

        # 3. Add REPORT (Both MD + HTML)
        panel.query_one("#flow_palette_report", Button).press()
        await settle(pilot, 1)
        panel.query_one("#flow_report_format", Select).value = REPORT_FMT_BOTH
        panel.query_one("#flow_report_title", Input).value = "Check-Only UI Run"
        panel.query_one("#flow_add", Button).press()
        await settle(pilot, 2)

        # 4. Run!
        panel.query_one("#flow_run", Button).press()
        await settle(pilot, 4)

        md_reports = sorted((project_dir / "reports").glob("*-report.md"))
        html_reports = sorted((project_dir / "reports").glob("*-report.html"))
        assert len(md_reports) == 1
        assert len(html_reports) == 1
        md_body = md_reports[0].read_text(encoding="utf-8")
        html_body = html_reports[0].read_text(encoding="utf-8")
        assert "Check-Only UI Run" in md_body
        assert "## Check verdicts" in md_body
        assert "0x00001000" in md_body
        assert "Check verdicts" in html_body

    _run_builder(tmp_path, body)
