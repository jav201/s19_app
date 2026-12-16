"""Batch 2026-12-08-flow-report-block Inc 4 — Flow Execution F2 multi-lane report cards, set-report toggles & TUI auto-report tests.

Covers strict EARS requirements R-FLOW-RPTB.23..R-FLOW-RPTB.28 under US-FLOW-RPT-3 and US-FLOW-RPT-4.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import re
from pathlib import Path

from textual.widgets import Button, Input, Static

from s19_app.tui import flow_screens as fs
from s19_app.tui.app import S19TuiApp
from s19_app.tui.services.flow_execution_service import (
    ChainSpec,
    compose_chain_set_report,
    run_chain_set,
)
from s19_app.tui.services.flow_model import (
    REPORT_FMT_BOTH,
    REPORT_FMT_HTML,
    CheckBlock,
    Flow,
    FlowContext,
    PatchBlock,
    ReportBlock,
    SourceBlock,
    WriteOutBlock,
)
from s19_app.tui.window_help import WINDOW_HELP_SECTIONS
from tests.b97_fixtures import (
    flow_project,
    fx_project,
    import_flow,
    open_flow_builder,
    open_flow_execution,
    run_lanes,
    write_flow,
)
from tests.b97_probes import blank_panel_rows, clipped_overflow, is_displayed, painted_rows, settle


def _chk_doc(addr: str = "0xEB10", expected_hex: str = "01", param: str = "") -> str:
    entry: dict = {"type": "bytes", "address": addr, "bytes": expected_hex}
    if param:
        entry["symbol"] = param
    return json.dumps(
        {
            "format": "s19app-changeset",
            "version": "2.0",
            "kind": "check",
            "encoding": "utf-8",
            "value_mode": "text",
            "entries": [entry],
        }
    )


def _patch_doc(addr: str = "0xEB10", patch_hex: str = "AA") -> str:
    return json.dumps(
        {
            "format": "s19app-changeset",
            "version": "2.0",
            "kind": "change",
            "encoding": "utf-8",
            "value_mode": "text",
            "entries": [{"type": "bytes", "address": addr, "bytes": patch_hex}],
        }
    )


def _non_set_md_reports(project_dir: Path) -> list[Path]:
    reports_dir = project_dir / "reports"
    if not reports_dir.is_dir():
        return []
    return sorted(
        p
        for p in reports_dir.glob("*-report.md")
        if not p.name.endswith("-chain-set-report.md")
    )


def _set_md_reports(project_dir: Path) -> list[Path]:
    reports_dir = project_dir / "reports"
    if not reports_dir.is_dir():
        return []
    return sorted(reports_dir.glob("*-chain-set-report.md"))


def _html_reports(project_dir: Path) -> list[Path]:
    reports_dir = project_dir / "reports"
    if not reports_dir.is_dir():
        return []
    return sorted(
        p
        for p in reports_dir.glob("*-report.html")
        if not p.name.endswith("-chain-set-report.html")
    )


def _set_html_reports(project_dir: Path) -> list[Path]:
    reports_dir = project_dir / "reports"
    if not reports_dir.is_dir():
        return []
    return sorted(reports_dir.glob("*-chain-set-report.html"))


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.23 — Flow Builder Run default auto-reporting & inline caption
# --------------------------------------------------------------------------- #


def test_r_flow_rptb_23_flow_builder_run_auto_reports_without_report_block(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.23/1: Running a Check-Only flow in FlowBuilderPanel without ReportBlock writes a report and inline caption."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            (project_dir / "auto_gate.chk.json").write_text(
                _chk_doc("0x1000", "01"), encoding="utf-8"
            )
            panel = await open_flow_builder(app, pilot)
            await settle(pilot, 2)

            # Build Check-Only flow WITHOUT adding any ReportBlock!
            panel.query_one("#flow_palette_source", Button).press()
            await settle(pilot, 1)
            panel.query_one("#flow_ref", Input).value = "prg.s19"
            panel.query_one("#flow_add", Button).press()
            await settle(pilot, 1)

            panel.query_one("#flow_palette_check", Button).press()
            await settle(pilot, 1)
            panel.query_one("#flow_ref", Input).value = "auto_gate.chk.json"
            panel.query_one("#flow_add", Button).press()
            await settle(pilot, 1)

            assert not any(isinstance(b, ReportBlock) for b in panel.current_flow.blocks)

            panel.query_one("#flow_run", Button).press()
            await settle(pilot, 4)

            md_reports = _non_set_md_reports(project_dir)
            assert len(md_reports) == 1, f"expected 1 auto-generated flow report, got {md_reports}"
            body = md_reports[0].read_text(encoding="utf-8")
            assert "## Check verdicts" in body

            cap = panel.query_one("#flow_result .flow-ribbon-cap", Static)
            cap_plain = cap.render().plain
            assert f" · report: reports/{md_reports[0].name}" in cap_plain, cap_plain
            assert cap.region.height == 1

            # Only 2 block nodes (LOAD + CHECK) — no extra phantom block node added.
            assert len(panel.query("#flow_result .flow-node")) == 2

    asyncio.run(_drive())


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.24 — Flow Execution ≡ REPORT card live section count & format
# --------------------------------------------------------------------------- #


def test_r_flow_rptb_24_fx_report_card_renders_live_section_counts_and_format(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.24/1: Flow Execution ReportBlock card displays <inc>/<tot> sec · <FMT> and title/target."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            project_dir = await fx_project(app)
            (project_dir / "gate.chk.json").write_text(_chk_doc(), encoding="utf-8")
            (project_dir / "tune.json").write_text(_patch_doc(), encoding="utf-8")
            write_flow(
                project_dir,
                "f2_lane",
                [
                    SourceBlock("prg.s19"),
                    CheckBlock("gate.chk.json"),
                    PatchBlock("tune.json"),
                    ReportBlock(
                        report_format=REPORT_FMT_BOTH,
                        excluded_blocks=(2,),
                        title="ECU Gate Signoff",
                    ),
                ],
            )
            write_flow(
                project_dir,
                "f2_untitled",
                [
                    SourceBlock("prg.s19"),
                    CheckBlock("gate.chk.json"),
                    ReportBlock(report_format=REPORT_FMT_HTML),
                ],
            )
            panel = await open_flow_execution(app, pilot)
            await import_flow(app, pilot, "f2_lane")
            await import_flow(app, pilot, "f2_untitled")
            await settle(pilot, 4)

            card0 = panel.query_one("#fx_card_0_3")
            body0 = card0.query_one(".fx-card-body", Static).render().plain
            assert "2/3 sec · MD+HTML" in body0, body0
            assert "ECU Gate Signoff" in body0, body0
            assert "2/3 sec · MD+HTML" in panel.lane_paint_plain(0)

            card1 = panel.query_one("#fx_card_1_2")
            body1 = card1.query_one(".fx-card-body", Static).render().plain
            assert "2/2 sec · HTML" in body1, body1
            assert "→ reports/*" in body1, body1

    asyncio.run(_drive())


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.25 — Per-lane Set Report inclusion toggle & ? help coverage
# --------------------------------------------------------------------------- #


def test_r_flow_rptb_25_fx_per_lane_set_report_toggle_and_help_coverage(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.25/1: #fx_rpt_<index> toggles Set Report: on <-> off via click/Space and updates lane_specs()."""
    help_blob = "\n".join(WINDOW_HELP_SECTIONS["flow_execution"]["steps"])
    assert "Set Report —" in help_blob, "missing Set Report — line in flow_execution help"

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            await fx_project(app)
            panel = await open_flow_execution(app, pilot)
            await import_flow(app, pilot, "patch_chain")
            await import_flow(app, pilot, "patch_chain_b")
            await settle(pilot, 4)

            tog0 = panel.query_one("#fx_rpt_0", Button)
            tog1 = panel.query_one("#fx_rpt_1", Button)
            assert is_displayed(tog0) and is_displayed(tog1)
            assert str(tog0.label) == "Set Report: on"
            assert str(tog1.label) == "Set Report: on"
            assert [getattr(s, "in_set_report", None) for s in panel.lane_specs()] == [True, True]

            # Toggle lane 1 off via click
            tog1.press()
            await settle(pilot, 2)
            assert str(tog1.label) == "Set Report: off"
            assert [getattr(s, "in_set_report", None) for s in panel.lane_specs()] == [True, False]

            # Toggle lane 1 back on via focus + Space
            tog1.focus()
            await settle(pilot, 1)
            await pilot.press("space")
            await settle(pilot, 2)
            assert str(tog1.label) == "Set Report: on"
            assert [getattr(s, "in_set_report", None) for s in panel.lane_specs()] == [True, True]

    asyncio.run(_drive())


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.26 — compose_chain_set_report check verdicts, lane reports & filter
# --------------------------------------------------------------------------- #


def test_r_flow_rptb_26_compose_chain_set_report_check_verdicts_lane_reports_and_filter(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.26/1: compose_chain_set_report filters by included_chains and emits Check verdicts + Lane reports."""
    project = tmp_path / ".s19tool" / "workarea" / "proj"
    project.mkdir(parents=True)
    (project / "img.s19").write_text("S107100001020304DE\nS9030000FC\n", encoding="utf-8")
    (project / "pass.chk.json").write_text(_chk_doc("0x1000", "01"), encoding="utf-8")
    (project / "fail.chk.json").write_text(_chk_doc("0x1000", "FF"), encoding="utf-8")
    (project / "chg.json").write_text(_patch_doc("0x1001", "BB"), encoding="utf-8")

    chains = [
        ChainSpec(
            name="ecu_a_check_only",
            template="chk_tpl",
            flow=Flow(
                name="ecu_a_check_only",
                blocks=[SourceBlock("img.s19"), CheckBlock("pass.chk.json")],
            ),
        ),
        ChainSpec(
            name="ecu_b_mixed",
            template="mix_tpl",
            flow=Flow(
                name="ecu_b_mixed",
                blocks=[
                    SourceBlock("img.s19"),
                    CheckBlock("fail.chk.json"),
                    PatchBlock("chg.json"),
                    WriteOutBlock("out_b.s19"),
                    ReportBlock(report_format=REPORT_FMT_BOTH),
                ],
            ),
        ),
        ChainSpec(
            name="ecu_c_excluded",
            template="exc_tpl",
            flow=Flow(
                name="ecu_c_excluded",
                blocks=[
                    SourceBlock("img.s19"),
                    PatchBlock("chg.json"),
                    WriteOutBlock("out_c.s19"),
                ],
            ),
        ),
    ]

    record = run_chain_set(
        chains,
        FlowContext(project_dir=project, auto_report=True),
        set_name="release_set",
        included_chains=("ecu_a_check_only", "ecu_b_mixed"),
    )
    assert len(record.outcomes) == 3  # all 3 lanes still executed
    assert (project / "out_c.s19").is_file()

    instant = datetime(2026, 12, 8, 14, 0, tzinfo=timezone.utc)
    md = compose_chain_set_report(
        record,
        "release_set",
        instant,
        included_chains=("ecu_a_check_only", "ecu_b_mixed"),
    )
    assert "- **Chains:** 3" in md
    assert "- **Included chains:** 2" in md
    assert "ecu\\_a\\_check\\_only" in md
    assert "ecu\\_b\\_mixed" in md
    assert "ecu\\_c\\_excluded" not in md
    assert "## Check verdicts" in md
    assert "0x00001000" in md
    assert "PASS" in md and "FAIL" in md
    assert "## Lane reports" in md
    assert "reports/" in md


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.27 — Flow Execution parallel Check-Only + mixed auto-report & filter
# --------------------------------------------------------------------------- #


def test_r_flow_rptb_27_fx_parallel_check_only_and_mixed_lanes_auto_report_and_filter(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.27/1: Parallel UI Run in FlowExecutionPanel writes collision-free per-lane reports and filtered set report."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            project_dir = await fx_project(app)
            (project_dir / "chk_ok.chk.json").write_text(_chk_doc("0x1000", "00"), encoding="utf-8")
            (project_dir / "patch_ok.json").write_text(_patch_doc("0x1000", "55"), encoding="utf-8")

            write_flow(
                project_dir,
                "lane_chk_only",
                [SourceBlock("prg.s19"), CheckBlock("chk_ok.chk.json")],
            )
            write_flow(
                project_dir,
                "lane_mixed_both",
                [
                    SourceBlock("prg.s19"),
                    CheckBlock("chk_ok.chk.json"),
                    PatchBlock("patch_ok.json"),
                    WriteOutBlock("out_mixed.s19"),
                    ReportBlock(report_format=REPORT_FMT_BOTH, title="Mixed Lane"),
                ],
            )
            write_flow(
                project_dir,
                "lane_excluded",
                [
                    SourceBlock("prg.s19"),
                    PatchBlock("patch_ok.json"),
                    WriteOutBlock("out_excl.s19"),
                ],
            )

            panel = await open_flow_execution(app, pilot)
            await import_flow(app, pilot, "lane_chk_only")
            await import_flow(app, pilot, "lane_mixed_both")
            await import_flow(app, pilot, "lane_excluded")
            await settle(pilot, 4)

            # Switch to parallel mode
            mode = panel.query_one("#fx_mode")
            mode.focus()
            await settle(pilot, 1)
            await pilot.press("space")
            await settle(pilot, 1)
            assert mode.mode == "parallel"

            # Exclude lane 2 from the Chain-Set report
            panel.query_one("#fx_rpt_2", Button).press()
            await settle(pilot, 2)

            await run_lanes(app, pilot, panel, key=True)
            await settle(pilot, 4)

            # All 3 lanes get per-lane MD reports (2 via auto_report, 1 via explicit ReportBlock(both) -> MD + HTML)
            per_lane_mds = _non_set_md_reports(project_dir)
            per_lane_htmls = _html_reports(project_dir)
            set_mds = _set_md_reports(project_dir)
            set_htmls = _set_html_reports(project_dir)
            assert len(per_lane_mds) == 3, per_lane_mds
            assert len(per_lane_htmls) == 1, per_lane_htmls
            assert len(set_mds) == 1, set_mds
            assert len(set_htmls) == 1, set_htmls

            set_body = set_mds[0].read_text(encoding="utf-8")
            assert "- **Mode:** parallel" in set_body
            assert "- **Chains:** 3" in set_body
            assert "- **Included chains:** 2" in set_body
            assert "lane\\_chk\\_only" in set_body
            assert "lane\\_mixed\\_both" in set_body
            assert "lane\\_excluded" not in set_body
            assert "## Check verdicts" in set_body
            assert "## Lane reports" in set_body

    asyncio.run(_drive())


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.28 — Hostile text scrubbing & Flow Execution geometry preservation
# --------------------------------------------------------------------------- #


def test_r_flow_rptb_28_hostile_names_and_titles_scrubbed_with_zero_fx_overflow(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.28/1: Hostile markup/control text in titles & check refs is scrubbed/escaped with 0 overflow/blank rows."""
    hostile_wire_title = "Gate [bold red]BOOM[/] title"
    hostile_mem_title = "Mem [bold red]BOOM[/]\x07\x9btitle"
    hostile_chk_name = "gate_[red]EVIL`tick`.chk.json"

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            project_dir = await fx_project(app)
            (project_dir / hostile_chk_name).write_text(
                _chk_doc("0x1000", "01"), encoding="utf-8"
            )
            write_flow(
                project_dir,
                "hostile_rpt_lane",
                [
                    SourceBlock("prg.s19"),
                    CheckBlock(hostile_chk_name),
                    ReportBlock(title=hostile_wire_title),
                ],
            )
            panel = await open_flow_execution(app, pilot)
            await import_flow(app, pilot, "hostile_rpt_lane")
            panel.add_lane(
                "mem_[red]LANE`tick`",
                Flow(
                    name="mem_lane",
                    blocks=[
                        SourceBlock("prg.s19"),
                        CheckBlock(hostile_chk_name),
                        ReportBlock(title=hostile_mem_title),
                    ],
                ),
            )
            await settle(pilot, 4)
            await run_lanes(app, pilot, panel, key=True)
            await settle(pilot, 4)

            # 0 horizontal overflow and 0 blank rows outside #fx_lanes_scroll at 118x54
            overflow = [w.id or type(w).__name__ for w in clipped_overflow(panel)]
            assert overflow == [], overflow
            scroll = panel.query_one("#fx_lanes_scroll")
            assert blank_panel_rows(app, panel, outside=scroll) == []

            card_body0 = panel.query_one("#fx_card_0_2 .fx-card-body", Static).render()
            assert "1/2" in card_body0.plain or "2/2 sec · MD" in card_body0.plain
            assert "[bold red]" in card_body0.plain
            assert not any("red" in str(sp.style) for sp in card_body0.spans)

            card_body1 = panel.query_one("#fx_card_1_2 .fx-card-body", Static).render()
            assert "\x07" not in card_body1.plain and "\x9b" not in card_body1.plain
            assert not any("red" in str(sp.style) for sp in card_body1.spans)

            set_md = _set_md_reports(project_dir)[-1].read_text(encoding="utf-8")
            assert "## Check verdicts" in set_md
            without_code = re.sub(r"`[^`]*`", "", set_md)
            assert "[red]" not in without_code, without_code

    asyncio.run(_drive())
