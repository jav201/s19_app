"""Pilot integration, C-17, geometry, and C-7 purity tests for Unified Reports Hub R2 TUI Page."""
from __future__ import annotations

import ast
import asyncio
from pathlib import Path
from typing import List, Tuple

from textual.widgets import DataTable, Static

from s19_app.tui.app import S19TuiApp
from s19_app.tui.os_clipboard_input import OsClipboardInput
from s19_app.tui.services.a2l_compare_service import compare_a2l_files
from s19_app.tui.services.mac_compare_service import compare_mac_files
from s19_app.tui.services.report_hub_service import ReportCatalogEntry

REPO_ROOT = Path(__file__).resolve().parents[1]

_MAC_A_CONTENT = (
    "CAL_GAIN=0x80001000\n"
    "CAL_LIMIT=0x80002000\n"
    "CAL_REMOVED=0x80003000\n"
)

_MAC_B_CONTENT = (
    "CAL_GAIN=0x80001040\n"
    "CAL_LIMIT=0x80002000\n"
    "CAL_ADDED=0x80004000\n"
)

_HOSTILE_REASON = "[bold red]PWNED[/] [@click=app.quit]x[/]"
_HOSTILE_RECENT_NAME = "[red]evil[@click=app.quit]-report.md"


def _renderable_plain(renderable: object) -> str:
    return renderable.plain if hasattr(renderable, "plain") else str(renderable)


def _visual_plain(widget: Static) -> str:
    return _renderable_plain(widget.render())


def _table_rows_plain(table: DataTable) -> List[str]:
    return [
        " ".join(_renderable_plain(c) for c in table.get_row_at(i))
        for i in range(table.row_count)
    ]


def _has_click_span(renderable: object) -> bool:
    spans = getattr(renderable, "spans", None)
    if not spans:
        return False
    for sp in spans:
        if "@click" in str(sp.style):
            return True
        meta = getattr(sp.style, "meta", None)
        if meta and "@click" in str(meta):
            return True
    return False


def test_r_rpt_hub_8_9_10_11_end_to_end(tmp_path: Path) -> None:
    """R-RPT-HUB.8..11: End-to-end Reports Hub navigation, 7-row catalog, batch export, and refusals."""
    mac_a = tmp_path / "base.mac"
    mac_b = tmp_path / "cand.mac"
    mac_a.write_text(_MAC_A_CONTENT, encoding="utf-8")
    mac_b.write_text(_MAC_B_CONTENT, encoding="utf-8")

    mac_res = compare_mac_files(mac_a, mac_b, base_dir=tmp_path)
    assert mac_res.refused is False, f"MAC fixture comparison refused: {mac_res.diagnostics}"
    assert len(mac_res.rows) >= 3

    a2l_a = REPO_ROOT / "examples" / "case_00_public" / "ASAP2_Demo_V161.a2l"
    a2l_b = REPO_ROOT / "examples" / "case_00_public" / "ASAP2_Demo_V171.a2l"
    assert a2l_a.is_file() and a2l_b.is_file(), "Public ASAP2 demo A2L fixtures missing"

    a2l_res = compare_a2l_files(a2l_a, a2l_b, base_dir=REPO_ROOT)
    assert a2l_res.refused is False, f"A2L fixture comparison refused: {a2l_res.diagnostics}"
    assert len(a2l_res.rows) > 0

    export_dir = tmp_path / "hub_exports"
    export_dir.mkdir()
    bad_dest = tmp_path / "no_such_dir"
    assert not bad_dest.exists()

    async def _drive() -> dict:
        from s19_app.tui.screens_directionb.report_hub import ReportHubPanel

        app = S19TuiApp(base_dir=tmp_path)
        log_events: List[tuple[str, str, str, str, bool]] = []
        orig_log = app._log_report_event

        def _spy_log(kind: str, source: str, output: str, outcome: str, *, ok: bool) -> None:
            log_events.append((kind, source, output, outcome, ok))
            orig_log(kind, source, output, outcome, ok=ok)

        app._log_report_event = _spy_log  # type: ignore[method-assign]
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()

            # R-RPT-HUB.8: Palette entry & initial hidden state
            palette_has_entry = ("Reports Hub", "open_reports_hub") in app.EXTRA_PALETTE_ENTRIES
            hub_screen = app.query_one("#screen_reports_hub")
            workspace_screen = app.query_one("#screen_workspace")
            init_hub_hidden = hub_screen.has_class("hidden")

            # Attach live MAC + A2L comparison artifacts
            app._mac_diff_last_result = mac_res
            app._a2l_diff_last_result = a2l_res

            # Open Reports Hub exclusively while preserving valid rail _active_screen_key
            app.action_open_reports_hub()
            await pilot.pause(0.05)

            after_open_hub_visible = not hub_screen.has_class("hidden")
            after_open_workspace_hidden = workspace_screen.has_class("hidden")
            after_open_all_rail_hidden = all(
                app.query_one(f"#{cid}").has_class("hidden")
                for cid in app.SCREEN_CONTAINER_IDS.values()
            )
            active_key_after_open = app._active_screen_key
            active_key_valid = active_key_after_open in app.SCREEN_CONTAINER_IDS

            # Switching to a Rail screen hides #screen_reports_hub
            app.action_show_screen("workspace")
            await pilot.pause(0.05)
            after_rail_hub_hidden = hub_screen.has_class("hidden")
            after_rail_workspace_visible = not workspace_screen.has_class("hidden")

            # Re-open hub, then Close button hides #screen_reports_hub
            app.action_open_reports_hub()
            await pilot.pause(0.05)
            reopened_before_close = not hub_screen.has_class("hidden")
            await pilot.click("#rpt_hub_close_button")
            await pilot.pause(0.05)
            after_close_hub_hidden = hub_screen.has_class("hidden")
            after_close_workspace_visible = not workspace_screen.has_class("hidden")

            # Re-open hub for R-RPT-HUB.9..11 checks
            app.action_open_reports_hub()
            await pilot.pause(0.05)

            panel = app.query_one("#report_hub_panel", ReportHubPanel)
            table = app.query_one("#rpt_hub_table", DataTable)
            detail_widget = app.query_one("#rpt_hub_detail", Static)
            recent_widget = app.query_one("#rpt_hub_recent", Static)
            status_widget = app.query_one("#rpt_hub_status", Static)
            dest_input = app.query_one("#rpt_hub_dest", OsClipboardInput)

            # Confirm all pinned auxiliary buttons are mounted
            app.query_one("#rpt_hub_fmt_both")
            app.query_one("#rpt_hub_fmt_md")
            app.query_one("#rpt_hub_fmt_html")
            app.query_one("#rpt_hub_toggle_button")
            app.query_one("#rpt_hub_select_all_button")
            app.query_one("#rpt_hub_clear_button")
            app.query_one("#rpt_hub_gen_selected_button")
            app.query_one("#rpt_hub_gen_all_button")
            app.query_one("#rpt_hub_refresh_button")
            app.query_one("#rpt_hub_close_button")

            # R-RPT-HUB.9: 7 rows, READY/N/A & [x] markers, detail updates on move, toggle flips selection
            catalog_row_count = table.row_count
            catalog_rows_text = _table_rows_plain(table)

            detail_initial = _visual_plain(detail_widget)
            table.focus()
            await pilot.pause(0.02)
            if table.cursor_row < table.row_count - 1:
                await pilot.press("down")
            else:
                await pilot.press("up")
            await pilot.pause(0.05)
            detail_after_move = _visual_plain(detail_widget)

            # Move cursor onto an available (READY) report row (row 3: mac_diff)
            avail_indices = [i for i, row_txt in enumerate(catalog_rows_text) if "READY" in row_txt]
            avail_idx = avail_indices[0] if avail_indices else 3
            for _ in range(max(table.row_count, 1) + 2):
                if table.cursor_row == avail_idx:
                    break
                if table.cursor_row < avail_idx:
                    await pilot.press("down")
                else:
                    await pilot.press("up")
                await pilot.pause(0.02)
            await pilot.pause(0.05)

            before_sel = tuple(panel.selected_report_ids())
            row_before_toggle = _table_rows_plain(table)[avail_idx]

            await pilot.click("#rpt_hub_toggle_button")
            await pilot.pause(0.05)
            after_toggle_sel = tuple(panel.selected_report_ids())
            row_after_toggle = _table_rows_plain(table)[avail_idx]

            await pilot.click("#rpt_hub_toggle_button")
            await pilot.pause(0.05)
            restored_sel = tuple(panel.selected_report_ids())

            # R-RPT-HUB.10: Format Both + explicit destination + Generate All Available
            await pilot.click("#rpt_hub_fmt_both")
            await pilot.pause(0.05)
            dest_input.value = str(export_dir)
            await pilot.pause(0.02)

            pre_gen_status = _visual_plain(status_widget)
            pre_gen_recent = _visual_plain(recent_widget)
            await pilot.click("#rpt_hub_gen_all_button")
            await pilot.pause(0.2)

            gen_status = _visual_plain(status_widget)
            gen_recent = _visual_plain(recent_widget)

            # R-RPT-HUB.11 (part 1): Empty selection refusal
            await pilot.click("#rpt_hub_clear_button")
            await pilot.pause(0.05)
            sel_after_clear = tuple(panel.selected_report_ids())

            await pilot.click("#rpt_hub_gen_selected_button")
            await pilot.pause(0.1)
            empty_sel_status = _visual_plain(status_widget)
            files_after_empty_sel = len([p for p in export_dir.iterdir() if p.is_file()])

            # R-RPT-HUB.11 (part 2): Invalid non-existent destination refusal
            await pilot.click("#rpt_hub_select_all_button")
            await pilot.pause(0.05)
            sel_after_select_all = tuple(panel.selected_report_ids())

            dest_input.value = str(bad_dest)
            await pilot.pause(0.02)
            await pilot.click("#rpt_hub_gen_selected_button")
            await pilot.pause(0.1)
            invalid_dest_status = _visual_plain(status_widget)
            files_after_invalid_dest = len([p for p in export_dir.iterdir() if p.is_file()])

            # R-RPT-HUB.11 (part 3): Empty destination with no active project refused cleanly
            dest_input.value = ""
            await pilot.pause(0.02)
            await pilot.click("#rpt_hub_gen_selected_button")
            await pilot.pause(0.1)
            no_proj_dest_status = _visual_plain(status_widget)

            return {
                "log_events": log_events,
                "no_proj_dest_status": no_proj_dest_status,
                "palette_has_entry": palette_has_entry,
                "init_hub_hidden": init_hub_hidden,
                "after_open_hub_visible": after_open_hub_visible,
                "after_open_workspace_hidden": after_open_workspace_hidden,
                "after_open_all_rail_hidden": after_open_all_rail_hidden,
                "active_key_after_open": active_key_after_open,
                "active_key_valid": active_key_valid,
                "after_rail_hub_hidden": after_rail_hub_hidden,
                "after_rail_workspace_visible": after_rail_workspace_visible,
                "reopened_before_close": reopened_before_close,
                "after_close_hub_hidden": after_close_hub_hidden,
                "after_close_workspace_visible": after_close_workspace_visible,
                "catalog_row_count": catalog_row_count,
                "catalog_rows_text": catalog_rows_text,
                "detail_initial": detail_initial,
                "detail_after_move": detail_after_move,
                "before_sel": before_sel,
                "row_before_toggle": row_before_toggle,
                "after_toggle_sel": after_toggle_sel,
                "row_after_toggle": row_after_toggle,
                "restored_sel": restored_sel,
                "pre_gen_status": pre_gen_status,
                "pre_gen_recent": pre_gen_recent,
                "gen_status": gen_status,
                "gen_recent": gen_recent,
                "sel_after_clear": sel_after_clear,
                "empty_sel_status": empty_sel_status,
                "files_after_empty_sel": files_after_empty_sel,
                "sel_after_select_all": sel_after_select_all,
                "invalid_dest_status": invalid_dest_status,
                "files_after_invalid_dest": files_after_invalid_dest,
            }

    out = asyncio.run(_drive())

    # R-RPT-HUB.8 assertions
    assert out["palette_has_entry"] is True, (
        "Missing ('Reports Hub', 'open_reports_hub') in app.EXTRA_PALETTE_ENTRIES"
    )
    assert out["init_hub_hidden"] is True, "#screen_reports_hub must be hidden initially"
    assert out["after_open_hub_visible"] is True, "#screen_reports_hub did not become visible"
    assert out["after_open_workspace_hidden"] is True, "#screen_workspace stayed visible when hub opened"
    assert out["after_open_all_rail_hidden"] is True, "All rail screens must hide while Reports Hub is open"
    assert out["active_key_valid"] is True and out["active_key_after_open"] != "reports_hub", (
        f"_active_screen_key became invalid for KeyBar: {out['active_key_after_open']!r}"
    )
    assert out["after_rail_hub_hidden"] is True, "action_show_screen('workspace') did not hide #screen_reports_hub"
    assert out["after_rail_workspace_visible"] is True, "#screen_workspace did not return on action_show_screen"
    assert out["reopened_before_close"] is True, "Failed to re-open Reports Hub"
    assert out["after_close_hub_hidden"] is True, "#rpt_hub_close_button did not hide #screen_reports_hub"
    assert out["after_close_workspace_visible"] is True, "#rpt_hub_close_button did not restore prior rail screen"

    # R-RPT-HUB.9 assertions
    assert out["catalog_row_count"] == 10, f"Expected 10 catalog rows, got {out['catalog_row_count']}"
    ready_rows = [r for r in out["catalog_rows_text"] if "READY" in r]
    na_rows = [r for r in out["catalog_rows_text"] if "N/A" in r]
    assert len(ready_rows) == 2, f"Expected 2 READY rows (MAC & A2L), got {out['catalog_rows_text']}"
    assert len(na_rows) == 8, f"Expected 8 N/A rows, got {out['catalog_rows_text']}"
    assert all("[x]" in r for r in ready_rows), (
        f"Expected '[x]' selection markers on available rows: {ready_rows}"
    )
    assert set(out["before_sel"]) == {"mac_diff", "a2l_diff"}, (
        f"Expected initial selection {{'mac_diff', 'a2l_diff'}}, got {out['before_sel']!r}"
    )
    assert out["detail_initial"].strip() != "", "#rpt_hub_detail must be non-empty on open"
    assert out["detail_after_move"].strip() != "", "#rpt_hub_detail must be non-empty after moving row"
    assert out["detail_after_move"] != out["detail_initial"], (
        "Moving row highlight on #rpt_hub_table did not update #rpt_hub_detail"
    )
    assert set(out["after_toggle_sel"]) != set(out["before_sel"]), (
        f"#rpt_hub_toggle_button did not change selection: {out['before_sel']!r} -> {out['after_toggle_sel']!r}"
    )
    assert "[ ]" in out["row_after_toggle"] and "[x]" in out["row_before_toggle"], (
        f"Row marker did not flip on toggle: {out['row_before_toggle']!r} -> {out['row_after_toggle']!r}"
    )
    assert set(out["restored_sel"]) == set(out["before_sel"]), (
        f"Second toggle did not restore selection: {out['restored_sel']!r} vs {out['before_sel']!r}"
    )

    # R-RPT-HUB.10 assertions
    mac_mds = sorted(export_dir.glob("*-mac-diff-report.md"))
    mac_htmls = sorted(export_dir.glob("*-mac-diff-report.html"))
    a2l_mds = sorted(export_dir.glob("*-a2l-diff-report.md"))
    a2l_htmls = sorted(export_dir.glob("*-a2l-diff-report.html"))
    all_written = sorted(p for p in export_dir.iterdir() if p.is_file())
    assert len(mac_mds) == 1 and mac_mds[0].stat().st_size > 0, f"Missing/empty MAC MD report: {all_written}"
    assert len(mac_htmls) == 1 and mac_htmls[0].stat().st_size > 0, f"Missing/empty MAC HTML report: {all_written}"
    assert len(a2l_mds) == 1 and a2l_mds[0].stat().st_size > 0, f"Missing/empty A2L MD report: {all_written}"
    assert len(a2l_htmls) == 1 and a2l_htmls[0].stat().st_size > 0, f"Missing/empty A2L HTML report: {all_written}"
    assert len(all_written) == 4, f"Expected exactly 4 generated files (2 MD + 2 HTML), got {all_written}"

    assert out["gen_status"] != out["pre_gen_status"], "#rpt_hub_status stayed stale after generation"
    assert "4" in out["gen_status"] or "wrote" in out["gen_status"].lower(), (
        f"#rpt_hub_status did not report written count: {out['gen_status']!r}"
    )
    assert out["gen_recent"] != out["pre_gen_recent"], "#rpt_hub_recent did not update after generation"
    for written_path in all_written:
        assert written_path.name in out["gen_recent"], (
            f"Generated report {written_path.name!r} missing from #rpt_hub_recent: {out['gen_recent']!r}"
        )

    # R-RPT-HUB.11 assertions (empty selection + invalid destination refusals)
    assert len(out["sel_after_clear"]) == 0, f"#rpt_hub_clear_button left reports selected: {out['sel_after_clear']!r}"
    assert out["empty_sel_status"] != out["gen_status"], "#rpt_hub_status stayed stale on empty-selection refusal"
    assert (
        "refused" in out["empty_sel_status"].lower()
        or "no reports" in out["empty_sel_status"].lower()
    ), f"Expected empty-selection refusal in status, got: {out['empty_sel_status']!r}"
    assert out["files_after_empty_sel"] == 4, (
        f"Empty-selection refusal wrote extra files: {out['files_after_empty_sel']}"
    )

    assert set(out["sel_after_select_all"]) == {"mac_diff", "a2l_diff"}, (
        f"#rpt_hub_select_all_button did not re-select available reports: {out['sel_after_select_all']!r}"
    )
    assert out["invalid_dest_status"] != out["empty_sel_status"], (
        "#rpt_hub_status stayed stale on invalid-destination refusal"
    )
    assert any(
        tok in out["invalid_dest_status"].lower()
        for tok in ("refused", "refusing", "does not exist", "invalid")
    ), f"Expected invalid-destination refusal in status, got: {out['invalid_dest_status']!r}"
    assert not bad_dest.exists(), f"Invalid destination directory must not be created: {bad_dest}"
    assert out["files_after_invalid_dest"] == 4, (
        f"Invalid-destination refusal altered export_dir count: {out['files_after_invalid_dest']}"
    )
    assert any(
        tok in out["no_proj_dest_status"].lower()
        for tok in ("refused", "refusing", "no destination", "no active project")
    ), f"Expected empty no-project dest refusal in status, got: {out['no_proj_dest_status']!r}"

    # R-RPT-HUB.10 metadata-only _log_report_event audit assertions (MAJOR-1)
    hub_logs = [e for e in out["log_events"] if e[0] == "reports_hub"]
    assert any(e[3] == "ok" and e[4] is True for e in hub_logs), (
        f"Expected ok=True reports_hub audit log entry, got {hub_logs!r}"
    )
    assert any(e[3] == "refused" and e[4] is False for e in hub_logs), (
        f"Expected refused ok=False reports_hub audit log entry, got {hub_logs!r}"
    )


def test_r_rpt_hub_12_13_c17_geometry_and_c7_purity(tmp_path: Path) -> None:
    """R-RPT-HUB.12 & .13: Hostile Rich markup literal (C-17), 80x24 & 120x34 geometry, C-7 AST purity & OsClipboardInput."""
    hostile_title = "[@click=app.quit]PWN[/]"
    hostile_cat = "[red]X[/]"
    hostile_catalog: Tuple[ReportCatalogEntry, ...] = (
        ReportCatalogEntry(
            report_id="project",
            title=hostile_title,
            category=hostile_cat,
            available=True,
            reason=_HOSTILE_REASON,
            supports_md=True,
            supports_html=False,
        ),
        ReportCatalogEntry(
            report_id="before_after",
            title="Before / After Patch Report",
            category="Patch",
            available=False,
            reason=_HOSTILE_REASON,
            supports_md=True,
            supports_html=True,
        ),
        ReportCatalogEntry(
            report_id="ab_diff",
            title="A2B Image Diff Report",
            category="Compare",
            available=False,
            reason=_HOSTILE_REASON,
            supports_md=True,
            supports_html=True,
        ),
        ReportCatalogEntry(
            report_id="mac_diff",
            title="MAC Compare Report",
            category="Compare",
            available=True,
            reason=_HOSTILE_REASON,
            supports_md=True,
            supports_html=True,
        ),
        ReportCatalogEntry(
            report_id="a2l_diff",
            title="A2L Compare Report",
            category="Compare",
            available=False,
            reason=_HOSTILE_REASON,
            supports_md=True,
            supports_html=True,
        ),
        ReportCatalogEntry(
            report_id="cdfx_import",
            title="CDFX Import Report",
            category="Calibration",
            available=False,
            reason=_HOSTILE_REASON,
            supports_md=True,
            supports_html=True,
        ),
        ReportCatalogEntry(
            report_id="flow_run",
            title="Flow Execution Report",
            category="Automation",
            available=False,
            reason=_HOSTILE_REASON,
            supports_md=True,
            supports_html=False,
        ),
    )

    hostile_recent = tmp_path / _HOSTILE_RECENT_NAME
    hostile_recent.write_text("# hostile report\n", encoding="utf-8")

    for w, h in ((80, 24), (120, 34)):
        async def _drive(size_wh: tuple[int, int]) -> tuple[bool, int, int, int, int, int, int]:
            from s19_app.tui.screens_directionb.report_hub import ReportHubPanel

            app = S19TuiApp(base_dir=tmp_path)
            async with app.run_test(size=size_wh) as pilot:
                await pilot.pause()
                app.action_open_reports_hub()
                await pilot.pause(0.05)

                panel = app.query_one("#report_hub_panel", ReportHubPanel)
                panel.render_catalog(hostile_catalog, recent_reports=(hostile_recent,))
                panel.set_status(_HOSTILE_REASON, "warning")
                await pilot.pause(0.05)

                catalog_pane = app.query_one("#rpt_hub_catalog_pane")
                detail_pane = app.query_one("#rpt_hub_detail_pane")
                table = app.query_one("#rpt_hub_table", DataTable)
                detail = app.query_one("#rpt_hub_detail", Static)
                recent = app.query_one("#rpt_hub_recent", Static)
                status = app.query_one("#rpt_hub_status", Static)

                # C-17: border titles (and subtitles if set) must have zero @click spans
                for pane_id, pane in (
                    ("#rpt_hub_catalog_pane", catalog_pane),
                    ("#rpt_hub_detail_pane", detail_pane),
                ):
                    title = pane._border_title
                    assert title is not None, f"Missing border_title on {pane_id} at {size_wh}"
                    assert not _has_click_span(title), (
                        f"@click span injected into {pane_id} border_title at {size_wh}: {title!r}"
                    )
                    subtitle = pane._border_subtitle
                    if subtitle is not None:
                        assert not _has_click_span(subtitle), (
                            f"@click span injected into {pane_id} border_subtitle at {size_wh}: {subtitle!r}"
                        )
                detail_title_plain = _renderable_plain(detail_pane._border_title)
                assert hostile_title in detail_title_plain, (
                    f"Hostile title missing/interpreted in detail border_title at {size_wh}: {detail_title_plain!r}"
                )

                # C-17: catalog table cells must carry literal hostile title/category and zero @click spans
                assert table.row_count == 7, f"Expected 7 rows at {size_wh}, got {table.row_count}"
                row0_plain = " ".join(_renderable_plain(c) for c in table.get_row_at(0))
                assert hostile_title in row0_plain and hostile_cat in row0_plain, (
                    f"Hostile title/category missing/interpreted in row 0 at {size_wh}: {row0_plain!r}"
                )
                for row_idx in range(table.row_count):
                    for cell in table.get_row_at(row_idx):
                        assert not _has_click_span(cell), (
                            f"@click span injected into #rpt_hub_table row {row_idx} at {size_wh}: {cell!r}"
                        )

                # C-17: hostile reason renders literally in #rpt_hub_detail with zero @click spans
                detail_rendered = detail.render()
                detail_plain = _renderable_plain(detail_rendered)
                assert "[bold red]PWNED[/]" in detail_plain, (
                    f"Hostile reason markup interpreted or dropped in #rpt_hub_detail at {size_wh}: {detail_plain!r}"
                )
                assert "[@click=app.quit]x[/]" in detail_plain, (
                    f"Hostile @click reason markup interpreted or dropped in #rpt_hub_detail at {size_wh}: {detail_plain!r}"
                )
                assert not _has_click_span(detail_rendered), (
                    f"@click span injected into #rpt_hub_detail at {size_wh}: {detail_rendered!r}"
                )

                # C-17: hostile recent filename renders literally in #rpt_hub_recent with zero @click spans
                recent_rendered = recent.render()
                recent_plain = _renderable_plain(recent_rendered)
                assert _HOSTILE_RECENT_NAME in recent_plain, (
                    f"Hostile recent filename missing/interpreted in #rpt_hub_recent at {size_wh}: {recent_plain!r}"
                )
                assert not _has_click_span(recent_rendered), (
                    f"@click span injected into #rpt_hub_recent at {size_wh}: {recent_rendered!r}"
                )

                status_rendered = status.render()
                status_plain = _renderable_plain(status_rendered)
                assert "[bold red]PWNED[/]" in status_plain and "[@click=app.quit]x[/]" in status_plain, (
                    f"Hostile status markup interpreted or dropped at {size_wh}: {status_plain!r}"
                )
                assert not _has_click_span(status_rendered), (
                    f"@click span injected into #rpt_hub_status at {size_wh}: {status_rendered!r}"
                )

                return (
                    panel.has_class("rpt-hub-narrow"),
                    table.region.width,
                    table.region.height,
                    detail.region.width,
                    detail.region.height,
                    recent.region.width,
                    recent.region.height,
                )

        is_narrow, tw, th, dw, dh, rw, rh = asyncio.run(_drive((w, h)))
        assert is_narrow is (w < 85), f"Narrow class mismatch at {w}x{h}: {is_narrow}"
        assert tw > 0 and th > 0, f"#rpt_hub_table collapsed at {w}x{h}: ({tw}, {th})"
        assert dw > 0 and dh > 0, f"#rpt_hub_detail collapsed at {w}x{h}: ({dw}, {dh})"
        assert rw > 0 and rh > 0, f"#rpt_hub_recent collapsed at {w}x{h}: ({rw}, {rh})"

    # R-RPT-HUB.13: C-7 purity + OsClipboardInput census via AST
    panel_path = REPO_ROOT / "s19_app" / "tui" / "screens_directionb" / "report_hub.py"
    assert panel_path.is_file(), f"Missing panel module: {panel_path}"

    tree = ast.parse(panel_path.read_text(encoding="utf-8"), filename=str(panel_path))

    def _is_forbidden_part(part: str) -> bool:
        return (
            part
            in {
                "services",
                "report_hub_service",
                "report_service",
                "diff_report_service",
                "artifact_diff_report_service",
                "before_after_service",
                "flow_report_service",
                "compare_service",
                "mac_compare_service",
                "a2l_compare_service",
                "cdfx_import_service",
                "cdfx_reader",
            }
            or part.endswith("_service")
        )

    forbidden_imports: List[str] = []
    stock_input_aliases = {"Input"}
    os_clipboard_aliases = {"OsClipboardInput"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = [p for p in alias.name.split(".") if p]
                if any(_is_forbidden_part(p) for p in parts):
                    forbidden_imports.append(f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            mod_parts = [p for p in mod.split(".") if p]
            for alias in node.names:
                name_parts = [p for p in alias.name.split(".") if p]
                if any(_is_forbidden_part(p) for p in mod_parts + name_parts):
                    forbidden_imports.append(f"from {mod} import {alias.name}")
                if alias.name == "Input" and "textual" in mod_parts:
                    stock_input_aliases.add(alias.asname or alias.name)
                if alias.name == "OsClipboardInput":
                    os_clipboard_aliases.add(alias.asname or alias.name)

    stock_input_calls: List[int] = []
    os_clipboard_input_calls = 0

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            if func.id in stock_input_aliases:
                stock_input_calls.append(node.lineno)
            elif func.id in os_clipboard_aliases:
                os_clipboard_input_calls += 1
        elif isinstance(func, ast.Attribute):
            if func.attr == "Input":
                stock_input_calls.append(node.lineno)
            elif func.attr == "OsClipboardInput":
                os_clipboard_input_calls += 1

    assert forbidden_imports == [], f"C-7 violation — forbidden service imports: {forbidden_imports}"
    assert stock_input_calls == [], (
        f"Stock Input() calls found on lines {stock_input_calls}; use OsClipboardInput"
    )
    assert os_clipboard_input_calls >= 1, (
        f"Expected >= 1 OsClipboardInput() call (#rpt_hub_dest), got {os_clipboard_input_calls}"
    )
