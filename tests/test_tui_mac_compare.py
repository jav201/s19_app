"""Pilot integration, C-17, clipboard, and geometry tests for Compare Hub + M3 MAC Compare."""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import List

import pytest
from textual.widgets import DataTable, Static

from s19_app.tui.app import S19TuiApp, deps as app_deps
from s19_app.tui.os_clipboard_input import OsClipboardInput
from s19_app.tui.screens_directionb.mac_compare import DiffHubHeader, MacComparePanel


def _write_mac(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    return path


def test_compare_hub_tabs_switch_modes_and_preserve_ab_diff_row_budget(tmp_path: Path) -> None:
    """R-MAC-CMP.9: Compare Hub shares the 1-row title bar (0 extra vertical rows) and toggles Images/A2L/MAC cleanly."""

    async def _drive() -> tuple[int, bool, bool, bool, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            app.action_show_screen("diff")
            await pilot.pause(0.05)

            hdr = app.query_one("#diff_hub_header", DiffHubHeader)
            hdr_height = hdr.region.height
            ab_visible_init = not app.query_one("#ab_diff_panel").has_class("hidden")

            await pilot.click("#diff_mode_mac")
            await pilot.pause(0.05)
            mac_visible = not app.query_one("#mac_compare_panel").has_class("hidden")
            ab_hidden = app.query_one("#ab_diff_panel").has_class("hidden")

            await pilot.click("#diff_mode_a2l")
            await pilot.pause(0.05)
            a2l_visible = not app.query_one("#a2l_compare_placeholder").has_class("hidden")

            await pilot.click("#diff_mode_images")
            await pilot.pause(0.05)
            assert not app.query_one("#ab_diff_panel").has_class("hidden")
            return hdr_height, ab_visible_init, mac_visible, ab_hidden, a2l_visible

    hdr_h, ab_init, mac_vis, ab_hid, a2l_vis = asyncio.run(_drive())
    assert hdr_h == 1, f"Compare Hub header must stay 1 row tall, got {hdr_h}"
    assert ab_init is True
    assert mac_vis is True and ab_hid is True
    assert a2l_vis is True


def test_mac_compare_m3_end_to_end_lockstep_filter_report_and_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-MAC-CMP.10, R-MAC-CMP.11, R-MAC-CMP.12, R-MAC-CMP.13: End-to-end M3 MAC Compare: compare, lockstep sync, filter chips, MD+HTML report, and row copy."""
    mac_a = _write_mac(
        tmp_path / "v1.mac",
        "SAME_TAG=0x80040000\nMOVED_TAG=0x80040100\nREMOVED_TAG=0x80040200\n",
    )
    mac_b = _write_mac(
        tmp_path / "v2.mac",
        "SAME_TAG=0x80040000\nMOVED_TAG=0x80040140\nADDED_TAG=0x80040300\nBAD_LINE\n",
    )
    export_dir = tmp_path / "out_reports"
    export_dir.mkdir()

    copied_payloads: List[str] = []

    async def _fake_copy(_app: object, text: str) -> None:
        copied_payloads.append(text)

    monkeypatch.setattr(app_deps, "_mirror_and_write_os_clipboard", _fake_copy)

    async def _drive() -> dict:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            app.action_show_screen("diff")
            await pilot.pause(0.05)
            await pilot.click("#diff_mode_mac")
            await pilot.pause(0.05)

            app.query_one("#mac_cmp_path_a", OsClipboardInput).value = str(mac_a)
            app.query_one("#mac_cmp_path_b", OsClipboardInput).value = str(mac_b)
            await pilot.click("#mac_cmp_run_button")
            await pilot.pause(0.05)

            ta = app.query_one("#mac_cmp_table_a", DataTable)
            tb = app.query_one("#mac_cmp_table_b", DataTable)
            all_rows = (ta.row_count, tb.row_count)

            # Lockstep cursor sync A -> B, rapid back-to-back A move (F-E5-05), and B -> A
            ta.move_cursor(row=1)
            await pilot.pause(0)
            ta.move_cursor(row=4)
            await pilot.pause(0.05)
            rapid_pair = (ta.cursor_row, tb.cursor_row)
            tb.move_cursor(row=2)
            await pilot.pause(0.05)
            synced_b_row = ta.cursor_row

            # Copy highlighted row via Copy button -> app clipboard seam
            await pilot.click("#mac_cmp_copy_button")
            await pilot.pause(0.05)

            # Filter to Moved only
            await pilot.click("#mac_cmp_f_moved")
            await pilot.pause(0.05)
            moved_rows = (ta.row_count, tb.row_count)

            # Export MD + HTML reports into explicit directory
            app.query_one("#mac_cmp_report_dest", OsClipboardInput).value = str(export_dir)
            await pilot.click("#mac_cmp_report_button")
            await pilot.pause(0.05)
            status_text = str(app.query_one("#mac_cmp_status", Static).content)

            # Same-file refusal keeps prior valid comparison intact (F-E5-06)
            app.query_one("#mac_cmp_path_b", OsClipboardInput).value = str(mac_a)
            await pilot.click("#mac_cmp_run_button")
            await pilot.pause(0.05)
            refusal_text = str(app.query_one("#mac_cmp_status", Static).content)
            retained_rows = (ta.row_count, tb.row_count)
            has_cmp_after = app.query_one("#mac_compare_panel", MacComparePanel).has_comparison()

            return {
                "all_rows": all_rows,
                "rapid_pair": rapid_pair,
                "synced_b_row": synced_b_row,
                "moved_rows": moved_rows,
                "status_text": status_text,
                "refusal_text": refusal_text,
                "retained_rows": retained_rows,
                "has_cmp_after": has_cmp_after,
            }

    out = asyncio.run(_drive())
    assert out["all_rows"] == (5, 5)
    assert out["rapid_pair"] == (4, 4), f"F-E5-05 async lockstep bounce: {out['rapid_pair']}"
    assert out["synced_b_row"] == 2
    assert out["moved_rows"] == (1, 1)
    assert out["retained_rows"] == (1, 1) and out["has_cmp_after"] is True
    assert "MAC reports written:" in out["status_text"]
    assert "refused:" in out["refusal_text"].lower()
    assert len(copied_payloads) == 1 and "\t" in copied_payloads[0]

    md_files = list(export_dir.glob("*-mac-diff-report.md"))
    html_files = list(export_dir.glob("*-mac-diff-report.html"))
    assert len(md_files) == 1 and len(html_files) == 1


def test_mac_compare_c17_hostile_markup_and_multi_width_geometry(tmp_path: Path) -> None:
    """R-MAC-CMP.14: Hostile Rich markup in filenames and lines stays literal (C-17) and M3 renders non-zero geometry at 80x24 and 120x34."""
    mac_a = _write_mac(tmp_path / "[red]evil[@click=app.quit].mac", "SAFE_TAG=0x100\n")
    mac_b = _write_mac(
        tmp_path / "b.mac",
        "SAFE_TAG=0x120\n[bold red]PWNED[/] [@click=app.quit]x[/]=0x200\n",
    )

    for w, h in ((80, 24), (120, 34)):
        async def _drive(size_wh: tuple[int, int]) -> tuple[bool, int, int, int, int]:
            app = S19TuiApp(base_dir=tmp_path)
            async with app.run_test(size=size_wh) as pilot:
                await pilot.pause()
                app.action_show_screen("diff")
                await pilot.pause(0.05)
                await pilot.click("#diff_mode_mac")
                await pilot.pause(0.05)

                app.query_one("#mac_cmp_path_a", OsClipboardInput).value = str(mac_a)
                app.query_one("#mac_cmp_path_b", OsClipboardInput).value = str(mac_b)
                await pilot.click("#mac_cmp_run_button")
                await pilot.pause(0.05)

                panel = app.query_one("#mac_compare_panel", MacComparePanel)
                pane_a = app.query_one("#mac_cmp_pane_a")
                # F-E5-01: hostile filename in border_title must carry zero @click/red spans
                rendered_title = pane_a._border_title
                assert rendered_title is not None
                assert "[red]evil[@click=app.quit]" in rendered_title.plain
                assert not any("@click" in str(sp.style) for sp in rendered_title.spans)

                ta = app.query_one("#mac_cmp_table_a", DataTable)
                tb = app.query_one("#mac_cmp_table_b", DataTable)
                # Row 0 is parse_error (hostile line) — inspect rendered visual plain, no vacuous `or`
                note_widget = app.query_one("#mac_cmp_row_note", Static)
                rendered_note = note_widget.render()
                rendered_plain = rendered_note.plain if hasattr(rendered_note, "plain") else str(rendered_note)
                assert "[bold red]PWNED[/]" in rendered_plain
                return (
                    panel.has_class("mac-cmp-narrow"),
                    ta.region.width,
                    ta.region.height,
                    tb.region.width,
                    tb.region.height,
                )

        is_narrow, wa, ha, wb, hb = asyncio.run(_drive((w, h)))
        assert is_narrow is (w < 100)
        assert wa > 0 and ha > 0 and wb > 0 and hb > 0, (w, h, wa, ha, wb, hb)
