"""Inc 4b tests — Live Reports Hub Session Snapshot & CDFX Post-Export Handoffs
(R-FULL-CMP.23..R-FULL-CMP.24)."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import List

import pytest
from textual.widgets import Button, Static

from tests.test_full_calibration_compare import _build_two_release_sets

from s19_app.tui.app import S19TuiApp, deps as app_deps
from s19_app.tui.os_clipboard_input import OsClipboardInput
from s19_app.tui.screens_directionb.cdfx_import import CdfxImportPanel
from s19_app.tui.services.report_hub_service import (
    build_report_catalog,
    generate_selected_reports,
)


def _plain(widget: Static) -> str:
    vis = widget.render()
    return vis.plain if hasattr(vis, "plain") else str(vis)


def test_r_full_cmp_23_live_reports_hub_snapshot_receives_full_cal_result(
    tmp_path: Path,
) -> None:
    """R-FULL-CMP.23: Running a live Full Calibration Set Compare populates
    _build_report_session_snapshot().full_cal_compare_result so Reports Hub flips
    full_cal_compare to available=True and batch-generates MD + H2 HTML."""
    fx = _build_two_release_sets(tmp_path)
    proj = tmp_path / "proj"
    proj.mkdir()

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()
            app._active_project_dir = lambda: proj  # type: ignore[method-assign]

            snap_before = app._build_report_session_snapshot()
            cat_before = {e.report_id: e for e in build_report_catalog(snap_before)}

            app.action_show_screen("diff")
            await pilot.pause(0.05)
            await pilot.click("#diff_mode_full_cal")
            await pilot.pause(0.05)

            app.query_one("#fcc_img_a", OsClipboardInput).value = str(fx["s19_a"])
            app.query_one("#fcc_a2l_a", OsClipboardInput).value = str(fx["a2l_a"])
            app.query_one("#fcc_mac_a", OsClipboardInput).value = str(fx["mac_a"])
            app.query_one("#fcc_img_b", OsClipboardInput).value = str(fx["s19_b"])
            app.query_one("#fcc_a2l_b", OsClipboardInput).value = str(fx["a2l_b"])
            app.query_one("#fcc_mac_b", OsClipboardInput).value = str(fx["mac_b"])

            await pilot.click("#fcc_run_btn")
            await pilot.pause(0.1)

            snap_after = app._build_report_session_snapshot()
            cat_after = {e.report_id: e for e in build_report_catalog(snap_after)}
            batch = generate_selected_reports(
                snap_after, ["full_cal_compare"], fmt="both"
            )
            return (
                cat_before["full_cal_compare"].available,
                snap_after.full_cal_compare_result is not None,
                cat_after["full_cal_compare"].available,
                batch.refused,
                tuple(p.suffix for p in batch.written_paths),
            )

    avail_before, has_res, avail_after, batch_refused, suffixes = asyncio.run(_drive())
    assert avail_before is False
    assert has_res is True
    assert avail_after is True
    assert batch_refused is False
    assert set(suffixes) == {".md", ".html"}


def test_r_full_cmp_24_cdfx_handoff_chips_and_close_button_crumb_sync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FULL-CMP.24: Closing CdfxImportPanel via Close button clears #n1_crumb;
    set_exported_patch reveals Open Patch -> and Copy Funnel -> Flow handoff chips
    that load Patch Editor and copy Funnel + open Flow Builder respectively."""
    copied: List[str] = []

    async def _fake_copy(_app: object, text: str) -> None:
        copied.append(text)

    monkeypatch.setattr(app_deps, "_mirror_and_write_os_clipboard", _fake_copy)

    # Create a valid patch JSON file inside workarea/patches/ for handoff verification
    patches_dir = tmp_path / ".s19tool" / "workarea" / "patches"
    patches_dir.mkdir(parents=True, exist_ok=True)
    patch_file = patches_dir / "cdfx_handoff_demo.json"
    patch_file.write_text(
        json.dumps(
            {
                "format": "s19app-changeset",
                "version": "2.0",
                "kind": "change",
                "encoding": "utf-8",
                "value_mode": "text",
                "entries": [
                    {"type": "bytes", "address": "0x00800000", "bytes": "02 80"}
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()

            # 1. Open CDFX Import -> crumb shows Import CDFX -> Close button clears crumb
            app.action_open_cdfx_import()
            await pilot.pause(0.05)
            crumb_open = _plain(app.query_one("#n1_menubar #n1_crumb", Static))

            panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)
            init_open_disp = panel.query_one("#cdfx_handoff_open_patch", Button).display
            init_funnel_disp = panel.query_one("#cdfx_handoff_copy_funnel", Button).display

            await pilot.click("#cdfx_imp_close_button")
            await pilot.pause(0.05)
            crumb_closed = _plain(app.query_one("#n1_menubar #n1_crumb", Static))

            # 2. Re-open CDFX Import, reveal handoff chips, press Copy Funnel -> Flow
            app.action_open_cdfx_import()
            await pilot.pause(0.05)
            panel.set_exported_patch(str(patch_file), "TRQ_PORT=02 80")
            await pilot.pause(0.05)
            after_open_disp = panel.query_one("#cdfx_handoff_open_patch", Button).display
            after_funnel_disp = panel.query_one("#cdfx_handoff_copy_funnel", Button).display

            panel.query_one("#cdfx_handoff_copy_funnel", Button).press()
            await pilot.pause(0.05)
            screen_after_funnel = app._active_screen_key

            # 3. Return to CDFX Import and press Open Patch -> loads exported JSON in Patch Editor
            app.action_open_cdfx_import()
            await pilot.pause(0.05)
            panel.query_one("#cdfx_handoff_open_patch", Button).press()
            await pilot.pause(0.1)
            screen_after_open = app._active_screen_key
            cdfx_hidden = panel.has_class("hidden")
            loaded_count = len(app._change_service.document.entries)
            crumb_after_open = _plain(app.query_one("#n1_menubar #n1_crumb", Static))
            return (
                crumb_open,
                crumb_closed,
                init_open_disp,
                init_funnel_disp,
                after_open_disp,
                after_funnel_disp,
                screen_after_funnel,
                screen_after_open,
                cdfx_hidden,
                loaded_count,
                crumb_after_open,
            )

    (
        crumb_open,
        crumb_closed,
        init_open_disp,
        init_funnel_disp,
        after_open_disp,
        after_funnel_disp,
        screen_after_funnel,
        screen_after_open,
        cdfx_hidden,
        loaded_count,
        crumb_after_open,
    ) = asyncio.run(_drive())

    assert "Import CDFX" in crumb_open
    assert "Import CDFX" not in crumb_closed
    assert init_open_disp is False and init_funnel_disp is False
    assert after_open_disp is True and after_funnel_disp is True
    assert copied == ["TRQ_PORT=02 80"]
    assert screen_after_funnel == "flow"
    assert screen_after_open == "patch" and cdfx_hidden is True
    assert loaded_count == 1
    assert "Import CDFX" not in crumb_after_open
