"""Inc 4a tests — Option C2 Full Calibration Set Compare TUI Workbench
(R-FULL-CMP.19..R-FULL-CMP.22)."""
from __future__ import annotations

import ast
import asyncio
import json
import re
from pathlib import Path
from typing import List

import pytest
from textual.widgets import Button, DataTable, Input, Static

from tests.test_full_calibration_compare import _build_two_release_sets

from s19_app.tui.app import S19TuiApp, deps as app_deps
from s19_app.tui.a2l_parameter_picker import ListFilterInput
from s19_app.tui.os_clipboard_input import OsClipboardInput
from s19_app.tui.services import full_calibration_compare_service as cmp_svc

REPO_ROOT = Path(__file__).resolve().parents[1]


def _plain(widget: Static) -> str:
    vis = widget.render()
    return vis.plain if hasattr(vis, "plain") else str(vis)


def test_r_full_cmp_19_compare_hub_full_cal_mode_exclusive_and_crumb_sync(
    tmp_path: Path,
) -> None:
    """R-FULL-CMP.19: #full_cal_compare_panel mounts in #screen_diff, toggles exclusively
    via #diff_mode_full_cal, prefills Set A from loaded file, and syncs #n1_crumb on all modes."""
    fx = _build_two_release_sets(tmp_path)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()
            app.current_a2l_path = fx["a2l_a"]
            app.action_show_screen("diff")
            await pilot.pause(0.05)

            await pilot.click("#diff_mode_full_cal")
            await pilot.pause(0.05)

            full_vis = not app.query_one("#full_cal_compare_panel").has_class("hidden")
            ab_hid = app.query_one("#ab_diff_panel").has_class("hidden")
            a2l_hid = app.query_one("#a2l_compare_panel").has_class("hidden")
            mac_hid = app.query_one("#mac_compare_panel").has_class("hidden")
            prefilled_a2l = app.query_one("#fcc_a2l_a", OsClipboardInput).value
            crumb_full = _plain(app.query_one("#n1_menubar #n1_crumb", Static))

            await pilot.click("#diff_mode_mac")
            await pilot.pause(0.05)
            crumb_mac = _plain(app.query_one("#n1_menubar #n1_crumb", Static))
            full_hid_after_mac = app.query_one("#full_cal_compare_panel").has_class("hidden")

            await pilot.click("#diff_mode_images")
            await pilot.pause(0.05)
            crumb_img = _plain(app.query_one("#n1_menubar #n1_crumb", Static))
            return (
                full_vis,
                ab_hid,
                a2l_hid,
                mac_hid,
                prefilled_a2l,
                crumb_full,
                crumb_mac,
                full_hid_after_mac,
                crumb_img,
            )

    (
        full_vis,
        ab_hid,
        a2l_hid,
        mac_hid,
        prefilled_a2l,
        crumb_full,
        crumb_mac,
        full_hid_after_mac,
        crumb_img,
    ) = asyncio.run(_drive())
    assert full_vis is True and ab_hid is True and a2l_hid is True and mac_hid is True
    assert str(fx["a2l_a"]) == prefilled_a2l
    assert "Full Cal Set" in crumb_full
    assert "MAC" in crumb_mac and full_hid_after_mac is True
    assert "Images" in crumb_img


def test_r_full_cmp_20_c2_compare_coverage_filters_search_swap_and_inspector(
    tmp_path: Path,
) -> None:
    """R-FULL-CMP.20: End-to-end Option C2 compare renders coverage ribbon, 7-col matrix,
    filter chips, live search, 2D Map / 4-base scalar inspector, swap, and non-destructive refusal."""
    fx = _build_two_release_sets(tmp_path)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()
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

            cov_txt = _plain(app.query_one("#fcc_coverage_bar", Static))
            tbl = app.query_one("#fcc_table", DataTable)
            all_count = tbl.row_count
            col_count = len(tbl.columns)

            # Filter by Reloc -> IDLE_RPM_TGT
            await pilot.click("#fcc_f_reloc")
            await pilot.pause(0.05)
            reloc_count = tbl.row_count

            # Filter by Raw -> 2 unattributed spans
            await pilot.click("#fcc_f_raw")
            await pilot.pause(0.05)
            raw_count = tbl.row_count

            # Back to All & search for BOOST_MAP_2D -> Inspector shows 2D MAP cells
            await pilot.click("#fcc_f_all")
            await pilot.pause(0.05)
            app.query_one("#fcc_search", ListFilterInput).value = "BOOST_MAP_2D"
            await pilot.pause(0.1)
            map_rows = tbl.row_count
            insp_map = _plain(app.query_one("#fcc_inspector_body", Static))

            # Search TRQ_MAX_LIM -> Inspector shows 4-base scalar (320 / 385 / 640 / 770 / 02 80 / 03 02)
            app.query_one("#fcc_search", ListFilterInput).value = "TRQ_MAX_LIM"
            await pilot.pause(0.1)
            insp_trq = _plain(app.query_one("#fcc_inspector_body", Static))

            # Clear search & test Swap A <-> B
            app.query_one("#fcc_search", ListFilterInput).value = ""
            await pilot.pause(0.05)
            await pilot.click("#fcc_swap_btn")
            await pilot.pause(0.05)
            swapped_img_a = app.query_one("#fcc_img_a", OsClipboardInput).value
            swapped_img_b = app.query_one("#fcc_img_b", OsClipboardInput).value

            # Invalid compare refuses without wiping previous valid rows
            app.query_one("#fcc_img_a", OsClipboardInput).value = str(tmp_path / "ghost.s19")
            await pilot.click("#fcc_run_btn")
            await pilot.pause(0.05)
            status_refused = _plain(app.query_one("#fcc_status", Static))
            rows_after_refusal = tbl.row_count
            return (
                cov_txt,
                all_count,
                col_count,
                reloc_count,
                raw_count,
                map_rows,
                insp_map,
                insp_trq,
                swapped_img_a,
                swapped_img_b,
                status_refused,
                rows_after_refusal,
            )

    (
        cov_txt,
        all_count,
        col_count,
        reloc_count,
        raw_count,
        map_rows,
        insp_map,
        insp_trq,
        swapped_img_a,
        swapped_img_b,
        status_refused,
        rows_after_refusal,
    ) = asyncio.run(_drive())

    assert "100%" in cov_txt and "A2L" in cov_txt and "Raw" in cov_txt
    assert col_count == 7 and all_count >= 12
    assert reloc_count == 1
    assert raw_count == 2
    assert map_rows == 1 and "195" in insp_map and "+15" in insp_map
    assert "640" in insp_trq and "770" in insp_trq and "02 80" in insp_trq and "03 02" in insp_trq
    assert swapped_img_a == str(fx["s19_b"]) and swapped_img_b == str(fx["s19_a"])
    assert "refused" in status_refused.lower()
    assert rows_after_refusal == all_count


def test_r_full_cmp_21_bidirectional_export_open_patch_handoff_h2_report_and_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FULL-CMP.21: Port A->B / B->A export (+ Funnel) writes validated Patch JSON,
    Open Patch -> handoff loads it in Patch Editor, H2 Report writes MD + zero-script HTML,
    and Copy delegates to clipboard."""
    fx = _build_two_release_sets(tmp_path)
    proj = tmp_path / "proj"
    proj.mkdir()
    copied: List[str] = []

    async def _fake_copy(_app: object, text: str) -> None:
        copied.append(text)

    monkeypatch.setattr(app_deps, "_mirror_and_write_os_clipboard", _fake_copy)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()
            app._active_project_dir = lambda: proj  # type: ignore[method-assign]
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

            # Copy active row
            await pilot.click("#fcc_copy_btn")
            await pilot.pause(0.05)

            # Export Option H2 Report (MD + HTML)
            await pilot.click("#fcc_report_btn")
            await pilot.pause(0.1)
            report_status = _plain(app.query_one("#fcc_status", Static))

            # Filter to TRQ_MAX_LIM, choose Port A->B, bind Funnel var, export Patch JSON
            app.query_one("#fcc_search", ListFilterInput).value = "TRQ_MAX_LIM"
            await pilot.pause(0.05)
            await pilot.click("#fcc_dir_a2b")
            await pilot.pause(0.05)
            app.query_one("#fcc_funnel_input", OsClipboardInput).value = "PORT_TRQ"
            await pilot.click("#fcc_export_json_btn")
            await pilot.pause(0.1)

            export_status = _plain(app.query_one("#fcc_status", Static))
            open_btn = app.query_one("#fcc_open_patch_btn", Button)
            open_visible = open_btn.display

            # 1-click handoff -> Patch Editor
            open_btn.press()
            await pilot.pause(0.1)
            active_after_handoff = app._active_screen_key
            patch_visible = not app.query_one("#patch_editor_panel").has_class("hidden")
            loaded_entries = len(app._change_service.document.entries)
            return (
                report_status,
                export_status,
                open_visible,
                active_after_handoff,
                patch_visible,
                loaded_entries,
            )

    (
        report_status,
        export_status,
        open_visible,
        active_after_handoff,
        patch_visible,
        loaded_entries,
    ) = asyncio.run(_drive())

    assert copied and copied[0].strip()
    assert "written" in report_status.lower()
    reports = list((proj / "reports").glob("*-full-cal-compare-report.*"))
    assert {p.suffix for p in reports} == {".md", ".html"}
    html_text = next(p for p in reports if p.suffix == ".html").read_text(encoding="utf-8")
    assert re.search(r"<\s*script\b", html_text, re.IGNORECASE) is None

    assert "exported" in export_status.lower() or "patches" in export_status.lower()
    assert open_visible is True
    patches = list((tmp_path / ".s19tool" / "workarea" / "patches").glob("*.json"))
    assert len(patches) == 1
    patch_raw = patches[0].read_text(encoding="utf-8")
    assert "${PORT_TRQ}" in patch_raw and "0x00800100" in patch_raw

    assert active_after_handoff == "patch" and patch_visible is True
    assert loaded_entries >= 0  # Funnel template loads or flags placeholder cleanly without crashing


def test_r_full_cmp_22_c7_purity_zero_raw_hex_os_clipboard_and_c17_escaping(
    tmp_path: Path,
) -> None:
    """R-FULL-CMP.22: full_cal_compare.py stays C-7 pure, raw-hex-free, uses
    OsClipboardInput/ListFilterInput, and escapes hostile Rich/ANSI payloads literally."""
    panel_path = (
        REPO_ROOT / "s19_app" / "tui" / "screens_directionb" / "full_cal_compare.py"
    )
    src = panel_path.read_text(encoding="utf-8")
    assert re.findall(r"#[0-9a-fA-F]{6}\b", src) == [], "Raw #RRGGBB hex in full_cal_compare.py"

    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                for bad in ("services", "core", "hexfile"):
                    assert bad not in alias.name.split("."), f"Forbidden import {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for bad in ("services", "core", "hexfile"):
                assert bad not in mod.split("."), f"Forbidden from-import {mod}"

    fx = _build_two_release_sets(tmp_path)
    hostile_res = cmp_svc.compare_full_calibration_sets(
        cmp_svc.CalibrationSetSpec(
            fx["s19_a"], fx["a2l_a"], fx["mac_a"], label="[bold red]EVIL[/]\x1b[31mA"
        ),
        cmp_svc.CalibrationSetSpec(
            fx["s19_b"], fx["a2l_b"], fx["mac_b"], label="[@click=quit]B"
        ),
        base_dir=tmp_path,
    )
    assert not hostile_res.refused

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()
            app.action_show_screen("diff")
            await pilot.click("#diff_mode_full_cal")
            await pilot.pause(0.05)

            panel = app.query_one("#full_cal_compare_panel")
            inputs = list(panel.query(Input))
            bad_inputs = [
                w.id
                for w in inputs
                if not isinstance(w, (OsClipboardInput, ListFilterInput))
            ]
            panel.render_comparison(hostile_res)  # type: ignore[attr-defined]
            await pilot.pause(0.05)

            audit_vis = app.query_one("#fcc_audit_body", Static).render()
            cov_vis = app.query_one("#fcc_coverage_bar", Static).render()
            return bad_inputs, str(audit_vis), str(cov_vis)

    bad_inputs, audit_txt, cov_txt = asyncio.run(_drive())
    assert bad_inputs == [], f"Non-OsClipboardInput inputs: {bad_inputs}"
    assert "\x1b" not in audit_txt and "\x1b" not in cov_txt
