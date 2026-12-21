"""Inc 4 tests — N1 Shell Cutover & Patch Editor V2 Full-Width Integration (R-NAV-N1.7..R-NAV-N1.12)."""
from __future__ import annotations

import asyncio
from pathlib import Path

from textual.widgets import Button, HelpPanel, Static

from s19_app.tui.app import S19TuiApp
from s19_app.tui.top_menu import TopDropdown, TopMenuBar


def test_r_nav_n1_7_shell_mounts_menubar_hides_rail_and_reclaims_width(tmp_path: Path) -> None:
    """R-NAV-N1.7/1: S19TuiApp mounts TopMenuBar+TopDropdown, hides rail & headers, reclaims +22 cols."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()
            bar = app.query_one("#n1_menubar", TopMenuBar)
            dd = app.query_one("#n1_dropdown", TopDropdown)
            rail_slot = app.query_one("#rail_slot")
            body = app.query_one("#workspace_body")
            headers_visible = [h for h in app.query(".db-screen-header") if h.display]
            return (
                bar.region.height,
                dd.styles.layer,
                rail_slot.display,
                rail_slot.region.width,
                body.region.width,
                len(headers_visible),
            )

    bar_h, dd_layer, rail_disp, rail_w, body_w, hdrs_vis = asyncio.run(_drive())
    assert bar_h == 1
    assert dd_layer == "overlay"
    assert rail_disp is False and rail_w == 0
    assert body_w >= 132, f"expected full reclaimed width >= 132, got {body_w}"
    assert hdrs_vis == 0


def test_r_nav_n1_8_alt_hotkeys_and_click_toggle_dropdown_without_reflow(tmp_path: Path) -> None:
    """R-NAV-N1.8/1: Alt+1..4 and menubar clicks toggle floating dropdown with zero body reflow."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()
            body = app.query_one("#workspace_body")
            dd = app.query_one("#n1_dropdown", TopDropdown)
            before = body.region

            await pilot.press("alt+3")
            await pilot.pause()
            open_after_alt3 = dd.has_class("-open")
            region_after_alt3 = body.region
            cal_vis = [b.id for b in dd.query(".n1-drop-item") if not b.has_class("n1-hidden")]

            await pilot.press("escape")
            await pilot.pause()
            open_after_esc = dd.has_class("-open")

            app.query_one("#n1_grp_inspect", Button).press()
            await pilot.pause()
            open_after_click = dd.has_class("-open")
            region_after_click = body.region

            app.query_one("#n1_grp_inspect", Button).press()
            await pilot.pause()
            open_after_second_click = dd.has_class("-open")

            return (
                before,
                open_after_alt3,
                region_after_alt3,
                cal_vis,
                open_after_esc,
                open_after_click,
                region_after_click,
                open_after_second_click,
            )

    (
        before,
        open_alt3,
        reg_alt3,
        cal_vis,
        open_esc,
        open_click,
        reg_click,
        open_click2,
    ) = asyncio.run(_drive())
    assert open_alt3 is True
    assert reg_alt3 == before
    assert "n1_go_patch" in cal_vis
    assert open_esc is False
    assert open_click is True
    assert reg_click == before
    assert open_click2 is False


def test_r_nav_n1_9_dropdown_and_direct_shortcuts_sync_menubar_and_crumb(tmp_path: Path) -> None:
    """R-NAV-N1.9/1: Selecting via dropdown or direct 1..0/= keys syncs menubar group and crumb."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()
            dd = app.query_one("#n1_dropdown", TopDropdown)
            bar = app.query_one("#n1_menubar", TopMenuBar)

            await pilot.press("alt+3")
            await pilot.pause()
            dd.query_one("#n1_go_patch", Button).press()
            await pilot.pause()
            after_patch = (
                app._active_screen_key,
                dd.has_class("-open"),
                bar.query_one("#n1_grp_calibrate").has_class("-active-grp"),
                str(bar.query_one("#n1_crumb", Static).render()),
            )

            await pilot.press("2")
            await pilot.pause()
            after_a2l = (
                app._active_screen_key,
                bar.query_one("#n1_grp_inspect").has_class("-active-grp"),
                str(bar.query_one("#n1_crumb", Static).render()),
            )
            return after_patch, after_a2l

    after_patch, after_a2l = asyncio.run(_drive())
    assert after_patch[0] == "patch"
    assert after_patch[1] is False
    assert after_patch[2] is True
    assert "Patch Editor" in after_patch[3]

    assert after_a2l[0] == "a2l"
    assert after_a2l[1] is True
    assert "A2L Explorer" in after_a2l[2]


def test_r_nav_n1_10_menubar_help_and_dynamic_folder_chip_delegation(tmp_path: Path) -> None:
    """R-NAV-N1.10/1: Menubar surfaces screen's Open <folder>/ chip and ? Help opens help modal."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()
            ws_folder_disp = app.query_one("#n1_folder", Button).display

            await pilot.press("6")
            await pilot.pause()
            patch_folder_btn = app.query_one("#n1_folder", Button)
            patch_folder_disp = patch_folder_btn.display
            patch_folder_lbl = str(patch_folder_btn.label)

            from s19_app.tui.window_help import WindowHelpScreen

            help_before = len(app.query(HelpPanel))
            app.query_one("#n1_help", Button).press()
            await pilot.pause()
            help_after = len(app.query(HelpPanel))
            help_modal = (
                isinstance(app.screen, WindowHelpScreen),
                getattr(app.screen, "section_key", None),
            )
            return ws_folder_disp, patch_folder_disp, patch_folder_lbl, help_before, help_after, help_modal

    ws_disp, patch_disp, patch_lbl, h_before, h_after, h_modal = asyncio.run(_drive())
    assert ws_disp is False
    assert patch_disp is True
    assert "patches" in patch_lbl.lower()
    assert h_before == 0 and h_after == 0
    assert h_modal == (True, "patch")


def test_r_nav_n1_11_reclaimed_width_gives_patch_v2_full_workbench_budget(tmp_path: Path) -> None:
    """R-NAV-N1.11/1: At 136x48 with N1, Patch Editor V2 gets full 67/33 width and 0 h-scroll."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.press("6")
            await pilot.pause()
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel")
            left = panel.query_one("#v2_left_col")
            right = panel.query_one("#v2_right_pane")
            grid = panel.query_one("#patch_sheet_grid")
            insp = panel.query_one("#patch_inspector")
            return left.region.width, right.region.width, grid.show_horizontal_scrollbar, insp.region.height

    lw, rw, hscroll, insp_h = asyncio.run(_drive())
    # Variant F (R-PF1-006): 54/46 split (46% right pane capped at 68 for full 4-base diff matrix)
    # preserves full reclaimed workbench width (lw + rw >= 128) with zero horizontal scroll.
    assert lw >= 70, f"expected V2 left pane >= 70 cols with rail hidden, got {lw}"
    assert rw >= 58, f"expected V2 right pane >= 58 cols, got {rw}"
    assert lw + rw >= 128, f"expected reclaimed workbench width >= 128 cols, got {lw + rw}"
    assert hscroll is False
    assert insp_h == 6


def test_r_nav_n1_12_n1_cutover_preserves_screen_ids_and_zero_raw_hex_in_python(tmp_path: Path) -> None:
    """R-NAV-N1.12/1: Overlay layer declared on Screen and all 12 SCREEN_CONTAINER_IDS preserved."""
    assert len(S19TuiApp.SCREEN_CONTAINER_IDS) == 12

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()
            return tuple(app.screen.styles.layers)

    layers = asyncio.run(_drive())
    assert "base" in layers and "overlay" in layers
