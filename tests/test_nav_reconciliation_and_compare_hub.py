"""Inc 3 tests — Navigation Reconciliation & Compare Hub Restoration
(R-FULL-CMP.14..R-FULL-CMP.18)."""
from __future__ import annotations

import ast
import asyncio
import re
from pathlib import Path

from rich.cells import cell_len
from textual.app import App, ComposeResult
from textual.widgets import Button, Static

from s19_app.tui.app import S19TuiApp
from s19_app.tui.screens_directionb.mac_compare import DIFF_HUB_MODES, DiffHubHeader
from s19_app.tui.top_menu import TopDropdown, TopMenuBar

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_r_full_cmp_14_dropdown_quick_actions_and_1to1_taxonomy() -> None:
    """R-FULL-CMP.14: NAV_GROUP_ACTIONS exposes Import CDFX (Calibrate) and Full Cal Set
    (Inspect) with 1-cell glyphs, keeping NAV_GROUPS 1-to-1 with SCREEN_CONTAINER_IDS,
    and TopDropdown posts ActionSelected."""
    from s19_app.tui import top_menu as tm

    assert hasattr(tm, "NAV_GROUP_ACTIONS")
    by_id = {a.action_id: a for a in tm.NAV_GROUP_ACTIONS}
    assert "import_cdfx" in by_id and by_id["import_cdfx"].group == "calibrate"
    assert "full_cal_compare" in by_id and by_id["full_cal_compare"].group == "inspect"
    for act in tm.NAV_GROUP_ACTIONS:
        assert cell_len(act.glyph) == 1

    # NAV_GROUPS remains strictly 1-to-1 with SCREEN_CONTAINER_IDS
    all_keys = [sc.key for g in tm.NAV_GROUPS for sc in g.screens]
    assert set(all_keys) == set(S19TuiApp.SCREEN_CONTAINER_IDS.keys())

    fired: list[str] = []

    class _Host(App):
        def compose(self) -> ComposeResult:
            yield tm.TopDropdown(id="n1_dropdown")

        def on_top_dropdown_action_selected(self, event: tm.TopDropdown.ActionSelected) -> None:
            fired.append(event.action_id)

    async def _drive() -> tuple[list[str], list[str]]:
        app = _Host()
        async with app.run_test(size=(120, 24)) as pilot:
            dd = app.query_one("#n1_dropdown", tm.TopDropdown)
            dd.sync_group("calibrate", "patch")
            dd.add_class("-open")
            await pilot.pause()
            cal_ids = [b.id or "" for b in dd._visible_items()]
            dd.query_one("#n1_act_import_cdfx", Button).press()
            await pilot.pause()

            dd.sync_group("inspect", "diff")
            await pilot.pause()
            insp_ids = [b.id or "" for b in dd._visible_items()]
            dd.query_one("#n1_act_full_cal_compare", Button).press()
            await pilot.pause()
            return cal_ids, insp_ids

    cal_ids, insp_ids = asyncio.run(_drive())
    assert "n1_act_import_cdfx" in cal_ids
    assert "n1_act_full_cal_compare" in insp_ids
    assert fired == ["import_cdfx", "full_cal_compare"]


def test_r_full_cmp_15_menubar_subview_breadcrumb_and_c17_scrub() -> None:
    """R-FULL-CMP.15: TopMenuBar renders › <subview> and scrubs ANSI/C0 controls (C-17)."""

    class _Host(App):
        def compose(self) -> ComposeResult:
            yield TopMenuBar(id="n1_menubar")

    async def _drive() -> tuple[str, str, str]:
        app = _Host()
        async with app.run_test(size=(136, 24)) as pilot:
            bar = app.query_one("#n1_menubar", TopMenuBar)
            bar.sync("patch", None, subview="⇩ Import CDFX")
            await pilot.pause()
            c1 = str(bar.query_one("#n1_crumb", Static).render())

            bar.set_subview("\x1b[31mEVIL\x07\nSUB")
            await pilot.pause()
            c2 = str(bar.query_one("#n1_crumb", Static).render())

            bar.set_subview(None)
            await pilot.pause()
            c3 = str(bar.query_one("#n1_crumb", Static).render())
            return c1, c2, c3

    c1, c2, c3 = asyncio.run(_drive())
    assert "Patch Editor" in c1 and "› ⇩ Import CDFX" in c1
    assert "\x1b" not in c2 and "\x07" not in c2 and "\n" not in c2 and "EVILSUB" in c2
    assert "›" not in c3


def test_r_full_cmp_16_calibrate_dropdown_import_cdfx_roundtrip(tmp_path: Path) -> None:
    """R-FULL-CMP.16: Calibrate ▾ -> Import CDFX opens #cdfx_import_panel with live
    breadcrumb; Calibrate ▾ -> Patch Editor cleanly restores #patch_editor_panel."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()
            dd = app.query_one("#n1_dropdown", TopDropdown)
            bar = app.query_one("#n1_menubar", TopMenuBar)

            await pilot.press("alt+3")
            await pilot.pause()
            dd.query_one("#n1_act_import_cdfx", Button).press()
            await pilot.pause()
            cdfx_open = not app.query_one("#cdfx_import_panel").has_class("hidden")
            patch_hidden = app.query_one("#patch_editor_panel").has_class("hidden")
            dd_closed_1 = not dd.has_class("-open")
            crumb_cdfx = str(bar.query_one("#n1_crumb", Static).render())

            # Selecting Patch Editor from Calibrate ▾ restores Patch Editor cleanly
            await pilot.press("alt+3")
            await pilot.pause()
            dd.query_one("#n1_go_patch", Button).press()
            await pilot.pause()
            cdfx_closed = app.query_one("#cdfx_import_panel").has_class("hidden")
            patch_visible = not app.query_one("#patch_editor_panel").has_class("hidden")
            crumb_patch = str(bar.query_one("#n1_crumb", Static).render())
            return (
                cdfx_open,
                patch_hidden,
                dd_closed_1,
                crumb_cdfx,
                cdfx_closed,
                patch_visible,
                crumb_patch,
            )

    (
        cdfx_open,
        patch_hidden,
        dd_closed_1,
        crumb_cdfx,
        cdfx_closed,
        patch_visible,
        crumb_patch,
    ) = asyncio.run(_drive())
    assert cdfx_open is True and patch_hidden is True and dd_closed_1 is True
    assert "Patch Editor" in crumb_cdfx and "Import CDFX" in crumb_cdfx
    assert cdfx_closed is True and patch_visible is True
    assert "Import CDFX" not in crumb_patch


def test_r_full_cmp_17_compare_hub_restored_with_four_modes_and_inspect_jump(
    tmp_path: Path,
) -> None:
    """R-FULL-CMP.17: Compare Hub #diff_hub_header is visible (height == 1) with 4 modes
    including ★ Full Cal Set while retired .db-screen-header count stays 0; Inspect ▾ ->
    Full Cal Set jumps directly to diff full_cal mode with live breadcrumb."""
    mode_keys = [k for k, _cid, _lbl in DIFF_HUB_MODES]
    assert mode_keys == ["images", "a2l", "mac", "full_cal"]

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()
            retired_headers_vis = [h for h in app.query(".db-screen-header") if h.display]

            app.action_show_screen("diff")
            await pilot.pause()
            hdr = app.query_one("#diff_hub_header", DiffHubHeader)
            hdr_h = hdr.region.height
            hdr_disp = hdr.display
            chip_ids = [c.id for c in hdr.query(".diff-mode-chip")]
            title_disp = hdr.query_one(".db-screen-title").display

            # Jump from workspace via Inspect ▾ -> ★ Full Cal Set
            app.action_show_screen("workspace")
            await pilot.pause()
            await pilot.press("alt+2")
            await pilot.pause()
            dd = app.query_one("#n1_dropdown", TopDropdown)
            dd.query_one("#n1_act_full_cal_compare", Button).press()
            await pilot.pause()

            active_screen = app._active_screen_key
            full_chip_selected = hdr.query_one("#diff_mode_full_cal").has_class("chip-selected")
            crumb = str(app.query_one("#n1_menubar #n1_crumb", Static).render())
            return (
                len(retired_headers_vis),
                hdr_h,
                hdr_disp,
                chip_ids,
                title_disp,
                active_screen,
                full_chip_selected,
                crumb,
            )

    (
        retired_vis,
        hdr_h,
        hdr_disp,
        chip_ids,
        title_disp,
        active_screen,
        full_selected,
        crumb,
    ) = asyncio.run(_drive())
    assert retired_vis == 0
    assert hdr_disp is True and hdr_h == 1
    assert title_disp is False
    assert chip_ids == ["diff_mode_images", "diff_mode_a2l", "diff_mode_mac", "diff_mode_full_cal"]
    assert active_screen == "diff"
    assert full_selected is True
    assert "A2B Diff" in crumb and "Full Cal Set" in crumb


def test_r_full_cmp_18_c7_purity_and_zero_raw_hex_nav_widgets() -> None:
    """R-FULL-CMP.18: top_menu.py stays raw-hex-free; top_menu.py & mac_compare.py stay C-7 pure;
    frozen shell invariants remain intact."""
    top_src = (REPO_ROOT / "s19_app/tui/top_menu.py").read_text(encoding="utf-8")
    assert re.findall(r"#[0-9a-fA-F]{6}\b", top_src) == [], "Raw hex literal in top_menu.py"

    for rel in (
        "s19_app/tui/top_menu.py",
        "s19_app/tui/screens_directionb/mac_compare.py",
    ):
        src = (REPO_ROOT / rel).read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "tui.services" not in alias.name, f"C-7 violation in {rel}: {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert "services" not in mod.split("."), f"C-7 violation in {rel}: {mod}"

    assert len(S19TuiApp.SCREEN_CONTAINER_IDS) == 12
    assert len(S19TuiApp.BINDINGS) >= 15
