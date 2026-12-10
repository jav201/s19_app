"""Inc 3 tests — Grouped 1-Row Top Menubar & Floating Overlay Dropdown (R-NAV-N1.1..R-NAV-N1.6)."""
from __future__ import annotations

import ast
import asyncio
import importlib
import re
from pathlib import Path

from rich.cells import cell_len
from textual.app import App, ComposeResult
from textual.containers import Container
from textual.widgets import Button, Static

from s19_app.tui.app.core import S19TuiApp
from s19_app.tui.window_help import WINDOW_HELP_SECTIONS


def _mod():
    return importlib.import_module("s19_app.tui.top_menu")


def test_r_nav_n1_1_taxonomy_matches_screen_container_ids_and_safe_glyphs() -> None:
    """R-NAV-N1.1/1: 4 groups cover all 12 SCREEN_CONTAINER_IDS with 1-cell glyphs and no demo badges."""
    m = _mod()
    group_ids = [g.id for g in m.NAV_GROUPS]
    assert group_ids == ["work", "inspect", "calibrate", "flows"]
    assert [g.hotkey for g in m.NAV_GROUPS] == ["Alt+1", "Alt+2", "Alt+3", "Alt+4"]

    all_keys = [sc.key for g in m.NAV_GROUPS for sc in g.screens]
    assert len(all_keys) == len(set(all_keys)), "duplicate screen keys in NAV_GROUPS"
    assert set(all_keys) == set(S19TuiApp.SCREEN_CONTAINER_IDS.keys())

    for g in m.NAV_GROUPS:
        assert cell_len(g.glyph) == 1, f"group glyph {g.glyph!r} not 1-cell"
        for sc in g.screens:
            assert cell_len(sc.glyph) == 1, f"screen glyph {sc.glyph!r} not 1-cell"
            assert sc.badge == "", f"hardcoded demo badge {sc.badge!r} on {sc.key}"
            assert m.group_for_screen(sc.key).id == g.id


def test_r_nav_n1_2_menubar_single_row_active_group_crumb_and_folder_chip() -> None:
    """R-NAV-N1.2/1: TopMenuBar is 1 row tall, highlights active/open group, and toggles folder chip."""
    m = _mod()

    class _Host(App):
        def compose(self) -> ComposeResult:
            yield m.TopMenuBar(id="n1_menubar")

    async def _drive():
        app = _Host()
        async with app.run_test(size=(120, 24)) as pilot:
            bar = app.query_one("#n1_menubar", m.TopMenuBar)
            bar.sync("patch", None, badges={"patch": "2 staged"}, folder_label="Open patches/")
            await pilot.pause()
            s1 = (
                bar.region.height,
                bar.query_one("#n1_grp_calibrate").has_class("-active-grp"),
                bar.query_one("#n1_grp_calibrate").has_class("-open-grp"),
                str(bar.query_one("#n1_crumb", Static).render()),
                bar.query_one("#n1_folder", Button).display,
                str(bar.query_one("#n1_folder", Button).label),
            )
            bar.sync("workspace", "inspect", badges={"workspace": "10 MiB"}, folder_label=None)
            await pilot.pause()
            s2 = (
                bar.query_one("#n1_grp_work").has_class("-active-grp"),
                bar.query_one("#n1_grp_inspect").has_class("-open-grp"),
                str(bar.query_one("#n1_crumb", Static).render()),
                bar.query_one("#n1_folder", Button).display,
            )
            return s1, s2

    s1, s2 = asyncio.run(_drive())
    assert s1[0] == 1
    assert s1[1] is True and s1[2] is False
    assert "Patch Editor" in s1[3] and "2 staged" in s1[3]
    assert s1[4] is True and "Open patches/" in s1[5]

    assert s2[0] is True and s2[1] is True
    assert "Workspace" in s2[2] and "10 MiB" in s2[2]
    assert s2[3] is False


def test_r_nav_n1_3_menubar_posts_presentational_messages() -> None:
    """R-NAV-N1.3/1: Group, Help, and Folder buttons emit clean presentational messages."""
    m = _mod()

    class _Host(App):
        def __init__(self) -> None:
            super().__init__()
            self.events: list[tuple[str, str]] = []

        def compose(self) -> ComposeResult:
            yield m.TopMenuBar(id="n1_menubar")

        def on_top_menu_bar_group_toggled(self, event) -> None:
            self.events.append(("group", event.group_id))

        def on_top_menu_bar_help_requested(self, event) -> None:
            self.events.append(("help", ""))

        def on_top_menu_bar_folder_requested(self, event) -> None:
            self.events.append(("folder", ""))

    async def _drive():
        app = _Host()
        async with app.run_test(size=(120, 24)) as pilot:
            bar = app.query_one("#n1_menubar", m.TopMenuBar)
            bar.sync("patch", None, folder_label="Open patches/")
            await pilot.pause()
            bar.query_one("#n1_grp_calibrate", Button).press()
            bar.query_one("#n1_help", Button).press()
            bar.query_one("#n1_folder", Button).press()
            await pilot.pause()
            return list(app.events)

    assert asyncio.run(_drive()) == [
        ("group", "calibrate"),
        ("help", ""),
        ("folder", ""),
    ]


def test_r_nav_n1_4_floating_dropdown_zero_reflow_and_repeated_group_switching() -> None:
    """R-NAV-N1.4/1: TopDropdown floats on overlay with zero reflow and zero DuplicateIds."""
    m = _mod()

    class _Host(App):
        CSS = "Screen { layers: base overlay; } #body_box { height: 1fr; }"

        def compose(self) -> ComposeResult:
            yield m.TopMenuBar(id="n1_menubar")
            yield m.TopDropdown(id="n1_dropdown")
            yield Container(Static("body"), id="body_box")

    async def _drive():
        app = _Host()
        async with app.run_test(size=(120, 32)) as pilot:
            dd = app.query_one("#n1_dropdown", m.TopDropdown)
            body = app.query_one("#body_box")
            await pilot.pause()
            body_before = body.region

            seen_visible: dict[str, list[str]] = {}
            for gid in ("work", "inspect", "calibrate", "flows", "calibrate"):
                dd.sync_group(gid, "patch", badges={"patch": "3 staged"})
                dd.add_class("-open")
                await pilot.pause()
                assert body.region == body_before, "dropdown caused body reflow"
                vis = [
                    b.id
                    for b in dd.query(".n1-drop-item")
                    if not b.has_class("n1-hidden")
                ]
                seen_visible[gid] = vis

            patch_btn = dd.query_one("#n1_go_patch", Button)
            return (
                dd.styles.layer,
                seen_visible,
                patch_btn.has_class("-cur"),
                str(patch_btn.label),
                body.region == body_before,
            )

    layer, seen_visible, is_cur, patch_lbl, no_reflow = asyncio.run(_drive())
    assert layer == "overlay"
    assert no_reflow is True
    assert seen_visible["work"] == [
        "n1_go_workspace",
        "n1_go_issues",
        "n1_act_operations",
        "n1_act_viewer_settings",
    ]
    assert seen_visible["inspect"] == [
        "n1_go_a2l",
        "n1_go_mac",
        "n1_go_map",
        "n1_go_diff",
        "n1_act_full_cal_compare",
    ]
    assert seen_visible["calibrate"] == [
        "n1_go_patch",
        "n1_go_check_editor",
        "n1_go_checks",
        "n1_go_crc_designer",
        "n1_act_import_cdfx",
        "n1_act_split_join",
    ]
    assert seen_visible["flows"] == [
        "n1_go_flow",
        "n1_go_flow_execution",
        "n1_act_reports_hub",
    ]
    assert is_cur is True
    assert patch_lbl.startswith("▸ ") and "3 staged" in patch_lbl


def test_r_nav_n1_5_dropdown_selection_keyboard_nav_escape_and_c17_scrubbing() -> None:
    """R-NAV-N1.5/1: Dropdown item press, Up/Down focus cycle, Esc dismiss, and C-17 scrubbing."""
    m = _mod()

    class _Host(App):
        CSS = "Screen { layers: base overlay; }"

        def __init__(self) -> None:
            super().__init__()
            self.selected: list[str] = []
            self.dismissed: int = 0

        def compose(self) -> ComposeResult:
            yield m.TopMenuBar(id="n1_menubar")
            yield m.TopDropdown(id="n1_dropdown")

        def on_top_dropdown_screen_selected(self, event) -> None:
            self.selected.append(event.screen_key)

        def on_top_dropdown_dismiss_requested(self, event) -> None:
            self.dismissed += 1

    async def _drive():
        app = _Host()
        async with app.run_test(size=(120, 32)) as pilot:
            bar = app.query_one("#n1_menubar", m.TopMenuBar)
            dd = app.query_one("#n1_dropdown", m.TopDropdown)
            hostile = "[bold red]PWN[/]\x1b[31m\x07"
            bar.sync("a2l", "inspect", badges={"a2l": hostile}, folder_label=hostile)
            dd.sync_group("inspect", "a2l", badges={"a2l": hostile})
            dd.add_class("-open")
            dd.focus_active_or_first()
            await pilot.pause()

            f0 = getattr(app.focused, "id", None)
            await pilot.press("down")
            await pilot.pause()
            f1 = getattr(app.focused, "id", None)
            await pilot.press("up")
            await pilot.pause()
            f2 = getattr(app.focused, "id", None)

            # Press item and then Escape
            dd.query_one("#n1_go_mac", Button).press()
            await pilot.press("escape")
            await pilot.pause()

            crumb_text = str(bar.query_one("#n1_crumb", Static).render())
            a2l_lbl = str(dd.query_one("#n1_go_a2l", Button).label)
            return f0, f1, f2, list(app.selected), app.dismissed, crumb_text, a2l_lbl

    f0, f1, f2, selected, dismissed, crumb_text, a2l_lbl = asyncio.run(_drive())
    assert f0 == "n1_go_a2l"
    assert f1 == "n1_go_mac"
    assert f2 == "n1_go_a2l"
    assert selected == ["mac"]
    assert dismissed >= 1
    # C-17: control chars stripped and brackets preserved literally (not interpreted as markup)
    assert "\x1b" not in crumb_text and "\x07" not in crumb_text
    assert "[bold red]" in crumb_text
    assert "\x1b" not in a2l_lbl and "\x07" not in a2l_lbl


def test_r_nav_n1_6_help_documentation_c7_purity_and_zero_raw_hex() -> None:
    """R-NAV-N1.6/1: Workspace help documents N1 menubar; top_menu.py stays C-7 pure and raw-hex-free."""
    _mod()
    steps = " ".join(WINDOW_HELP_SECTIONS["workspace"]["steps"])
    for token in ("Alt+1..4", "Work", "Inspect", "Calibrate", "Flows"):
        assert token in steps, f"missing {token!r} in workspace help"

    path = Path("s19_app/tui/top_menu.py")
    src = path.read_text(encoding="utf-8")
    assert re.findall(r"#[0-9a-fA-F]{6}\b", src) == [], "raw #RRGGBB hex found in top_menu.py"

    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("s19_app.services")
                assert alias.name != "s19_app.core"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert "services" not in mod and mod not in ("s19_app.core", "core")
