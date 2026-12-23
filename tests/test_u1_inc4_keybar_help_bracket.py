"""Batch U1 Inc 4 tests — Mode-Aware KeyBar, ? Help Reconciliation & Compare Hub ] Guard
(R-U1.18..R-U1.23)."""
from __future__ import annotations

import ast
import asyncio
import re
import subprocess
import sys
from pathlib import Path

from textual.app import App
from textual.containers import VerticalScroll
from textual.widgets import Button, HelpPanel, Input, Static

from s19_app.tui import window_help as wh
from s19_app.tui.app import S19TuiApp
from s19_app.tui.command_bar import CommandBar
from s19_app.tui.os_clipboard_input import OsClipboardInput
from s19_app.tui.screens_directionb import AbDiffPanel, IncludeTable
from s19_app.tui.screens_directionb.report_hub import ReportHubPanel
from s19_app.tui.segment_split_view import SplitJoinWindow
from s19_app.tui.window_help import (
    HELP_KEY_WINDOW,
    WINDOW_HELP_SECTIONS,
    WINDOW_KEYS,
    KeyRow,
    WindowHelpScreen,
    global_tokens,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
_BASE_COMMIT = "a45a0cf4a"
_TUI_LINT = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"

EXPECTED_ROW1_TOKENS = [
    "^k Palette",
    "^d Density",
    "^l Load",
    "^s Save project",
    "x Operations",
    "? Help",
    "q Quit",
]


async def _wait_idle(app: S19TuiApp, pilot, max_ticks: int = 80) -> None:
    """Wait until background workers and busy runs finish."""
    await app.workers.wait_for_complete()
    for _ in range(max_ticks):
        if not app._busy.runs:
            break
        await pilot.pause(0.05)
    await pilot.pause(0.08)


def _painted_rows(app: App, widget) -> list[str]:
    """Read painted compositor rows inside ``widget.region``."""
    reg = widget.region
    if reg.width <= 0 or reg.height <= 0:
        return []
    strips = app.screen._compositor.render_strips(app.screen.size)
    out: list[str] = []
    for y in range(reg.y, min(reg.y + reg.height, len(strips))):
        line = "".join(seg.text for seg in strips[y])
        out.append(line[reg.x : reg.x + reg.width])
    return out


def _pieces(row: str) -> list[str]:
    out = []
    for part in re.split(r" {2,}", row.strip()):
        for lead in ("· go ", "go "):
            if part.startswith(lead):
                part = part[len(lead):]
        if part:
            out.append(part)
    return out


def _self_attr_assignments(source: str) -> set[str]:
    """Return every ``self.<name>`` assignment target in Python source."""
    tree = ast.parse(source)
    out: set[str] = set()
    for node in ast.walk(tree):
        targets = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        elif isinstance(node, ast.AugAssign):
            targets = [node.target]
        for t in targets:
            if (
                isinstance(t, ast.Attribute)
                and isinstance(t.value, ast.Name)
                and t.value.id == "self"
            ):
                out.add(t.attr)
    return out


def test_r_u1_18_keybar_row1_seven_globals_no_dup_palette_fits_80x24(
    tmp_path: Path, monkeypatch
) -> None:
    """R-U1.18/1: Row 1 paints the 7 curated GLOBAL_KEYS without duplicate ^p palette,
    fitting whole at 80x24, 118x54, and 136x48 with dropped == 0 and no ? more."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive(size: tuple[int, int]):
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.12)
            row1_w = app.query_one("#key_bar_global", KeyRow)
            toks = global_tokens(app)
            painted = "".join(_painted_rows(app, row1_w))
            return (
                [f"{t.key_display} {t.label}" for t in toks],
                _pieces(painted),
                row1_w._packed.dropped,
                painted,
            )

    for size in ((80, 24), (118, 54), (136, 48)):
        tok_strs, painted_pieces, dropped, painted = asyncio.run(_drive(size))
        assert tok_strs == EXPECTED_ROW1_TOKENS, (size, tok_strs)
        assert painted_pieces == EXPECTED_ROW1_TOKENS, (size, painted_pieces)
        assert "^p palette" not in painted, (size, painted)
        assert "? more" not in painted, (size, painted)
        assert dropped == 0, f"Row 1 dropped {dropped} token(s) at {size}: {painted!r}"


def test_r_u1_19_workspace_row2_omits_shift_unload_keeps_binding_and_palette(
    tmp_path: Path, monkeypatch
) -> None:
    """R-U1.19/1: Workspace Row 2 omits Shift-required U Unload all while preserving
    WINDOW_KEYS 13-window parity, U in S19TuiApp.BINDINGS, #loaded_panel .loaded-unload-all
    ([U]), and Unload all in _build_palette_entries()."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    expected_windows = set(S19TuiApp.SCREEN_CONTAINER_IDS) | {"split_join"}
    assert set(WINDOW_KEYS) == expected_windows
    ws_keys = [e.key for e in WINDOW_KEYS["workspace"]]
    assert "U" not in ws_keys, f"Shift-required 'U' must be omitted from WINDOW_KEYS['workspace']: {ws_keys}"

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await pilot.pause(0.12)
            case1 = REPO_ROOT / "examples" / "case_01_basic_valid"
            app.load_from_path(case1 / "firmware.s19")
            await _wait_idle(app, pilot)
            row2 = "".join(_painted_rows(app, app.query_one("#key_bar_window", KeyRow)))
            unload_btns = list(app.query("#loaded_panel .loaded-unload-all"))
            btn_info = [
                (getattr(b, "name", None), str(getattr(b, "label", "")))
                for b in unload_btns
            ]
            pal_labels = [e.label for e in app._build_palette_entries()]
            binding_keys = [
                b.key if hasattr(b, "key") else b[0] for b in S19TuiApp.BINDINGS
            ]
            return row2, btn_info, pal_labels, binding_keys

    row2, btn_info, pal_labels, binding_keys = asyncio.run(_drive())
    assert "U Unload all" not in row2 and "? more" not in row2, row2
    assert "Workspace" in row2 and ", Hex-" in row2 and ". Hex+" in row2, row2
    assert ("all", "[U]") in btn_info, f"Loaded panel [U] button missing: {btn_info}"
    assert "Unload all" in pal_labels, pal_labels
    assert "U" in binding_keys, binding_keys


def test_r_u1_20_mode_aware_keybar_row2_reports_compare_and_cdfx(
    tmp_path: Path, monkeypatch
) -> None:
    """R-U1.20/1: Mode-aware KeyBar Row 2 dynamically reflects Reports Hub (with clickable
    space Toggle selection & R-RPT-HUB.8 preserved), all 3 Compare Hub sub-modes
    (a2l/mac/full_cal with k Legend & zero dead f/esc/]/[), and Import CDFX, repainting
    within <= 3 pauses even with stationary focus (kills M20b)."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.15)
            row2_w = app.query_one("#key_bar_window", KeyRow)

            # 1) Reports Hub from Patch Editor
            app.action_show_screen("patch")
            await pilot.pause(0.1)
            app.action_open_reports_hub()
            for _ in range(3):
                await pilot.pause()
            rh_row2 = "".join(_painted_rows(app, row2_w))
            rh_active_key = app._active_screen_key
            rh_panel = app.query_one("#report_hub_panel", ReportHubPanel)
            sel_before = set(rh_panel._selected_ids)
            rh_hits = list(row2_w._packed.hits)
            # Click "space Toggle selection" on Row 2 if present
            clicked_toggle = False
            for x0, x1, key in rh_hits:
                if key == "space":
                    await pilot.click("#key_bar_window", offset=(x0 + 1, 0))
                    await pilot.pause(0.08)
                    clicked_toggle = True
                    break
            sel_after = set(rh_panel._selected_ids)

            await pilot.press("escape")
            for _ in range(3):
                await pilot.pause()
            patch_restored_row2 = "".join(_painted_rows(app, row2_w))

            # 2) Compare Hub modes with genuinely STATIONARY healthy focus on #diff_hub_header
            # (so _rehome_hidden_focus_after_subview does NOT move focus; kills M20b)
            app.action_show_screen("diff")
            await pilot.pause(0.1)
            app.query_one("#diff_hub_header").query(Button).first().focus()
            await pilot.pause(0.05)
            diff_rows: dict[str, str] = {}
            for mode in ("images", "a2l", "mac", "full_cal"):
                app._set_diff_hub_mode(mode)
                for _ in range(3):
                    await pilot.pause()
                diff_rows[mode] = "".join(_painted_rows(app, row2_w))

            # 2b) Click 'k Legend' on diff/a2l Row 2 -> opens LegendScreen (E5-2)
            app._set_diff_hub_mode("a2l")
            for _ in range(3):
                await pilot.pause()
            a2l_k_x = next(x0 + 1 for x0, _x1, key in row2_w._packed.hits if key == "k")
            await pilot.click("#key_bar_window", offset=(a2l_k_x, 0))
            await pilot.pause(0.08)
            a2l_legend_opened = type(app.screen).__name__ == "LegendScreen"
            if len(app.screen_stack) > 1:
                await pilot.press("escape")
                await pilot.pause(0.06)

            # 3) Patch Import CDFX toggle (re-homes hidden focus + repaints Row 2)
            app.action_show_screen("patch")
            await pilot.pause(0.1)
            app.set_focus(None)
            await pilot.pause(0.05)
            app._set_patch_cdfx_mode(True)
            for _ in range(3):
                await pilot.pause()
            cdfx_open_row2 = "".join(_painted_rows(app, row2_w))
            app._set_patch_cdfx_mode(False)
            for _ in range(3):
                await pilot.pause()
            cdfx_closed_row2 = "".join(_painted_rows(app, row2_w))

            return (
                rh_row2,
                rh_active_key,
                clicked_toggle,
                sel_before,
                sel_after,
                patch_restored_row2,
                diff_rows,
                a2l_legend_opened,
                cdfx_open_row2,
                cdfx_closed_row2,
            )

    (
        rh_row2,
        rh_active_key,
        clicked_toggle,
        sel_before,
        sel_after,
        patch_restored_row2,
        diff_rows,
        a2l_legend_opened,
        cdfx_open_row2,
        cdfx_closed_row2,
    ) = asyncio.run(_drive())

    assert "Reports Hub" in rh_row2 and "space Toggle selection" in rh_row2, rh_row2
    assert "Patch Editor" not in rh_row2 and "^z Undo" not in rh_row2 and "9 Checks" not in rh_row2, rh_row2
    assert rh_active_key == "patch", "R-RPT-HUB.8 must preserve _active_screen_key"
    assert clicked_toggle is True and sel_after != sel_before, (clicked_toggle, sel_before, sel_after)
    assert "Patch Editor" in patch_restored_row2, patch_restored_row2

    assert "A2B Diff" in diff_rows["images"] and "f Run list" in diff_rows["images"], diff_rows["images"]
    for mode, expected_tag in (
        ("a2l", "A2L Compare"),
        ("mac", "MAC Compare"),
        ("full_cal", "Full Cal Set Compare"),
    ):
        row = diff_rows[mode]
        assert expected_tag in row, (mode, row)
        assert "k Legend" in row, (mode, row)
        for dead in ("f Run list", "esc Close", "] Window", "[ Window", "A2B Diff"):
            assert dead not in row, (mode, dead, row)
    assert a2l_legend_opened is True, "clicking k Legend on diff/a2l Row 2 must open LegendScreen"

    assert "Import CDFX" in cdfx_open_row2, cdfx_open_row2
    for stale in ("Patch Editor", "^z Undo", "^y Redo", "9 Checks"):
        assert stale not in cdfx_open_row2, (stale, cdfx_open_row2)
    assert "Patch Editor" in cdfx_closed_row2, cdfx_closed_row2


def test_r_u1_21_window_help_all_14_surfaces_menubar_and_question_key(
    tmp_path: Path, monkeypatch
) -> None:
    """R-U1.21/1: WINDOW_HELP_SECTIONS includes authored mac/issues/diff sections (mapped
    in HELP_KEY_WINDOW, max_scroll_y >= 2 at 80x24); clicking #n1_help opens matching
    WindowHelpScreen across all 14 surfaces; focused ? works on mac/issues/diff/reports_hub;
    KeyBar Row 1 ? Help click & unfocused ? still toggle stock HelpPanel."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    for key in ("mac", "issues", "diff"):
        assert key in WINDOW_HELP_SECTIONS, f"missing authored help section {key!r}"
        assert HELP_KEY_WINDOW.get(key) == key, f"HELP_KEY_WINDOW missing {key!r}"
        steps = WINDOW_HELP_SECTIONS[key]["steps"]
        assert isinstance(steps, tuple) and len(steps) >= 3, (key, steps)

    # 80x24 scrollability floor check for the 3 new sections (E3 F4)
    async def _check_scroll_80():
        app = S19TuiApp(base_dir=tmp_path)
        scrolls: dict[str, tuple[int, bool]] = {}
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(0.1)
            for key in ("mac", "issues", "diff"):
                assert wh.open_window_help(app, key)
                await pilot.pause(0.08)
                modal = app.screen
                sc = modal.query_one("#window_help_scroll", VerticalScroll)
                has_keys = bool(modal.query("#window_help_keys"))
                scrolls[key] = (int(sc.max_scroll_y), has_keys)
                await pilot.press("escape")
                await pilot.pause(0.06)
        return scrolls

    scrolls = asyncio.run(_check_scroll_80())
    for key, (max_y, has_keys) in scrolls.items():
        assert max_y >= 2, f"{key} must wrap to max_scroll_y >= 2 at 80x24 (E3 F4), got {max_y}"
        assert has_keys is True, f"{key} modal must render generated #window_help_keys block"

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.15)
            n1_results: dict[str, tuple[bool, str | None, int]] = {}

            # 1) Click #n1_help across ALL 14 surfaces
            surfaces = list(S19TuiApp.SCREEN_CONTAINER_IDS.keys()) + ["split_join", "reports_hub"]
            for surf in surfaces:
                if surf == "split_join":
                    app.action_open_split_join_export()
                elif surf == "reports_hub":
                    app.action_open_reports_hub()
                else:
                    app.action_show_screen(surf)
                await pilot.pause(0.08)
                app.query_one("#n1_help", Button).press()
                await pilot.pause(0.08)
                n1_results[surf] = (
                    isinstance(app.screen, WindowHelpScreen),
                    getattr(app.screen, "section_key", None),
                    len(app.query(HelpPanel)),
                )
                if isinstance(app.screen, WindowHelpScreen):
                    await pilot.press("escape")
                    await pilot.pause(0.06)
                elif app.query(HelpPanel):
                    app.action_hide_help_panel()
                    await pilot.pause(0.06)

            # 2) Keyboard '?' while focused inside mac, issues, diff, reports_hub
            key_results: dict[str, tuple[bool, str | None]] = {}
            for surf, expected_sec in (
                ("mac", "mac"),
                ("issues", "issues"),
                ("diff", "diff"),
                ("reports_hub", "reports_hub"),
            ):
                if surf == "reports_hub":
                    app.action_open_reports_hub()
                else:
                    app.action_show_screen(surf)
                await pilot.pause(0.1)
                if surf == "mac":
                    app.query_one("#mac_records_list").focus()
                elif surf == "issues":
                    app.query_one("#screen_issues").query_one("#empty_state_panel").focus()
                elif surf == "diff":
                    app.query_one("#diff_compare_button").focus()
                else:
                    app.query_one("#rpt_hub_table").focus()
                await pilot.pause(0.05)
                await pilot.press("question_mark")
                await pilot.pause(0.08)
                key_results[surf] = (
                    isinstance(app.screen, WindowHelpScreen),
                    getattr(app.screen, "section_key", None),
                )
                if isinstance(app.screen, WindowHelpScreen):
                    await pilot.press("escape")
                    await pilot.pause(0.06)

            # 3) KeyBar Row 1 '? Help' click while focused inside WindowSection -> stock HelpPanel (E3 F6.2, E5-3)
            app.action_show_screen("patch")
            await pilot.pause(0.08)
            patch_focus_in_section = (
                app.focused is not None
                and app.query_one("#screen_patch") in app.focused.ancestors
            )
            row1 = app.query_one("#key_bar_global", KeyRow)
            help_hit_x = next(x0 + 1 for x0, _x1, k in row1._packed.hits if k == "question_mark")
            await pilot.click("#key_bar_global", offset=(help_hit_x, 0))
            await pilot.pause(0.08)
            row1_help = (
                patch_focus_in_section,
                len(app.query(HelpPanel)),
                isinstance(app.screen, WindowHelpScreen),
            )
            if app.query(HelpPanel):
                app.action_hide_help_panel()
                await pilot.pause(0.06)

            # 4) Unfocused '?' -> stock HelpPanel
            app.set_focus(None)
            await pilot.pause(0.05)
            await pilot.press("question_mark")
            await pilot.pause(0.08)
            unfocused_help = (len(app.query(HelpPanel)), isinstance(app.screen, WindowHelpScreen))
            return n1_results, key_results, row1_help, unfocused_help

    n1_results, key_results, row1_help, unfocused_help = asyncio.run(_drive())
    for surf, (is_wh, sec, hp_cnt) in n1_results.items():
        want = "split_join_export" if surf == "split_join" else surf
        assert is_wh is True and sec == want and hp_cnt == 0, (surf, is_wh, sec, want, hp_cnt)

    for surf, (is_wh, sec) in key_results.items():
        want = surf
        assert is_wh is True and sec == want, (surf, is_wh, sec, want)

    assert row1_help == (True, 1, False), f"KeyBar Row 1 ? Help click must still mount stock HelpPanel: {row1_help}"
    assert unfocused_help == (1, False), f"Unfocused ? must still mount stock HelpPanel: {unfocused_help}"


def test_r_u1_22_right_bracket_guard_on_compare_hub_preserves_paging_and_routes(
    tmp_path: Path, monkeypatch
) -> None:
    """R-U1.22/1: Pressing ] on visible Compare Hub (true notice regime at 80x24 with
    uninitialized _diff_hub_mode, #diff_hub_header focus, a2l/mac/full_cal modes) never
    ejects to flow_execution; active AbDiffPanel paging, Input typing, Reports-Hub-over-Diff,
    modal stack, Ctrl+K / Alt+4 Flow Execution, and Workspace ] all stay intact."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    # 1) True notice-regime viewport (80x24) on fresh diff (uninitialized _diff_hub_mode, E3 F2.1/F3.2)
    async def _drive_notice():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(0.12)
            app.action_show_screen("diff")
            await pilot.pause(0.1)
            ab = app.query_one("#ab_diff_panel", AbDiffPanel)
            app.query_one("#diff_compare_button").focus()
            await pilot.pause(0.05)
            ab_allows = ab.check_action("page_window_down", ())
            await pilot.press("right_square_bracket")
            await pilot.pause(0.08)
            return ab_allows, app._active_screen_key

    notice_allows, notice_after = asyncio.run(_drive_notice())
    assert notice_allows is False, f"expected true diff-notice regime at 80x24, got {notice_allows}"
    assert notice_after == "diff", f"] in diff-notice regime ejected to {notice_after!r}"

    # 2) Wide (136x48): header focus, a2l/mac/full_cal, input typing, active AbDiffPanel paging,
    #    Reports-Hub-over-Diff, modal stack, Ctrl+K/Alt+4 routes, and Workspace ]
    async def _drive_wide():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.15)
            app.action_show_screen("diff")
            await pilot.pause(0.1)

            # 2a) Focus on #diff_hub_header in images mode -> ] stays on diff
            app.query_one("#diff_hub_header").query(Button).first().focus()
            await pilot.pause(0.05)
            await pilot.press("right_square_bracket")
            await pilot.pause(0.08)
            hdr_after = app._active_screen_key

            # 2b) a2l, mac, full_cal modes -> ] stays on diff in same mode
            sub_after: dict[str, tuple[str, str]] = {}
            for mode in ("a2l", "mac", "full_cal"):
                app._set_diff_hub_mode(mode)
                await pilot.pause(0.08)
                await pilot.press("right_square_bracket")
                await pilot.pause(0.08)
                sub_after[mode] = (app._active_screen_key, app._diff_hub_mode)

            # 2c) Input typing inside diff/a2l AND diff/images (#diff_path_a) -> literal "]" typed (E5-3)
            app._set_diff_hub_mode("a2l")
            await pilot.pause(0.08)
            inp = app.query_one("#a2l_cmp_path_a", Input)
            inp.value = ""
            inp.focus()
            await pilot.pause(0.05)
            await pilot.press("right_square_bracket")
            await pilot.pause(0.06)
            inp_after = (inp.value, app._active_screen_key)

            app._set_diff_hub_mode("images")
            await pilot.pause(0.08)
            ab_inp = app.query_one("#diff_path_a", Input)
            ab_inp.value = ""
            ab_inp.focus()
            await pilot.pause(0.05)
            await pilot.press("right_square_bracket")
            await pilot.pause(0.06)
            ab_inp_after = (ab_inp.value, app._active_screen_key)

            # 2d) Active AbDiffPanel (images mode, check_action True) -> ] runs page_window_down
            ab = app.query_one("#ab_diff_panel", AbDiffPanel)
            ab_allows_wide = ab.check_action("page_window_down", ())
            paged: list[int] = []
            orig_page = ab.action_page_window_down

            def _spy_page():
                paged.append(1)
                return orig_page()

            ab.action_page_window_down = _spy_page  # type: ignore[assignment]
            app.query_one("#diff_compare_button").focus()
            await pilot.pause(0.05)
            await pilot.press("right_square_bracket")
            await pilot.pause(0.08)
            ab.action_page_window_down = orig_page  # type: ignore[assignment]
            ab_after = (ab_allows_wide, len(paged), app._active_screen_key)

            # 2e) Modal over diff -> ] reaches the modal without crashing or ejecting diff (E5-3)
            from textual.screen import ModalScreen

            modal_keys: list[str] = []

            class _BracketProbeModal(ModalScreen[None]):
                def on_key(self, event) -> None:
                    modal_keys.append(event.key)
                    if event.key == "escape":
                        self.dismiss(None)

            app.push_screen(_BracketProbeModal())
            await pilot.pause(0.08)
            await pilot.press("right_square_bracket")
            await pilot.pause(0.06)
            modal_after = (len(app.screen_stack), app._active_screen_key, list(modal_keys))
            await pilot.press("escape")
            await pilot.pause(0.08)

            # 2f) Reports Hub opened over diff (R-RPT-HUB.8, E3 F2.2) -> hidden diff does NOT swallow ]
            app.action_open_reports_hub()
            await pilot.pause(0.08)
            await pilot.press("right_square_bracket")
            await pilot.pause(0.08)
            rh_over_diff_after = app._active_screen_key

            # 2g) From diff: Ctrl+K palette -> Flow Execution works
            app.action_show_screen("diff")
            await pilot.pause(0.08)
            await pilot.press("ctrl+k")
            await pilot.pause(0.08)
            pal_inp = app.query_one("#palette_input", OsClipboardInput)
            pal_inp.value = "Flow Execution"
            await pilot.pause(0.08)
            await pilot.press("enter")
            await pilot.pause(0.1)
            pal_fx = app._active_screen_key

            # 2h) From diff: Alt+4 dropdown -> Flow Execution works
            app.action_show_screen("diff")
            await pilot.pause(0.08)
            await pilot.press("alt+4")
            await pilot.pause(0.08)
            app.query_one("#n1_go_flow_execution", Button).press()
            await pilot.pause(0.1)
            dd_fx = app._active_screen_key

            # 2i) From workspace: ] opens flow_execution normally
            app.action_show_screen("workspace")
            await pilot.pause(0.08)
            await pilot.press("right_square_bracket")
            await pilot.pause(0.08)
            ws_bracket = app._active_screen_key

            return (
                hdr_after,
                sub_after,
                inp_after,
                ab_inp_after,
                ab_after,
                modal_after,
                rh_over_diff_after,
                pal_fx,
                dd_fx,
                ws_bracket,
            )

    (
        hdr_after,
        sub_after,
        inp_after,
        ab_inp_after,
        ab_after,
        modal_after,
        rh_over_diff_after,
        pal_fx,
        dd_fx,
        ws_bracket,
    ) = asyncio.run(_drive_wide())

    assert hdr_after == "diff", hdr_after
    assert sub_after == {"a2l": ("diff", "a2l"), "mac": ("diff", "mac"), "full_cal": ("diff", "full_cal")}, sub_after
    assert inp_after == ("]", "diff"), inp_after
    assert ab_inp_after == ("]", "diff"), ab_inp_after
    assert ab_after == (True, 1, "diff"), f"active AbDiffPanel ] must page_window_down without ejecting: {ab_after}"
    assert modal_after == (2, "diff", ["right_square_bracket"]), modal_after
    assert rh_over_diff_after == "flow_execution", (
        f"hidden #screen_diff under Reports Hub must NOT swallow ]: {rh_over_diff_after!r}"
    )
    assert pal_fx == "flow_execution", pal_fx
    assert dd_fx == "flow_execution", dd_fx
    assert ws_bracket == "flow_execution", ws_bracket


def test_r_u1_23_inc4_law_guards_zero_attrs_frozen_surfaces_and_c7_purity() -> None:
    """R-U1.23/1: 0 new self.* attrs in core.py/navigation.py/compose_screens.py vs a45a0cf4a;
    frozen BINDINGS/SCREEN_CONTAINER_IDS/_FOCUS_TARGETS/ENABLE_COMMAND_PALETTE unchanged;
    window_help.py C-7 & label purity (zero app/service imports, zero raw hex, only
    label='more', SUBVIEW_KEYS strings strictly valid); tui_lint 0 new errors/warnings
    across all 4 modified source files."""
    # 1) Zero new self.* attributes (TC-B100-09; B1 Inc 1 R-TB1.1 / E3 F-5 admits `theme` in core.py)
    for rel in (
        "s19_app/tui/app/core.py",
        "s19_app/tui/app/navigation.py",
        "s19_app/tui/app/compose_screens.py",
    ):
        base_src = subprocess.run(
            ["git", "show", f"{_BASE_COMMIT}:{rel}"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        cur_src = (REPO_ROOT / rel).read_text(encoding="utf-8")
        allowed = {"theme"} if rel == "s19_app/tui/app/core.py" else set()
        added = _self_attr_assignments(cur_src) - _self_attr_assignments(base_src)
        assert added <= allowed, f"Inc 4 added forbidden self.* attributes in {rel}: {sorted(added - allowed)}"

    # 2) Frozen surfaces in core.py
    base_core_src = subprocess.run(
        ["git", "show", f"{_BASE_COMMIT}:s19_app/tui/app/core.py"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    cur_core_src = (REPO_ROOT / "s19_app" / "tui" / "app" / "core.py").read_text(encoding="utf-8")

    def _cls_attr_dump(src: str, attr: str) -> str:
        cls_node = next(
            n for n in ast.parse(src).body if isinstance(n, ast.ClassDef) and n.name == "S19TuiApp"
        )
        for stmt in cls_node.body:
            if isinstance(stmt, ast.Assign):
                for t in stmt.targets:
                    if isinstance(t, ast.Name) and t.id == attr:
                        return ast.dump(stmt.value)
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == attr:
                return ast.dump(stmt.value)
        raise AssertionError(f"missing {attr}")

    for attr in ("BINDINGS", "SCREEN_CONTAINER_IDS", "_FOCUS_TARGETS"):
        assert _cls_attr_dump(cur_core_src, attr) == _cls_attr_dump(base_core_src, attr), (
            f"frozen S19TuiApp.{attr} was modified"
        )
    assert S19TuiApp.ENABLE_COMMAND_PALETTE is True

    # 3) window_help.py C-7 & label purity (E3 F5)
    wh_src = (REPO_ROOT / "s19_app" / "tui" / "window_help.py").read_text(encoding="utf-8")
    wh_tree = ast.parse(wh_src)
    hexes = [
        node.value
        for node in ast.walk(wh_tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and re.search(r"#[0-9a-fA-F]{6}\b", node.value)
    ]
    assert hexes == [], f"raw hex literal(s) in window_help.py: {hexes}"

    for node in ast.walk(wh_tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            assert "services" not in node.module and "tui.app" not in node.module, (
                f"C-7 violation in window_help.py: {node.module}"
            )
            assert not (node.level > 0 and node.module.startswith("app")), (
                f"C-7 relative app import in window_help.py: {node.module}"
            )
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert "s19_app" not in alias.name, f"C-7 violation in window_help.py: {alias.name}"

    labels = sorted(
        kw.value.value
        for node in ast.walk(wh_tree)
        if isinstance(node, ast.Call)
        for kw in node.keywords
        if kw.arg == "label" and isinstance(kw.value, ast.Constant)
    )
    assert labels == ["more"], f"window_help.py must have only label='more', got {labels}"

    subview_keys = getattr(wh, "SUBVIEW_KEYS", None)
    assert isinstance(subview_keys, dict) and subview_keys, "window_help.SUBVIEW_KEYS must exist"
    from s19_app.tui.crc_designer_view import CrcDesignerPanel
    from s19_app.tui.screens_directionb.cdfx_import import CdfxImportPanel

    allowed_table_strings = (
        {b.key if hasattr(b, "key") else b[0] for b in S19TuiApp.BINDINGS}
        | {"has_image", "patch_history", "has_variants"}
        | {
            "#check_param_table",
            "#ab_diff_panel",
            "#screen_split_join",
            "#report_hub_panel",
            "#cdfx_import_panel",
            "#crc_designer_panel",
        }
        | set(WINDOW_KEYS)
        | set(subview_keys)
    )
    for cls in (AbDiffPanel, IncludeTable, SplitJoinWindow, ReportHubPanel, CdfxImportPanel, CrcDesignerPanel):
        allowed_table_strings |= {b.key if hasattr(b, "key") else b[0] for b in cls.BINDINGS}
    table_strings: set[str] = set()
    for node in ast.walk(wh_tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id in {"GLOBAL_KEYS", "WINDOW_KEYS", "WINDOW_GO_KEYS", "SUBVIEW_KEYS"} for t in targets):
                table_strings |= {
                    c.value
                    for c in ast.walk(node.value)
                    if isinstance(c, ast.Constant) and isinstance(c.value, str)
                }
    stray = sorted(table_strings - allowed_table_strings)
    assert stray == [], f"unexpected label/stray strings in window_help key tables: {stray}"

    # 4) tui_lint.py across all 4 modified source files (0 new findings beyond pre-existing core.py:140, E5-1)
    if _TUI_LINT.is_file():
        lint_proc = subprocess.run(
            [
                sys.executable,
                str(_TUI_LINT),
                "s19_app/tui/window_help.py",
                "s19_app/tui/app/navigation.py",
                "s19_app/tui/app/compose_screens.py",
                "s19_app/tui/app/core.py",
                "s19_app/tui/styles.tcss",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        findings = [
            ln.strip()
            for ln in (lint_proc.stdout + "\n" + lint_proc.stderr).splitlines()
            if "[ERR" in ln or "[WARN" in ln
        ]
        unexpected = [f for f in findings if not f.startswith("s19_app/tui/app/core.py:140:")]
        assert unexpected == [], f"new tui_lint findings in Inc 4 files: {unexpected}"
