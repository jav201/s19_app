"""Batch U1 Inc 2 tests — Focus Architecture, Dual-Channel Cues & Ctrl+A Select-All
(R-U1.7, R-U1.8.1, R-U1.8.2, R-U1.9, R-U1.10, R-U1.11)."""
from __future__ import annotations

import ast
import asyncio
import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from textual.app import App, ComposeResult
from textual.widgets import Button, HelpPanel, Input, Static
from textual.widgets.input import Selection

from tests.support.timing import wait_until

from s19_app.tui.a2l_label_list import AddNameInput, LabelSuggestBox, ListAwareFilterInput
from s19_app.tui.a2l_parameter_picker import ListFilterInput
from s19_app.tui.app import S19TuiApp
from s19_app.tui.os_clipboard_input import OsClipboardInput
from s19_app.tui.rail import RailItem
from s19_app.tui.screens_directionb.shared import EmptyStatePanel
from s19_app.tui.top_menu import TopDropdown, TopMenuBar, _scrub_plain

REPO_ROOT = Path(__file__).resolve().parents[1]
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_TUI_AUDIT_DIR = Path.home() / ".agents" / "skills" / "tui-design" / "scripts"


def _load_tui_audit() -> Any | None:
    """Load local-only ``tui_audit.py`` if present; return ``None`` on CI runners."""
    audit_path = _TUI_AUDIT_DIR / "tui_audit.py"
    if not audit_path.is_file():
        return None
    name = "_u1_inc2_tui_audit"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, audit_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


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


def _widget_strips(app: App, widget) -> list[tuple[tuple[str, object], ...]]:
    """Capture styled compositor segments cropped to ``widget.region``."""
    reg = widget.region
    if reg.width <= 0 or reg.height <= 0:
        return []
    strips = app.screen._compositor.render_strips(app.screen.size)
    out = []
    for y in range(reg.y, min(reg.y + reg.height, len(strips))):
        cropped = strips[y].crop(reg.x, reg.x + reg.width)
        out.append(tuple((seg.text, seg.style) for seg in cropped))
    return out


def _first_fg_rgb(app: App, widget) -> tuple[int, int, int] | None:
    """Return the first non-None foreground RGB triplet inside ``widget.region``."""
    reg = widget.region
    if reg.width <= 0 or reg.height <= 0:
        return None
    strips = app.screen._compositor.render_strips(app.screen.size)
    for y in range(reg.y, min(reg.y + reg.height, len(strips))):
        for seg in strips[y].crop(reg.x, reg.x + reg.width):
            if seg.text.strip() and seg.style and seg.style.color and seg.style.color.triplet:
                t = seg.style.color.triplet
                return (t.red, t.green, t.blue)
    return None


def _self_attr_assignments(source: str) -> set[str]:
    """Return every ``self.<name>`` assignment target in Python source."""
    tree = ast.parse(source)
    out: set[str] = set()
    for node in ast.walk(tree):
        targets = []
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign) and node.target is not None:
            targets = [node.target]
        elif isinstance(node, ast.AugAssign):
            targets = [node.target]
        for t in targets:
            if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                out.add(t.attr)
    return out


def test_r_u1_7_os_clipboard_input_ctrl_a_select_all_and_home_preserved(monkeypatch) -> None:
    """R-U1.7: Ctrl+A selects all text in OsClipboardInput and all subclasses
    (ListFilterInput, ListAwareFilterInput, AddNameInput), Home keeps start-of-line
    move, and Ctrl+C/X/V + subclass Escape bindings stay intact."""
    monkeypatch.setattr("s19_app.tui.os_clipboard_input.read_os_clipboard", lambda: None)

    class _InputHost(App):
        def compose(self) -> ComposeResult:
            yield OsClipboardInput(id="base_inp")
            yield ListFilterInput(id="flt_inp")
            sug = LabelSuggestBox(accept=lambda _: None, id="la_suggest")
            yield sug
            yield ListAwareFilterInput(
                suggest=sug,
                list_enabled=lambda: True,
                placeholder="filter",
                id="la_inp",
            )
            yield AddNameInput(id="add_inp")

    async def _drive():
        app = _InputHost()
        results = {}
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(0.05)
            for wid in ("base_inp", "flt_inp", "la_inp", "add_inp"):
                inp = app.query_one(f"#{wid}", Input)
                inp.focus()
                inp.value = "firmware.s19"
                inp.cursor_position = 4
                await pilot.pause(0.03)

                await pilot.press("ctrl+a")
                await pilot.pause(0.03)
                sel_after_ctrl_a = (inp.selected_text, inp.selection)

                # Typing after ctrl+a overwrites entire value
                await pilot.press("x")
                await pilot.pause(0.03)
                val_after_overwrite = inp.value

                # Home moves cursor to 0 without selecting
                inp.value = "alpha_beta"
                inp.cursor_position = 6
                await pilot.pause(0.03)
                await pilot.press("home")
                await pilot.pause(0.03)
                home_state = (inp.cursor_position, inp.selected_text)

                # Binding preservation: ctrl+c / ctrl+x / ctrl+v remain bound
                bmap = inp._bindings.key_to_bindings
                binds = {
                    k: [b.action for b in bmap.get(k, ())]
                    for k in ("ctrl+a", "home", "ctrl+c", "ctrl+x", "ctrl+v")
                }

                # Internal clipboard paste via ctrl+v replaces ctrl+a selection
                app.copy_to_clipboard("pasted_ok")
                await pilot.press("ctrl+a")
                await pilot.pause(0.03)
                await pilot.press("ctrl+v")
                await pilot.pause(0.08)
                val_after_paste = inp.value

                results[wid] = (
                    sel_after_ctrl_a,
                    val_after_overwrite,
                    home_state,
                    binds,
                    val_after_paste,
                )

            # Subclass ListFilterInput Escape binding still clears value
            flt = app.query_one("#flt_inp", ListFilterInput)
            flt.focus()
            flt.value = "SYM_A, SYM_B"
            await pilot.pause(0.03)
            await pilot.press("escape")
            await pilot.pause(0.05)
            flt_after_esc = flt.value
            return results, flt_after_esc

    results, flt_after_esc = asyncio.run(_drive())
    for wid, (sel_a, ov, home_st, binds, pasted) in results.items():
        assert sel_a == ("firmware.s19", Selection(0, 12)), f"{wid} ctrl+a failed: {sel_a}"
        assert ov == "x", f"{wid} overwrite after ctrl+a failed: {ov!r}"
        assert home_st == (0, ""), f"{wid} home failed: {home_st}"
        assert "select_all" in binds["ctrl+a"], (wid, binds)
        assert "home" in binds["home"], (wid, binds)
        assert "copy" in binds["ctrl+c"], (wid, binds)
        assert "cut" in binds["ctrl+x"], (wid, binds)
        assert "paste" in binds["ctrl+v"], (wid, binds)
        assert pasted == "pasted_ok", f"{wid} ctrl+v after ctrl+a failed: {pasted!r}"
    assert flt_after_esc == "", f"ListFilterInput escape regressed: {flt_after_esc!r}"


def test_r_u1_8_1_top_menubar_excluded_from_tab_ring_but_clickable(tmp_path: Path, monkeypatch) -> None:
    """R-U1.8.1: All 6 TopMenuBar buttons have can_focus=False so Tab never stops in
    #n1_menubar, while Alt+1..4, clicks, and .press() on group/help/folder still work.

    CI-green inc-3: the folder entry no longer delegates to a window chip
    (R-NAV-N1.14 removed it); its press opens the active chip window's
    target exactly once (R-CHIP-001.3, .15), spied at the open seam."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path / "tabring")
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.15)
            case1 = REPO_ROOT / "examples" / "case_01_basic_valid"
            app.load_from_path(case1 / "firmware.s19")
            await _wait_idle(app, pilot)

            bar = app.query_one("#n1_menubar", TopMenuBar)
            btn_focus_flags = {b.id: b.can_focus for b in bar.query(Button)}

            tab_visited: list[str] = []
            for screen_key in ("workspace", "patch"):
                app.action_show_screen(screen_key)
                await pilot.pause(0.12)
                for _ in range(16):
                    await pilot.press("tab")
                    await pilot.pause(0.02)
                    f = app.focused
                    if f is not None and bar in f.ancestors:
                        tab_visited.append(f"{screen_key}:{f.id}")

            # Alt+2 opens dropdown
            await pilot.press("alt+2")
            await pilot.pause(0.08)
            open_after_alt2 = app.query_one("#n1_dropdown", TopDropdown).has_class("-open")
            await pilot.press("escape")
            await pilot.pause(0.08)

            # Mouse click on #n1_grp_calibrate opens dropdown
            await pilot.click("#n1_grp_calibrate")
            await pilot.pause(0.08)
            open_after_click = app.query_one("#n1_dropdown", TopDropdown).has_class("-open")

            # .press() on #n1_grp_calibrate closes dropdown
            bar.query_one("#n1_grp_calibrate", Button).press()
            await pilot.pause(0.08)
            open_after_press_toggle = app.query_one("#n1_dropdown", TopDropdown).has_class("-open")

            # .press() on #n1_folder opens the Patch Editor's target once
            # (CI-green inc-3: no chip to delegate to, R-NAV-N1.14; the entry
            # itself opens, R-CHIP-001.3 and R-CHIP-001.15).
            from s19_app.tui.services import folder_open_service as fos

            opened = []
            monkeypatch.setattr(
                fos,
                "open_folder_in_file_manager",
                lambda path, set_status=None, label="folder": opened.append(path) or True,
            )
            bar.query_one("#n1_folder", Button).press()
            await pilot.pause(0.08)
            folder_pressed = len(opened) == 1

            # .press() on #n1_help opens per-window WindowHelpScreen("patch") (Batch U1 Inc 4, R-U1.21)
            from s19_app.tui.window_help import WindowHelpScreen

            help_before = len(app.query(HelpPanel))
            bar.query_one("#n1_help", Button).press()
            await pilot.pause(0.08)
            help_after = len(app.query(HelpPanel))
            help_modal = (
                isinstance(app.screen, WindowHelpScreen),
                getattr(app.screen, "section_key", None),
            )

            return (
                btn_focus_flags,
                tab_visited,
                open_after_alt2,
                open_after_click,
                open_after_press_toggle,
                folder_pressed,
                help_before,
                help_after,
                help_modal,
            )

    (
        btn_flags,
        tab_visited,
        open_alt2,
        open_click,
        open_toggle,
        folder_ok,
        help_before,
        help_after,
        help_modal,
    ) = asyncio.run(_drive())
    expected_ids = {
        "n1_grp_work",
        "n1_grp_inspect",
        "n1_grp_calibrate",
        "n1_grp_flows",
        "n1_help",
        "n1_folder",
    }
    assert set(btn_flags) == expected_ids, btn_flags
    assert all(v is False for v in btn_flags.values()), f"TopMenuBar buttons must have can_focus=False: {btn_flags}"
    assert tab_visited == [], f"Tab landed inside TopMenuBar: {tab_visited}"
    assert open_alt2 is True
    assert open_click is True
    assert open_toggle is False
    assert folder_ok is True, "#n1_folder.press() must open the Patch Editor target exactly once"
    assert help_before == 0 and help_after == 0, "menubar ? Help must open WindowHelpScreen, not HelpPanel"
    assert help_modal == (True, "patch"), f"#n1_help.press() must open WindowHelpScreen('patch'): {help_modal}"


def test_r_u1_8_2_top_menubar_responsive_80_col_crumb_folder_and_dropdown(tmp_path: Path, monkeypatch) -> None:
    """R-U1.8.2: At < 100 cols (80x24 and 99x24) TopMenuBar uses compact group labels,
    preserves #n1_crumb width >= 12 without Alt+1..4 suffix, shows folder basename
    (patches/, never truncated 'Open'), and clamps Alt+4 dropdown <= 80 at y=1;
    at >= 100 cols (100x24 and 136x48) wide labels stay stable across repeated sync()
    and live resize."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _probe_size(size: tuple[int, int]):
        app = S19TuiApp(base_dir=tmp_path / f"mb_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.12)
            bar = app.query_one("#n1_menubar", TopMenuBar)
            dd = app.query_one("#n1_dropdown", TopDropdown)

            # Switch to Patch Editor (has Open patches/ folder chip)
            app.action_show_screen("patch")
            await pilot.pause(0.12)
            # Repeat sync() twice to catch width 100/101 oscillation (E3 F3)
            app._sync_top_menu()
            await pilot.pause(0.05)
            compact_1 = bar.has_class("-compact")
            app._sync_top_menu()
            await pilot.pause(0.05)
            compact_2 = bar.has_class("-compact")

            grp_labels = [
                str(bar.query_one(f"#n1_grp_{gid}", Button).label)
                for gid in ("work", "inspect", "calibrate", "flows")
            ]
            crumb_w = bar.query_one("#n1_crumb", Static)
            crumb_txt = str(crumb_w.render())
            crumb_painted = _painted_rows(app, crumb_w)
            crumb_reg = crumb_w.region
            help_lbl = str(bar.query_one("#n1_help", Button).label)
            folder_btn = bar.query_one("#n1_folder", Button)
            folder_lbl = str(folder_btn.label)
            folder_painted = _painted_rows(app, folder_btn)

            # Switch to Issues at 80x24 to confirm short breadcrumb fits
            app.action_show_screen("issues")
            await pilot.pause(0.1)
            issues_crumb = _painted_rows(app, bar.query_one("#n1_crumb", Static))

            # Open Alt+4 Flows dropdown to check right-edge clamping and y=1
            await pilot.press("alt+4")
            await pilot.pause(0.1)
            dd_reg = dd.region
            await pilot.press("escape")
            await pilot.pause(0.05)

            return (
                compact_1,
                compact_2,
                grp_labels,
                crumb_txt,
                crumb_painted,
                crumb_reg,
                help_lbl,
                folder_lbl,
                folder_painted,
                issues_crumb,
                dd_reg,
            )

    # 80x24 compact
    c1, c2, gl, ctxt, cp, creg, hlbl, flbl, fp, ic, dd80 = asyncio.run(_probe_size((80, 24)))
    assert c1 is True and c2 is True
    assert gl == ["Work", "Inspect", "Calib", "Flows"], gl
    assert "Alt+1..4" not in ctxt, ctxt
    assert creg.width >= 12, f"80-col #n1_crumb too narrow: {creg}"
    assert cp and "Patch" in cp[0], f"80-col Patch crumb missing: {cp}"
    assert ic and "Issues" in ic[0], f"80-col Issues crumb missing: {ic}"
    assert hlbl == "?", hlbl
    assert flbl == "patches/", f"80-col folder chip must be basename 'patches/', got {flbl!r}"
    assert fp and "patches/" in fp[0] and fp[0].strip() != "Open", f"folder chip truncated: {fp}"
    assert dd80.y == 1 and dd80.x + dd80.width <= 80, f"Alt+4 dropdown clipped at 80x24: {dd80}"

    # 99x24 boundary (compact) vs 100x24 boundary (wide, zero oscillation)
    c99_1, c99_2, gl99, _, _, _, _, fl99, _, _, _ = asyncio.run(_probe_size((99, 24)))
    assert c99_1 is True and c99_2 is True and gl99 == ["Work", "Inspect", "Calib", "Flows"]
    assert fl99 == "patches/"

    c100_1, c100_2, gl100, ctxt100, _, _, hlbl100, fl100, _, _, _ = asyncio.run(_probe_size((100, 24)))
    assert c100_1 is False and c100_2 is False, "width=100 must remain wide without oscillation"
    assert gl100[0] == "◫ Work ▾", gl100
    assert "Alt+1..4" in ctxt100
    assert hlbl100 == "? Help"
    assert fl100 == "Open patches/"

    # Live dynamic resize 136x48 -> 80x24 -> 136x48
    async def _drive_resize():
        app = S19TuiApp(base_dir=tmp_path / "mb_resize")
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.12)
            app.action_show_screen("patch")
            await pilot.pause(0.1)
            bar = app.query_one("#n1_menubar", TopMenuBar)
            w1 = (bar.has_class("-compact"), str(bar.query_one("#n1_folder", Button).label))
            await pilot.resize_terminal(80, 24)
            await pilot.pause(0.12)
            w2 = (bar.has_class("-compact"), str(bar.query_one("#n1_folder", Button).label))
            await pilot.resize_terminal(136, 48)
            await pilot.pause(0.12)
            w3 = (bar.has_class("-compact"), str(bar.query_one("#n1_folder", Button).label))
            return w1, w2, w3

    w1, w2, w3 = asyncio.run(_drive_resize())
    assert w1 == (False, "Open patches/"), w1
    assert w2 == (True, "patches/"), w2
    assert w3 == (False, "Open patches/"), w3


def test_r_u1_9_no_hidden_rail_or_zero_area_subview_focus_leaks(tmp_path: Path, monkeypatch) -> None:
    """R-U1.9: Startup, empty screens, dropdown dismiss, Compare Hub subviews (full_cal,
    a2l, mac, images), and Patch CDFX subview always land visible focus (area > 0),
    never None, hidden RailItem, unfocusable #n1_grp_*, or hidden 0x0 #diff_report_button."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path / "focus_land")
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.2)
            # 1) Empty startup + empty screens -> visible EmptyStatePanel, never RailItem/#n1_grp_*
            empty_landings = {}
            f0 = app.focused
            empty_landings["startup"] = (
                type(f0).__name__ if f0 else None,
                getattr(f0, "id", None),
                f0.region.area if f0 else 0,
            )
            for key in ("workspace", "map", "issues", "checks"):
                app.action_show_screen(key)
                await pilot.pause(0.15)
                f = app.focused
                empty_landings[key] = (
                    type(f).__name__ if f else None,
                    getattr(f, "id", None),
                    f.region.area if f else 0,
                    isinstance(f, RailItem),
                )

            # 2) Loading firmware re-homes EmptyStatePanel fallback onto #files_list
            app.action_show_screen("workspace")
            await pilot.pause(0.12)
            case1 = REPO_ROOT / "examples" / "case_01_basic_valid"
            app.load_from_path(case1 / "firmware.s19")
            await _wait_idle(app, pilot)
            await pilot.pause(0.12)
            f_loaded = app.focused
            loaded_ws = (getattr(f_loaded, "id", None), f_loaded.region.area if f_loaded else 0)

            # 3) Opening #n1_dropdown via Alt+1 then Esc lands visible focus (area > 0)
            await pilot.press("alt+1")
            await pilot.pause(0.1)
            assert app.query_one("#n1_dropdown", TopDropdown).has_class("-open") is True
            await pilot.press("escape")
            await pilot.pause(0.12)
            f_esc = app.focused
            after_dd_esc = (
                type(f_esc).__name__ if f_esc else None,
                getattr(f_esc, "id", None),
                f_esc.region.area if f_esc else 0,
                isinstance(f_esc, RailItem),
            )

            # 4) Compare Hub subviews: focus #diff_report_button then switch full_cal/a2l/mac/images
            app.action_show_screen("diff")
            await pilot.pause(0.15)
            rep_btn = app.query_one("#diff_report_button", Button)
            rep_btn.focus()
            await pilot.pause(0.05)
            assert app.focused is rep_btn

            subview_landings = {}
            for mode, panel_sel in (
                ("full_cal", "#full_cal_compare_panel"),
                ("a2l", "#a2l_compare_panel"),
                ("mac", "#mac_compare_panel"),
                ("images", "#ab_diff_panel"),
            ):
                app._set_diff_hub_mode(mode)
                await pilot.pause(0.15)
                f = app.focused
                panel = app.query_one(panel_sel)
                subview_landings[mode] = (
                    type(f).__name__ if f else None,
                    getattr(f, "id", None),
                    f.region.area if f else 0,
                    bool(f is not None and (f is panel or panel in f.ancestors)),
                    isinstance(f, Input),
                )

            # E3 F2 race check: Alt+2 while on full_cal keeps focus inside #n1_dropdown
            app._set_diff_hub_mode("full_cal")
            await pilot.pause(0.12)
            await pilot.press("alt+2")
            await pilot.pause(0.12)
            dd = app.query_one("#n1_dropdown", TopDropdown)
            f_dd = app.focused
            dd_on_full_cal = (
                dd.has_class("-open"),
                bool(f_dd is not None and dd in f_dd.ancestors),
            )
            await pilot.press("escape")
            await pilot.pause(0.1)

            # 5) Patch CDFX subview open & close never strands focus on 0x0 widget
            app.action_show_screen("patch")
            await pilot.pause(0.15)
            app.action_open_cdfx_import()
            await pilot.pause(0.15)
            f_cdfx = app.focused
            cdfx_panel = app.query_one("#cdfx_import_panel")
            cdfx_open = (
                getattr(f_cdfx, "id", None),
                f_cdfx.region.area if f_cdfx else 0,
                bool(f_cdfx is not None and (f_cdfx is cdfx_panel or cdfx_panel in f_cdfx.ancestors)),
            )
            app._set_patch_cdfx_mode(False)
            await pilot.pause(0.15)
            f_cdfx_closed = app.focused
            cdfx_closed = (
                getattr(f_cdfx_closed, "id", None),
                f_cdfx_closed.region.area if f_cdfx_closed else 0,
            )

            return (
                empty_landings,
                loaded_ws,
                after_dd_esc,
                subview_landings,
                dd_on_full_cal,
                cdfx_open,
                cdfx_closed,
            )

    (
        empty_landings,
        loaded_ws,
        after_dd_esc,
        subview_landings,
        dd_on_full_cal,
        cdfx_open,
        cdfx_closed,
    ) = asyncio.run(_drive())

    assert empty_landings["startup"][0] == "EmptyStatePanel" and empty_landings["startup"][2] > 0, empty_landings
    for key in ("workspace", "map", "issues", "checks"):
        cls_name, wid, area, is_rail = empty_landings[key]
        assert cls_name == "EmptyStatePanel" and area > 0 and not is_rail, (key, empty_landings[key])
    assert loaded_ws[0] == "files_list" and loaded_ws[1] > 0, loaded_ws
    assert after_dd_esc[2] > 0 and not after_dd_esc[3] and not str(after_dd_esc[1]).startswith("n1_grp_"), (
        after_dd_esc
    )
    for mode, (cls_name, wid, area, in_panel, is_inp) in subview_landings.items():
        assert area > 0 and in_panel, f"{mode} stranded focus: {(cls_name, wid, area, in_panel)}"
        assert not is_inp, f"{mode} landed on Input {wid}, shadowing single-key bindings"
        if mode != "images":
            assert wid not in ("diff_report_button", "diff_compare_button"), (mode, wid)
    assert dd_on_full_cal == (True, True), f"Alt+2 dropdown stolen on full_cal: {dd_on_full_cal}"
    assert cdfx_open[1] > 0 and cdfx_open[2] is True, f"CDFX open focus leak: {cdfx_open}"
    assert cdfx_closed[1] > 0, f"CDFX close focus leak: {cdfx_closed}"


def test_r_u1_10_dual_channel_focus_visible_delta_and_mac_controls(tmp_path: Path, monkeypatch) -> None:
    """R-U1.10: Dual-channel focus cues produce non-zero compositor delta across all
    previously failing TUI-RUN-FOC-02 targets (loaded and empty), preserve RegionRow
    entropy foreground hue, fix #mac_page_controls to 1 horizontal row with all 3 buttons
    visible, and pass tui_audit.check_focus_and_tab with 0 FOC-01/FOC-02 errors."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    tui_audit = _load_tui_audit()

    async def _check_delta(app: S19TuiApp, pilot, widget) -> tuple[bool, tuple[int, int, int] | None, tuple[int, int, int] | None]:
        app.set_focus(None)
        await pilot.pause(0.04)
        unfocused = _widget_strips(app, widget)
        fg_unfocused = _first_fg_rgb(app, widget)
        widget.focus()
        await pilot.pause(0.04)
        focused = _widget_strips(app, widget)
        fg_focused = _first_fg_rgb(app, widget)
        return focused != unfocused, fg_unfocused, fg_focused

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path / "foc_vis")
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.2)

            # 1) Empty screens audit + EmptyStatePanel visible focus delta
            empty_foc_findings = {}
            empty_deltas = {}
            for key in ("workspace", "map", "issues", "checks"):
                app.action_show_screen(key)
                await pilot.pause(0.14)
                win = app.query_one(f"#{S19TuiApp.SCREEN_CONTAINER_IDS[key]}")
                ep = next(w for w in win.query(EmptyStatePanel) if w.region.area > 0)
                d, _, _ = await _check_delta(app, pilot, ep)
                empty_deltas[key] = d
                if tui_audit is not None:
                    findings = await tui_audit.check_focus_and_tab(
                        app, pilot, "136x48", max_tabs=12, max_delta_samples=12
                    )
                    empty_foc_findings[key] = [(x.rule, x.target) for x in findings if "FOC" in x.rule]
                else:
                    empty_foc_findings[key] = []

            # 2) Load case_04_bad_checksums (.s19 + .a2l) so IssueRow mounts (E3 F10)
            case4 = REPO_ROOT / "examples" / "case_04_bad_checksums"
            app.load_from_path(case4 / "firmware.s19")
            await _wait_idle(app, pilot)
            app.load_a2l_from_path(case4 / "firmware.a2l")
            await _wait_idle(app, pilot)
            assert app.current_a2l_data is not None

            app.action_show_screen("issues")
            await pilot.pause(0.15)
            issue_rows = list(app.query(".issue-row"))
            assert len(issue_rows) >= 1, "case_04 .s19+.a2l must mount at least 1 IssueRow"
            issue_row_delta, _, _ = await _check_delta(app, pilot, issue_rows[0])
            issues_grp_delta, _, _ = await _check_delta(app, pilot, app.query_one("#validation_issues_groups"))

            # 3) Load case_01_basic_valid (.s19 + .a2l) for full 12-screen + subview_full_cal sweep
            case1 = REPO_ROOT / "examples" / "case_01_basic_valid"
            app.load_from_path(case1 / "firmware.s19")
            await _wait_idle(app, pilot)
            app.load_a2l_from_path(case1 / "firmware.a2l")
            await _wait_idle(app, pilot)
            assert app.current_a2l_data is not None

            # Direct delta checks for key widgets & RegionRow entropy fg hue preservation
            direct_deltas = {}
            app.action_show_screen("map")
            await pilot.pause(0.14)
            rr = list(app.query(".map-region-row"))[0]
            # Wait for the map's deferred auto-focus to settle (LLR-116.5 / the
            # post-layout re-assert hook) before measuring the focus delta: the
            # row is focused while its region is still 0, and the re-assert can
            # re-focus it after a blur that lands in that window. Under a
            # starved event loop the fixed 0.14 s pause is not enough, so the
            # blur in ``_check_delta`` is undone and the capture is focused on
            # both sides (no delta).
            await wait_until(
                pilot,
                lambda: rr.region.area > 0,
                f"map region row never laid out (region={rr.region})",
            )
            await pilot.pause()
            rr_delta, rr_fg_u, rr_fg_f = await _check_delta(app, pilot, rr)
            direct_deltas["RegionRow"] = rr_delta
            mmp_d, _, _ = await _check_delta(app, pilot, app.query_one("#memory_map_panel"))
            direct_deltas["#memory_map_panel"] = mmp_d

            app.action_show_screen("mac")
            await pilot.pause(0.14)
            mac_bar = app.query_one("#mac_page_controls")
            mac_bar_reg = mac_bar.region
            mac_btns = {}
            for bid in ("mac_page_prev_button", "mac_page_next_button", "mac_legend_button"):
                b = app.query_one(f"#{bid}", Button)
                bd, _, _ = await _check_delta(app, pilot, b)
                mac_btns[bid] = (b.region, bd)
            ml_d, _, _ = await _check_delta(app, pilot, app.query_one("#mac_records_list"))
            direct_deltas["#mac_records_list"] = ml_d

            for skey, wid in (
                ("workspace", "#hex_scroll"),
                ("workspace", "#a2l_scroll"),
                ("a2l", "#alt_hex_scroll"),
                ("mac", "#mac_hex_scroll"),
                ("patch", "#patch_editor_panel"),
                ("patch", "#patch_sheet_body"),
                ("check_editor", "#check_editor_panel"),
                ("flow", "#flow_panel"),
                ("flow_execution", "#fx_panel"),
                ("checks", "#checks_grouped"),
            ):
                app.action_show_screen(skey)
                await pilot.pause(0.12)
                w = app.query_one(wid)
                d, _, _ = await _check_delta(app, pilot, w)
                direct_deltas[wid] = d

            # Pairwise-distinct tab-chip states (4/4: unfocused, focused, selected, focused+selected, E5-3)
            app.action_show_screen("check_editor")
            await pilot.pause(0.12)
            chip = app.query_one("#check_tab_json", Button)
            app.query_one("#check_tab_fields", Button).press()
            await pilot.pause(0.06)
            app.set_focus(None)
            await pilot.pause(0.04)
            chip_u = _widget_strips(app, chip)
            chip.focus()
            await pilot.pause(0.04)
            chip_f = _widget_strips(app, chip)
            chip.press()
            await pilot.pause(0.06)
            app.set_focus(None)
            await pilot.pause(0.04)
            chip_s = _widget_strips(app, chip)
            chip.focus()
            await pilot.pause(0.04)
            chip_fs = _widget_strips(app, chip)
            chip_states_distinct = len({tuple(chip_u), tuple(chip_f), tuple(chip_s), tuple(chip_fs)})

            # Full tui_audit.check_focus_and_tab sweep across all 12 screens + subview_full_cal
            audit_findings = {}
            if tui_audit is not None:
                for key in S19TuiApp.SCREEN_CONTAINER_IDS:
                    app.action_show_screen(key)
                    await pilot.pause(0.14)
                    findings = await tui_audit.check_focus_and_tab(
                        app, pilot, "136x48", max_tabs=20, max_delta_samples=20
                    )
                    focs = [(x.rule, x.target) for x in findings if "FOC" in x.rule]
                    if focs:
                        audit_findings[key] = focs

                app.action_show_screen("diff")
                await pilot.pause(0.12)
                app._set_diff_hub_mode("full_cal")
                await pilot.pause(0.15)
                findings = await tui_audit.check_focus_and_tab(
                    app, pilot, "136x48", max_tabs=20, max_delta_samples=20
                )
                focs = [(x.rule, x.target) for x in findings if "FOC" in x.rule]
                if focs:
                    audit_findings["subview_full_cal"] = focs

            return (
                empty_deltas,
                empty_foc_findings,
                issue_row_delta,
                issues_grp_delta,
                direct_deltas,
                rr_fg_u,
                rr_fg_f,
                mac_bar_reg,
                mac_btns,
                chip_states_distinct,
                audit_findings,
            )

    (
        empty_deltas,
        empty_focs,
        issue_row_d,
        issues_grp_d,
        direct_deltas,
        rr_fg_u,
        rr_fg_f,
        mac_bar_reg,
        mac_btns,
        chip_states_distinct,
        audit_findings,
    ) = asyncio.run(_drive())

    assert all(empty_deltas.values()), f"EmptyStatePanel focus delta missing: {empty_deltas}"
    assert all(v == [] for v in empty_focs.values()), f"Empty screen FOC findings: {empty_focs}"
    assert issue_row_d is True, "IssueRow focus delta missing"
    assert issues_grp_d is True, "#validation_issues_groups focus delta missing"
    assert all(direct_deltas.values()), f"Direct focus deltas failed: {direct_deltas}"
    assert rr_fg_u is not None and rr_fg_f == rr_fg_u, (
        f"RegionRow entropy foreground hue altered on focus: unfocused={rr_fg_u}, focused={rr_fg_f}"
    )
    assert mac_bar_reg.height == 1, f"#mac_page_controls must be 1 row tall: {mac_bar_reg}"
    for bid, (reg, delta) in mac_btns.items():
        assert reg.height == 1 and reg.y == mac_bar_reg.y and delta is True, (bid, reg, delta)
    assert chip_states_distinct == 4, (
        f"#check_tab_json must keep 4/4 pairwise-distinct states, got {chip_states_distinct}"
    )
    assert audit_findings == {}, f"tui_audit found FOC-01/FOC-02 errors: {audit_findings}"


def test_r_u1_11_css_append_only_c7_c17_and_zero_new_attrs() -> None:
    """R-U1.11: styles.tcss appends strictly after Inc 1 (648d4f1d6) with 0 raw hexes;
    top_menu.py stays C-7 pure and scrubs 7-bit/8-bit CSI, OSC, C0/DEL/C1 in compact 80-col
    mode; navigation.py adds 0 new self.* attributes."""
    # 1) CSS append-only vs Inc 1 commit 648d4f1d6 + 0 raw hex literals in Inc 2 block
    styles_text = (REPO_ROOT / "s19_app" / "tui" / "styles.tcss").read_text(encoding="utf-8")
    inc1_prefix = subprocess.run(
        ["git", "show", "648d4f1d6:s19_app/tui/styles.tcss"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.replace("\r\n", "\n").rstrip()
    cur_norm = styles_text.replace("\r\n", "\n")
    assert cur_norm.startswith(inc1_prefix), "styles.tcss must append strictly after Inc 1 prefix"
    appended = cur_norm[len(inc1_prefix):]
    assert not re.search(r"#[0-9a-fA-F]{6}\b", appended), f"new raw hex in Inc 2 CSS: {appended}"

    # 2) top_menu.py C-7 purity (no engine/service imports, no raw hex literals)
    tm_src = (REPO_ROOT / "s19_app" / "tui" / "top_menu.py").read_text(encoding="utf-8")
    assert not re.search(r"#[0-9a-fA-F]{6}\b", tm_src), "top_menu.py must contain zero raw hex literals"
    tree = ast.parse(tm_src)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            assert "services" not in node.module and "core" not in node.module and "hexfile" not in node.module, (
                f"C-7 violation in top_menu.py import: {node.module}"
            )
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert "s19_app" not in alias.name, f"C-7 violation in top_menu.py import: {alias.name}"

    # 3) Hardened C-17 scrubbing (7-bit CSI, 8-bit C1 CSI \x9b, BEL/ST OSC, DEL \x7f, C1)
    hostile = "\x9b31m\x1b]0;evil\x07\x1b[1mOpen patches/\x7f\x85"
    scrubbed = _scrub_plain(hostile)
    assert not _CTRL_RE.search(scrubbed), f"_scrub_plain leaked control chars: {scrubbed!r}"
    assert scrubbed == "Open patches/", f"unexpected _scrub_plain output: {scrubbed!r}"
    st_osc = "\x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\"
    assert _scrub_plain(st_osc) == "click", f"ST-terminated OSC leaked: {_scrub_plain(st_osc)!r}"

    class _CompactHost(App):
        def compose(self) -> ComposeResult:
            yield TopMenuBar(id="n1_menubar")

    async def _drive_c17():
        app = _CompactHost()
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(0.05)
            bar = app.query_one("#n1_menubar", TopMenuBar)
            bar.sync(
                "mac",
                None,
                badges={"mac": "\x9b31m2 recs\x07"},
                folder_label="\x1b[31m\x1b]0;x\x07Open patches/\x7f",
                subview="\x9b32m[red]x[/]\x07",
            )
            await pilot.pause(0.05)
            crumb_rows = _painted_rows(app, bar.query_one("#n1_crumb", Static))
            folder_lbl = str(bar.query_one("#n1_folder", Button).label)
            folder_rows = _painted_rows(app, bar.query_one("#n1_folder", Button))
            return crumb_rows, folder_lbl, folder_rows

    crumb_rows, folder_lbl, folder_rows = asyncio.run(_drive_c17())
    assert crumb_rows and not _CTRL_RE.search(crumb_rows[0]), f"crumb leaked ctrl: {crumb_rows!r}"
    assert "[red]x[/]" in crumb_rows[0], crumb_rows
    assert folder_lbl == "patches/", f"scrubbed compact folder chip failed: {folder_lbl!r}"
    assert folder_rows and not _CTRL_RE.search(folder_rows[0]), folder_rows

    # 4) Zero new self.* attributes added in navigation.py vs base 648d4f1d6 (TC-B100-09)
    base_nav = subprocess.run(
        ["git", "show", "648d4f1d6:s19_app/tui/app/navigation.py"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    cur_nav = (REPO_ROOT / "s19_app" / "tui" / "app" / "navigation.py").read_text(encoding="utf-8")
    added_attrs = _self_attr_assignments(cur_nav) - _self_attr_assignments(base_nav)
    assert added_attrs == set(), f"Inc 2 added forbidden self.* attributes in navigation.py: {sorted(added_attrs)}"
