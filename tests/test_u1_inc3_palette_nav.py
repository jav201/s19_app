"""Batch U1 Inc 3 tests — Unified Palette (Ctrl+K/Ctrl+P), N1 Menu Reconciliation,
Reports Hub Esc & Search-Esc Focus Return (R-U1.12..R-U1.17)."""
from __future__ import annotations

import ast
import asyncio
import json
import re
import subprocess
from pathlib import Path

from rich.cells import cell_len
from textual.app import App
from textual.command import CommandPalette
from textual.widgets import Button, Input, ListView, Static

from s19_app.tui.app import S19TuiApp
from s19_app.tui.command_bar import CommandBar
from s19_app.tui.os_clipboard_input import OsClipboardInput
from s19_app.tui.screens import ConfirmQuestionScreen, OperationsScreen, SaveProjectScreen
from s19_app.tui.top_menu import (
    ALL_SCREENS,
    NAV_GROUP_ACTIONS,
    NAV_GROUPS,
    TopDropdown,
    TopMenuBar,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
_BASE_COMMIT = "18dd2b503"
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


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


def test_r_u1_12_unified_palette_ctrl_k_and_ctrl_p_no_second_modal(
    tmp_path: Path, monkeypatch
) -> None:
    """R-U1.12/1: Ctrl+K and Ctrl+P open the exact same unified #command_palette
    (OsClipboardInput with Ctrl+A), never pushing Textual's 2nd CommandPalette modal,
    while staying inert under LoadDialog, ConfirmQuestionScreen, and SaveProjectScreen."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    assert S19TuiApp.ENABLE_COMMAND_PALETTE is True

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.15)
            case1 = REPO_ROOT / "examples" / "case_01_basic_valid"
            app.load_from_path(case1 / "firmware.s19")
            await _wait_idle(app, pilot)

            bar = app.query_one(CommandBar)

            # 1) Ctrl+K opens unified CommandBar with OsClipboardInput & Ctrl+A
            await pilot.press("ctrl+k")
            await pilot.pause(0.08)
            k_open = bar.palette_is_open
            k_stack = len(app.screen_stack)
            k_focused = app.focused
            k_is_os_clip = isinstance(k_focused, OsClipboardInput)
            k_focused_id = getattr(k_focused, "id", None)
            await pilot.press("a", "2", "l")
            await pilot.pause(0.05)
            await pilot.press("ctrl+a")
            await pilot.pause(0.05)
            inp = app.query_one("#palette_input", OsClipboardInput)
            k_sel = (inp.value, inp.selection.start, inp.selection.end)

            await pilot.press("escape")
            await pilot.pause(0.08)
            after_esc_open = bar.palette_is_open

            # 2) Ctrl+P on default screen opens exact same #command_palette (no 2nd modal)
            await pilot.press("ctrl+p")
            await pilot.pause(0.08)
            p_open = bar.palette_is_open
            p_stack = len(app.screen_stack)
            p_textual_pal = CommandPalette.is_open(app)
            p_focused_id = getattr(app.focused, "id", None)
            await pilot.press("escape")
            await pilot.pause(0.08)

            # 3) Ctrl+P while non-palette Input (#search_input) holds focus opens unified palette
            app.query_one("#search_input", Input).focus()
            await pilot.pause(0.05)
            await pilot.press("ctrl+p")
            await pilot.pause(0.08)
            p_from_search = (
                bar.palette_is_open,
                len(app.screen_stack),
                CommandPalette.is_open(app),
                getattr(app.focused, "id", None),
            )
            await pilot.press("escape")
            await pilot.pause(0.08)

            # 4) Inertness under 3 modals: LoadDialog, ConfirmQuestionScreen, SaveProjectScreen
            modal_results: dict[str, dict[str, object]] = {}

            # 4a) LoadDialog (ctrl+l)
            await pilot.press("ctrl+l")
            await pilot.pause(0.15)
            load_modal_name = type(app.screen).__name__
            await pilot.press("ctrl+k")
            await pilot.pause(0.08)
            load_k = (len(app.screen_stack), bar.palette_is_open)
            await pilot.press("ctrl+p")
            await pilot.pause(0.08)
            load_p = (len(app.screen_stack), bar.palette_is_open, CommandPalette.is_open(app))
            modal_results["LoadDialog"] = {
                "screen": load_modal_name,
                "ctrl+k": load_k,
                "ctrl+p": load_p,
            }
            await pilot.press("escape")
            await pilot.pause(0.12)

            # 4b) ConfirmQuestionScreen (q)
            await pilot.press("q")
            await pilot.pause(0.12)
            confirm_is_cls = isinstance(app.screen, ConfirmQuestionScreen)
            await pilot.press("ctrl+k")
            await pilot.pause(0.08)
            confirm_k = (len(app.screen_stack), bar.palette_is_open)
            await pilot.press("ctrl+p")
            await pilot.pause(0.08)
            confirm_p = (len(app.screen_stack), bar.palette_is_open, CommandPalette.is_open(app))
            modal_results["ConfirmQuestionScreen"] = {
                "is_cls": confirm_is_cls,
                "ctrl+k": confirm_k,
                "ctrl+p": confirm_p,
            }
            await pilot.press("escape")
            await pilot.pause(0.12)

            # 4c) SaveProjectScreen (ctrl+s)
            await pilot.press("ctrl+s")
            await pilot.pause(0.15)
            save_is_cls = isinstance(app.screen, SaveProjectScreen)
            await pilot.press("ctrl+k")
            await pilot.pause(0.08)
            save_k = (len(app.screen_stack), bar.palette_is_open)
            await pilot.press("ctrl+p")
            await pilot.pause(0.08)
            save_p = (len(app.screen_stack), bar.palette_is_open, CommandPalette.is_open(app))
            modal_results["SaveProjectScreen"] = {
                "is_cls": save_is_cls,
                "ctrl+k": save_k,
                "ctrl+p": save_p,
            }
            await pilot.press("escape")
            await pilot.pause(0.1)

            return (
                k_open,
                k_stack,
                k_is_os_clip,
                k_focused_id,
                k_sel,
                after_esc_open,
                p_open,
                p_stack,
                p_textual_pal,
                p_focused_id,
                p_from_search,
                modal_results,
            )

    (
        k_open,
        k_stack,
        k_is_os_clip,
        k_focused_id,
        k_sel,
        after_esc_open,
        p_open,
        p_stack,
        p_textual_pal,
        p_focused_id,
        p_from_search,
        modal_results,
    ) = asyncio.run(_drive())

    assert k_open is True and k_stack == 1
    assert k_is_os_clip is True and k_focused_id == "palette_input"
    assert k_sel == ("a2l", 0, 3), f"Ctrl+A must select all in #palette_input: {k_sel}"
    assert after_esc_open is False, "Escape must dismiss #command_palette"

    assert p_open is True, "Ctrl+P must open the unified #command_palette"
    assert p_stack == 1, f"Ctrl+P must NOT push Textual's 2nd modal: stack={p_stack}"
    assert p_textual_pal is False, "Textual stock CommandPalette must stay closed"
    assert p_focused_id == "palette_input"
    assert p_from_search == (True, 1, False, "palette_input"), p_from_search

    assert "Load" in str(modal_results["LoadDialog"]["screen"]), modal_results
    assert modal_results["LoadDialog"]["ctrl+k"] == (2, False), modal_results
    assert modal_results["LoadDialog"]["ctrl+p"] == (2, False, False), modal_results

    assert modal_results["ConfirmQuestionScreen"]["is_cls"] is True, modal_results
    assert modal_results["ConfirmQuestionScreen"]["ctrl+k"] == (2, False), modal_results
    assert modal_results["ConfirmQuestionScreen"]["ctrl+p"] == (2, False, False), modal_results

    assert modal_results["SaveProjectScreen"]["is_cls"] is True, modal_results
    assert modal_results["SaveProjectScreen"]["ctrl+k"] == (2, False), modal_results
    assert modal_results["SaveProjectScreen"]["ctrl+p"] == (2, False, False), modal_results


def test_r_u1_13_palette_fuzzy_arrows_empty_state_and_esc_dismiss(
    tmp_path: Path, monkeypatch
) -> None:
    """R-U1.13/1: Fuzzy ranking (exact/prefix/substring ahead of looser fuzzy),
    Down/Up single-stepping + wrap from #palette_input & #palette_list, visual row-0
    highlight after filter, whitespace & C-17 hostile query safety, honest empty state,
    and Esc dismiss (focused AND unfocused palette) restoring visible focus without
    collapsing #status_log_drawer."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.15)
            bar = app.query_one(CommandBar)
            lv = bar.query_one("#palette_list", ListView)
            inp = bar.query_one("#palette_input", OsClipboardInput)

            # 1) Fuzzy subsequence "flc" -> includes "Full Cal Set Compare" & highlights row 0
            await pilot.press("ctrl+k")
            await pilot.pause(0.08)
            inp.value = "flc"
            await pilot.pause(0.1)
            flc_labels = bar.visible_palette_labels()
            flc_nodes = [(n.highlighted, getattr(n, "data", None)) for n in lv.children]
            flc_idx = lv.index

            # 2) Tiered ranking checks (E5-1):
            # 2a) "load" -> exact hit "Load" ahead of substring hit "Unload all"
            inp.value = "load"
            await pilot.pause(0.1)
            load_labels = bar.visible_palette_labels()

            # 2b) "map" -> mixed substring ("Memory Map") + non-substring fuzzy ("MAC Compare")
            inp.value = "map"
            await pilot.pause(0.1)
            map_labels = bar.visible_palette_labels()

            # 2c) Reopen after non-empty query + immediate same-tick down must not be wiped (E5-2)
            bar.close_palette()
            bar.open_palette()
            await pilot.press("down")
            await pilot.pause(0.1)
            reopen_same_tick_idx = lv.index

            # 2d) "a2l" -> prefix hits ("A2L Explorer", "A2L Compare") ahead of substring ("Dump A2L JSON")
            inp.value = "a2l"
            await pilot.pause(0.1)
            a2l_labels = bar.visible_palette_labels()
            a2l_idx0 = lv.index
            a2l_hl0 = [n.highlighted for n in lv.children]

            # 2a) Down/Up single-step + wrap from #palette_input
            await pilot.press("down")
            await pilot.pause(0.05)
            idx_after_d1 = lv.index
            await pilot.press("down")
            await pilot.pause(0.05)
            idx_after_d2 = lv.index
            await pilot.press("up")
            await pilot.pause(0.05)
            idx_after_u1 = lv.index
            # Step up past 0 -> wraps to last entry
            await pilot.press("up")
            await pilot.pause(0.05)
            await pilot.press("up")
            await pilot.pause(0.05)
            idx_wrapped = lv.index

            # 2b) Down/Up single-step from #palette_list focus (guards against +2 double-stepping, F9)
            lv.focus()
            await pilot.pause(0.05)
            lv.index = 0
            await pilot.pause(0.05)
            await pilot.press("down")
            await pilot.pause(0.05)
            list_foc_d1 = lv.index
            await pilot.press("up")
            await pilot.pause(0.05)
            list_foc_u1 = lv.index

            # 2c) Advance to index 1 from #palette_input and press Enter -> dispatches visible[1]
            inp.focus()
            await pilot.pause(0.05)
            inp.value = "a2l"
            await pilot.pause(0.1)
            target_label = bar.visible_palette_labels()[1]
            target_action = bar.visible_palette_actions()[1]
            await pilot.press("down")
            await pilot.pause(0.05)
            dispatched: list[str] = []
            orig_dispatch = bar._dispatch_palette_entry

            def _spy_dispatch(entry):
                dispatched.append(entry.action)
                return orig_dispatch(entry)

            bar._dispatch_palette_entry = _spy_dispatch  # type: ignore[assignment]
            await pilot.press("enter")
            await pilot.pause(0.12)
            bar._dispatch_palette_entry = orig_dispatch  # type: ignore[assignment]
            after_enter_open = bar.palette_is_open
            after_enter_route = (app._active_screen_key, getattr(app, "_diff_hub_mode", None))

            # 3) Whitespace-only query ("   ") returns full palette without crash (F7)
            await pilot.press("ctrl+k")
            await pilot.pause(0.08)
            full_count = len(bar.visible_palette_labels())
            inp.value = "     "
            await pilot.pause(0.08)
            ws_count = len(bar.visible_palette_labels())

            # 4) Hostile C-17 query + zero-match query -> "No matching commands", safe Enter no-op
            inp.value = "[red]\x1b[31m\x07"
            await pilot.pause(0.08)
            hostile_rows = _painted_rows(app, lv)
            inp.value = "zzzz_no_such_cmd_999"
            await pilot.pause(0.08)
            empty_visible = bar.visible_palette_labels()
            empty_rows = _painted_rows(app, lv)
            empty_disabled = [bool(n.disabled) for n in lv.children]
            await pilot.press("down")
            await pilot.press("up")
            await pilot.press("enter")
            await pilot.pause(0.08)
            still_open_after_empty_enter = bar.palette_is_open

            # 5) Esc dismiss from focused #palette_input preserves #status_log_drawer & restores focus
            await pilot.press("escape")
            await pilot.pause(0.08)
            app.action_show_screen("workspace")
            await pilot.pause(0.08)
            await pilot.press("ctrl+j")
            await pilot.pause(0.08)
            drawer = app.query_one("#status_log_drawer")
            drawer_open_before = drawer.has_class("-open")
            await pilot.press("ctrl+k")
            await pilot.pause(0.08)
            dismissed_msgs: list[object] = []
            orig_post = bar.post_message

            def _spy_post(msg):
                if isinstance(msg, CommandBar.PaletteDismissed):
                    dismissed_msgs.append(msg)
                return orig_post(msg)

            bar.post_message = _spy_post  # type: ignore[assignment]
            await pilot.press("escape")
            await pilot.pause(0.08)
            bar.post_message = orig_post  # type: ignore[assignment]
            esc_focused_state = (
                bar.palette_is_open,
                drawer.has_class("-open"),
                getattr(app.focused, "id", None),
                app.focused.region.area if app.focused else 0,
                len(dismissed_msgs),
            )

            # 6) Esc dismiss while #command_palette is open but UNFOCUSED (F5)
            await pilot.press("ctrl+k")
            await pilot.pause(0.08)
            app.set_focus(None)
            await pilot.pause(0.05)
            await pilot.press("escape")
            await pilot.pause(0.08)
            esc_unfocused_state = (
                bar.palette_is_open,
                drawer.has_class("-open"),
                getattr(app.focused, "id", None),
                app.focused.region.area if app.focused else 0,
            )

            return (
                flc_labels,
                flc_nodes,
                flc_idx,
                load_labels,
                map_labels,
                reopen_same_tick_idx,
                a2l_labels,
                a2l_idx0,
                a2l_hl0,
                idx_after_d1,
                idx_after_d2,
                idx_after_u1,
                idx_wrapped,
                list_foc_d1,
                list_foc_u1,
                target_label,
                target_action,
                dispatched,
                after_enter_open,
                after_enter_route,
                full_count,
                ws_count,
                hostile_rows,
                empty_visible,
                empty_rows,
                empty_disabled,
                still_open_after_empty_enter,
                drawer_open_before,
                esc_focused_state,
                esc_unfocused_state,
            )

    (
        flc_labels,
        flc_nodes,
        flc_idx,
        load_labels,
        map_labels,
        reopen_same_tick_idx,
        a2l_labels,
        a2l_idx0,
        a2l_hl0,
        idx_after_d1,
        idx_after_d2,
        idx_after_u1,
        idx_wrapped,
        list_foc_d1,
        list_foc_u1,
        target_label,
        target_action,
        dispatched,
        after_enter_open,
        after_enter_route,
        full_count,
        ws_count,
        hostile_rows,
        empty_visible,
        empty_rows,
        empty_disabled,
        still_open_after_empty_enter,
        drawer_open_before,
        esc_focused_state,
        esc_unfocused_state,
    ) = asyncio.run(_drive())

    assert "Full Cal Set Compare" in flc_labels, f"'flc' must match Full Cal Set Compare: {flc_labels}"
    assert flc_idx == 0 and flc_nodes and flc_nodes[0][0] is True, (flc_idx, flc_nodes)

    # Non-vacuous tiered ranking checks (E5-1):
    # Exact ahead of substring ("load" -> "Load" before "Unload all")
    assert "Load" in load_labels and "Unload all" in load_labels, load_labels
    assert load_labels.index("Load") < load_labels.index("Unload all"), load_labels
    # Substring ahead of non-substring fuzzy ("map" -> "Memory Map" before "MAC Compare")
    non_sub_map = [lbl for lbl in map_labels if "map" not in lbl.lower()]
    assert len(non_sub_map) >= 1 and "MAC Compare" in non_sub_map, map_labels
    assert "Memory Map" in map_labels and map_labels.index("Memory Map") < map_labels.index("MAC Compare"), (
        map_labels
    )
    # Same-tick reopen + down must not be wiped back to 0 by redundant Input.Changed (E5-2)
    assert reopen_same_tick_idx == 1, f"reopen same-tick down was wiped: idx={reopen_same_tick_idx}"
    # Prefix ahead of substring ("a2l" -> "A2L Explorer" / "A2L Compare" before "Dump A2L JSON")
    assert len(a2l_labels) >= 3, f"expected >= 3 'a2l' hits: {a2l_labels}"
    assert "A2L Explorer" in a2l_labels and "A2L Compare" in a2l_labels and "Dump A2L JSON" in a2l_labels, (
        a2l_labels
    )
    assert a2l_labels.index("A2L Explorer") < a2l_labels.index("Dump A2L JSON"), a2l_labels
    assert a2l_labels.index("A2L Compare") < a2l_labels.index("Dump A2L JSON"), a2l_labels
    assert a2l_idx0 == 0 and a2l_hl0 and a2l_hl0[0] is True, (a2l_idx0, a2l_hl0)

    assert idx_after_d1 == 1 and idx_after_d2 == 2 and idx_after_u1 == 1, (
        idx_after_d1,
        idx_after_d2,
        idx_after_u1,
    )
    assert idx_wrapped == len(a2l_labels) - 1, (idx_wrapped, len(a2l_labels))
    assert list_foc_d1 == 1 and list_foc_u1 == 0, (
        f"#palette_list focus must single-step (no +2 double step): d1={list_foc_d1}, u1={list_foc_u1}"
    )

    assert dispatched == [target_action], (
        f"Enter must dispatch highlighted index 1 ({target_label!r} -> {target_action!r}), got {dispatched}"
    )
    assert after_enter_open is False
    assert after_enter_route == ("diff", "a2l"), f"expected real navigation to diff/a2l, got {after_enter_route}"

    assert ws_count == full_count and full_count >= 40, (ws_count, full_count)
    hostile_blob = "\n".join(hostile_rows)
    assert "No matching commands" in hostile_blob and not _CTRL_RE.search(hostile_blob), hostile_rows
    assert empty_visible == []
    assert "No matching commands" in "\n".join(empty_rows), empty_rows
    assert empty_disabled == [True], empty_disabled
    assert still_open_after_empty_enter is True, "Enter on empty state must be a safe no-op"

    assert drawer_open_before is True
    assert esc_focused_state[0] is False and esc_focused_state[1] is True, esc_focused_state
    assert esc_focused_state[2] not in (None, "palette_input") and esc_focused_state[3] > 0, esc_focused_state
    assert esc_focused_state[4] == 1, (
        f"CommandBar.on_key must post PaletteDismissed on focused Esc, got {esc_focused_state[4]}"
    )

    assert esc_unfocused_state[0] is False and esc_unfocused_state[1] is True, esc_unfocused_state
    assert esc_unfocused_state[2] not in (None, "palette_input") and esc_unfocused_state[3] > 0, esc_unfocused_state


def test_r_u1_14_deduped_palette_labels_and_compare_hub_entries(
    tmp_path: Path, monkeypatch
) -> None:
    """R-U1.14/1: Pairwise-distinct palette labels (disambiguating Page+ (PgDn) /
    Page- (PgUp)), all 38 frozen AT-B78-03 action IDs preserved in exact order, and
    3 Compare Hub entries in EXTRA_PALETTE_ENTRIES dispatching diff modes + breadcrumb."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    frozen = json.loads(
        (REPO_ROOT / "tests" / "goldens" / "batch78" / "at-b78-03-palette-actions.json").read_text(
            encoding="utf-8"
        )
    )
    expected_frozen = frozen if isinstance(frozen, list) else frozen.get("actions", frozen)
    assert len(expected_frozen) == 38

    app = S19TuiApp(base_dir=tmp_path)
    entries = app._build_palette_entries()
    labels = [e.label for e in entries]
    actions = [e.action for e in entries]
    pairs = [(e.label, e.action) for e in entries]

    assert len(labels) == len(set(labels)), (
        f"duplicate palette labels found: {[l for l in labels if labels.count(l) > 1]}"
    )
    assert ("Page+ (PgDn)", "page_down_context") in pairs, pairs
    assert ("Page- (PgUp)", "page_up_context") in pairs, pairs
    assert ("Page+", "page_next_context") in pairs, pairs
    assert ("Page-", "page_prev_context") in pairs, pairs

    expected_compare = {
        ("Full Cal Set Compare", "open_full_cal_compare"),
        ("A2L Compare", "open_a2l_compare"),
        ("MAC Compare", "open_mac_compare"),
    }
    assert expected_compare.issubset(set(S19TuiApp.EXTRA_PALETTE_ENTRIES)), S19TuiApp.EXTRA_PALETTE_ENTRIES

    live_deltas = {
        "show_screen('check_editor')",
        "show_screen('flow_execution')",
        "a2l_describe_tag",
        "confirm_attention",
        "open_cdfx_import",
        "open_reports_hub",
        "open_full_cal_compare",
        "open_a2l_compare",
        "open_mac_compare",
        # R-CHIP-001.20 (CI-green inc-3): `Open project folder`, a live-only
        # delta; the frozen artifact is not regenerated.
        "open_project_folder",
        # inc-3 F-4: keyboard palette route for `#n1_folder` chip windows.
        "open_screen_folder",
    }
    # each live-only delta is a palette member, so a delta dropped from the
    # palette is reported instead of being filtered out unseen
    assert sorted(live_deltas - set(actions)) == [], (
        f"live-only deltas missing from the palette: {sorted(live_deltas - set(actions))}"
    )
    # B1 Inc 2 (R-TB1.9, E3 F-3): self-referential `focus_palette` is excluded from the
    # live palette while keeping the frozen 38-row artifact byte-untouched on disk.
    live_exclusions = {"focus_palette"}
    assert live_exclusions.issubset(set(expected_frozen)), expected_frozen
    assert not (live_exclusions & set(actions)), f"excluded self-entry leaked into palette: {actions}"
    expected_pre = [a for a in expected_frozen if a not in live_exclusions]
    observed_pre = [a for a in actions if a not in live_deltas]
    assert observed_pre == expected_pre, (
        f"frozen action IDs drifted: missing={set(expected_pre)-set(observed_pre)}, "
        f"extra={set(observed_pre)-set(expected_pre)}"
    )

    async def _drive():
        live_app = S19TuiApp(base_dir=tmp_path)
        async with live_app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.15)
            bar = live_app.query_one(CommandBar)
            inp = bar.query_one("#palette_input", OsClipboardInput)
            crumb = live_app.query_one("#n1_crumb", Static)
            results: dict[str, tuple[str, str, bool, str]] = {}

            for query, mode, panel_id in (
                ("Full Cal Set Compare", "full_cal", "#full_cal_compare_panel"),
                ("A2L Compare", "a2l", "#a2l_compare_panel"),
                ("MAC Compare", "mac", "#mac_compare_panel"),
            ):
                await pilot.press("ctrl+k")
                await pilot.pause(0.06)
                inp.value = query
                await pilot.pause(0.08)
                await pilot.press("enter")
                await pilot.pause(0.12)
                panel = live_app.query_one(panel_id)
                crumb_text = "".join(_painted_rows(live_app, crumb))
                results[mode] = (
                    live_app._active_screen_key,
                    live_app._diff_hub_mode,
                    not panel.has_class("hidden") and panel.region.area > 0,
                    crumb_text,
                )
            return results

    results = asyncio.run(_drive())
    assert results["full_cal"][0] == "diff" and results["full_cal"][1] == "full_cal"
    assert results["full_cal"][2] is True and "Full Cal" in results["full_cal"][3], results["full_cal"]
    assert results["a2l"][0] == "diff" and results["a2l"][1] == "a2l"
    assert results["a2l"][2] is True and "A2L" in results["a2l"][3], results["a2l"]
    assert results["mac"][0] == "diff" and results["mac"][1] == "mac"
    assert results["mac"][2] is True and "MAC" in results["mac"][3], results["mac"]


def test_r_u1_15_reconciled_n1_dropdown_actions_and_taxonomy_parity(
    tmp_path: Path, monkeypatch
) -> None:
    """R-U1.15/1: NAV_GROUPS stays strictly 1:1 with SCREEN_CONTAINER_IDS;
    NAV_GROUP_ACTIONS exposes reports_hub, split_join, operations, viewer_settings,
    import_cdfx, full_cal_compare with 1-cell glyphs; each new dropdown action opens
    its live surface (with image loaded for Operations, F4); 80x24 dropdown fits viewport."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    assert {sc.key for sc in ALL_SCREENS} == set(S19TuiApp.SCREEN_CONTAINER_IDS.keys())
    assert len(ALL_SCREENS) == 12
    assert len(NAV_GROUPS) == 4

    by_id = {act.action_id: act for act in NAV_GROUP_ACTIONS}
    expected_groups = {
        "full_cal_compare": "inspect",
        "import_cdfx": "calibrate",
        "split_join": "calibrate",
        "operations": "work",
        "viewer_settings": "work",
        "reports_hub": "flows",
    }
    assert set(expected_groups).issubset(set(by_id)), f"missing NAV_GROUP_ACTIONS: {set(expected_groups) - set(by_id)}"
    for aid, grp in expected_groups.items():
        act = by_id[aid]
        assert act.group == grp, (aid, act.group, grp)
        assert cell_len(act.glyph) == 1, f"glyph for {aid} must be 1 cell: {act.glyph!r}"
        assert ord(act.glyph) != 0x2699, "use pure geometric 1-cell glyph instead of Emoji=Yes U+2699"

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.15)

            # Unloaded Operations refuses cleanly without pushing OperationsScreen (F4)
            await pilot.press("alt+1")
            await pilot.pause(0.06)
            app.query_one("#n1_act_operations", Button).press()
            await pilot.pause(0.1)
            unloaded_ops_stack = len(app.screen_stack)

            # Load firmware.s19 so OperationsScreen opens cleanly (F4)
            case1 = REPO_ROOT / "examples" / "case_01_basic_valid"
            app.load_from_path(case1 / "firmware.s19")
            await _wait_idle(app, pilot)

            # 1) Operations (Work -> #n1_act_operations)
            await pilot.press("alt+1")
            await pilot.pause(0.06)
            app.query_one("#n1_act_operations", Button).press()
            await pilot.pause(0.12)
            ops_is_modal = isinstance(app.screen, OperationsScreen)
            await pilot.press("escape")
            await pilot.pause(0.1)

            # 2) Viewer settings (Work -> #n1_act_viewer_settings, promoted to ViewerSettingsScreen R-TB5.10)
            from s19_app.tui.screens import ViewerSettingsScreen

            await pilot.press("alt+1")
            await pilot.pause(0.06)
            app.query_one("#n1_act_viewer_settings", Button).press()
            await pilot.pause(0.1)
            settings_open = isinstance(app.screen, ViewerSettingsScreen)
            await pilot.press("escape")
            await pilot.pause(0.1)

            # 3) Split / Join (Calibrate -> #n1_act_split_join)
            await pilot.press("alt+3")
            await pilot.pause(0.06)
            app.query_one("#n1_act_split_join", Button).press()
            await pilot.pause(0.1)
            split_open = (
                not app.query_one("#screen_split_join").has_class("hidden")
                and app._active_screen_key == "split_join"
            )
            await pilot.press("escape")
            await pilot.pause(0.1)

            # 4) Reports Hub (Flows -> #n1_act_reports_hub)
            await pilot.press("alt+4")
            await pilot.pause(0.06)
            app.query_one("#n1_act_reports_hub", Button).press()
            await pilot.pause(0.1)
            rh_open = not app.query_one("#screen_reports_hub").has_class("hidden")
            return unloaded_ops_stack, ops_is_modal, settings_open, split_open, rh_open

    unloaded_ops_stack, ops_is_modal, settings_open, split_open, rh_open = asyncio.run(_drive())
    assert unloaded_ops_stack == 1, "unloaded Operations must refuse cleanly"
    assert ops_is_modal is True, "#n1_act_operations must open OperationsScreen when image loaded"
    assert settings_open is True, "#n1_act_viewer_settings must open ViewerSettingsScreen"
    assert split_open is True, "#n1_act_split_join must open #screen_split_join"
    assert rh_open is True, "#n1_act_reports_hub must open #screen_reports_hub"

    # 80x24 viewport fit for work (4 items), calibrate (6 items), flows (3 items)
    async def _drive_80():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(0.12)
            dd = app.query_one("#n1_dropdown", TopDropdown)
            fits: dict[str, tuple[int, int, int, int, int]] = {}
            for key, gid in (("alt+1", "work"), ("alt+3", "calibrate"), ("alt+4", "flows")):
                await pilot.press(key)
                await pilot.pause(0.08)
                vis_n = len(
                    [b for b in dd.query(".n1-drop-item") if not b.has_class("n1-hidden")]
                )
                r = dd.region
                fits[gid] = (r.x, r.y, r.x + r.width, r.y + r.height, vis_n)
                await pilot.press("escape")
                await pilot.pause(0.06)
            return fits

    fits = asyncio.run(_drive_80())
    assert fits["work"][4] == 4 and fits["work"][2] <= 80 and fits["work"][3] <= 24, fits
    assert fits["calibrate"][4] == 6 and fits["calibrate"][2] <= 80 and fits["calibrate"][3] <= 24, fits
    assert fits["flows"][4] == 3 and fits["flows"][2] <= 80 and fits["flows"][3] <= 24, fits


def test_r_u1_16_reports_hub_esc_close_and_live_breadcrumbs(
    tmp_path: Path, monkeypatch
) -> None:
    """R-U1.16/1: Reports Hub Esc dismissal & live breadcrumb (preserving R-RPT-HUB.8,
    hiding #n1_folder, Flows active group, dropdown/palette Esc precedence returning
    focus to #rpt_hub_table, Esc from #rpt_hub_dest, drawer preservation), plus
    Split/Join/Export breadcrumb (wide & 80x24 compact) and double-open Esc guard (F3)."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive_wide():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.15)
            crumb = app.query_one("#n1_crumb", Static)
            folder_btn = app.query_one("#n1_folder", Button)
            flows_btn = app.query_one("#n1_grp_flows", Button)
            cal_btn = app.query_one("#n1_grp_calibrate", Button)
            bar = app.query_one(CommandBar)
            drawer = app.query_one("#status_log_drawer")

            # Start on patch (which has Open patches/ folder chip)
            app.action_show_screen("patch")
            await pilot.pause(0.1)
            patch_folder_visible = folder_btn.display

            # 1) Open Reports Hub
            app.action_open_reports_hub()
            await pilot.pause(0.1)
            rh_vis = not app.query_one("#screen_reports_hub").has_class("hidden")
            rh_active_key = app._active_screen_key
            rh_crumb = "".join(_painted_rows(app, crumb))
            rh_flows_active = flows_btn.has_class("-active-grp")
            rh_folder_hidden = not folder_btn.display

            # 2) Open #n1_dropdown over Reports Hub -> Esc closes dropdown FIRST & focus lands on #rpt_hub_table (F6)
            await pilot.press("alt+4")
            await pilot.pause(0.08)
            await pilot.press("escape")
            await pilot.pause(0.08)
            after_dd_esc = (
                not app.query_one("#screen_reports_hub").has_class("hidden"),
                app._n1_open_group,
                getattr(app.focused, "id", None),
                app.focused.region.area if app.focused else 0,
            )

            # 3) Open #command_palette over Reports Hub -> Esc closes palette FIRST & focus lands on #rpt_hub_table
            await pilot.press("ctrl+k")
            await pilot.pause(0.08)
            await pilot.press("escape")
            await pilot.pause(0.08)
            after_pal_esc = (
                not app.query_one("#screen_reports_hub").has_class("hidden"),
                bar.palette_is_open,
                getattr(app.focused, "id", None),
                app.focused.region.area if app.focused else 0,
            )

            # 4) Focus #rpt_hub_dest + open log drawer -> Esc closes Reports Hub, restores Patch + drawer open
            await pilot.press("ctrl+j")
            await pilot.pause(0.06)
            app.query_one("#rpt_hub_dest", Input).focus()
            await pilot.pause(0.06)
            await pilot.press("escape")
            await pilot.pause(0.12)
            after_rh_esc = (
                app.query_one("#screen_reports_hub").has_class("hidden"),
                not app.query_one("#screen_patch").has_class("hidden"),
                "".join(_painted_rows(app, crumb)),
                getattr(app.focused, "id", None),
                app.focused.region.area if app.focused else 0,
                drawer.has_class("-open"),
            )

            # 5) Split / Join / Export: breadcrumb + Calibrate active + double-open Esc regression (F3)
            app.action_open_split_join_export()
            await pilot.pause(0.1)
            sj_crumb = "".join(_painted_rows(app, crumb))
            sj_cal_active = cal_btn.has_class("-active-grp")
            # Invoke a second time while already on split_join (F3 blank-screen wedge guard)
            app.action_open_split_join_export()
            await pilot.pause(0.1)
            await pilot.press("escape")
            await pilot.pause(0.12)
            after_sj_esc = (
                app.query_one("#screen_split_join").has_class("hidden"),
                app._active_screen_key,
                not app.query_one("#screen_patch").has_class("hidden"),
                "".join(_painted_rows(app, crumb)),
            )
            return (
                patch_folder_visible,
                rh_vis,
                rh_active_key,
                rh_crumb,
                rh_flows_active,
                rh_folder_hidden,
                after_dd_esc,
                after_pal_esc,
                after_rh_esc,
                sj_crumb,
                sj_cal_active,
                after_sj_esc,
            )

    (
        patch_folder_visible,
        rh_vis,
        rh_active_key,
        rh_crumb,
        rh_flows_active,
        rh_folder_hidden,
        after_dd_esc,
        after_pal_esc,
        after_rh_esc,
        sj_crumb,
        sj_cal_active,
        after_sj_esc,
    ) = asyncio.run(_drive_wide())

    assert patch_folder_visible is True
    assert rh_vis is True and rh_active_key == "patch"
    assert "Reports Hub" in rh_crumb and "Patch Editor" not in rh_crumb, rh_crumb
    assert rh_flows_active is True
    assert rh_folder_hidden is True, "#n1_folder must hide while Reports Hub is open (F6)"

    assert after_dd_esc[0] is True and after_dd_esc[1] is None, after_dd_esc
    assert after_dd_esc[2] == "rpt_hub_table" and after_dd_esc[3] > 0, after_dd_esc

    assert after_pal_esc[0] is True and after_pal_esc[1] is False, after_pal_esc
    assert after_pal_esc[2] == "rpt_hub_table" and after_pal_esc[3] > 0, after_pal_esc

    assert after_rh_esc[0] is True and after_rh_esc[1] is True, after_rh_esc
    assert "Patch Editor" in after_rh_esc[2], after_rh_esc
    assert after_rh_esc[3] is not None and after_rh_esc[4] > 0, after_rh_esc
    assert after_rh_esc[5] is True, "closing Reports Hub via Esc must NOT collapse #status_log_drawer"

    assert "Split / Join / Export" in sj_crumb and sj_cal_active is True, (sj_crumb, sj_cal_active)
    assert after_sj_esc[0] is True and after_sj_esc[1] == "patch" and after_sj_esc[2] is True, after_sj_esc
    assert "Patch Editor" in after_sj_esc[3], after_sj_esc

    # Compact 80x24 breadcrumb check
    async def _drive_compact():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(0.12)
            crumb = app.query_one("#n1_crumb", Static)
            app.action_open_reports_hub()
            await pilot.pause(0.08)
            c_rh = ("".join(_painted_rows(app, crumb)), crumb.region.width)
            app.action_open_split_join_export()
            await pilot.pause(0.08)
            c_sj = ("".join(_painted_rows(app, crumb)), crumb.region.width)
            return c_rh, c_sj

    c_rh, c_sj = asyncio.run(_drive_compact())
    assert "Reports Hub" in c_rh[0] and c_rh[1] >= 12, c_rh
    assert "Split / Join" in c_sj[0] and c_sj[1] >= 12, c_sj


def test_r_u1_17_search_esc_returns_live_focus_and_law_guards(
    tmp_path: Path, monkeypatch
) -> None:
    """R-U1.17/1: Esc from all 6 _FIND_GOTO_INPUT_IDS (and empty Workspace #search_input)
    returns live visible focus without cascading into key_escape; temporary S19TuiApp.on_key
    in core.py is retired; 0 new self.* attrs in core.py/navigation.py; frozen surfaces &
    command_bar.py/top_menu.py C-7/AST purity preserved."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.15)
            drawer = app.query_one("#status_log_drawer")

            # 1) Empty Workspace Search-Esc -> live visible focus (#empty_state_panel), drawer stays open
            await pilot.press("ctrl+j")
            await pilot.pause(0.06)
            app.query_one("#search_input", Input).focus()
            await pilot.pause(0.05)
            await pilot.press("escape")
            await pilot.pause(0.08)
            empty_ws = (
                getattr(app.focused, "id", None),
                app.focused.region.area if app.focused else 0,
                drawer.has_class("-open"),
            )

            # 2) Loaded image -> test ALL 6 _FIND_GOTO_INPUT_IDS
            case1 = REPO_ROOT / "examples" / "case_01_basic_valid"
            app.load_from_path(case1 / "firmware.s19")
            await _wait_idle(app, pilot)
            app.load_a2l_from_path(case1 / "firmware.a2l")
            await _wait_idle(app, pilot)

            all_six: dict[str, tuple[str | None, int, bool]] = {}
            for scr, inp_id in (
                ("workspace", "search_input"),
                ("workspace", "goto_input"),
                ("a2l", "alt_search_input"),
                ("a2l", "alt_goto_input"),
                ("mac", "mac_search_input"),
                ("mac", "mac_goto_input"),
            ):
                app.action_show_screen(scr)
                await pilot.pause(0.08)
                if not drawer.has_class("-open"):
                    await pilot.press("ctrl+j")
                    await pilot.pause(0.05)
                app.query_one(f"#{inp_id}", Input).focus()
                await pilot.pause(0.05)
                await pilot.press("escape")
                await pilot.pause(0.08)
                all_six[inp_id] = (
                    getattr(app.focused, "id", None),
                    app.focused.region.area if app.focused else 0,
                    drawer.has_class("-open"),
                )
            return empty_ws, all_six

    empty_ws, all_six = asyncio.run(_drive())
    assert empty_ws[0] not in (None, *S19TuiApp._FIND_GOTO_INPUT_IDS) and empty_ws[1] > 0, empty_ws
    assert empty_ws[2] is True, "empty Workspace Search-Esc must NOT collapse #status_log_drawer"

    assert set(all_six.keys()) == set(S19TuiApp._FIND_GOTO_INPUT_IDS)
    for inp_id, (fid, area, drawer_open) in all_six.items():
        assert fid is not None and fid not in S19TuiApp._FIND_GOTO_INPUT_IDS, (inp_id, fid)
        assert area > 0, f"Esc from #{inp_id} landed on zero-area widget {fid!r}"
        assert drawer_open is True, f"Esc from #{inp_id} cascaded into key_escape and closed drawer"

    # 3) Temporary S19TuiApp.on_key in core.py retired
    core_src = (REPO_ROOT / "s19_app" / "tui" / "app" / "core.py").read_text(encoding="utf-8")
    core_tree = ast.parse(core_src)
    s19_cls = next(
        n for n in core_tree.body if isinstance(n, ast.ClassDef) and n.name == "S19TuiApp"
    )
    core_methods = {
        n.name for n in s19_cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert "on_key" not in core_methods, "Inc 1 temporary S19TuiApp.on_key must be retired from core.py"

    # 4) Zero new self.* attributes in core.py and navigation.py vs Inc 2 base (TC-B100-09;
    # B1 Inc 1 R-TB1.1 / E3 F-5 admits Textual's active `theme` reactive in core.py).
    for rel in ("s19_app/tui/app/core.py", "s19_app/tui/app/navigation.py"):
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
        assert added <= allowed, f"Inc 3 added forbidden self.* attributes in {rel}: {sorted(added - allowed)}"

    # 5) Frozen surfaces preserved
    base_core_src = subprocess.run(
        ["git", "show", f"{_BASE_COMMIT}:s19_app/tui/app/core.py"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    base_core_cls = next(
        n for n in ast.parse(base_core_src).body if isinstance(n, ast.ClassDef) and n.name == "S19TuiApp"
    )

    def _class_attr_dump(cls_node: ast.ClassDef, attr: str) -> str:
        for stmt in cls_node.body:
            if isinstance(stmt, ast.Assign):
                for t in stmt.targets:
                    if isinstance(t, ast.Name) and t.id == attr:
                        return ast.dump(stmt.value)
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == attr:
                return ast.dump(stmt.value)
        raise AssertionError(f"missing {attr}")

    for frozen_attr in ("BINDINGS", "SCREEN_CONTAINER_IDS", "_FOCUS_TARGETS"):
        assert _class_attr_dump(s19_cls, frozen_attr) == _class_attr_dump(base_core_cls, frozen_attr), (
            f"frozen S19TuiApp.{frozen_attr} was modified"
        )
    # WINDOW_KEYS preserves 13-window parity (E0 Ruling R2 / Inc 4 R-U1.19 unfroze Workspace U entry)
    from s19_app.tui.window_help import WINDOW_KEYS

    assert set(WINDOW_KEYS) == set(S19TuiApp.SCREEN_CONTAINER_IDS) | {"split_join"}
    assert S19TuiApp.ENABLE_COMMAND_PALETTE is True

    # 6) command_bar.py & top_menu.py C-7 / AST purity
    cb_src = (REPO_ROOT / "s19_app" / "tui" / "command_bar.py").read_text(encoding="utf-8")
    cb_tree = ast.parse(cb_src)
    assert "logger" not in cb_src.lower() and "logging" not in cb_src.lower(), "command_bar.py must not mention logger/logging"
    for node in ast.walk(cb_tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            low = node.name.lower()
            for banned in ("search", "decode", "parse", "address"):
                assert banned not in low, f"banned AST method name {node.name!r} in command_bar.py"
        if isinstance(node, ast.ImportFrom) and node.module:
            for forbidden in ("services", "hexfile", "s19_app.core"):
                assert forbidden not in node.module, f"C-7 import violation in command_bar.py: {node.module}"
    tm_src = (REPO_ROOT / "s19_app" / "tui" / "top_menu.py").read_text(encoding="utf-8")
    assert not re.search(r"#[0-9a-fA-F]{6}\b", tm_src), "top_menu.py must contain zero raw hex literals"
    for node in ast.walk(ast.parse(tm_src)):
        if isinstance(node, ast.ImportFrom) and node.module:
            for forbidden in ("services", "core", "hexfile"):
                assert forbidden not in node.module, f"C-7 import violation in top_menu.py: {node.module}"
