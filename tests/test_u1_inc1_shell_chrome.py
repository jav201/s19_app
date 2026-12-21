"""Batch U1 Inc 1 tests — Variant B Shell Chrome & Collapsible Log Drawer
(R-U1.1, R-U1.2.1, R-U1.2.2, R-U1.2.3, R-U1.3.1, R-U1.3.2, R-U1.4, R-U1.5, R-U1.6)."""
from __future__ import annotations

import ast
import asyncio
import os
import re
import subprocess
from pathlib import Path

from textual.widgets import Button, Header, ProgressBar, TextArea

from s19_app.tui.app import S19TuiApp
from s19_app.tui.window_help import WINDOW_KEYS

REPO_ROOT = Path(__file__).resolve().parents[1]
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


async def _wait_idle(app: S19TuiApp, pilot, max_ticks: int = 80) -> None:
    """Wait until background workers and busy runs finish (eliminates fixed-pause races)."""
    await app.workers.wait_for_complete()
    for _ in range(max_ticks):
        if not app._busy.runs:
            break
        await pilot.pause(0.05)
    await pilot.pause(0.08)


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
            if (
                isinstance(t, ast.Attribute)
                and isinstance(t.value, ast.Name)
                and t.value.id == "self"
            ):
                out.add(t.attr)
    return out


def _painted_rows(app: S19TuiApp, widget) -> list[str]:
    """Read painted compositor rows inside ``widget.region`` (C-32)."""
    reg = widget.region
    if reg.width <= 0 or reg.height <= 0:
        return []
    strips = app.screen._compositor.render_strips(app.screen.size)
    out: list[str] = []
    for y in range(reg.y, min(reg.y + reg.height, len(strips))):
        line = "".join(seg.text for seg in strips[y])
        out.append(line[reg.x : reg.x + reg.width])
    return out


def test_r_u1_1_zero_screen_padding_and_hidden_header(tmp_path: Path, monkeypatch) -> None:
    """R-U1.1: Root Screen has 0 outer padding and redundant Header is hidden so
    #n1_menubar starts at (0, 0) spanning full viewport width and #key_bar reaches
    the bottom edge at both 80x24 and 136x48."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive(size: tuple[int, int]):
        app = S19TuiApp(base_dir=tmp_path / f"w_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            menu_reg = app.query_one("#n1_menubar").region
            hdr_reg = app.query_one(Header).region
            kb_reg = app.query_one("#key_bar").region
            return menu_reg, hdr_reg, kb_reg

    for size in ((80, 24), (136, 48)):
        menu_reg, hdr_reg, kb_reg = asyncio.run(_drive(size))
        assert hdr_reg.height == 0, f"Header must be hidden at {size}, got {hdr_reg}"
        assert (menu_reg.x, menu_reg.y) == (0, 0), f"#n1_menubar origin at {size}: {menu_reg}"
        assert menu_reg.width == size[0], f"#n1_menubar width at {size}: {menu_reg}"
        assert kb_reg.y + kb_reg.height == size[1], f"#key_bar bottom at {size}: {kb_reg}"


def test_r_u1_2_1_idle_status_ribbon_is_one_row_bar_hidden(tmp_path: Path, monkeypatch) -> None:
    """R-U1.2.1: While idle with #status_log_drawer collapsed, #workspace_status_bar
    is 1 row tall, #progress_bar is hidden (height 0), #status_context is visible,
    and #status_log_toggle fits inside 80 cols."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive(size: tuple[int, int]):
        app = S19TuiApp(base_dir=tmp_path / f"idle_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            bar_reg = app.query_one("#workspace_status_bar").region
            pb = app.query_one("#progress_bar", ProgressBar)
            ctx_reg = app.query_one("#status_context").region
            tog = app.query_one("#status_log_toggle", Button)
            return bar_reg, pb.region, pb.display, ctx_reg, tog.region, tog.can_focus

    for size in ((80, 24), (136, 48)):
        bar_reg, pb_reg, pb_disp, ctx_reg, tog_reg, tog_focus = asyncio.run(_drive(size))
        assert bar_reg.height == 1, f"idle #workspace_status_bar height at {size}: {bar_reg}"
        assert pb_reg.height == 0 and not pb_disp, f"idle #progress_bar must hide at {size}: {pb_reg} disp={pb_disp}"
        assert ctx_reg.height == 1 and ctx_reg.width > 0, f"idle #status_context must show: {ctx_reg}"
        assert tog_reg.height == 1 and tog_reg.x + tog_reg.width <= size[0], f"toggle @ {size}: {tog_reg}"
        assert tog_focus is False, "#status_log_toggle must not pollute the Tab ring"


def test_r_u1_2_2_busy_inline_bar_fits_80_cols_zero_jump(tmp_path: Path, monkeypatch) -> None:
    """R-U1.2.2: While busy, #progress_bar displays inline inside #status_line at height 1
    with compact width, #status_context yields so #status_log_toggle never overflows 80 cols,
    and #workspace_shell height does not jump."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive(size: tuple[int, int]):
        app = S19TuiApp(base_dir=tmp_path / f"busy_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            shell_h_idle = app.query_one("#workspace_shell").region.height
            gen = app.begin_busy("report", "Building " + "x" * 60, ("prepare", "write"))
            app.step_busy("report", gen, 2)
            await pilot.pause(0.08)
            bar_reg = app.query_one("#workspace_status_bar").region
            st_reg = app.query_one("#status_text").region
            pb = app.query_one("#progress_bar", ProgressBar)
            pb_reg = pb.region
            pb_rows = _painted_rows(app, pb)
            ctx_reg = app.query_one("#status_context").region
            tog_reg = app.query_one("#status_log_toggle").region
            shell_h_busy = app.query_one("#workspace_shell").region.height
            app.end_busy("report", gen, "Done")
            await pilot.pause(0.08)
            return shell_h_idle, shell_h_busy, bar_reg, st_reg, pb_reg, pb_rows, ctx_reg, tog_reg

    for size in ((80, 24), (136, 48)):
        sh_idle, sh_busy, bar_reg, st_reg, pb_reg, pb_rows, ctx_reg, tog_reg = asyncio.run(_drive(size))
        assert sh_idle == sh_busy, f"vertical shell jump at {size}: {sh_idle} -> {sh_busy}"
        assert bar_reg.height == 1, f"busy #workspace_status_bar must stay 1 row: {bar_reg}"
        assert pb_reg.height == 1 and pb_reg.y == st_reg.y, f"#progress_bar not inline at {size}: {pb_reg} vs {st_reg}"
        assert pb_rows and "50%" in pb_rows[0], f"#progress_bar did not paint 50%: {pb_rows}"
        assert ctx_reg.width == 0 or ctx_reg.height == 0, f"#status_context must yield while busy: {ctx_reg}"
        assert tog_reg.x + tog_reg.width <= size[0], f"#status_log_toggle clipped at {size}: {tog_reg}"


def test_r_u1_2_3_last_end_busy_hides_bar_overlap_and_stale_guarded(tmp_path: Path, monkeypatch) -> None:
    """R-U1.2.3: Overlapping busy runs keep #progress_bar visible until the last run ends;
    stale end_busy keeps it visible; ending the last run hides #progress_bar and restores #status_context."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path / "overlap")
        async with app.run_test(size=(118, 30)) as pilot:
            await pilot.pause(0.1)
            g1 = app.begin_busy("file_load", "Load A", ("copy", "parse"))
            g2 = app.begin_busy("report", "Report B", ("build",))
            await pilot.pause(0.06)
            # Stale generation on file_load must not hide bar
            assert app.end_busy("file_load", g1 - 1, "") is False
            await pilot.pause(0.05)
            pb_after_stale = app.query_one("#progress_bar").has_class("-busy")
            # Ending first of two runs must keep bar visible
            assert app.end_busy("file_load", g1, "Loaded A") is True
            await pilot.pause(0.05)
            pb_after_first = app.query_one("#progress_bar").has_class("-busy")
            pb_h_after_first = app.query_one("#progress_bar").region.height
            # Ending last run must hide bar and restore context
            assert app.end_busy("report", g2, "Done B") is True
            await pilot.pause(0.08)
            pb_after_last = app.query_one("#progress_bar").has_class("-busy")
            pb_h_after_last = app.query_one("#progress_bar").region.height
            sl_busy_after_last = app.query_one("#status_line").has_class("-busy")
            ctx_after_last = app.query_one("#status_context").region
            bar_h_after_last = app.query_one("#workspace_status_bar").region.height
            return (
                pb_after_stale,
                pb_after_first,
                pb_h_after_first,
                pb_after_last,
                pb_h_after_last,
                sl_busy_after_last,
                ctx_after_last,
                bar_h_after_last,
            )

    (
        pb_stale,
        pb_first,
        pb_h_first,
        pb_last,
        pb_h_last,
        sl_last,
        ctx_last,
        bar_h_last,
    ) = asyncio.run(_drive())
    assert pb_stale is True
    assert pb_first is True and pb_h_first == 1
    assert pb_last is False and pb_h_last == 0 and sl_last is False
    assert ctx_last.height == 1 and ctx_last.width > 0
    assert bar_h_last == 1


def test_r_u1_3_1_log_drawer_click_and_ctrl_j_toggle_and_input_safe(tmp_path: Path, monkeypatch) -> None:
    """R-U1.3.1: #status_log_drawer starts collapsed, opens via click without stealing focus
    and ctrl+j (never double-toggling or inserting newline into focused Input or TextArea),
    stays drawer <= 4 / total bar <= 5, updates count/chevron, and ctrl+j is inert while
    a ModalScreen is active."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path / "drawer")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(0.1)
            drawer = app.query_one("#status_log_drawer")
            toggle = app.query_one("#status_log_toggle", Button)
            init_open = drawer.has_class("-open")
            init_h = drawer.region.height
            init_lbl = str(toggle.label)

            # Append a long status line to check single-line cap and count
            app.set_status("Event alpha " + "z" * 120)
            await pilot.pause(0.06)
            lbl_after_msg = str(toggle.label)

            # Focus #search_input before clicking #status_log_toggle to verify no focus steal
            app.load_from_path(REPO_ROOT / "examples" / "case_01_basic_valid" / "firmware.s19")
            await _wait_idle(app, pilot)
            search_inp = app.query_one("#search_input")
            search_inp.focus()
            search_inp.value = "abc"
            await pilot.pause(0.05)
            focused_before_click = getattr(app.focused, "id", None)

            # Click toggle -> opens without stealing focus, drawer <= 4, total bar <= 5
            await pilot.click("#status_log_toggle")
            await pilot.pause(0.08)
            open_after_click = drawer.has_class("-open")
            drawer_h_open = drawer.region.height
            bar_h_open = app.query_one("#workspace_status_bar").region.height
            lbl_open = str(toggle.label)
            focused_after_click = getattr(app.focused, "id", None)

            # Ctrl+J while focused inside an Input (workspace search input) toggles closed cleanly
            await pilot.press("ctrl+j")
            await pilot.pause(0.08)
            open_after_ctrl_j_1 = drawer.has_class("-open")
            val_after_ctrl_j = search_inp.value
            await pilot.press("ctrl+j")
            await pilot.pause(0.08)
            open_after_ctrl_j_2 = drawer.has_class("-open")

            # Ctrl+J while focused inside a TextArea (#patch_paste_text) toggles without inserting \n
            app.action_show_screen("patch")
            await pilot.pause(0.12)
            ta = app.query_one("#patch_paste_text", TextArea)
            ta.text = "LINE1"
            ta.focus()
            await pilot.pause(0.05)
            await pilot.press("ctrl+j")
            await pilot.pause(0.08)
            open_after_ta_ctrl_j = drawer.has_class("-open")
            ta_text_after_ctrl_j = ta.text
            # Re-open for modal inert check
            await pilot.press("ctrl+j")
            await pilot.pause(0.08)
            assert drawer.has_class("-open") is True

            # While a ModalScreen (LoadDialog) is open, ctrl+j must be inert
            await pilot.press("ctrl+l")
            await pilot.pause(0.12)
            assert len(app.screen_stack) == 2
            await pilot.press("ctrl+j")
            await pilot.pause(0.08)
            open_after_modal_ctrl_j = drawer.has_class("-open")
            await pilot.press("escape")
            await pilot.pause(0.08)

            return (
                init_open,
                init_h,
                init_lbl,
                lbl_after_msg,
                focused_before_click,
                focused_after_click,
                open_after_click,
                drawer_h_open,
                bar_h_open,
                lbl_open,
                open_after_ctrl_j_1,
                val_after_ctrl_j,
                open_after_ctrl_j_2,
                open_after_ta_ctrl_j,
                ta_text_after_ctrl_j,
                open_after_modal_ctrl_j,
            )

    (
        init_open,
        init_h,
        init_lbl,
        lbl_after_msg,
        foc_before,
        foc_after,
        open_after_click,
        drawer_h_open,
        bar_h_open,
        lbl_open,
        open_j1,
        inp_val,
        open_j2,
        open_ta_j,
        ta_text,
        open_modal,
    ) = asyncio.run(_drive())
    assert init_open is False and init_h == 0
    assert init_lbl == "Log (0) ▴", init_lbl
    assert lbl_after_msg == "Log (1) ▴", lbl_after_msg
    assert foc_before == "search_input" and foc_after == "search_input", (foc_before, foc_after)
    assert open_after_click is True
    assert 1 <= drawer_h_open <= 4, f"#status_log_drawer open height exceeded 4: {drawer_h_open}"
    assert 2 <= bar_h_open <= 5, f"#workspace_status_bar open height exceeded 5: {bar_h_open}"
    assert re.fullmatch(r"Log \([1-4]\) ▾", lbl_open), lbl_open
    assert open_j1 is False, "ctrl+j in Input must toggle drawer closed (no double-toggle)"
    assert inp_val == "abc", f"ctrl+j leaked into Input: {inp_val!r}"
    assert open_j2 is True
    assert open_ta_j is False, "ctrl+j in TextArea must toggle drawer closed"
    assert ta_text == "LINE1", f"ctrl+j leaked newline into TextArea: {ta_text!r}"
    assert open_modal is True, "ctrl+j must stay inert while ModalScreen is open"


def test_r_u1_3_2_escape_collapses_drawer_with_modal_dropdown_precedence(tmp_path: Path, monkeypatch) -> None:
    """R-U1.3.2: Escape collapses an open #status_log_drawer on the default screen,
    but yields to ModalScreen, #n1_dropdown (focused or unfocused), find/go-to Input,
    and widget Escape BINDINGS (ListFilterInput, ABDiffPanel)."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path / "esc_prec")
        async with app.run_test(size=(118, 30)) as pilot:
            await pilot.pause(0.1)
            drawer = app.query_one("#status_log_drawer")
            await pilot.press("ctrl+j")
            await pilot.pause(0.08)
            assert drawer.has_class("-open") is True

            # 1) ModalScreen takes Esc precedence over log drawer
            await pilot.press("ctrl+l")
            await pilot.pause(0.12)
            assert len(app.screen_stack) == 2
            await pilot.press("escape")
            await pilot.pause(0.1)
            stack_after_modal_esc = len(app.screen_stack)
            drawer_after_modal_esc = drawer.has_class("-open")

            # 2a) Open N1 dropdown (focused inside dropdown) takes Esc precedence
            await pilot.press("alt+1")
            await pilot.pause(0.1)
            assert app.query_one("#n1_dropdown").has_class("-open") is True
            await pilot.press("escape")
            await pilot.pause(0.1)
            dd_after_esc = app.query_one("#n1_dropdown").has_class("-open")
            drawer_after_dd_esc = drawer.has_class("-open")

            # 2b) Open N1 dropdown with focus moved outside dropdown still takes Esc precedence
            await pilot.press("alt+1")
            await pilot.pause(0.1)
            dd = app.query_one("#n1_dropdown")
            assert dd.has_class("-open") is True
            app.set_focus(None)
            await pilot.pause(0.05)
            assert app.focused is None or dd not in app.focused.ancestors
            await pilot.press("escape")
            await pilot.pause(0.1)
            dd_after_unfocused_esc = app.query_one("#n1_dropdown").has_class("-open")
            drawer_after_unfocused_dd_esc = drawer.has_class("-open")

            # 3) Focused find/go-to Input takes Esc precedence (blurs input, leaves drawer open)
            search_inp = app.query_one("#search_input")
            search_inp.focus()
            await pilot.pause(0.05)
            assert app.focused is search_inp
            await pilot.press("escape")
            await pilot.pause(0.08)
            focused_after_find_esc = (
                getattr(app.focused, "id", None),
                app.focused.region.area if app.focused else 0,
            )
            drawer_after_find_esc = drawer.has_class("-open")

            # 4a) ListFilterInput widget Escape binding (R-LIST-FLT.3) clears filter, leaves drawer open
            app.action_show_screen("patch")
            await pilot.pause(0.12)
            flt = app.query_one("#patch_param_filter")
            flt.value = "SYM_A, SYM_B"
            flt.focus()
            await pilot.pause(0.05)
            await pilot.press("escape")
            await pilot.pause(0.08)
            flt_val_after_esc = flt.value
            drawer_after_flt_esc = drawer.has_class("-open")

            # 4b) ABDiffPanel run overlay Escape binding (LLR-124.3) closes overlay, leaves drawer open
            app.action_show_screen("diff")
            await pilot.pause(0.12)
            ab = app.query_one("#ab_diff_panel")
            ab.action_toggle_run_overlay()
            await pilot.pause(0.08)
            assert ab.has_class("runs-open") is True
            await pilot.press("escape")
            await pilot.pause(0.08)
            ab_runs_after_esc = ab.has_class("runs-open")
            drawer_after_ab_esc = drawer.has_class("-open")

            # 5) Plain default screen Esc (after all overlays dismissed) collapses the open log drawer
            app.action_show_screen("workspace")
            await pilot.pause(0.08)
            app.set_focus(None)
            await pilot.pause(0.05)
            await pilot.press("escape")
            await pilot.pause(0.1)
            drawer_after_plain_esc = drawer.has_class("-open")
            lbl_after_esc = str(app.query_one("#status_log_toggle", Button).label)
            return (
                stack_after_modal_esc,
                drawer_after_modal_esc,
                dd_after_esc,
                drawer_after_dd_esc,
                dd_after_unfocused_esc,
                drawer_after_unfocused_dd_esc,
                focused_after_find_esc,
                drawer_after_find_esc,
                flt_val_after_esc,
                drawer_after_flt_esc,
                ab_runs_after_esc,
                drawer_after_ab_esc,
                drawer_after_plain_esc,
                lbl_after_esc,
            )

    (
        stack_m,
        drw_m,
        dd_e,
        drw_dd,
        dd_u,
        drw_dd_u,
        foc_find,
        drw_find,
        flt_val,
        drw_flt,
        ab_runs,
        drw_ab,
        drw_plain,
        lbl_e,
    ) = asyncio.run(_drive())
    assert stack_m == 1 and drw_m is True, "Modal Esc must dismiss modal without stealing drawer state"
    assert dd_e is False and drw_dd is True, "Dropdown Esc must close dropdown before drawer"
    assert dd_u is False and drw_dd_u is True, (
        "Unfocused open dropdown must still take Esc precedence over log drawer"
    )
    assert (
        foc_find[0] is not None
        and foc_find[0] not in S19TuiApp._FIND_GOTO_INPUT_IDS
        and foc_find[1] > 0
        and drw_find is True
    ), f"Find/goto Esc must return live visible focus before drawer (foc={foc_find!r}, drawer={drw_find})"
    assert flt_val == "" and drw_flt is True, (
        f"ListFilterInput Esc binding must clear filter before drawer (val={flt_val!r}, drawer={drw_flt})"
    )
    assert ab_runs is False and drw_ab is True, (
        f"ABDiffPanel Esc binding must close run overlay before drawer (runs={ab_runs}, drawer={drw_ab})"
    )
    assert drw_plain is False and lbl_e.endswith("▴"), (drw_plain, lbl_e)


def test_r_u1_4_hostile_log_text_scrubbed_on_compositor_and_count_toggle(tmp_path: Path, monkeypatch) -> None:
    """R-U1.4: Hostile ANSI CSI, C0/C1/DEL, pure-control, and Rich markup status strings
    render scrubbed with zero control bytes on compositor strips via both set_status and
    direct _render_log_lines, and keep #status_log_toggle strictly numeric plain Text."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path / "c17")
        async with app.run_test(size=(118, 30)) as pilot:
            await pilot.pause(0.1)
            # Reset any startup log lines so exact pure-control drop count == 1 is asserted
            app.log_lines.clear()
            app._render_log_lines()
            app.set_status("\x07\x1b")
            app.set_status("\x1b[31m[bold red]boom[/]\x07\x9b31m\x7f")
            await pilot.click("#status_log_toggle")
            await pilot.pause(0.1)
            log4 = app.query_one("#log_line_4")
            tog = app.query_one("#status_log_toggle", Button)
            log4_rows = _painted_rows(app, log4)
            tog_rows = _painted_rows(app, tog)
            tog_lbl_1 = str(tog.label)

            # Direct _render_log_lines defense-in-depth scrub (bypassing _append_log_line)
            app.log_lines.clear()
            app.log_lines.append("\x07\x1b")
            app.log_lines.append("\x1b[31m[red]raw[/]\x07\x7f")
            app._render_log_lines()
            await pilot.pause(0.08)
            direct_log4_rows = _painted_rows(app, log4)
            tog_lbl_direct = str(tog.label)
            return log4_rows, tog_rows, tog_lbl_1, direct_log4_rows, tog_lbl_direct

    log4_rows, tog_rows, tog_lbl, direct_rows, tog_lbl_direct = asyncio.run(_drive())
    assert log4_rows, "opened #log_line_4 must paint on compositor"
    painted_log = log4_rows[0]
    assert not _CTRL_RE.search(painted_log), f"control char leaked into compositor: {painted_log!r}"
    assert "[bold red]boom[/]" in painted_log, f"Rich markup parsed instead of literal: {painted_log!r}"
    assert tog_rows and "Log (1)" in tog_rows[0] and "boom" not in tog_rows[0]
    assert tog_lbl == "Log (1) ▾", f"pure-control line must drop leaving exact Log (1) ▾, got: {tog_lbl!r}"

    assert direct_rows, "direct #log_line_4 must paint on compositor"
    assert not _CTRL_RE.search(direct_rows[0]), f"direct _render_log_lines leaked control char: {direct_rows[0]!r}"
    assert "[red]raw[/]" in direct_rows[0], f"direct _render_log_lines parsed markup: {direct_rows[0]!r}"
    assert tog_lbl_direct == "Log (1) ▾", (
        f"_sync_log_toggle_label must ignore pure-control entries, got: {tog_lbl_direct!r}"
    )


def test_r_u1_5_issues_80x24_compact_filters_and_visible_rows(tmp_path: Path, monkeypatch) -> None:
    """R-U1.5: At 80x24 with loaded case_04_bad_checksums, #validation_issues_filters is 1 row
    tall with all 4 filter buttons within 80 cols, and #validation_issues_groups has >= 8 rows
    painting the active WARNINGS issue."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path / "iss80")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(0.1)
            case4 = REPO_ROOT / "examples" / "case_04_bad_checksums"
            app.load_from_path(case4 / "firmware.s19")
            await _wait_idle(app, pilot)
            app.load_a2l_from_path(case4 / "firmware.a2l")
            await _wait_idle(app, pilot)
            assert app.current_a2l_data is not None, "case_04 A2L must finish loading cleanly"
            app.action_show_screen("issues")
            await pilot.pause(0.15)
            filt_reg = app.query_one("#validation_issues_filters").region
            btn_regs = [
                app.query_one(f"#{bid}").region
                for bid in (
                    "issues_filter_all",
                    "issues_filter_error",
                    "issues_filter_warning",
                    "issues_legend_button",
                )
            ]
            grp = app.query_one("#validation_issues_groups")
            grp_reg = grp.region
            grp_rows = _painted_rows(app, grp)
            return filt_reg, btn_regs, grp_reg, grp_rows

    filt_reg, btn_regs, grp_reg, grp_rows = asyncio.run(_drive())
    assert filt_reg.height == 1, f"#validation_issues_filters must be 1 row: {filt_reg}"
    for br in btn_regs:
        assert br.height == 1 and br.x + br.width <= 80, f"filter button overflow: {br}"
    assert grp_reg.height >= 8, f"#validation_issues_groups collapsed at 80x24: {grp_reg}"
    assert any("WARNING" in r.upper() for r in grp_rows), f"no painted warning row: {grp_rows}"


def test_r_u1_6_workspace_136x48_reclaimed_height_inset_and_guards(tmp_path: Path, monkeypatch) -> None:
    """R-U1.6: At 136x48 loaded Workspace, #ws_center gets >= 34 rows, _CONTEXT_BAR_INSET == 2
    matches bar width, zero new self.* attributes or raw #RRGGBB literals or b514b07 prefix
    edits exist, and frozen BINDINGS/SCREEN_CONTAINER_IDS/WINDOW_KEYS stay unchanged."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path / "ws136")
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.1)
            case1 = REPO_ROOT / "examples" / "case_01_basic_valid"
            app.load_from_path(case1 / "firmware.s19")
            await _wait_idle(app, pilot)
            app.load_a2l_from_path(case1 / "firmware.a2l")
            await _wait_idle(app, pilot)
            assert app.current_a2l_data is not None, "case_01 A2L must finish loading cleanly"
            ws_h = app.query_one("#ws_center").region.height
            bar_w = app.query_one("#workspace_status_bar").size.width
            return ws_h, bar_w

    ws_h, bar_w = asyncio.run(_drive())
    assert ws_h >= 34, f"Workspace #ws_center did not reclaim height: {ws_h} < 34"
    assert S19TuiApp._CONTEXT_BAR_INSET == 2, f"expected _CONTEXT_BAR_INSET=2, got {S19TuiApp._CONTEXT_BAR_INSET}"
    assert 136 - bar_w == S19TuiApp._CONTEXT_BAR_INSET, (bar_w, S19TuiApp._CONTEXT_BAR_INSET)

    # Zero new self.<attr> instance attributes in edited source modules vs base aa0c4537b (TC-B100-09;
    # B1 Inc 1 R-TB1.1 / E3 F-5 admits Textual's active `theme` reactive in core.py).
    for rel in ("s19_app/tui/app/core.py", "s19_app/tui/app/shell.py"):
        base_src = subprocess.run(
            ["git", "show", f"aa0c4537b:{rel}"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        cur_src = (REPO_ROOT / rel).read_text(encoding="utf-8")
        allowed = {"theme"} if rel == "s19_app/tui/app/core.py" else set()
        added_attrs = _self_attr_assignments(cur_src) - _self_attr_assignments(base_src)
        assert added_attrs <= allowed, f"Inc 1 added forbidden self.* attributes in {rel}: {sorted(added_attrs - allowed)}"

    # Option A supersession (B1 Inc 1 R-TB1.6): semantic rendered-color parity + 0 raw hexes
    # across styles.tcss replaces the legacy byte-prefix lock.
    from tests.test_tui_b1_shell_tokens import (
        find_raw_hex_literals_in_css,
        test_r_tb1_6_semantic_baseline_color_parity_without_byte_locks,
    )

    styles_text = (REPO_ROOT / "s19_app" / "tui" / "styles.tcss").read_text(encoding="utf-8")
    assert find_raw_hex_literals_in_css(styles_text) == [], "raw hex in styles.tcss"
    test_r_tb1_6_semantic_baseline_color_parity_without_byte_locks()

    # Frozen S19TuiApp.BINDINGS, SCREEN_CONTAINER_IDS, and WINDOW_KEYS unchanged vs base
    base_core_src = subprocess.run(
        ["git", "show", "aa0c4537b:s19_app/tui/app/core.py"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    cur_core_src = (REPO_ROOT / "s19_app" / "tui" / "app" / "core.py").read_text(encoding="utf-8")
    def _class_attr_ast(src: str, name: str) -> str:
        tree = ast.parse(src)
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == "S19TuiApp":
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign):
                        for t in stmt.targets:
                            if isinstance(t, ast.Name) and t.id == name:
                                return ast.dump(stmt.value)
        raise AssertionError(f"{name} missing on S19TuiApp")
    assert _class_attr_ast(cur_core_src, "BINDINGS") == _class_attr_ast(base_core_src, "BINDINGS")
    assert _class_attr_ast(cur_core_src, "SCREEN_CONTAINER_IDS") == _class_attr_ast(
        base_core_src, "SCREEN_CONTAINER_IDS"
    )
    assert set(WINDOW_KEYS.keys()) == set(S19TuiApp.SCREEN_CONTAINER_IDS.keys()) | {"split_join"}
