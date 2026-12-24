"""Regression tests for S19 unload/reload full-dataflow staleness fixes.

Covers end-to-end Textual pilot flows across Workspace, A2L Explorer, Issues,
Checks, Check Editor, Patch Editor (including ArrayBenchSheet), and TopMenuBar
badges when unloading and reloading S19 / A2L / MAC artifacts.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest
from textual.containers import Container
from textual.widgets import Label, Static

from s19_app.core import S19File
from s19_app.tui.a2l import parse_a2l_file
from s19_app.tui.a2l_definition import describe_definition
from s19_app.tui.app import S19TuiApp
from s19_app.tui.changes.model import ChangeDocument, ChangeEntry
from s19_app.tui.checks_view import GroupedChecksPanel
from s19_app.tui.definition_bench_view import AxisBenchState
from s19_app.tui.screens_directionb import CheckEditorPanel, PatchEditorPanel
from s19_app.tui.screens_directionb.patch_editor.bench_sheet import ArrayBenchSheet


def _s1_record(addr: int, chunk: bytes) -> str:
    count = len(chunk) + 3
    hi = (addr >> 8) & 0xFF
    lo = addr & 0xFF
    body = bytes([count, hi, lo]) + chunk
    csum = (~sum(body)) & 0xFF
    return "S1" + (body + bytes([csum])).hex().upper()


def _write_s19(path: Path, base_addr: int, payload: bytes) -> Path:
    lines = []
    for off in range(0, len(payload), 16):
        lines.append(_s1_record(base_addr + off, payload[off : off + 16]))
    lines.append("S9030000FC")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _write_a2l(path: Path, entries: list[tuple[str, int, str]]) -> Path:
    lines = [
        "ASAP2_VERSION 1 71",
        '/begin PROJECT TestProj ""',
        '  /begin MODULE M ""',
        '    /begin MOD_COMMON ""',
        "      BYTE_ORDER MSB_LAST",
        "    /end MOD_COMMON",
        "    /begin RECORD_LAYOUT RL_U16",
        "      FNC_VALUES 1 UWORD ROW_DIR DIRECT",
        "    /end RECORD_LAYOUT",
        "    /begin RECORD_LAYOUT RL_CURVE_U8",
        "      FNC_VALUES 1 UBYTE ROW_DIR DIRECT",
        "    /end RECORD_LAYOUT",
    ]
    for name, addr, kind in entries:
        if kind == "CURVE":
            lines.extend(
                [
                    f'    /begin CHARACTERISTIC {name} "Test curve"',
                    f"      CURVE 0x{addr:08X} RL_CURVE_U8 0 NO_COMPU_METHOD 0 255",
                    "      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 2 0 1",
                    "        FIX_AXIS_PAR 0 1 2",
                    "      /end AXIS_DESCR",
                    "    /end CHARACTERISTIC",
                ]
            )
        else:
            lines.extend(
                [
                    f'    /begin CHARACTERISTIC {name} "Test scalar"',
                    f"      VALUE 0x{addr:08X} RL_U16 0 NO_COMPU_METHOD 0 65535",
                    "    /end CHARACTERISTIC",
                ]
            )
    lines.extend(["  /end MODULE", "/end PROJECT", ""])
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


async def _settle(pilot, ticks: int = 8) -> None:
    for _ in range(ticks):
        await pilot.pause()


def _widget_plain(widget) -> str:
    rendered = widget.render()
    return rendered.plain if hasattr(rendered, "plain") else str(rendered)


def _container_plain(container) -> str:
    return "\n".join(_widget_plain(w) for w in container.query(Static))


def test_b1_unload_primary_invalidates_checks_and_patch_checks_tab(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    v1 = _write_s19(tmp_path / "v1.s19", 0x1000, bytes([0x11, 0x00] + [0x22] * 14))

    async def drive() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 36)) as pilot:
            app.load_selected_file(v1)
            await _settle(pilot)
            gen_after_load = app._image_generation

            app._change_service.add_entry("0x1000", "", "11 00")
            app._change_service.run_checks(
                app.current_file.mem_map, app.current_file.ranges
            )
            assert app._change_service.check_run_is_current() is True

            app.update_checks_view()
            patch_panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            app._refresh_patch_checks_tab(patch_panel)
            await _settle(pilot)

            checks_grouped = app.query_one("#checks_grouped", GroupedChecksPanel)
            assert GroupedChecksPanel.NO_RUN_TEXT not in _container_plain(checks_grouped)
            assert "Pass" in _widget_plain(
                app.query_one("#checks_aggregate_strip", Static)
            )
            assert PatchEditorPanel.CHECKS_NO_RUN_TEXT not in _container_plain(
                patch_panel
            )

            app._apply_unload("primary")
            await _settle(pilot)

            assert app._image_generation == gen_after_load + 1
            assert app._change_service.check_run_is_current() is False
            assert GroupedChecksPanel.NO_RUN_TEXT in _container_plain(checks_grouped)
            assert PatchEditorPanel.CHECKS_NO_RUN_TEXT in _container_plain(patch_panel)
            agg = _widget_plain(app.query_one("#checks_aggregate_strip", Static))
            assert "Pass 0" in agg and "Fail 0" in agg, agg
            assert app._change_service.differs_from_last_saved(None) is False

    asyncio.run(drive())


def test_b2_search_and_navigation_anchors_clear_on_unload_and_reload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    v1 = _write_s19(tmp_path / "v1.s19", 0x1000, b"FIRST_V1_ALPHA__" * 4)
    v2 = _write_s19(tmp_path / "v2.s19", 0x2000, b"SECOND_V2_BETA__" * 4)

    async def drive() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 36)) as pilot:
            app.load_selected_file(v1)
            await _settle(pilot)

            app.last_search_address = 0x1004
            app.last_search_text = "ALPHA"
            app._hex_window_start = 2
            app._goto_focus_address = 0x1004
            app._alt_goto_focus_address = 0x1004
            app._mac_goto_focus_address = 0x1004
            app._a2l_tag_hex_highlight = (0x1000, 4)

            app._apply_unload("primary")
            await _settle(pilot)

            assert app.last_search_address is None
            assert app.last_search_text == ""
            assert app._hex_window_start == 0
            assert app._goto_focus_address is None
            assert app._alt_goto_focus_address is None
            assert app._mac_goto_focus_address is None
            assert app._a2l_tag_hex_highlight is None

            # Also verify direct reload (v1 -> v2 without intermediate unload) clears search.
            app.load_selected_file(v1)
            await _settle(pilot)
            app.last_search_address = 0x1004
            app.last_search_text = "ALPHA"

            app.load_selected_file(v2)
            await _settle(pilot)
            assert app.last_search_address is None
            assert app.last_search_text == ""

    asyncio.run(drive())


def test_b3_a2l_attach_and_unload_refresh_workspace_stats_decoder_and_badges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    v1 = _write_s19(tmp_path / "v1.s19", 0x1000, bytes(range(16)))
    a2l = _write_a2l(
        tmp_path / "cal.a2l",
        [
            ("TAG_IN_MEM", 0x1000, "VALUE"),
            ("TAG_OUT_OF_MEM", 0x9000, "VALUE"),
        ],
    )

    async def drive() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 36)) as pilot:
            app.load_selected_file(v1)
            await _settle(pilot)

            ws_stats_before = _widget_plain(app.query_one("#ws_stats", Static))
            assert "Errors: 0" in ws_stats_before
            assert "Warnings: 0" in ws_stats_before
            decoder_before = _widget_plain(app.query_one("#ws_decoder_text", Static))
            assert "TAG_IN_MEM" not in decoder_before
            badges_before = app._n1_badges()
            assert "a2l" not in badges_before
            assert "issues" not in badges_before

            # Attach A2L without reloading the S19 image.
            app.load_a2l_from_path(a2l)
            await _settle(pilot)

            assert len(app._validation_issues) >= 1
            ws_stats_after = _widget_plain(app.query_one("#ws_stats", Static))
            assert ws_stats_after != ws_stats_before
            assert not (
                "Errors: 0" in ws_stats_after and "Warnings: 0" in ws_stats_after
            ), ws_stats_after

            decoder_after = _widget_plain(app.query_one("#ws_decoder_text", Static))
            assert "TAG_IN_MEM" in decoder_after, decoder_after

            badges_after = app._n1_badges()
            assert badges_after.get("a2l") == "2 tags", badges_after
            assert "issues" in badges_after, badges_after

            # Seed A2L tag find state, then unload A2L and verify everything resets cleanly.
            app._a2l_tag_find_query = "TAG_IN_MEM"
            app._a2l_tag_find_last_index = 0
            app._apply_unload("a2l")
            await _settle(pilot)

            assert app._a2l_tag_find_query == ""
            assert app._a2l_tag_find_last_index == -1
            ws_stats_unloaded = _widget_plain(app.query_one("#ws_stats", Static))
            assert "Errors: 0" in ws_stats_unloaded
            assert "Warnings: 0" in ws_stats_unloaded
            decoder_unloaded = _widget_plain(app.query_one("#ws_decoder_text", Static))
            assert "TAG_IN_MEM" not in decoder_unloaded
            badges_unloaded = app._n1_badges()
            assert "a2l" not in badges_unloaded
            assert "issues" not in badges_unloaded

    asyncio.run(drive())


def test_b5_issues_and_checks_hex_panes_clear_on_unload_and_reload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    v1 = _write_s19(tmp_path / "v1.s19", 0x1000, b"FIRST_V1_DATA___")
    v2 = _write_s19(tmp_path / "v2.s19", 0x2000, b"SECOND_V2_DATA__")

    async def drive() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 36)) as pilot:
            app.load_selected_file(v1)
            await _settle(pilot)

            app._update_issues_hex_pane(0x1000)
            app._update_checks_hex_pane(0x1000)
            await _settle(pilot)
            issues_pane = app.query_one("#issues_hex_pane", Static)
            checks_pane = app.query_one("#checks_hex_pane", Static)
            assert "FIRST_V1" in _widget_plain(issues_pane)
            assert "0x00001000" in _widget_plain(issues_pane)
            assert "FIRST_V1" in _widget_plain(checks_pane)
            assert "0x00001000" in _widget_plain(checks_pane)

            # Unload primary -> both hex peek panes must clear to their empty mount state.
            app._apply_unload("primary")
            await _settle(pilot)
            assert _widget_plain(issues_pane) == ""
            assert _widget_plain(checks_pane) == ""

            # Load v1, peek again, then directly load v2 -> panes must clear v1 bytes.
            app.load_selected_file(v1)
            await _settle(pilot)
            app._update_issues_hex_pane(0x1000)
            app._update_checks_hex_pane(0x1000)
            await _settle(pilot)
            assert "FIRST_V1" in _widget_plain(issues_pane)
            assert "FIRST_V1" in _widget_plain(checks_pane)

            app.load_selected_file(v2)
            await _settle(pilot)
            assert _widget_plain(issues_pane) == ""
            assert _widget_plain(checks_pane) == ""

    asyncio.run(drive())


def test_b6_check_editor_verdicts_clear_on_unload_and_new_image_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    v1 = _write_s19(tmp_path / "v1.s19", 0x1000, bytes([0x11, 0x00] + [0x00] * 14))
    v2 = _write_s19(tmp_path / "v2.s19", 0x1000, bytes([0x77, 0x00] + [0x00] * 14))

    async def drive() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 36)) as pilot:
            app.load_selected_file(v1)
            await _settle(pilot)

            ce = app.query_one("#check_editor_panel", CheckEditorPanel)
            items = [
                {
                    "source": "memory",
                    "address": 0x1000,
                    "size": 2,
                    "label": "WORD_0",
                    "expected": (0x11, 0x00),
                }
            ]
            ce.post_message(
                CheckEditorPanel.ActionRequested(
                    action="validate_doc",
                    file_name_text="spec.chk.json",
                    items=items,
                )
            )
            await _settle(pilot)

            results = ce.query_one("#check_results", Container)
            status = ce.query_one("#check_status", Label)
            assert len(list(results.children)) >= 1
            assert _widget_plain(status) != CheckEditorPanel._STATUS_HINT

            # Unload primary -> Check Editor verdicts must clear.
            app._apply_unload("primary")
            await _settle(pilot)
            assert len(list(results.children)) == 0
            assert _widget_plain(status) == CheckEditorPanel._STATUS_HINT
            assert _widget_plain(ce.query_one("#check_results_detail", Static)) == ""

            # Load v1, validate (PASS), then load v2 (different bytes) -> verdicts must clear.
            app.load_selected_file(v1)
            await _settle(pilot)
            ce.post_message(
                CheckEditorPanel.ActionRequested(
                    action="validate_doc",
                    file_name_text="spec.chk.json",
                    items=items,
                )
            )
            await _settle(pilot)
            assert len(list(results.children)) >= 1

            app.load_selected_file(v2)
            await _settle(pilot)
            assert len(list(results.children)) == 0
            assert _widget_plain(status) == CheckEditorPanel._STATUS_HINT
            assert _widget_plain(ce.query_one("#check_results_detail", Static)) == ""

    asyncio.run(drive())


def test_b7_bench_sheet_clears_all_rows_on_image_change_and_unload(
    tmp_path: Path,
) -> None:
    a2l_path = _write_a2l(
        tmp_path / "curves.a2l",
        [
            ("CURVE_A", 0x1000, "CURVE"),
            ("CURVE_B", 0x1010, "CURVE"),
        ],
    )
    a2l_data = parse_a2l_file(a2l_path)
    defs = {
        c["name"]: describe_definition(c["name"], a2l_data)
        for c in a2l_data["tags"]
    }
    img1 = {0x1000: 10, 0x1001: 20, 0x1010: 30, 0x1011: 40}
    img2 = {0x1000: 55, 0x1001: 66, 0x1010: 77, 0x1011: 88}

    from textual.app import App, ComposeResult

    class _SheetHost(App):
        def compose(self) -> ComposeResult:
            yield ArrayBenchSheet(id="bench")

    async def drive() -> None:
        host = _SheetHost()
        async with host.run_test(size=(120, 36)) as pilot:
            sheet = host.query_one("#bench", ArrayBenchSheet)
            sheet.show_page(["CURVE_A", "CURVE_B"], defs, a2l_data, img1)
            await _settle(pilot, ticks=16)

            assert sheet.states["CURVE_A"].values is not None
            assert sheet.states["CURVE_B"].values is not None
            assert list(sheet.states["CURVE_A"].values.numbers) == [10.0, 20.0]
            assert list(sheet.states["CURVE_B"].values.numbers) == [30.0, 40.0]

            # Same underlying image wrapped in equivalent journal overlays must preserve state.
            overlay1 = SimpleNamespace(_live=img1, _journal={})
            overlay2 = SimpleNamespace(_live=img1, _journal={})
            assert ArrayBenchSheet._same_image(overlay1, overlay2) is True
            assert ArrayBenchSheet._same_image(img1, img2) is False
            assert ArrayBenchSheet._same_image(img1, None) is False

            # Replace image with img2 while CURVE_A is selected -> BOTH CURVE_A and
            # non-selected CURVE_B must re-decode from img2 (no stale img1 numbers).
            sheet.set_document([], img2)
            await _settle(pilot, ticks=16)
            assert sheet.states["CURVE_A"].values is not None
            assert sheet.states["CURVE_B"].values is not None
            assert list(sheet.states["CURVE_A"].values.numbers) == [55.0, 66.0]
            assert list(sheet.states["CURVE_B"].values.numbers) == [77.0, 88.0]

            # Unload image (None) -> no row retains img2 decoded values.
            sheet.set_document([], None)
            await _settle(pilot, ticks=16)
            assert sheet.states.get("CURVE_A", AxisBenchState()).values is None
            assert sheet.states.get("CURVE_B", AxisBenchState()).values is None

    asyncio.run(drive())


def test_b8_compare_hub_prefills_sync_on_reload_unload_and_respect_manual_edits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    v1 = _write_s19(tmp_path / "v1.s19", 0x1000, bytes(range(16)))
    v2 = _write_s19(tmp_path / "v2.s19", 0x2000, bytes(range(16, 32)))
    a1 = _write_a2l(tmp_path / "a1.a2l", [("TAG_A1", 0x1000, "VALUE")])
    a2 = _write_a2l(tmp_path / "a2.a2l", [("TAG_A2", 0x2000, "VALUE")])
    m1 = tmp_path / "m1.mac"
    m1.write_text("MAC_TAG_1 0x1000\n", encoding="utf-8")
    m2 = tmp_path / "m2.mac"
    m2.write_text("MAC_TAG_2 0x2000\n", encoding="utf-8")

    from textual.widgets import Input

    async def drive() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 36)) as pilot:
            app.load_selected_file(v1)
            await _settle(pilot)
            app.load_a2l_from_path(a1)
            await _settle(pilot)
            app.load_selected_file(m1)
            await _settle(pilot)

            fcc_img = app.query_one("#fcc_img_a", Input)
            fcc_a2l = app.query_one("#fcc_a2l_a", Input)
            fcc_mac = app.query_one("#fcc_mac_a", Input)
            a2l_a = app.query_one("#a2l_cmp_path_a", Input)
            mac_a = app.query_one("#mac_cmp_path_a", Input)

            assert fcc_img.value.endswith("v1.s19"), fcc_img.value
            assert fcc_a2l.value.endswith("a1.a2l"), fcc_a2l.value
            assert fcc_mac.value.endswith("m1.mac"), fcc_mac.value
            assert a2l_a.value.endswith("a1.a2l"), a2l_a.value
            assert mac_a.value.endswith("m1.mac"), mac_a.value

            # Unload primary while MAC stays loaded -> #fcc_img_a must clear,
            # NEVER get prefilled with m1.mac!
            app._apply_unload("primary")
            await _settle(pilot)
            assert fcc_img.value == "", fcc_img.value
            assert fcc_mac.value.endswith("m1.mac"), fcc_mac.value
            assert mac_a.value.endswith("m1.mac"), mac_a.value
            assert fcc_a2l.value.endswith("a1.a2l"), fcc_a2l.value
            assert a2l_a.value.endswith("a1.a2l"), a2l_a.value

            # Load v2, a2, m2 -> auto-prefilled inputs update to the new files.
            app.load_selected_file(v2)
            await _settle(pilot)
            app.load_a2l_from_path(a2)
            await _settle(pilot)
            app.load_selected_file(m2)
            await _settle(pilot)
            assert fcc_img.value.endswith("v2.s19"), fcc_img.value
            assert fcc_a2l.value.endswith("a2.a2l"), fcc_a2l.value
            assert fcc_mac.value.endswith("m2.mac"), fcc_mac.value
            assert a2l_a.value.endswith("a2.a2l"), a2l_a.value
            assert mac_a.value.endswith("m2.mac"), mac_a.value

            # Operator-typed custom paths must survive unload & reload,
            # while untouched auto-prefilled inputs clear on unload all.
            fcc_img.value = "/custom/manual_img.s19"
            a2l_a.value = "/custom/manual_a2l.a2l"
            app._apply_unload("all")
            await _settle(pilot)
            assert fcc_img.value == "/custom/manual_img.s19"
            assert a2l_a.value == "/custom/manual_a2l.a2l"
            assert fcc_a2l.value == ""
            assert fcc_mac.value == ""
            assert mac_a.value == ""

            app.load_selected_file(v1)
            await _settle(pilot)
            assert fcc_img.value == "/custom/manual_img.s19"

    asyncio.run(drive())


def test_b4_mac_cache_key_prevents_id_reuse_collision_and_keeps_worker_hit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    v1 = _write_s19(tmp_path / "v1.s19", 0x1000, bytes(range(16)))
    a1 = _write_a2l(tmp_path / "a1.a2l", [("TAG_A1", 0x1000, "VALUE")])

    async def drive() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 36)) as pilot:
            app.load_selected_file(v1)
            await _settle(pilot)
            app.load_a2l_from_path(a1)
            await _settle(pilot)

            loaded = app.current_file
            assert loaded is not None
            a2l = app.current_a2l_data
            assert a2l is not None

            # Exact same Python object identities (simulating id() reuse after
            # unload + GC) must yield distinct keys once either monotonic
            # generation advances.
            k1 = app._mac_view_cache_key_for([], loaded, a2l)
            k_img_bumped = app._mac_view_cache_key_for(
                [], loaded, a2l, image_generation=app._image_generation + 1
            )
            k_a2l_bumped = app._mac_view_cache_key_for(
                [], loaded, a2l, a2l_view_generation=app._a2l_view_generation + 1
            )
            assert len(k1) == 6
            assert k1 != k_img_bumped
            assert k1 != k_a2l_bumped
            # Indices [1], [3], [4], [5] stay intact for _session_snapshot.
            assert k1[1] == 0
            assert k1[3] == "s19"
            assert k1[4] == tuple(loaded.ranges)
            assert k1[5] == len(loaded.mem_map)

            # Worker-precomputed cache key must match post-install UI cache key (cache HIT).
            prepared = app._prepare_load_payload(loaded)
            expected_after_install = app._mac_view_cache_key_for(
                loaded.mac_records or [],
                loaded,
                loaded.a2l_data,
                image_generation=app._image_generation + 1,
                a2l_view_generation=app._a2l_view_generation
                + (1 if loaded.a2l_data else 0),
            )
            assert prepared.mac_cache_key == expected_after_install

    asyncio.run(drive())


def test_mouse_down_and_move_on_detached_widget_do_not_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Guard Textual 8.2.8 Screen._forward_event when compositor returns a detached widget."""
    from textual import events
    from textual.geometry import Offset

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))

    async def drive() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await _settle(pilot)
            screen = app.screen
            detached = Label("stale")
            assert detached.parent is None and not detached.is_attached

            orig_lookup = screen.get_widget_and_offset_at
            monkeypatch.setattr(
                screen,
                "get_widget_and_offset_at",
                lambda _x, _y: (detached, Offset(0, 0)),
            )

            # Exact crash vector from Scan_20261223_155458.pdf: MouseDown on detached Label
            md = events.MouseDown(
                widget=None,
                x=21,
                y=12,
                delta_x=0,
                delta_y=0,
                button=1,
                shift=False,
                meta=False,
                ctrl=False,
                screen_x=21,
                screen_y=12,
            )
            await app.on_event(md)

            # Also verify MouseMove while selecting against a detached widget does not crash
            screen._selecting = True
            mm = events.MouseMove(
                widget=None,
                x=22,
                y=12,
                delta_x=1,
                delta_y=0,
                button=1,
                shift=False,
                meta=False,
                ctrl=False,
                screen_x=22,
                screen_y=12,
            )
            await app.on_event(mm)
            assert screen._selecting is False or screen._select_state is None

            # Restore live compositor lookup and verify app remains healthy and interactive
            monkeypatch.setattr(screen, "get_widget_and_offset_at", orig_lookup)
            app.action_show_screen("diff")
            await _settle(pilot)
            assert app._active_screen_key == "diff"

    asyncio.run(drive())


def test_fcc_report_no_project_blank_dest_focuses_report_folder_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pressing H2 Report with no open project and blank Report folder focuses #fcc_report_dest."""
    from textual.widgets import Button
    from s19_app.tui.os_clipboard_input import OsClipboardInput

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    s19_a = _write_s19(tmp_path / "a.s19", 0x1000, bytes([0x10, 0x00] * 8))
    s19_b = _write_s19(tmp_path / "b.s19", 0x1000, bytes([0x20, 0x00] * 8))
    a2l_a = _write_a2l(tmp_path / "a.a2l", [("CAL_ONE", 0x1000, "VALUE")])
    a2l_b = _write_a2l(tmp_path / "b.a2l", [("CAL_ONE", 0x1000, "VALUE")])

    async def drive() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 40)) as pilot:
            await _settle(pilot)
            assert app._active_project_dir() is None
            app.action_show_screen("diff")
            await _settle(pilot)
            await pilot.click("#diff_mode_full_cal")
            await _settle(pilot)

            dest_inp = app.query_one("#fcc_report_dest", OsClipboardInput)
            assert dest_inp.placeholder == "Report folder (no project)"
            assert dest_inp.value == ""

            app.query_one("#fcc_img_a", OsClipboardInput).value = str(s19_a)
            app.query_one("#fcc_a2l_a", OsClipboardInput).value = str(a2l_a)
            app.query_one("#fcc_img_b", OsClipboardInput).value = str(s19_b)
            app.query_one("#fcc_a2l_b", OsClipboardInput).value = str(a2l_b)

            await pilot.click("#fcc_run_btn")
            await _settle(pilot, ticks=16)

            app.query_one("#fcc_report_btn", Button).press()
            await _settle(pilot)

            assert app.focused is dest_inp
            status = _widget_plain(app.query_one("#fcc_status", Static))
            assert "refused" in status.lower()
            assert "report folder" in status.lower()

    asyncio.run(drive())
