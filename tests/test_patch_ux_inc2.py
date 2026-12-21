"""Patch Editor UX and Funnel — Increment 2 blind verification suite (Group G1 + black-box ATs).

User story:   US-PUX2
Requirements: ``.dev-flow/2026-12-19-patch-editor-ux/inc-2/01-requirements.md`` (R-PUX2-001 .. R-PUX2-012).
Cases:        ``.dev-flow/2026-12-19-patch-editor-ux/inc-2/02-test-cases-G1.md``.

Drives the real ``S19TuiApp`` under Textual Pilot and the real ``ChangeService`` over a
generated synthetic A2L + dual-image S19 fixture. Expected bytes and serialized JSON are
computed via ``s19_app.tui.a2l_definition.encode_definition``, ``struct.pack``, and
``serialize_change_document``; no positions, lengths, or widths are counted by hand.

New seams (``#patch_json_verdict``, ``#patch_json_validate_refresh_button``,
``#patch_paste_toggle_button``, ``set_paste_import_visible``, ``force_refresh_document``,
``set_json_verdict``, ``ValidateRefreshJsonRequested``, ``ChangeService.load_text(...,
preserve_source_path=...)``) are reached lazily inside each test body so collection succeeds
on base commit ``daec73db5`` and every test fails RED on its own behavioral assertion.
"""
from __future__ import annotations

import asyncio
import colorsys
import inspect
import json
import re
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, ".")
import s19_app

print(f"S19_APP_UNDER_TEST={s19_app.__file__}", flush=True)

import pytest
from textual.widgets import Button, DataTable, Input, TextArea

from s19_app.tui import a2l_definition as model
from s19_app.tui import screens_directionb as sdb
from s19_app.tui.app import S19TuiApp
from s19_app.tui.changes.io import (
    DUMMY_CHANGESET_TEXT,
    FORMAT_ID,
    FORMAT_VERSION,
    serialize_change_document,
)
from s19_app.tui.changes.model import ChangeEntry, MemoryStatus
from s19_app.tui.screens import ChangeSetJsonScreen
from s19_app.tui.services.change_service import ChangeService
from s19_app.validation.model import ValidationIssue, ValidationSeverity
from tests.b97_probes import is_displayed, painted_rows, record_statuses, span_colours
from tests.support.b100_workers import settle_workers
from tests.support.b103_inc8_p import MIN_SIZE, need, selected_name, settle
from tests.support.timing import wait_until

WIDE_SIZE = (120, 34)
NARROW_SIZE = MIN_SIZE  # (80, 24)
ONE_MIB = 1_048_576

JSON_CONTROL_BUTTONS = (
    "patch_json_validate_refresh_button",
    "patch_edit_json_button",
    "patch_paste_toggle_button",
    "patch_paste_parse_button",
)

ADDR_SCALAR_A = 0x1000
ADDR_SCALAR_B = 0x1010
ADDR_SCALAR_C = 0x1020
ADDR_SCALAR_D = 0x1030
ADDR_SCALAR_E = 0x1040
ADDR_SCALAR_F = 0x1050
ADDR_OUTSIDE = 0x9000

STAMP_TIME_RE = re.compile(r"\b(\d\d:\d\d:\d\d)\b")

BIDI_CONTROLS = frozenset(
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c"
)


# --------------------------------------------------------------------------- #
# Synthetic A2L + dual-image S19 fixture builder
# --------------------------------------------------------------------------- #


def _s2_record(addr: int, data: list[int]) -> str:
    payload = [3 + len(data) + 1] + list(addr.to_bytes(3, "big")) + list(data)
    csum = (~(payload[0] + sum(payload[1:]))) & 0xFF
    return "S2" + f"{payload[0]:02X}" + "".join(f"{b:02X}" for b in payload[1:]) + f"{csum:02X}"


def _write_s19(path: Path, base: int, size: int, overrides: dict[int, bytes]) -> Path:
    mem: dict[int, int] = {base + i: 0 for i in range(size)}
    for addr, raw in overrides.items():
        for off, b in enumerate(raw):
            mem[addr + off] = b
    lines = ["S0030000FC"]
    for off in range(0, size, 16):
        chunk_base = base + off
        lines.append(_s2_record(chunk_base, [mem[chunk_base + j] for j in range(16)]))
    lines.append("S804000000FB")
    path.write_text("\n".join(lines) + "\n", encoding="ascii")
    return path


def _build_pux2_fixture(workdir: Path) -> dict:
    workdir.mkdir(parents=True, exist_ok=True)
    s19_a = _write_s19(
        workdir / "pux2_image_a.s19",
        0x1000,
        0x100,
        {
            ADDR_SCALAR_A: struct.pack("<H", 1000),
            ADDR_SCALAR_B: struct.pack("<H", 200),
            ADDR_SCALAR_C: struct.pack("<H", 300),
            ADDR_SCALAR_D: struct.pack("<H", 400),
            ADDR_SCALAR_E: struct.pack("<H", 500),
            ADDR_SCALAR_F: struct.pack("<H", 600),
        },
    )
    s19_b = _write_s19(
        workdir / "pux2_image_b.s19",
        0x1000,
        0x100,
        {
            ADDR_SCALAR_A: struct.pack("<H", 1500),
            ADDR_SCALAR_B: struct.pack("<H", 250),
            ADDR_SCALAR_C: struct.pack("<H", 350),
            ADDR_SCALAR_D: struct.pack("<H", 450),
            ADDR_SCALAR_E: struct.pack("<H", 550),
            ADDR_SCALAR_F: struct.pack("<H", 650),
        },
    )
    a2l_lines = [
        "ASAP2_VERSION 1 71",
        '/begin PROJECT PUX2_PROJ ""',
        '  /begin MODULE ECU_PUX2 ""',
        '    /begin MOD_COMMON ""',
        "      BYTE_ORDER MSB_LAST",
        "    /end MOD_COMMON",
        "    /begin RECORD_LAYOUT RL_U16",
        "      FNC_VALUES 1 UWORD ROW_DIR DIRECT",
        "    /end RECORD_LAYOUT",
        '    /begin COMPU_METHOD CM_LIN_05 ""',
        '      LINEAR "%6.1" "Nm"',
        "      COEFFS_LINEAR 0.5 0",
        "    /end COMPU_METHOD",
    ]
    for name, addr in (
        ("A_CAL_SCALAR_A", ADDR_SCALAR_A),
        ("A_CAL_SCALAR_B", ADDR_SCALAR_B),
        ("A_CAL_SCALAR_C", ADDR_SCALAR_C),
        ("A_CAL_SCALAR_D", ADDR_SCALAR_D),
        ("A_CAL_SCALAR_E", ADDR_SCALAR_E),
        ("A_CAL_SCALAR_F", ADDR_SCALAR_F),
    ):
        a2l_lines += [
            f'    /begin CHARACTERISTIC {name} "Scalar {name}"',
            f"      VALUE 0x{addr:X} RL_U16 0 CM_LIN_05 0 10000",
            "    /end CHARACTERISTIC",
        ]
    a2l_lines += ["  /end MODULE", "/end PROJECT", ""]
    a2l_path = workdir / "pux2_fixture.a2l"
    a2l_path.write_text("\n".join(a2l_lines), encoding="utf-8")
    return {"s19_a": s19_a, "s19_b": s19_b, "a2l": a2l_path}


@pytest.fixture(scope="module")
def pux2_fixture(tmp_path_factory) -> dict:
    return _build_pux2_fixture(tmp_path_factory.mktemp("pux2_fixture"))


# --------------------------------------------------------------------------- #
# Shared Pilot, colour, serialization, and sanitization helpers
# --------------------------------------------------------------------------- #


def _label_text(widget) -> str:
    lbl = widget.label
    return lbl.plain if hasattr(lbl, "plain") else str(lbl)


def _plain(widget) -> str:
    rendered = widget.render()
    return rendered.plain if hasattr(rendered, "plain") else str(rendered)


def _doc_json(entries: list[dict], *, kind: str = "change", ensure_ascii: bool = True) -> str:
    return json.dumps(
        {
            "format": FORMAT_ID,
            "version": FORMAT_VERSION,
            "kind": kind,
            "encoding": "utf-8",
            "value_mode": "text",
            "entries": entries,
        },
        ensure_ascii=ensure_ascii,
    )


def _live_json(service: ChangeService) -> str:
    return serialize_change_document(service.document).decode("utf-8")


def _clock(monkeypatch) -> list[str]:
    seen: list[str] = []
    ticks = iter(range(1, 10_000))

    def _tick() -> str:
        val = f"00:00:{next(ticks):02d}"[-8:]
        seen.append(val)
        return val

    monkeypatch.setattr(sdb.deps, "_json_clock", _tick, raising=False)
    return seen


def _stamp_text(panel) -> str:
    return _plain(need(panel, "#patch_json_stamp")).strip()


def _stamp_clock(panel) -> str:
    txt = _stamp_text(panel)
    m = STAMP_TIME_RE.search(txt)
    assert m, f"no HH:MM:SS clock token in #patch_json_stamp: {txt!r}"
    return m.group(1)


def _verdict_text(panel) -> str:
    return _plain(need(panel, "#patch_json_verdict")).strip()


def _issues_text(panel) -> str:
    return _plain(need(panel, "#patch_doc_issues"))


def _hex_rgb(hex_color: str) -> tuple[float, float, float]:
    return tuple(int(hex_color[i : i + 2], 16) / 255.0 for i in (1, 3, 5))  # type: ignore[return-value]


def _is_green_hex(hex_color: str | None) -> bool:
    if not hex_color or not hex_color.startswith("#") or len(hex_color) != 7:
        return False
    r, g, b = _hex_rgb(hex_color)
    h, s, _ = colorsys.rgb_to_hsv(r, g, b)
    return s >= 0.25 and 0.28 <= h <= 0.50


def _is_yellow_hex(hex_color: str | None) -> bool:
    if not hex_color or not hex_color.startswith("#") or len(hex_color) != 7:
        return False
    r, g, b = _hex_rgb(hex_color)
    h, s, _ = colorsys.rgb_to_hsv(r, g, b)
    return s >= 0.25 and 0.10 <= h <= 0.24


def _is_red_hex(hex_color: str | None) -> bool:
    if not hex_color or not hex_color.startswith("#") or len(hex_color) != 7:
        return False
    r, g, b = _hex_rgb(hex_color)
    _, s, _ = colorsys.rgb_to_hsv(r, g, b)
    return s >= 0.25 and r > g and r > b


def _strip_fg_colours(app, widget) -> list[str]:
    return [run.fg for run in span_colours(app, widget) if run.source == "strip" and run.fg]


def _assert_controls_fit(panel, context: str) -> None:
    controls = need(panel, "#patch_paste_controls")
    assert controls.max_scroll_x == 0, f"{context}: #patch_paste_controls overflows horizontally (max_scroll_x={controls.max_scroll_x})"
    for cid in JSON_CONTROL_BUTTONS:
        btn = need(panel, f"#{cid}", Button)
        assert controls in btn.ancestors, f"{context}: #{cid} must sit inside #patch_paste_controls"
        assert is_displayed(btn), f"{context}: #{cid} not displayed"
        assert btn.region.area > 0, f"{context}: #{cid} has zero area: {btn.region}"
        assert panel.region.x <= btn.region.x and btn.region.right <= panel.region.right, (
            f"{context}: #{cid} {btn.region} overflows panel {panel.region}"
        )
        assert controls.region.x <= btn.region.x and btn.region.right <= controls.region.right, (
            f"{context}: #{cid} {btn.region} overflows #patch_paste_controls {controls.region}"
        )


def _assert_no_raw_controls(text: str, *, label: str = "text") -> None:
    assert "\x1b" not in text, f"{label}: ESC leaked: {text!r}"
    assert "\x9b" not in text, f"{label}: C1 CSI leaked: {text!r}"
    assert "\x07" not in text, f"{label}: BEL leaked: {text!r}"
    assert "\x00" not in text, f"{label}: NUL leaked: {text!r}"
    bad_ctrl = [ch for ch in text if ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F]
    assert not bad_ctrl, f"{label}: control chars leaked {bad_ctrl!r} in {text!r}"
    bad_bidi = [ch for ch in text if ch in BIDI_CONTROLS]
    assert not bad_bidi, f"{label}: bidi controls leaked {bad_bidi!r} in {text!r}"


def _assert_sanitized(text: str, *, label: str = "text") -> None:
    _assert_no_raw_controls(text, label=label)
    assert "[31m" not in text, f"{label}: ANSI CSI fragment leaked: {text!r}"
    assert "]0;" not in text, f"{label}: OSC prefix leaked: {text!r}"
    assert "Pq#0;2" not in text, f"{label}: DCS payload leaked: {text!r}"


def _encode(app: S19TuiApp, name: str, text: str) -> model.Encoded:
    a2l = app.current_file.a2l_data
    defn = model.describe_definition(name, a2l)
    encoded = model.encode_definition(defn, a2l, text, app.current_file.mem_map)
    assert isinstance(encoded, model.Encoded), f"encode failed for {name}={text!r}: {encoded}"
    return encoded


async def _wait_for(pilot, predicate, description: str, attempts: int = 120, delay: float = 0.025) -> None:
    for _ in range(attempts):
        await pilot.pause(delay)
        if predicate():
            return
    raise AssertionError(f"timed out waiting for: {description}")


async def _show_tab(panel, pilot, chip_id: str, pane_id: str) -> None:
    need(panel, f"#{chip_id}", Button).press()
    await _wait_for(
        pilot,
        lambda: is_displayed(need(panel, f"#{pane_id}")),
        f"switch to tab #{chip_id} -> #{pane_id}",
    )
    await settle(pilot, 3)


async def _select_sheet_row(pilot, sheet, name: str) -> None:
    names = [row.name for row in sheet.rows]
    assert name in names, f"{name!r} not in sheet rows {names!r}"
    sheet.query_one("#patch_sheet_body").focus()
    await settle(pilot, 2)
    sheet._select(names.index(name))
    await settle(pilot, 3)
    assert selected_name(sheet) == name


async def _stage_scalar_via_ui(pilot, app, panel, sheet, name: str, value_text: str) -> model.Encoded:
    await _select_sheet_row(pilot, sheet, name)
    encoded = _encode(app, name, value_text)
    inp = need(panel, "#patch_sheet_input", Input)
    inp.focus()
    await settle(pilot, 2)
    inp.value = value_text
    await settle(pilot, 2)
    need(panel, "#v2_btn_stage", Button).press()
    await _wait_for(
        pilot,
        lambda: any(
            e.address == encoded.address and tuple(e.encoded_bytes) == tuple(encoded.data)
            for e in app._change_service.document.entries
        ),
        f"stage {name}={value_text!r}",
    )
    await settle(pilot, 3)
    return encoded


async def _load_change_file(app, pilot, panel, path: Path, *, expect_errors: bool = False) -> None:
    need(panel, "#patch_doc_path_input", Input).value = str(path)
    need(panel, "#patch_doc_load_button", Button).press()
    await settle(pilot, 2)
    # Accept LoadGuardScreen if the panel is currently dirty (LLR-005.2).
    if app.screen.query("#load_guard_accept"):
        app.screen.query_one("#load_guard_accept", Button).press()
        await settle(pilot, 2)
    if expect_errors:
        await _wait_for(
            pilot,
            lambda: not app._busy.runs and bool(app._change_service.issues),
            f"load errored change file {path.name}",
        )
    else:
        await _wait_for(
            pilot,
            lambda: not app._busy.runs and app._change_service.document.source_path == path,
            f"load change file {path.name}",
        )
    await settle(pilot, 4)


def _json_popup_ready(app: S19TuiApp) -> bool:
    if not isinstance(app.screen, ChangeSetJsonScreen):
        return False
    return (
        len(app.screen.query("#changeset_json_text")) == 1
        and len(app.screen.query("#changeset_json_confirm")) == 1
        and len(app.screen.query("#changeset_json_cancel")) == 1
    )


def _install_stub_check_run(service: ChangeService) -> None:
    stub = SimpleNamespace(
        entries=[
            SimpleNamespace(
                address_start=ADDR_SCALAR_A,
                address_end=ADDR_SCALAR_A + 2,
                expected_bytes=(0x00, 0x00),
                actual_bytes=(0x00, 0x00),
                result="pass",
            )
        ],
        aggregates={"passed": 1, "failed": 0, "uncheckable": 0},
        issues=[],
    )
    service.check_runner = lambda *a, **kw: stub
    service.run_checks({ADDR_SCALAR_A: 0x00, ADDR_SCALAR_A + 1: 0x00}, [(ADDR_SCALAR_A, ADDR_SCALAR_A + 2)])
    assert service.check_run_is_current() is True, "precondition: check run must be current"


def _entries_snapshot(service: ChangeService) -> list[tuple[str, int, tuple[int, ...], str | None]]:
    return [
        (e.entry_type, e.address, tuple(e.encoded_bytes), e.symbol)
        for e in service.document.entries
    ]


def _drive(
    tmp_path: Path,
    body,
    *,
    size=WIDE_SIZE,
    a2l: Path | None = None,
    image: Path | None = None,
):
    async def _run():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await settle(pilot)
            if a2l is not None:
                app.load_a2l_from_path(Path(a2l))
                await settle_workers(pilot)
                assert app._compute_a2l_enriched_tags(), f"A2L failed to load: {list(app.log_lines)[-3:]}"
            if image is not None:
                await wait_until(
                    pilot,
                    lambda: not app._busy.runs,
                    lambda: f"A2L busy run never ended: {sorted(map(str, app._busy.runs))}",
                )
                app.load_from_path(Path(image))
                await _wait_for(
                    pilot,
                    lambda: app.current_file is not None and not app._busy.runs,
                    "S19 image load",
                )
            app.action_show_screen("patch")
            await settle(pilot, 6)
            panel = app.query_one("#patch_editor_panel")
            sheet = panel.query_one("#patch_sheet")
            return await body(app, pilot, panel, sheet)

    return asyncio.run(_run())


# --------------------------------------------------------------------------- #
# R-PUX2-001 — Empty paste buffer, collapsed drawer, sole live view, 80x24 & 120x34 fit
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("size", [NARROW_SIZE, WIDE_SIZE], ids=["80x24", "120x34"])
def test_pux2_001_initial_empty_paste_collapsed_drawer_and_layout_fit(
    tmp_path: Path, pux2_fixture: dict, size: tuple[int, int]
) -> None:
    """R-PUX2-001/1, R-PUX2-001/2: On mount at both 80x24 and 120x34, #patch_paste_text
    is empty (never DUMMY_CHANGESET_TEXT), #patch_win_json_body is collapsed (hidden, area 0),
    #patch_json_view is the sole visible TextArea (area > 0), #patch_json_verdict is single-line
    (height == 1), and all 4 #patch_paste_controls buttons fit horizontally with zero overflow."""

    async def body(app, pilot, panel, sheet):
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")

        paste_ta = need(panel, "#patch_paste_text", TextArea)
        drawer = need(panel, "#patch_win_json_body")
        json_view = need(panel, "#patch_json_view", TextArea)
        parse_btn = need(panel, "#patch_paste_parse_button", Button)
        json_head = need(panel, "#patch_json_heading")
        paste_head = need(panel, "#patch_paste_heading")

        assert paste_ta.text == "", f"paste buffer must start empty, got {paste_ta.text[:80]!r}"
        assert paste_ta.text != DUMMY_CHANGESET_TEXT, "paste buffer must not be pre-filled with mock template"
        assert drawer.has_class("hidden"), "#patch_win_json_body must start collapsed with class 'hidden'"
        assert not is_displayed(drawer) and drawer.region.area == 0, f"collapsed drawer has area {drawer.region}"
        assert parse_btn.disabled is True, "#patch_paste_parse_button must start disabled on empty buffer"
        toggle_btn = need(panel, "#patch_paste_toggle_button", Button)
        assert _label_text(toggle_btn).strip() == "Import Paste", _label_text(toggle_btn)
        assert "LOADED DOCUMENT" in _plain(json_head), _plain(json_head)
        assert "example" not in _plain(paste_head).lower(), _plain(paste_head)

        assert json_view.read_only is True, "#patch_json_view must remain read-only"
        assert is_displayed(json_view) and json_view.region.area > 0, f"#patch_json_view region={json_view.region}"
        visible_textareas = [
            ta.id
            for ta in need(panel, "#patch_win_json").query(TextArea)
            if is_displayed(ta) and ta.region.area > 0
        ]
        assert visible_textareas == ["patch_json_view"], (
            f"sole visible TextArea in JSON tab must be #patch_json_view, got {visible_textareas}"
        )

        verdict = need(panel, "#patch_json_verdict")
        assert is_displayed(verdict) and verdict.region.height == 1, f"#patch_json_verdict region={verdict.region}"
        verdict_txt = _verdict_text(panel)
        assert "unvalidated" in verdict_txt.lower() and "0 entries" in verdict_txt.lower(), verdict_txt

        _assert_controls_fit(panel, f"{size[0]}x{size[1]}")

    _drive(tmp_path, body, size=size, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX2-002 — Live serialized JSON view & verdict reset on all mutations
# --------------------------------------------------------------------------- #


def test_pux2_002_staged_mutations_history_and_load_update_json_view_and_reset_verdict(
    tmp_path: Path, pux2_fixture: dict
) -> None:
    """R-PUX2-002/1: Staging, unstaging, Undo, Redo, ledger delete, and loading a file from
    disk each update #patch_json_view to the live serialized v2 JSON and reset a prior valid
    #patch_json_verdict back to unvalidated."""
    disk_file = tmp_path / "loaded_b.json"
    disk_file.write_text(
        _doc_json([{"type": "bytes", "address": f"0x{ADDR_SCALAR_B:X}", "bytes": "22 11", "symbol": "A_CAL_SCALAR_B"}]),
        encoding="utf-8",
    )

    async def _validate_now(panel, pilot) -> None:
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(
            pilot,
            lambda: "✓" in _verdict_text(panel) and "valid" in _verdict_text(panel).lower(),
            "verdict transitions to valid",
        )
        await settle(pilot, 2)

    def _assert_live_and_unvalidated(app, panel, step: str) -> None:
        view_txt = need(panel, "#patch_json_view", TextArea).text
        want_txt = _live_json(app._change_service)
        assert json.loads(view_txt) == json.loads(want_txt), f"{step}: #patch_json_view drifted from live document"
        verdict_txt = _verdict_text(panel)
        assert "unvalidated" in verdict_txt.lower(), f"{step}: verdict did not reset to unvalidated: {verdict_txt!r}"
        assert "✓" not in verdict_txt and "✗" not in verdict_txt, f"{step}: stale verdict marker kept: {verdict_txt!r}"

    async def body(app, pilot, panel, sheet):
        # 1. Validate empty doc -> valid, then STAGE scalar A -> live JSON updates + verdict resets
        await _validate_now(panel, pilot)
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_A", "600")
        _assert_live_and_unvalidated(app, panel, "stage")

        # 2. Validate -> valid, then UNSTAGE scalar A -> live JSON updates + verdict resets
        await _validate_now(panel, pilot)
        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_A")
        need(panel, "#v2_btn_revert", Button).press()
        await _wait_for(pilot, lambda: len(app._change_service.document.entries) == 0, "unstage A_CAL_SCALAR_A")
        await settle(pilot, 3)
        _assert_live_and_unvalidated(app, panel, "unstage")

        # 3. Validate -> valid, then UNDO (Ctrl+Z) -> entry returns + verdict resets
        await _validate_now(panel, pilot)
        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("ctrl+z")
        await _wait_for(pilot, lambda: len(app._change_service.document.entries) == 1, "undo restores entry")
        await settle(pilot, 3)
        _assert_live_and_unvalidated(app, panel, "undo")

        # 4. Validate -> valid, then REDO (Ctrl+Y) -> entry removed + verdict resets
        await _validate_now(panel, pilot)
        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("ctrl+y")
        await _wait_for(pilot, lambda: len(app._change_service.document.entries) == 0, "redo removes entry")
        await settle(pilot, 3)
        _assert_live_and_unvalidated(app, panel, "redo")

        # 5. Validate -> valid, then LOAD file from disk -> live JSON shows file + verdict resets
        await _validate_now(panel, pilot)
        await _load_change_file(app, pilot, panel, disk_file)
        assert len(app._change_service.document.entries) == 1
        assert app._change_service.document.entries[0].address == ADDR_SCALAR_B
        _assert_live_and_unvalidated(app, panel, "file load")

        # 6. Validate -> valid, then LEDGER DELETE -> live JSON empties + verdict resets
        await _validate_now(panel, pilot)
        await _show_tab(panel, pilot, "patch_tab_script", "patch_win_script")
        table = need(panel, "#patch_doc_entries_table", DataTable)
        table.focus()
        await settle(pilot, 2)
        need(panel, "#patch_ledger_delete_button", Button).press()
        await _wait_for(pilot, lambda: len(app._change_service.document.entries) == 0, "ledger delete removes entry")
        await settle(pilot, 3)
        _assert_live_and_unvalidated(app, panel, "ledger delete")

        # 7. Validate -> valid, then RAW ADD_ENTRY (exercises DocumentMixin._show_document directly)
        await _validate_now(panel, pilot)
        panel.post_message(panel.ActionRequested("add_entry", f"0x{ADDR_SCALAR_C:X}", "", "DE AD"))
        await _wait_for(pilot, lambda: len(app._change_service.document.entries) == 1, "add_entry adds entry")
        await settle(pilot, 3)
        _assert_live_and_unvalidated(app, panel, "add_entry")

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


def test_pux2_002_equal_payload_reload_and_image_replacement_reset_verdict(
    tmp_path: Path, pux2_fixture: dict
) -> None:
    """R-PUX2-002/2: Reloading the identical .json file payload and replacing the loaded S19
    image while staged entries are identical both reset #patch_json_verdict from valid to
    unvalidated (killing stale-valid-verdict mutants)."""
    disk_file = tmp_path / "same_payload.json"
    disk_file.write_text(
        _doc_json([{"type": "bytes", "address": f"0x{ADDR_SCALAR_A:X}", "bytes": "E8 03", "symbol": "A_CAL_SCALAR_A"}]),
        encoding="utf-8",
    )

    async def body(app, pilot, panel, sheet):
        await _load_change_file(app, pilot, panel, disk_file)
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")

        # Validate -> valid verdict
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(pilot, lambda: "✓" in _verdict_text(panel), "valid verdict before equal reload")
        json_before = need(panel, "#patch_json_view", TextArea).text

        # Equal-payload file reload -> verdict MUST reset to unvalidated!
        await _load_change_file(app, pilot, panel, disk_file)
        verdict_after_reload = _verdict_text(panel)
        assert "unvalidated" in verdict_after_reload.lower() and "✓" not in verdict_after_reload, (
            f"equal-payload file reload kept stale verdict: {verdict_after_reload!r}"
        )
        assert need(panel, "#patch_json_view", TextArea).text == json_before

        # Validate again -> valid verdict
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(pilot, lambda: "✓" in _verdict_text(panel), "valid verdict before image replacement")
        json_before_img = need(panel, "#patch_json_view", TextArea).text

        # Replace S19 image with image_b (different image bytes, identical staged JSON payload)
        app.load_from_path(pux2_fixture["s19_b"])
        await _wait_for(
            pilot,
            lambda: app.current_file is not None
            and app.current_file.path.name == pux2_fixture["s19_b"].name
            and not app._busy.runs,
            "S19 image_b load",
        )
        await settle(pilot, 4)

        verdict_after_img = _verdict_text(panel)
        assert "unvalidated" in verdict_after_img.lower() and "✓" not in verdict_after_img, (
            f"S19 image replacement kept stale valid verdict: {verdict_after_img!r}"
        )
        assert json.loads(need(panel, "#patch_json_view", TextArea).text) == json.loads(json_before_img)

        # Equal-payload Edit JSON confirm MUST reset valid verdict to unvalidated (F-12)
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(pilot, lambda: "✓" in _verdict_text(panel), "valid verdict before equal confirm")
        need(panel, "#patch_edit_json_button", Button).press()
        await _wait_for(pilot, lambda: _json_popup_ready(app), "equal confirm modal opens")
        app.screen.query_one("#changeset_json_confirm", Button).press()
        await _wait_for(pilot, lambda: not isinstance(app.screen, ChangeSetJsonScreen), "equal confirm closes")
        await settle(pilot, 4)
        verdict_after_equal_confirm = _verdict_text(panel)
        assert "unvalidated" in verdict_after_equal_confirm.lower() and "✓" not in verdict_after_equal_confirm, (
            f"equal-payload Edit JSON confirm kept stale valid verdict: {verdict_after_equal_confirm!r}"
        )

        # Equal-payload Ctrl+Z Undo MUST also reset valid verdict to unvalidated (F-12)
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(pilot, lambda: "✓" in _verdict_text(panel), "valid verdict before equal undo")
        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("ctrl+z")
        await settle(pilot, 4)
        verdict_after_equal_undo = _verdict_text(panel)
        assert "unvalidated" in verdict_after_equal_undo.lower() and "✓" not in verdict_after_equal_undo, (
            f"equal-payload Ctrl+Z Undo kept stale valid verdict: {verdict_after_equal_undo!r}"
        )

        # Unloading image via set_image_mem_map(None) MUST reset valid verdict (F-12)
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(pilot, lambda: "✓" in _verdict_text(panel), "valid verdict before unload")
        panel.set_image_mem_map(None)
        await settle(pilot, 3)
        verdict_after_unload = _verdict_text(panel)
        assert "unvalidated" in verdict_after_unload.lower() and "✓" not in verdict_after_unload, (
            f"set_image_mem_map(None) kept stale valid verdict: {verdict_after_unload!r}"
        )

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX2-003 — Validate & Refresh on valid document (containment, clock, scroll_y, warnings)
# --------------------------------------------------------------------------- #


def test_pux2_003_validate_refresh_valid_doc_updates_containment_verdict_and_clock(
    tmp_path: Path, pux2_fixture: dict, monkeypatch
) -> None:
    """R-PUX2-003/1: Clicking Validate & Refresh on a valid multi-entry document runs
    containment validation against the loaded image, paints a green single-line valid verdict
    with entry count, refreshes issues and status, and on a second equal-payload click advances
    #patch_json_stamp via deps._json_clock while preserving #patch_json_view scroll_y."""
    _clock(monkeypatch)
    statuses = record_statuses(monkeypatch)

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        # 1. Seed 11 non-overlapping all-INSIDE entries so JSON view is scrollable
        entries = [
            ChangeEntry("bytes", 0x1000 + i * 4, (0x10 + i, 0x20 + i))
            for i in range(11)
        ]
        svc.document.entries = entries
        app._refresh_patch_history_view()
        await settle(pilot, 3)

        # Reset entry statuses to UNVALIDATED_NO_IMAGE and plant a stale issue line
        for e in svc.document.entries:
            e.status = MemoryStatus.UNVALIDATED_NO_IMAGE
        panel.refresh_issues(["STALE_ISSUE_SHOULD_CLEAR"])

        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        view = need(panel, "#patch_json_view", TextArea)
        verdict = need(panel, "#patch_json_verdict")
        assert view.max_scroll_y > 0, f"precondition: JSON view should be scrollable, max_scroll_y={view.max_scroll_y}"

        # First Validate & Refresh (all INSIDE -> green ✓ Valid, stale issue cleared)
        mark1 = len(statuses)
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(pilot, lambda: "✓" in _verdict_text(panel), "first Validate & Refresh valid verdict")
        await settle(pilot, 3)

        assert all(e.status is MemoryStatus.INSIDE for e in svc.document.entries), (
            f"in-image entries were not classified INSIDE: {[e.status for e in svc.document.entries]}"
        )
        assert verdict.region.height == 1, f"#patch_json_verdict must be 1 line tall, got {verdict.region}"
        vtxt = _verdict_text(panel)
        assert "✓" in vtxt and "valid" in vtxt.lower(), vtxt
        assert f"{len(entries)} entries" in vtxt.lower(), vtxt
        assert "0 errors" in vtxt.lower(), vtxt
        fg_colours = _strip_fg_colours(app, verdict)
        assert any(_is_green_hex(c) for c in fg_colours), f"all-in-image verdict must paint green, got {fg_colours}"
        assert not any(_is_yellow_hex(c) for c in fg_colours), f"all-in-image verdict must not paint yellow, got {fg_colours}"
        assert "STALE_ISSUE_SHOULD_CLEAR" not in _issues_text(panel), (
            f"Validate & Refresh did not refresh/clear stale issues: {_issues_text(panel)!r}"
        )
        assert statuses[mark1:], "Validate & Refresh must report a status message"
        assert json.loads(view.text) == json.loads(_live_json(svc))

        stamp_1 = _stamp_clock(panel)

        # Scroll JSON view down, then click Validate & Refresh a second time on identical payload
        target_y = min(5, int(view.max_scroll_y))
        view.scroll_to(y=target_y, animate=False)
        await _wait_for(pilot, lambda: int(view.scroll_y) >= 1, "JSON view scrolled down")
        y_before = view.scroll_y

        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(pilot, lambda: _stamp_clock(panel) != stamp_1, "second click advances clock stamp")
        await settle(pilot, 3)

        stamp_2 = _stamp_clock(panel)
        assert stamp_2 != stamp_1, f"equal-payload Validate & Refresh did not update timestamp: {stamp_1!r} == {stamp_2!r}"
        assert view.scroll_y == y_before, f"equal-payload Validate & Refresh lost scroll_y: {y_before} -> {view.scroll_y}"
        assert json.loads(view.text) == json.loads(_live_json(svc))

        # 2. Append 1 OUTSIDE-image entry -> MUST paint YELLOW caution verdict naming outside count, NOT green ✓ (F-11)
        svc.document.entries.append(ChangeEntry("bytes", ADDR_OUTSIDE, (0xAA, 0xBB)))
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(pilot, lambda: "outside" in _verdict_text(panel).lower(), "outside-image caution verdict")
        await settle(pilot, 3)

        assert all(e.status is MemoryStatus.INSIDE for e in svc.document.entries[:11])
        assert svc.document.entries[11].status is MemoryStatus.OUTSIDE, (
            f"out-of-image entry not classified OUTSIDE: {svc.document.entries[11].status}"
        )
        assert verdict.region.height == 1
        v_out = _verdict_text(panel)
        assert "1 outside image" in v_out.lower(), f"expected outside-image count in caution verdict: {v_out!r}"
        assert "✓" not in v_out and "!" in v_out, f"outside-image verdict must show caution !, not ✓: {v_out!r}"
        fg_out = _strip_fg_colours(app, verdict)
        assert any(_is_yellow_hex(c) for c in fg_out), f"outside-image caution verdict must paint yellow, got {fg_out}"
        assert not any(_is_green_hex(c) for c in fg_out), f"outside-image verdict must NOT paint green, got {fg_out}"

        # 3. Unload image -> Validate & Refresh on non-empty doc MUST report unchecked no-image verdict, NOT ✓ (F-11)
        app.current_file = None
        panel.set_image_mem_map(None)
        await settle(pilot, 3)
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(pilot, lambda: "no image" in _verdict_text(panel).lower(), "no-image unchecked verdict")
        await settle(pilot, 3)

        assert all(e.status is MemoryStatus.UNVALIDATED_NO_IMAGE for e in svc.document.entries)
        assert verdict.region.height == 1
        v_noimg = _verdict_text(panel)
        assert "no image" in v_noimg.lower() and "✓" not in v_noimg and "✗" not in v_noimg, (
            f"no-image verdict must be unchecked neutral, got: {v_noimg!r}"
        )
        fg_noimg = _strip_fg_colours(app, verdict)
        assert not any(_is_green_hex(c) for c in fg_noimg), f"no-image verdict must not paint green: {fg_noimg}"
        assert not any(_is_red_hex(c) for c in fg_noimg), f"no-image verdict must not paint red: {fg_noimg}"

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


def test_pux2_003_validate_refresh_valid_doc_with_warning_shows_warning_count(
    tmp_path: Path, pux2_fixture: dict, monkeypatch
) -> None:
    """R-PUX2-003/2: Clicking Validate & Refresh on a valid document carrying 1 warning
    paints a green valid verdict including entry count and warning count and refreshes issues."""
    _clock(monkeypatch)

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        svc.document.entries = [
            ChangeEntry("bytes", ADDR_SCALAR_A, (0x11, 0x22), symbol="A_CAL_SCALAR_A"),
            ChangeEntry("bytes", ADDR_SCALAR_B, (0x33, 0x44), symbol="A_CAL_SCALAR_B"),
        ]
        svc.document.issues = [
            ValidationIssue(
                code="CHG-LIMIT-WARN",
                severity=ValidationSeverity.WARNING,
                message="value outside tag physical limits",
                artifact="changes",
                address=ADDR_SCALAR_A,
            )
        ]
        app._refresh_patch_history_view()
        await settle(pilot, 3)

        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(pilot, lambda: "✓" in _verdict_text(panel), "valid verdict with warning")
        await settle(pilot, 3)

        verdict = need(panel, "#patch_json_verdict")
        vtxt = _verdict_text(panel)
        assert verdict.region.height == 1
        assert "✓" in vtxt and "valid" in vtxt.lower(), vtxt
        assert "2 entries" in vtxt.lower(), vtxt
        assert "1 warning" in vtxt.lower(), f"expected warning count in valid verdict, got {vtxt!r}"
        fg_colours = _strip_fg_colours(app, verdict)
        assert any(_is_green_hex(c) for c in fg_colours), f"valid-with-warning verdict must paint green: {fg_colours}"
        assert "value outside tag physical limits" in _issues_text(panel), _issues_text(panel)

        # F-15: summary text containing the word 'warning' without a numeric count must still append warning_count
        panel.set_json_verdict(True, "Valid · warning check complete", error_count=0, warning_count=2)
        await settle(pilot, 2)
        assert "2 warnings" in _verdict_text(panel).lower(), (
            f"word 'warning' in summary suppressed warning_count: {_verdict_text(panel)!r}"
        )

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX2-004 — Validate & Refresh on collision and parse-retained error states
# --------------------------------------------------------------------------- #


def test_pux2_004_validate_refresh_collision_and_parse_errors_show_red_verdict_without_mutation(
    tmp_path: Path, pux2_fixture: dict, monkeypatch
) -> None:
    """R-PUX2-004/1, R-PUX2-004/2: Clicking Validate & Refresh on a collision-error document
    and on a parse-retained structural-error document displays a red single-line error verdict
    with error count and first finding summary, refreshes issues and JSON stamp, and leaves
    staged entries unmutated."""
    _clock(monkeypatch)

    async def body(app, pilot, panel, sheet):
        svc = app._change_service

        # Arm 1: Duplicate/overlapping address collision error (0x1000 4B overlaps 0x1002 2B)
        svc.document.entries = [
            ChangeEntry("bytes", 0x1000, (0x01, 0x02, 0x03, 0x04)),
            ChangeEntry("bytes", 0x1002, (0x05, 0x06)),
        ]
        svc.document.issues = []
        app._refresh_patch_history_view()
        await settle(pilot, 3)
        before_collision_entries = _entries_snapshot(svc)

        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        stamp_before = _stamp_clock(panel)
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(pilot, lambda: "✗" in _verdict_text(panel), "collision error verdict")
        await settle(pilot, 3)

        verdict = need(panel, "#patch_json_verdict")
        vtxt_col = _verdict_text(panel)
        err_issues_col = [i for i in svc.issues if i.severity is ValidationSeverity.ERROR]
        assert err_issues_col, "precondition: collision validate must emit ERROR issues"
        assert verdict.region.height == 1
        assert "✗" in vtxt_col and "✓" not in vtxt_col and "valid" not in vtxt_col.lower(), vtxt_col
        assert f"{len(err_issues_col)} error" in vtxt_col.lower(), (
            f"expected error count {len(err_issues_col)} in verdict: {vtxt_col!r}"
        )
        # First finding summary must appear in verdict
        first_col_snippet = err_issues_col[0].message[:20].lower()
        assert first_col_snippet in vtxt_col.lower() or "overlap" in vtxt_col.lower() or "collision" in vtxt_col.lower(), (
            f"first collision finding missing from verdict {vtxt_col!r} (issue={err_issues_col[0].message!r})"
        )
        fg_col = _strip_fg_colours(app, verdict)
        assert any(_is_red_hex(c) for c in fg_col), f"collision error verdict must paint red: {fg_col}"
        assert _entries_snapshot(svc) == before_collision_entries, "Validate & Refresh must not mutate entries"
        assert _stamp_clock(panel) != stamp_before, "Validate & Refresh must refresh stamp on error doc"
        assert _issues_text(panel).strip(), "issue list must display collision findings"
        assert json.loads(need(panel, "#patch_json_view", TextArea).text) == json.loads(_live_json(svc))

        # Arm 2: Parse-retained structural error alongside 1 valid entry
        partial_bad_json = _doc_json(
            [
                {"type": "bytes", "address": f"0x{ADDR_SCALAR_A:X}", "bytes": "11 22"},
                {"type": "bytes", "address": f"0x{ADDR_SCALAR_B:X}", "bytes": "ZZ"},
            ]
        )
        panel.post_message(panel.ActionRequested("parse_paste", "", "", "", paste_text=partial_bad_json))
        await _wait_for(
            pilot,
            lambda: svc.document.has_errors and len(svc.document.entries) == 1,
            "parse_paste loads valid entry + retained error",
        )
        await settle(pilot, 3)
        before_parse_entries = _entries_snapshot(svc)
        stamp_before_2 = _stamp_clock(panel)

        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(pilot, lambda: _stamp_clock(panel) != stamp_before_2, "second error Validate & Refresh")
        await settle(pilot, 3)

        vtxt_parse = _verdict_text(panel)
        err_issues_parse = [i for i in svc.issues if i.severity is ValidationSeverity.ERROR]
        assert err_issues_parse, "parse-retained error must persist across Validate & Refresh"
        assert verdict.region.height == 1
        assert "✗" in vtxt_parse and "✓" not in vtxt_parse and "valid" not in vtxt_parse.lower(), vtxt_parse
        assert f"{len(err_issues_parse)} error" in vtxt_parse.lower(), vtxt_parse
        first_parse_snippet = err_issues_parse[0].message[:18].lower()
        assert first_parse_snippet in vtxt_parse.lower(), (
            f"first parse finding missing from verdict {vtxt_parse!r} (issue={err_issues_parse[0].message!r})"
        )
        fg_parse = _strip_fg_colours(app, verdict)
        assert any(_is_red_hex(c) for c in fg_parse), f"parse error verdict must paint red: {fg_parse}"
        assert _entries_snapshot(svc) == before_parse_entries, "Validate & Refresh must not mutate entries"
        assert _issues_text(panel).strip(), "issue list must display retained parse findings"
        assert json.loads(need(panel, "#patch_json_view", TextArea).text) == json.loads(_live_json(svc))

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX2-005 — Import Paste toggle cycles, focus, inactive guard, and 80x24 fit
# --------------------------------------------------------------------------- #


def test_pux2_005_import_paste_toggle_cycles_focus_and_80x24_fit(
    tmp_path: Path, pux2_fixture: dict, monkeypatch
) -> None:
    """R-PUX2-005/1: Two full Import Paste toggle cycles at 80x24 reveal #patch_win_json_body
    with #patch_paste_gauge, focus #patch_paste_text, switch label Import Paste <-> Hide Paste
    without emitting ActionRequested, and keep zero horizontal overflow in both states."""
    action_events: list[str] = []
    orig_handler = S19TuiApp.on_patch_editor_panel_action_requested

    def _spy(self, event) -> None:
        action_events.append(event.action)
        orig_handler(self, event)

    monkeypatch.setattr(S19TuiApp, "on_patch_editor_panel_action_requested", _spy)

    async def body(app, pilot, panel, sheet):
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        toggle_btn = need(panel, "#patch_paste_toggle_button", Button)
        drawer = need(panel, "#patch_win_json_body")
        paste_ta = need(panel, "#patch_paste_text", TextArea)
        gauge = need(panel, "#patch_paste_gauge")

        assert drawer.has_class("hidden") and drawer.region.area == 0
        assert _label_text(toggle_btn).strip() == "Import Paste"
        _assert_controls_fit(panel, "80x24 initial collapsed")

        mark = len(action_events)
        for cycle in (1, 2):
            # Open drawer
            toggle_btn.press()
            await _wait_for(
                pilot,
                lambda: not drawer.has_class("hidden") and drawer.region.area > 0,
                f"cycle {cycle}: drawer opens",
            )
            await settle(pilot, 3)

            assert is_displayed(drawer) and drawer.region.area > 0
            assert is_displayed(gauge) and gauge.region.area > 0, f"cycle {cycle}: gauge hidden"
            assert is_displayed(paste_ta) and paste_ta.region.area > 0, f"cycle {cycle}: paste_ta hidden"
            assert app.focused is paste_ta, f"cycle {cycle}: expected focus on #patch_paste_text, got {app.focused!r}"
            assert _label_text(toggle_btn).strip() == "Hide Paste", _label_text(toggle_btn)
            _assert_controls_fit(panel, f"80x24 cycle {cycle} expanded")

            # Close drawer
            toggle_btn.press()
            await _wait_for(
                pilot,
                lambda: drawer.has_class("hidden") and drawer.region.area == 0,
                f"cycle {cycle}: drawer collapses",
            )
            await settle(pilot, 3)

            assert drawer.has_class("hidden") and drawer.region.area == 0
            assert _label_text(toggle_btn).strip() == "Import Paste", _label_text(toggle_btn)
            _assert_controls_fit(panel, f"80x24 cycle {cycle} collapsed")

        assert action_events[mark:] == [], f"toggle button must not post ActionRequested, saw {action_events[mark:]}"

    _drive(tmp_path, body, size=NARROW_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


def test_pux2_005_inactive_panel_no_focus_steal_and_resize_keeps_hide_label(
    tmp_path: Path, pux2_fixture: dict
) -> None:
    """R-PUX2-005/2: set_paste_import_visible(True, focus_editor=True) on an inactive panel
    does not steal focus to #patch_paste_text; resizing 120x34 -> 80x24 with the drawer open
    keeps the 'Hide Paste' label and zero horizontal overflow."""

    async def body(app, pilot, panel, sheet):
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        paste_ta = need(panel, "#patch_paste_text", TextArea)
        toggle_btn = need(panel, "#patch_paste_toggle_button", Button)
        drawer = need(panel, "#patch_win_json_body")
        set_vis = getattr(panel, "set_paste_import_visible", None)
        assert callable(set_vis), "PatchEditorPanel.set_paste_import_visible is missing"

        # 1. Switch away to workspace screen (panel inactive) -> focus must NOT be stolen
        app.action_show_screen("workspace")
        await settle(pilot, 4)
        focused_before = app.focused
        assert set_vis(True, focus_editor=True) is True
        await settle(pilot, 3)
        assert app.focused is not paste_ta, "inactive panel stole focus to #patch_paste_text"
        assert app.focused is focused_before, (
            f"inactive panel changed focus from {focused_before!r} to {app.focused!r}"
        )
        assert not drawer.has_class("hidden")
        assert _label_text(toggle_btn).strip() == "Hide Paste"

        # 2. Return to Patch Editor at 120x34 with drawer open, then resize to 80x24
        app.action_show_screen("patch")
        await settle(pilot, 4)
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        assert _label_text(toggle_btn).strip() == "Hide Paste"

        await pilot.resize_terminal(NARROW_SIZE[0], NARROW_SIZE[1])
        await settle(pilot, 6)
        assert not drawer.has_class("hidden")
        assert _label_text(toggle_btn).strip() == "Hide Paste", (
            f"resize 120x34->80x24 drifted toggle label to {_label_text(toggle_btn)!r}"
        )
        _assert_controls_fit(panel, "resized 120x34->80x24 expanded")

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX2-006 — Blank/whitespace paste disables Parse pasted and refuses direct parse
# --------------------------------------------------------------------------- #


def test_pux2_006_blank_paste_disables_button_and_refuses_direct_parse_without_mutation(
    tmp_path: Path, pux2_fixture: dict, monkeypatch
) -> None:
    """R-PUX2-006/1, R-PUX2-006/2: Empty and whitespace-only paste buffers keep
    #patch_paste_parse_button disabled (enabling on non-blank text), and direct
    ActionRequested('parse_paste') with '' or '   \\n\\t ' leaves active entries, issues,
    and Undo history unchanged while reporting a non-fatal status message."""
    statuses = record_statuses(monkeypatch)

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_A", "600")
        before_entries = _entries_snapshot(svc)
        before_undo = svc.history_depths()["back"]
        before_issues = list(svc.issues)

        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        # Direct ActionRequested with empty & whitespace payloads -> fail-closed no-op + status
        for blank in ("", "   \n\t "):
            mark = len(statuses)
            panel.post_message(panel.ActionRequested("parse_paste", "", "", "", paste_text=blank))
            await settle(pilot, 4)
            assert _entries_snapshot(svc) == before_entries, f"blank {blank!r} mutated active entries"
            assert svc.history_depths()["back"] == before_undo, f"blank {blank!r} pushed Undo snapshot"
            assert list(svc.issues) == before_issues, f"blank {blank!r} mutated issues"
            assert statuses[mark:], f"blank {blank!r} must emit a non-fatal status message"

        need(panel, "#patch_paste_toggle_button", Button).press()
        await settle(pilot, 3)

        paste_ta = need(panel, "#patch_paste_text", TextArea)
        parse_btn = need(panel, "#patch_paste_parse_button", Button)
        paste_head = need(panel, "#patch_paste_heading")

        # Empty string -> disabled + empty heading
        assert paste_ta.text == ""
        assert parse_btn.disabled is True
        assert "empty" in _plain(paste_head).lower() and "example" not in _plain(paste_head).lower()

        # Whitespace-only -> stays disabled + empty heading
        paste_ta.load_text("   \n\t  ")
        await settle(pilot, 3)
        assert parse_btn.disabled is True, "whitespace-only buffer must keep Parse pasted disabled"
        assert "empty" in _plain(paste_head).lower()

        # Non-blank -> enables + editable heading
        paste_ta.load_text(_doc_json([{"type": "bytes", "address": f"0x{ADDR_SCALAR_B:X}", "bytes": "11 22"}]))
        await settle(pilot, 3)
        assert parse_btn.disabled is False, "non-blank buffer must enable Parse pasted"
        assert "editable" in _plain(paste_head).lower()

        # Clearing back to empty -> disables again
        paste_ta.load_text("")
        await settle(pilot, 3)
        assert parse_btn.disabled is True

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX2-007 — Valid paste collapses drawer; malformed paste keeps open + Undo recovery
# --------------------------------------------------------------------------- #


def test_pux2_007_valid_paste_loads_document_collapses_drawer_and_records_undo(
    tmp_path: Path, pux2_fixture: dict
) -> None:
    """R-PUX2-007/1: Parsing valid pasted JSON from the Paste Import drawer replaces the
    document (clearing source_path), increments Undo depth by 1, marks dirty, invalidates
    active check run, refreshes ledger, Staging Sheet, live JSON view, and valid verdict,
    and collapses #patch_win_json_body."""
    seed_file = tmp_path / "initial.json"
    seed_file.write_text(
        _doc_json([{"type": "bytes", "address": f"0x{ADDR_SCALAR_A:X}", "bytes": "E8 03", "symbol": "A_CAL_SCALAR_A"}]),
        encoding="utf-8",
    )

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        await _load_change_file(app, pilot, panel, seed_file)
        assert panel._dirty is False
        assert svc.document.source_path == seed_file
        _install_stub_check_run(svc)
        undo_before = svc.history_depths()["back"]

        want_bytes = struct.pack("<H", 440)
        pasted_json = _doc_json(
            [
                {
                    "type": "bytes",
                    "address": f"0x{ADDR_SCALAR_B:X}",
                    "bytes": " ".join(f"{b:02X}" for b in want_bytes),
                    "symbol": "A_CAL_SCALAR_B",
                }
            ]
        )

        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        toggle_btn = need(panel, "#patch_paste_toggle_button", Button)
        drawer = need(panel, "#patch_win_json_body")
        toggle_btn.press()
        await _wait_for(pilot, lambda: not drawer.has_class("hidden"), "drawer opens")

        need(panel, "#patch_paste_text", TextArea).load_text(pasted_json)
        await _wait_for(
            pilot,
            lambda: not need(panel, "#patch_paste_parse_button", Button).disabled,
            "Parse pasted enables",
        )
        need(panel, "#patch_paste_parse_button", Button).press()
        await _wait_for(
            pilot,
            lambda: len(svc.document.entries) == 1 and svc.document.entries[0].address == ADDR_SCALAR_B,
            "valid pasted JSON loaded",
        )
        await settle(pilot, 4)

        assert svc.document.source_path is None, "paste parse must clear source_path"
        assert svc.history_depths()["back"] == undo_before + 1, "paste parse must push 1 Undo snapshot"
        assert panel._dirty is True, "paste parse must mark panel dirty"
        assert svc.check_run_is_current() is False, "paste parse must invalidate active check run"
        assert drawer.has_class("hidden") and drawer.region.area == 0, "clean paste must collapse drawer"
        assert _label_text(toggle_btn).strip() == "Import Paste"

        # Live JSON view + unvalidated verdict awaiting containment validation (F-11)
        assert json.loads(need(panel, "#patch_json_view", TextArea).text) == json.loads(_live_json(svc))
        vtxt = _verdict_text(panel)
        assert "unvalidated" in vtxt.lower() and "✓" not in vtxt, (
            f"clean paste must reset verdict to unvalidated before containment check: {vtxt!r}"
        )

        # Ledger & Staging Sheet updated (inspect sheet.rows directly — F-16)
        staged_sheet_names = {r.name for r in sheet.rows if r.is_staged}
        assert "A_CAL_SCALAR_B" in staged_sheet_names and "A_CAL_SCALAR_A" not in staged_sheet_names, (
            f"StagingSheet did not reflect pasted entry: {staged_sheet_names!r}"
        )
        await _show_tab(panel, pilot, "patch_tab_script", "patch_win_script")
        ledger_rows = "\n".join(painted_rows(app, need(panel, "#patch_doc_entries_table", DataTable)))
        assert f"0x{ADDR_SCALAR_B:X}".lower() in ledger_rows.lower(), ledger_rows
        assert "Staged (1)" in _label_text(need(panel, "#patch_staged_filter_button", Button))

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


def test_pux2_007_malformed_paste_keeps_drawer_open_with_error_verdict_and_undo_recovery(
    tmp_path: Path, pux2_fixture: dict
) -> None:
    """R-PUX2-007/2: Parsing malformed pasted JSON from the Paste Import drawer loads the
    error state with 1 Undo snapshot, paints a red error verdict, keeps #patch_win_json_body
    open, and Ctrl+Z Undo restores prior entries cleanly."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_A", "600")
        prior_entries = _entries_snapshot(svc)
        undo_before = svc.history_depths()["back"]

        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        toggle_btn = need(panel, "#patch_paste_toggle_button", Button)
        drawer = need(panel, "#patch_win_json_body")
        toggle_btn.press()
        await _wait_for(pilot, lambda: not drawer.has_class("hidden"), "drawer opens")

        need(panel, "#patch_paste_text", TextArea).load_text("{broken json payload")
        await _wait_for(
            pilot,
            lambda: not need(panel, "#patch_paste_parse_button", Button).disabled,
            "Parse pasted enables on malformed text",
        )
        need(panel, "#patch_paste_parse_button", Button).press()
        await _wait_for(pilot, lambda: svc.document.has_errors, "malformed paste sets errors")
        await settle(pilot, 4)

        assert not drawer.has_class("hidden") and drawer.region.area > 0, (
            "malformed paste must keep Paste Import drawer open"
        )
        assert _label_text(toggle_btn).strip() == "Hide Paste"
        assert svc.history_depths()["back"] == undo_before + 1, "malformed paste must record 1 Undo snapshot"
        vtxt = _verdict_text(panel)
        assert "✗" in vtxt and "✓" not in vtxt, f"malformed paste must show red error verdict: {vtxt!r}"
        fg = _strip_fg_colours(app, need(panel, "#patch_json_verdict"))
        assert any(_is_red_hex(c) for c in fg), f"malformed paste verdict must paint red: {fg}"
        assert _issues_text(panel).strip(), "malformed paste must surface findings in #patch_doc_issues"

        # Undo via Ctrl+Z restores prior staged entries cleanly
        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("ctrl+z")
        await _wait_for(
            pilot,
            lambda: not svc.document.has_errors and _entries_snapshot(svc) == prior_entries,
            "Ctrl+Z restores prior document after malformed paste",
        )
        await settle(pilot, 3)
        assert json.loads(need(panel, "#patch_json_view", TextArea).text) == json.loads(_live_json(svc))

        # F-14: Malformed direct parse_paste over a clean state MUST mark panel dirty and clear stale _parsed_paste_text
        panel.mark_saved()
        assert panel._dirty is False
        app._parsed_paste_text = "stale_prior_paste"
        panel.post_message(panel.ActionRequested("parse_paste", "", "", "", paste_text="{broken_direct"))
        await _wait_for(pilot, lambda: svc.document.has_errors, "direct malformed paste sets errors")
        await settle(pilot, 3)
        assert panel._dirty is True, "malformed parse_paste must mark panel dirty (F-14)"
        assert app._parsed_paste_text is None, "malformed parse_paste must clear stale _parsed_paste_text (F-14)"

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX2-008 — Edit JSON enabled on draft & file-backed, live-seeded, single modal
# --------------------------------------------------------------------------- #


def test_pux2_008_edit_json_seeds_live_draft_ignoring_dirty_paste_buffer(
    tmp_path: Path, pux2_fixture: dict
) -> None:
    """R-PUX2-008/1: On a staged draft with dirty decoy text in #patch_paste_text, Edit JSON
    stays enabled and opens ChangeSetJsonScreen seeded from the live serialized active document."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_A", "600")
        expected_seed = _live_json(svc)

        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        # Dirty the paste buffer with decoy text to kill any paste-seeded mutant
        need(panel, "#patch_paste_text", TextArea).load_text('{"decoy": "stale_paste_buffer"}')
        await settle(pilot, 2)

        edit_btn = need(panel, "#patch_edit_json_button", Button)
        assert edit_btn.disabled is False
        edit_btn.press()
        await _wait_for(pilot, lambda: _json_popup_ready(app), "ChangeSetJsonScreen opens")
        await settle(pilot, 2)

        modal_text = app.screen.query_one("#changeset_json_text", TextArea).text
        assert json.loads(modal_text) == json.loads(expected_seed), (
            f"Edit JSON modal was not seeded from live document: got {modal_text[:160]!r}"
        )
        assert "stale_paste_buffer" not in modal_text
        assert modal_text != DUMMY_CHANGESET_TEXT

        app.screen.query_one("#changeset_json_cancel", Button).press()
        await _wait_for(pilot, lambda: not isinstance(app.screen, ChangeSetJsonScreen), "modal closes")

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


def test_pux2_008_edit_json_stays_enabled_and_live_seeded_on_file_backed_doc_after_actions(
    tmp_path: Path, pux2_fixture: dict
) -> None:
    """R-PUX2-008/2: File-backed .json document loaded from disk keeps #patch_edit_json_button
    enabled immediately after load, after validate_doc, after add_entry, and after Undo, and
    seeds ChangeSetJsonScreen from the live serialized document (not #patch_paste_text)."""
    disk_file = tmp_path / "cal_file_backed.json"
    disk_file.write_text(
        _doc_json([{"type": "bytes", "address": f"0x{ADDR_SCALAR_B:X}", "bytes": "34 12", "symbol": "A_CAL_SCALAR_B"}]),
        encoding="utf-8",
    )

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        edit_btn = need(panel, "#patch_edit_json_button", Button)

        # 1. After loading .json file from disk (_patch_editor_load_tail)
        await _load_change_file(app, pilot, panel, disk_file)
        assert svc.document.source_path == disk_file
        assert edit_btn.disabled is False, "Edit JSON must stay enabled after loading a file-backed .json"

        # 2. After validate_doc action (on_patch_editor_panel_action_requested)
        panel.post_message(panel.ActionRequested("validate_doc", "", "", ""))
        await settle(pilot, 4)
        assert edit_btn.disabled is False, "Edit JSON must stay enabled after validate_doc on file-backed doc"

        # 3. After add_entry action (on_patch_editor_panel_action_requested)
        panel.post_message(panel.ActionRequested("add_entry", f"0x{ADDR_SCALAR_C:X}", "", "55 66"))
        await _wait_for(pilot, lambda: len(svc.document.entries) == 2, "add_entry appends second entry")
        await settle(pilot, 3)
        assert edit_btn.disabled is False, "Edit JSON must stay enabled after add_entry on file-backed doc"

        # 4. After Ctrl+Z + Ctrl+Y (_patch_refresh_tail)
        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("ctrl+z")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 1, "undo removes second entry")
        await settle(pilot, 3)
        assert edit_btn.disabled is False, "Edit JSON must stay enabled after Undo on file-backed doc"

        await pilot.press("ctrl+y")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 2, "redo restores second entry")
        await settle(pilot, 3)
        assert edit_btn.disabled is False, "Edit JSON must stay enabled after Redo on file-backed doc"

        # Dirty paste buffer and click Edit JSON -> modal gets live 2-entry file-backed JSON
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        need(panel, "#patch_paste_text", TextArea).load_text('{"decoy": "ignore_me"}')
        await settle(pilot, 2)
        expected_seed = _live_json(svc)

        edit_btn.press()
        await _wait_for(pilot, lambda: _json_popup_ready(app), "ChangeSetJsonScreen opens for file-backed doc")
        modal_text = app.screen.query_one("#changeset_json_text", TextArea).text
        assert json.loads(modal_text) == json.loads(expected_seed), modal_text[:160]
        assert "ignore_me" not in modal_text

        app.screen.query_one("#changeset_json_cancel", Button).press()
        await _wait_for(pilot, lambda: not isinstance(app.screen, ChangeSetJsonScreen), "modal closes")

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


def test_pux2_008_duplicate_edit_json_request_pushes_single_modal(
    tmp_path: Path, pux2_fixture: dict
) -> None:
    """R-PUX2-008/3: Double-firing EditJsonRequested back-to-back and while a modal is open
    pushes at most one ChangeSetJsonScreen onto app.screen_stack."""

    async def body(app, pilot, panel, sheet):
        # Fire twice back-to-back without settling between them
        panel.post_message(panel.EditJsonRequested(paste_text=""))
        panel.post_message(panel.EditJsonRequested(paste_text=""))
        await _wait_for(pilot, lambda: _json_popup_ready(app), "first modal mounts")
        await settle(pilot, 4)

        modals_1 = [s for s in app.screen_stack if isinstance(s, ChangeSetJsonScreen)]
        assert len(modals_1) == 1, f"expected 1 ChangeSetJsonScreen after double-fire, got {len(modals_1)}"

        # Fire a third time while modal is already active on screen_stack
        panel.post_message(panel.EditJsonRequested(paste_text=""))
        await settle(pilot, 4)
        modals_2 = [s for s in app.screen_stack if isinstance(s, ChangeSetJsonScreen)]
        assert len(modals_2) == 1, f"expected 1 ChangeSetJsonScreen while modal open, got {len(modals_2)}"

        app.screen.query_one("#changeset_json_cancel", Button).press()
        await _wait_for(pilot, lambda: not isinstance(app.screen, ChangeSetJsonScreen), "single cancel closes all modals")

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX2-009 — Confirm valid edited JSON: path preservation, cleanup, kind change, Undo
# --------------------------------------------------------------------------- #


def test_pux2_009_confirm_valid_edit_preserves_path_cleans_state_and_supports_undo(
    tmp_path: Path, pux2_fixture: dict, monkeypatch
) -> None:
    """R-PUX2-009/1: Confirming valid matching-kind JSON in ChangeSetJsonScreen on a loaded
    file updates entries, preserves source_path, leaves disk bytes untouched, hides
    #patch_saveback_row, clears _parsed_paste_text, invalidates active check run, marks panel
    dirty, refreshes ledger/sheet/JSON view, pushes 1 Undo snapshot, and Ctrl+Z restores prior."""
    statuses = record_statuses(monkeypatch)
    disk_file = tmp_path / "cal_edit.json"
    disk_file.write_text(
        _doc_json([{"type": "bytes", "address": f"0x{ADDR_SCALAR_A:X}", "bytes": "11 22", "symbol": "A_CAL_SCALAR_A"}]),
        encoding="utf-8",
    )
    disk_bytes_before = disk_file.read_bytes()

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        await _load_change_file(app, pilot, panel, disk_file)
        assert svc.document.source_path == disk_file
        assert panel._dirty is False
        prior_entries = _entries_snapshot(svc)

        # Arm stale prompt, stale paste tracking, and active check run
        saveback = need(panel, "#patch_saveback_row")
        saveback.remove_class("hidden")
        app._parsed_paste_text = "stale_paste_tracking"
        _install_stub_check_run(svc)
        undo_before = svc.history_depths()["back"]

        edited_json = _doc_json(
            [
                {"type": "bytes", "address": f"0x{ADDR_SCALAR_A:X}", "bytes": "11 22", "symbol": "A_CAL_SCALAR_A"},
                {"type": "bytes", "address": f"0x{ADDR_SCALAR_B:X}", "bytes": "33 44", "symbol": "A_CAL_SCALAR_B"},
            ],
            kind="change",
        )

        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        edit_btn = need(panel, "#patch_edit_json_button", Button)
        assert edit_btn.disabled is False, "Edit JSON must be enabled on file-backed .json document"
        edit_btn.press()
        await _wait_for(pilot, lambda: _json_popup_ready(app), "modal opens")

        mark = len(statuses)
        app.screen.query_one("#changeset_json_text", TextArea).load_text(edited_json)
        await settle(pilot, 2)
        app.screen.query_one("#changeset_json_confirm", Button).press()
        await _wait_for(
            pilot,
            lambda: not isinstance(app.screen, ChangeSetJsonScreen) and len(svc.document.entries) == 2,
            "confirm applies edited 2-entry document",
        )
        await settle(pilot, 4)

        assert [e.address for e in svc.document.entries] == [ADDR_SCALAR_A, ADDR_SCALAR_B]
        assert svc.document.source_path == disk_file, (
            f"matching-kind confirm must preserve source_path={disk_file}, got {svc.document.source_path!r}"
        )
        assert disk_file.read_bytes() == disk_bytes_before, "confirm must NOT write to disk"
        assert saveback.has_class("hidden"), "confirm must hide stale #patch_saveback_row"
        assert app._parsed_paste_text is None, "confirm must clear stale _parsed_paste_text"
        assert svc.check_run_is_current() is False, "confirm must invalidate active check run"
        assert panel._dirty is True, "confirm must mark panel dirty"
        assert svc.history_depths()["back"] == undo_before + 1, "confirm must push 1 Undo snapshot"
        assert need(panel, "#patch_edit_json_button", Button).disabled is False
        assert json.loads(need(panel, "#patch_json_view", TextArea).text) == json.loads(_live_json(svc))
        assert "Staged (2)" in _label_text(need(panel, "#patch_staged_filter_button", Button))
        staged_after_confirm = {r.name for r in sheet.rows if r.is_staged}
        assert {"A_CAL_SCALAR_A", "A_CAL_SCALAR_B"}.issubset(staged_after_confirm), (
            f"StagingSheet did not reflect confirmed entries: {staged_after_confirm!r}"
        )
        confirm_statuses = " ".join(statuses[mark:]).lower()
        assert confirm_statuses and ("save" in confirm_statuses or "memory" in confirm_statuses), statuses[mark:]

        # Ledger displays both entries
        await _show_tab(panel, pilot, "patch_tab_script", "patch_win_script")
        ledger_txt = "\n".join(painted_rows(app, need(panel, "#patch_doc_entries_table", DataTable))).lower()
        assert f"0x{ADDR_SCALAR_A:X}".lower() in ledger_txt and f"0x{ADDR_SCALAR_B:X}".lower() in ledger_txt

        # Undo via Ctrl+Z restores prior 1-entry document
        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("ctrl+z")
        await _wait_for(pilot, lambda: _entries_snapshot(svc) == prior_entries, "Ctrl+Z restores prior entries")
        await settle(pilot, 3)
        assert json.loads(need(panel, "#patch_json_view", TextArea).text) == json.loads(_live_json(svc))
        assert "Staged (1)" in _label_text(need(panel, "#patch_staged_filter_button", Button))
        staged_after_undo = {r.name for r in sheet.rows if r.is_staged}
        assert "A_CAL_SCALAR_A" in staged_after_undo and "A_CAL_SCALAR_B" not in staged_after_undo, (
            f"StagingSheet did not revert after Undo: {staged_after_undo!r}"
        )

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


def test_pux2_009_confirm_kind_change_clears_source_path_without_disk_write(
    tmp_path: Path, pux2_fixture: dict
) -> None:
    """R-PUX2-009/2: Confirming edited JSON that changes 'kind' from 'change' to 'check' on a
    file-backed document clears source_path to None without writing to disk, and Undo restores."""
    disk_file = tmp_path / "cal_kind.json"
    disk_file.write_text(
        _doc_json([{"type": "bytes", "address": f"0x{ADDR_SCALAR_A:X}", "bytes": "11 22"}], kind="change"),
        encoding="utf-8",
    )
    disk_bytes_before = disk_file.read_bytes()

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        await _load_change_file(app, pilot, panel, disk_file)
        assert svc.document.source_path == disk_file and svc.document.kind == "change"

        check_json = _doc_json(
            [{"type": "bytes", "address": f"0x{ADDR_SCALAR_A:X}", "bytes": "55 66"}],
            kind="check",
        )
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        edit_btn = need(panel, "#patch_edit_json_button", Button)
        assert edit_btn.disabled is False, "Edit JSON must be enabled on file-backed .json for kind change"
        edit_btn.press()
        await _wait_for(pilot, lambda: _json_popup_ready(app), "modal opens")

        app.screen.query_one("#changeset_json_text", TextArea).load_text(check_json)
        await settle(pilot, 2)
        app.screen.query_one("#changeset_json_confirm", Button).press()
        await _wait_for(
            pilot,
            lambda: not isinstance(app.screen, ChangeSetJsonScreen) and svc.document.kind == "check",
            "confirm applies kind='check' document",
        )
        await settle(pilot, 4)

        assert svc.document.kind == "check"
        assert svc.document.source_path is None, (
            f"changing kind 'change'->'check' must clear source_path, got {svc.document.source_path!r}"
        )
        assert disk_file.read_bytes() == disk_bytes_before, "kind change must NOT write to disk"
        assert panel._dirty is True

        # Undo restores kind='change'
        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("ctrl+z")
        await _wait_for(pilot, lambda: svc.document.kind == "change", "Undo restores kind='change'")

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


def test_pux2_009_change_service_load_text_preserve_source_path_contract(tmp_path: Path) -> None:
    """R-PUX2-009/3: ChangeService.load_text preserves outgoing source_path ONLY when
    preserve_source_path=True, parse succeeds without errors, and document.kind matches."""
    svc = ChangeService()
    sig = inspect.signature(svc.load_text)
    assert "preserve_source_path" in sig.parameters, (
        "ChangeService.load_text must accept keyword parameter preserve_source_path"
    )
    origin = tmp_path / "origin.json"
    change_1 = _doc_json([{"type": "bytes", "address": "0x1000", "bytes": "11 22"}], kind="change")
    change_2 = _doc_json([{"type": "bytes", "address": "0x1010", "bytes": "33 44"}], kind="change")
    check_1 = _doc_json([{"type": "bytes", "address": "0x1010", "bytes": "33 44"}], kind="check")

    # 1. Matching kind + preserve_source_path=True -> preserves path, pushes Undo
    svc.load_text(change_1)
    svc.document.source_path = origin
    undo_0 = svc.history_depths()["back"]
    res_same = svc.load_text(change_2, preserve_source_path=True)
    assert res_same.ok
    assert svc.document.source_path == origin
    assert svc.history_depths()["back"] == undo_0 + 1

    # 2. preserve_source_path=False -> clears path
    res_false = svc.load_text(change_1, preserve_source_path=False)
    assert res_false.ok
    assert svc.document.source_path is None

    # 3. Changed kind + preserve_source_path=True -> clears path
    svc.document.source_path = origin
    res_kind = svc.load_text(check_1, preserve_source_path=True)
    assert res_kind.ok
    assert svc.document.kind == "check"
    assert svc.document.source_path is None

    # 4. Errored parse + preserve_source_path=True -> clears path
    svc.load_text(change_1)
    svc.document.source_path = origin
    res_err = svc.load_text("{not valid json", preserve_source_path=True)
    assert not res_err.ok
    assert svc.document.source_path is None


# --------------------------------------------------------------------------- #
# R-PUX2-010 — Invalid JSON confirm and Cancel/Escape leave state unchanged
# --------------------------------------------------------------------------- #


def test_pux2_010_invalid_json_confirm_leaves_doc_undo_and_paste_unchanged(
    tmp_path: Path, pux2_fixture: dict, monkeypatch
) -> None:
    """R-PUX2-010/1: Confirming syntax-invalid or schema-invalid JSON in ChangeSetJsonScreen
    leaves active document, source_path, Undo history, and #patch_paste_text unchanged while
    surfacing collected issues in #patch_doc_issues, #patch_json_verdict, and status."""
    statuses = record_statuses(monkeypatch)
    disk_file = tmp_path / "orig_valid.json"
    disk_file.write_text(
        _doc_json([{"type": "bytes", "address": f"0x{ADDR_SCALAR_A:X}", "bytes": "11 22", "symbol": "A_CAL_SCALAR_A"}]),
        encoding="utf-8",
    )

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        await _load_change_file(app, pilot, panel, disk_file)
        sentinel_paste = '{"sentinel": "keep_paste_untouched"}'
        need(panel, "#patch_paste_text", TextArea).load_text(sentinel_paste)
        await settle(pilot, 2)

        before_entries = _entries_snapshot(svc)
        before_undo = svc.history_depths()["back"]
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")

        schema_bad = _doc_json([{"type": "bytes", "address": f"0x{ADDR_SCALAR_B:X}", "bytes": "ZZ"}])
        for tag, bad_payload, expect_code in (
            ("syntax", "{not valid json", "MF-JSON-PARSE"),
            ("schema", schema_bad, "CHG-BYTES-SYNTAX"),
        ):
            mark = len(statuses)
            edit_btn = need(panel, "#patch_edit_json_button", Button)
            assert edit_btn.disabled is False, f"{tag}: Edit JSON must be enabled on file-backed doc"
            edit_btn.press()
            await _wait_for(pilot, lambda: _json_popup_ready(app), f"{tag}: modal opens")

            app.screen.query_one("#changeset_json_text", TextArea).load_text(bad_payload)
            await settle(pilot, 2)
            app.screen.query_one("#changeset_json_confirm", Button).press()
            await _wait_for(
                pilot,
                lambda: not isinstance(app.screen, ChangeSetJsonScreen),
                f"{tag}: modal closes on invalid confirm",
            )
            await settle(pilot, 4)

            assert _entries_snapshot(svc) == before_entries, f"{tag}: invalid confirm mutated active entries"
            assert svc.document.source_path == disk_file, f"{tag}: invalid confirm mutated source_path"
            assert svc.history_depths()["back"] == before_undo, f"{tag}: invalid confirm pushed Undo"
            assert need(panel, "#patch_paste_text", TextArea).text == sentinel_paste, (
                f"{tag}: invalid confirm overwrote #patch_paste_text"
            )
            issues_txt = _issues_text(panel)
            assert expect_code in issues_txt, f"{tag}: expected {expect_code!r} in #patch_doc_issues, got {issues_txt!r}"
            vtxt = _verdict_text(panel)
            assert "✗" in vtxt and "✓" not in vtxt, f"{tag}: error verdict missing: {vtxt!r}"
            assert statuses[mark:], f"{tag}: status message not emitted on invalid confirm"

        # F-12: Re-opening Edit JSON and confirming unchanged valid JSON MUST clear the stale red '✗' verdict
        need(panel, "#patch_edit_json_button", Button).press()
        await _wait_for(pilot, lambda: _json_popup_ready(app), "valid re-confirm modal opens")
        app.screen.query_one("#changeset_json_confirm", Button).press()
        await _wait_for(pilot, lambda: not isinstance(app.screen, ChangeSetJsonScreen), "valid re-confirm closes")
        await settle(pilot, 4)
        v_cleared = _verdict_text(panel)
        assert "unvalidated" in v_cleared.lower() and "✗" not in v_cleared, (
            f"equal-payload valid confirm kept stale red error verdict: {v_cleared!r}"
        )

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


def test_pux2_010_cancel_and_escape_leave_doc_dirty_and_paste_unchanged(
    tmp_path: Path, pux2_fixture: dict
) -> None:
    """R-PUX2-010/2: Clicking Cancel and pressing Escape after editing ChangeSetJsonScreen on
    a file-backed document leave active entries, source_path, Undo depth, _dirty, and
    #patch_paste_text completely unchanged."""
    disk_file = tmp_path / "orig_cancel.json"
    disk_file.write_text(
        _doc_json([{"type": "bytes", "address": f"0x{ADDR_SCALAR_A:X}", "bytes": "11 22", "symbol": "A_CAL_SCALAR_A"}]),
        encoding="utf-8",
    )

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        await _load_change_file(app, pilot, panel, disk_file)
        assert panel._dirty is False
        sentinel_paste = '{"sentinel": "unchanged_by_cancel"}'
        paste_ta = need(panel, "#patch_paste_text", TextArea)
        with paste_ta.prevent(TextArea.Changed):
            paste_ta.load_text(sentinel_paste)
        await settle(pilot, 2)
        assert panel._dirty is False

        before_entries = _entries_snapshot(svc)
        before_undo = svc.history_depths()["back"]
        candidate_edit = _doc_json(
            [{"type": "bytes", "address": f"0x{ADDR_SCALAR_C:X}", "bytes": "99 88", "symbol": "A_CAL_SCALAR_C"}]
        )
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")

        for mode in ("cancel_button", "escape_key"):
            edit_btn = need(panel, "#patch_edit_json_button", Button)
            assert edit_btn.disabled is False, f"{mode}: Edit JSON must be enabled on file-backed doc"
            edit_btn.press()
            await _wait_for(pilot, lambda: _json_popup_ready(app), f"{mode}: modal opens")
            app.screen.query_one("#changeset_json_text", TextArea).load_text(candidate_edit)
            await settle(pilot, 2)

            if mode == "cancel_button":
                app.screen.query_one("#changeset_json_cancel", Button).press()
            else:
                await pilot.press("escape")
            await _wait_for(
                pilot,
                lambda: not isinstance(app.screen, ChangeSetJsonScreen),
                f"{mode}: modal dismisses",
            )
            await settle(pilot, 3)

            assert _entries_snapshot(svc) == before_entries, f"{mode}: mutated active entries"
            assert svc.document.source_path == disk_file, f"{mode}: mutated source_path"
            assert svc.history_depths()["back"] == before_undo, f"{mode}: pushed Undo snapshot"
            assert panel._dirty is False, f"{mode}: flipped _dirty flag"
            assert need(panel, "#patch_paste_text", TextArea).text == sentinel_paste, (
                f"{mode}: mutated #patch_paste_text"
            )

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX2-011 — 1 MiB UTF-8 byte cap on Edit JSON open and confirm
# --------------------------------------------------------------------------- #


def test_pux2_011_one_mib_utf8_cap_open_refusal_over_1mib(
    tmp_path: Path, pux2_fixture: dict, monkeypatch
) -> None:
    """R-PUX2-011/2: When the live serialized active change document exceeds 1_048_576 UTF-8
    bytes, activating Edit JSON refuses to push ChangeSetJsonScreen, leaves active document and
    Undo history unchanged, and reports a non-fatal status message."""
    statuses = record_statuses(monkeypatch)

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        # Each byte in a 'bytes' entry serializes to 3 ASCII bytes ("41 "), so 360_000 bytes > 1 MiB.
        big_entry = ChangeEntry("bytes", ADDR_SCALAR_A, (0x41,) * 360_000)
        svc.document.entries = [big_entry]
        serialized_len = len(serialize_change_document(svc.document))
        assert serialized_len > ONE_MIB, f"precondition: serialized length must exceed 1 MiB, got {serialized_len}"

        before_undo = svc.history_depths()["back"]
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        mark = len(statuses)

        need(panel, "#patch_edit_json_button", Button).press()
        await settle(pilot, 5)

        assert not any(isinstance(s, ChangeSetJsonScreen) for s in app.screen_stack), (
            "Edit JSON must refuse pushing ChangeSetJsonScreen when live doc exceeds 1 MiB"
        )
        assert len(svc.document.entries) == 1 and len(svc.document.entries[0].encoded_bytes) == 360_000
        assert svc.history_depths()["back"] == before_undo
        assert statuses[mark:], "over-1-MiB Edit JSON open refusal must report a non-fatal status"

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


def test_pux2_011_one_mib_utf8_cap_accepts_exact_boundary_and_refuses_overflow(
    tmp_path: Path, pux2_fixture: dict, monkeypatch
) -> None:
    """R-PUX2-011/1, R-PUX2-011/3: A live document <= 1_048_576 bytes opens ChangeSetJsonScreen,
    an exact 1_048_576-byte UTF-8 valid JSON payload is accepted by _apply_changeset_json_edit,
    while 1_048_577-byte ASCII and multibyte UTF-8 payloads (char len < 1 MiB, UTF-8 byte len
    > 1 MiB) are refused without mutating the document or Undo history."""
    statuses = record_statuses(monkeypatch)

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_A", "600")
        assert len(serialize_change_document(svc.document)) <= ONE_MIB

        # 1. Within-cap open succeeds
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        need(panel, "#patch_edit_json_button", Button).press()
        await _wait_for(pilot, lambda: _json_popup_ready(app), "within-cap modal opens")
        app.screen.query_one("#changeset_json_cancel", Button).press()
        await _wait_for(pilot, lambda: not isinstance(app.screen, ChangeSetJsonScreen), "modal closes")
        await settle(pilot, 2)

        # 2. Exact 1_048_576-byte UTF-8 confirm payload is ACCEPTED
        base_valid = _doc_json(
            [{"type": "bytes", "address": f"0x{ADDR_SCALAR_B:X}", "bytes": "AB CD", "symbol": "A_CAL_SCALAR_B"}]
        )
        pad_len = ONE_MIB - len(base_valid.encode("utf-8"))
        assert pad_len > 0
        exact_1mib = base_valid + (" " * pad_len)
        assert len(exact_1mib.encode("utf-8")) == ONE_MIB

        undo_before_exact = svc.history_depths()["back"]
        app._apply_changeset_json_edit(exact_1mib)
        await settle(pilot, 3)
        assert [e.address for e in svc.document.entries] == [ADDR_SCALAR_B], (
            "exact 1_048_576-byte UTF-8 confirm payload must be accepted"
        )
        assert svc.history_depths()["back"] == undo_before_exact + 1

        # 3. 1_048_577-byte ASCII payload AND multibyte UTF-8 payload (> 1 MiB bytes, < 1 MiB chars) REFUSED
        over_ascii = exact_1mib + " "
        assert len(over_ascii.encode("utf-8")) == ONE_MIB + 1

        # Valid JSON structure whose string value contains 2-byte UTF-8 'é' characters:
        # char count < 1_048_576, UTF-8 byte count > 1_048_576 (kills len(str) mutant!)
        over_utf8 = _doc_json(
            [{"type": "string", "address": f"0x{ADDR_SCALAR_C:X}", "value": "é" * 600_000}],
            ensure_ascii=False,
        )
        assert len(over_utf8) < ONE_MIB, f"precondition: char len must be < 1 MiB, got {len(over_utf8)}"
        assert len(over_utf8.encode("utf-8")) > ONE_MIB, "precondition: UTF-8 byte len must exceed 1 MiB"

        entries_before = _entries_snapshot(svc)
        undo_before_refuse = svc.history_depths()["back"]

        for label, oversized in (("ascii_1MiB+1", over_ascii), ("multibyte_utf8", over_utf8)):
            mark = len(statuses)
            app._apply_changeset_json_edit(oversized)
            await settle(pilot, 3)
            assert _entries_snapshot(svc) == entries_before, f"{label}: oversized confirm mutated document"
            assert svc.history_depths()["back"] == undo_before_refuse, f"{label}: oversized confirm pushed Undo"
            assert statuses[mark:], f"{label}: oversized confirm must report non-fatal status"

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX2-012 — Hostile escape, bidi, literal Rich markup, and >256-char clipping
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("size", [WIDE_SIZE, (200, 44)], ids=["120x34", "200x44"])
def test_pux2_012_hostile_payloads_sanitized_literally_across_paste_file_and_edit_routes(
    tmp_path: Path, pux2_fixture: dict, monkeypatch, size: tuple[int, int]
) -> None:
    """R-PUX2-012/1, R-PUX2-012/2: Hostile payloads with ANSI CSI, C1 CSI, terminated OSC,
    unclosed OSC, DCS, C0/C1 controls, Unicode bidi overrides/isolates, Rich markup tags, and
    >300-char summaries routed through paste parse + Validate & Refresh, disk file load +
    Validate & Refresh, and ChangeSetJsonScreen invalid confirm render single-line verdicts
    (height == 1) and status messages with all escapes/controls/bidi stripped, markup rendered
    literally, and long tokens clipped <= 256 chars with '…'."""
    statuses = record_statuses(monkeypatch)

    payload_escapes_markup = (
        "[red]PWN[/red]_SAFE\x1b[31m\x9b31m\x1b]0;pwn\x07\x1bPq#0;2\x1b\\\u202e\u2066\x00"
    )
    payload_unclosed_osc = "HEAD_OK\x1b]0;unclosed_tail"
    payload_long = "Q" * 310

    def _hostile_doc(sym: str) -> str:
        return _doc_json(
            [{"type": "bytes", "address": f"0x{ADDR_SCALAR_A:X}", "bytes": "11 22", "symbol": sym}]
        )

    hostile_file = tmp_path / "hostile_on_disk.json"
    hostile_file.write_text(_hostile_doc(payload_escapes_markup + "_" + payload_long), encoding="utf-8")

    async def body(app, pilot, panel, sheet):
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        verdict = need(panel, "#patch_json_verdict")

        # --- Route 0: Direct raw-string sanitizer + ValidationIssue through Validate & Refresh ---
        # ValidationIssue.__post_init__ pre-sanitizes some escapes, so we verify BOTH:
        # (a) direct raw ingress into panel.set_json_verdict / app._sanitize_status_token (no masking), and
        # (b) end-to-end Validate & Refresh over seeded ValidationIssue objects.
        svc = app._change_service
        for tag, raw_msg, expect_substr, forbid_list in (
            ("raw_escapes", payload_escapes_markup, "[red]PWN[/red]_SAFE", ("pwn",)),
            ("raw_unclosed_osc", payload_unclosed_osc, "HEAD_OK", ("unclosed_tail",)),
            ("raw_long", payload_long, "Q" * 20, ("Q" * 257,)),
            ("c1_osc", "A\x9d0;pwn\x9cB", "AB", ("pwn", "0;")),
            ("c1_dcs", "A\x90q#0;2\x9cB", "AB", ("q#0;2",)),
            ("c1_pm_apc_sos", "A\x9eSEC\x9c\x9fAPC\x9c\x98SOS\x9cB", "AB", ("SEC", "APC", "SOS")),
            ("osc_c1_st", "HEAD\x1b]0;pwn\x9cTAIL", "HEADTAIL", ("pwn", "0;")),
            ("osc_with_csi", "HEAD\x1b]0;pwn\x1b[31mSAFE\x07END", "HEADEND", ("pwn", "SAFE", "]0;")),
            ("esc_charset", "A\x1b(B\x1bcZ", "AZ", ("(B", "cZ")),
        ):
            # (a) Direct raw ingress into panel.set_json_verdict & app._sanitize_status_token
            panel.set_json_verdict(False, raw_msg, error_count=1)
            await settle(pilot, 2)
            v_dir = _verdict_text(panel)
            s_dir = app._sanitize_status_token(raw_msg)
            assert verdict.region.height == 1 and len(painted_rows(app, verdict)) == 1
            _assert_sanitized(v_dir, label=f"{tag} direct verdict")
            _assert_sanitized(s_dir, label=f"{tag} direct status")
            assert expect_substr in v_dir, f"{tag} direct expected {expect_substr!r} in {v_dir!r}"
            assert expect_substr in s_dir, f"{tag} direct status expected {expect_substr!r} in {s_dir!r}"
            if tag == "raw_escapes":
                assert "pwn" not in v_dir.lower().replace("[red]pwn[/red]", ""), v_dir
                assert "[red]PWN[/red]" in painted_rows(app, verdict)[0], painted_rows(app, verdict)
            else:
                for forbid_substr in forbid_list:
                    assert forbid_substr not in v_dir, f"{tag} direct leaked {forbid_substr!r}: {v_dir!r}"
                    assert forbid_substr not in s_dir, f"{tag} direct status leaked {forbid_substr!r}: {s_dir!r}"
            if tag == "raw_long":
                assert "…" in v_dir and len(v_dir) <= 256, f"{tag} direct len={len(v_dir)}: {v_dir!r}"
                assert "…" in s_dir and len(s_dir) <= 256, f"{tag} direct status len={len(s_dir)}: {s_dir!r}"

            # (b) End-to-end Validate & Refresh over ValidationIssue
            svc.document.issues = [
                ValidationIssue(
                    code="CHG-HOSTILE",
                    severity=ValidationSeverity.ERROR,
                    message=raw_msg,
                    artifact="changes",
                )
            ]
            mark = len(statuses)
            need(panel, "#patch_json_validate_refresh_button", Button).press()
            await settle(pilot, 4)
            v_raw = _verdict_text(panel)
            assert verdict.region.height == 1 and len(painted_rows(app, verdict)) == 1
            _assert_sanitized(v_raw, label=f"{tag} verdict")
            if tag == "osc_with_csi":
                assert "HEAD" in v_raw and "END" in v_raw and "pwn" not in v_raw.lower(), v_raw
            elif tag == "esc_charset":
                assert "A" in v_raw and "Z" in v_raw and "cZ" not in v_raw, v_raw
            else:
                assert expect_substr in v_raw, f"{tag} expected {expect_substr!r} in {v_raw!r}"
            if tag == "raw_escapes":
                assert "pwn" not in v_raw.lower().replace("[red]pwn[/red]", ""), v_raw
                painted = painted_rows(app, verdict)[0]
                _assert_no_raw_controls(painted, label=f"{tag} painted")
                if size[0] >= 200:
                    assert "[red]PWN[/red]" in painted, painted_rows(app, verdict)
                else:
                    assert "[red]PWN[/red]" in v_raw, v_raw
            elif tag not in ("osc_with_csi", "esc_charset"):
                for forbid_substr in forbid_list:
                    assert forbid_substr not in v_raw, f"{tag} leaked {forbid_substr!r}: {v_raw!r}"
            if tag == "raw_long":
                assert "…" in v_raw and len(v_raw) <= 256, f"{tag} len={len(v_raw)}: {v_raw!r}"
            for msg in statuses[mark:]:
                _assert_sanitized(msg, label=f"{tag} status")
                if tag == "raw_unclosed_osc":
                    assert "unclosed_tail" not in msg, msg
                if tag == "raw_long":
                    assert "Q" * 257 not in msg, msg

        # --- Route 1: Paste parse + Validate & Refresh across all 3 hostile payload classes ---
        # 1a. ANSI CSI + C1 CSI + terminated OSC + DCS + bidi + NUL + literal Rich markup
        mark = len(statuses)
        panel.post_message(panel.ActionRequested("parse_paste", "", "", "", paste_text=_hostile_doc(payload_escapes_markup)))
        await _wait_for(pilot, lambda: "CHG-SYMBOL-UNRESOLVED" in _verdict_text(panel), "hostile paste 1a error verdict")
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await settle(pilot, 4)

        v1 = _verdict_text(panel)
        assert verdict.region.height == 1 and len(painted_rows(app, verdict)) == 1
        _assert_no_raw_controls(v1, label="paste_1a verdict")
        assert "[red]PWN[/red]_SAFE" in v1, f"Rich markup must render literally in verdict: {v1!r}"
        painted_v1 = painted_rows(app, verdict)[0]
        _assert_no_raw_controls(painted_v1, label="paste_1a painted")
        if size[0] >= 200:
            assert "[red]PWN[/red]" in painted_v1, (
                f"Rich markup was swallowed on screen instead of painted literally: {painted_rows(app, verdict)!r}"
            )
        for msg in statuses[mark:]:
            _assert_no_raw_controls(msg, label="paste_1a status")

        # 1b. Unclosed OSC
        mark = len(statuses)
        panel.post_message(panel.ActionRequested("parse_paste", "", "", "", paste_text=_hostile_doc(payload_unclosed_osc)))
        await _wait_for(pilot, lambda: "HEAD_OK" in _verdict_text(panel), "hostile paste 1b unclosed OSC verdict")
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await settle(pilot, 4)

        v2 = _verdict_text(panel)
        assert verdict.region.height == 1
        _assert_no_raw_controls(v2, label="paste_1b verdict")
        assert "HEAD_OK" in v2, v2
        for msg in statuses[mark:]:
            _assert_no_raw_controls(msg, label="paste_1b status")

        # 1c. >300-char payload -> clipped <= 256 chars with ellipsis '…'
        mark = len(statuses)
        panel.post_message(panel.ActionRequested("parse_paste", "", "", "", paste_text=_hostile_doc(payload_long)))
        await _wait_for(pilot, lambda: "Q" * 20 in _verdict_text(panel), "hostile paste 1c long verdict")
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await settle(pilot, 4)

        v3 = _verdict_text(panel)
        assert verdict.region.height == 1
        _assert_no_raw_controls(v3, label="paste_1c verdict")
        assert "Q" * 20 in v3 and "…" in v3, f"expected clipped prefix + ellipsis in verdict: {v3!r}"
        assert len(v3) <= 256 and "Q" * 257 not in v3, f"long summary exceeded 256-char cap: len={len(v3)}"
        for msg in statuses[mark:]:
            _assert_no_raw_controls(msg, label="paste_1c status")
            assert "Q" * 257 not in msg, f"status exceeded 256-char token cap: len={len(msg)}"

        # --- Route 2: Disk .json file load + Validate & Refresh ---
        mark = len(statuses)
        await _load_change_file(app, pilot, panel, hostile_file, expect_errors=True)
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(pilot, lambda: "✗" in _verdict_text(panel), "hostile disk file verdict")
        await settle(pilot, 4)

        v_file = _verdict_text(panel)
        assert verdict.region.height == 1
        _assert_no_raw_controls(v_file, label="disk_file verdict")
        assert "[red]PWN[/red]_SAFE" in v_file, f"disk file verdict lost literal markup: {v_file!r}"
        assert "…" in v_file and len(v_file) <= 256 and "Q" * 257 not in v_file, f"disk file verdict not clipped <=256: len={len(v_file)} {v_file!r}"
        for msg in statuses[mark:]:
            _assert_no_raw_controls(msg, label="disk_file status")
            assert "Q" * 257 not in msg

        # --- Route 3: Edit JSON modal invalid confirm with hostile payload ---
        # Seed clean doc first so modal opens cleanly
        clean_json = _doc_json([{"type": "bytes", "address": f"0x{ADDR_SCALAR_A:X}", "bytes": "11 22"}])
        panel.post_message(panel.ActionRequested("parse_paste", "", "", "", paste_text=clean_json))
        await _wait_for(pilot, lambda: not app._change_service.document.has_errors, "clean doc restored")
        await settle(pilot, 3)

        mark = len(statuses)
        need(panel, "#patch_edit_json_button", Button).press()
        await _wait_for(pilot, lambda: _json_popup_ready(app), "modal opens for hostile confirm")
        app.screen.query_one("#changeset_json_text", TextArea).load_text(
            _hostile_doc(payload_escapes_markup + "_" + payload_long)
        )
        await settle(pilot, 2)
        app.screen.query_one("#changeset_json_confirm", Button).press()
        await _wait_for(pilot, lambda: not isinstance(app.screen, ChangeSetJsonScreen), "hostile confirm closes modal")
        await settle(pilot, 4)

        v_edit = _verdict_text(panel)
        assert verdict.region.height == 1
        _assert_no_raw_controls(v_edit, label="edit_json verdict")
        assert "[red]PWN[/red]_SAFE" in v_edit, f"edit_json verdict lost literal markup: {v_edit!r}"
        assert "…" in v_edit and len(v_edit) <= 256 and "Q" * 257 not in v_edit, f"edit_json verdict not clipped <=256: len={len(v_edit)} {v_edit!r}"
        assert statuses[mark:], "hostile edit_json invalid confirm must emit status"
        for msg in statuses[mark:]:
            _assert_no_raw_controls(msg, label="edit_json status")
            assert "Q" * 257 not in msg

    _drive(tmp_path, body, size=size, a2l=pux2_fixture["a2l"], image=pux2_fixture["s19_a"])
