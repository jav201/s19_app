"""Patch Editor UX and Funnel — Increment 3 blind verification suite (Group G1 + black-box ATs).

User story:   US-PUX3 (Whole-Bytes Type-Over Editor)
Requirements: ``.dev-flow/2026-12-19-patch-editor-ux/inc-3/01-requirements.md`` (R-PUX3-001 .. R-PUX3-012).
Cases:        ``.dev-flow/2026-12-19-patch-editor-ux/inc-3/02-test-cases-G1.md``.

Drives the real ``S19TuiApp`` under Textual Pilot and the pure ``patch_raw_packer`` helpers
over a generated synthetic A2L + dual-image S19 fixture. Expected bytes and serialized JSON
are computed via ``struct.pack``, ``str.encode``, ``s19_app.tui.a2l_definition.encode_definition``,
and ``serialize_change_document``.

New inc-3 seams (``#patch_whole_bytes_button``, ``#patch_raw_context_bar``,
``#patch_raw_offset_input``, ``#patch_raw_five_base``, ``TYPEOVER_KINDS``,
``_sanitize_raw_token``, ``resolve_typeover_layout``, ``parse_raw_offset``,
``pack_typeover``, ``format_five_bases``, ``build_byte_map``, ``load_symbol_context``,
``update_symbol_bytes``, ``clear_symbol_context``, ``set_overwrite_kind``,
``SymbolTypeOverSubmitted``, ``RawTargetClosed``, ``WholeBytesStageRequested``) are reached
lazily inside each test body so pytest collection succeeds on base commit ``4b43ffd33`` and
every test executes and fails cleanly RED on its own behavioral assertion.
"""
from __future__ import annotations

import asyncio
import colorsys
import json
import re
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, ".")
import s19_app

print(f"S19_APP_UNDER_TEST={s19_app.__file__}", flush=True)

import pytest
from rich.text import Text
from textual.widgets import Button, DataTable, Input, Label, Static, TextArea

from s19_app.tui import a2l_definition as model
from s19_app.tui import patch_raw_packer as prp
from s19_app.tui.app import S19TuiApp
from s19_app.tui.changes.io import (
    parse_change_document,
    read_change_document,
    serialize_change_document,
)
from s19_app.tui.changes.model import ChangeEntry
from s19_app.tui.services.change_service import ChangeService
from tests.b97_probes import is_displayed, painted_rows, record_statuses, span_colours
from tests.support.b100_workers import settle_workers
from tests.support.b103_inc8_p import MIN_SIZE, need, selected_name, settle
from tests.support.timing import wait_until

WIDE_SIZE = (120, 34)
NARROW_SIZE = MIN_SIZE  # (80, 24)

ADDR_STR = 0x1000
ADDR_U16_LE = 0x1010
ADDR_S16_LE = 0x1020
ADDR_U16_BE = 0x1030
ADDR_S8 = 0x1040
ADDR_BLK8 = 0x1050
ADDR_BITMASK = 0x1060
ADDR_MEAS_RO = 0x1070
ADDR_REFUSED = 0x1080
ADDR_OVERSIZE = 0x1100
ADDR_LONG_NAME = 0x1250
ADDR_HOSTILE_BYTES = 0x1260
ADDR_WIDE20 = 0x1280

LONG_SYMBOL_NAME = "A_CAL_LONG_" + ("X" * 95)  # 106 chars > 96 display clip limit
HOSTILE_FW_BYTES = "\x1b[2J\u202eOK\x9d0;pwn\x9c".encode("utf-8")  # 18 bytes, valid UTF-8
HOSTILE_SYMBOL_RAW = (
    "\x1b[31m\x9d0;pwn\x9c\x1bPq#0;2\x1b\\\u202e\u2028\U000e0041[red]PWN[/red]"
)

BIDI_CONTROLS = frozenset(
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c"
)
INVISIBLE_CONTROLS = frozenset("\u200b\u200c\u200d\u2060\ufeff\u2028\u2029")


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


def _build_pux3_fixture(workdir: Path) -> dict:
    workdir.mkdir(parents=True, exist_ok=True)
    s19_a = _write_s19(
        workdir / "pux3_image_a.s19",
        0x1000,
        0x300,
        {
            ADDR_STR: b"ABCDEFGH",
            ADDR_U16_LE: struct.pack("<H", 1000),
            ADDR_S16_LE: struct.pack("<h", 250),
            ADDR_U16_BE: struct.pack(">H", 500),
            ADDR_S8: struct.pack("<b", 12),
            ADDR_BLK8: bytes(range(0x10, 0x18)),
            ADDR_BITMASK: b"\x50\x12",
            ADDR_MEAS_RO: struct.pack("<H", 0x1234),
            ADDR_REFUSED: b"\x01\x02\x03\x04",
            ADDR_OVERSIZE: bytes([i & 0xFF for i in range(300)]),
            ADDR_LONG_NAME: b"LONGNAME",
            ADDR_HOSTILE_BYTES: HOSTILE_FW_BYTES,
            ADDR_WIDE20: bytes(range(0xA0, 0xB4)),
        },
    )
    s19_b = _write_s19(
        workdir / "pux3_image_b.s19",
        0x1000,
        0x300,
        {
            ADDR_STR: b"12345678",
            ADDR_U16_LE: struct.pack("<H", 1500),
            ADDR_S16_LE: struct.pack("<h", -10),
            ADDR_U16_BE: struct.pack(">H", 600),
            ADDR_S8: struct.pack("<b", -5),
            ADDR_BLK8: bytes(range(0x90, 0x98)),
            ADDR_BITMASK: b"\x50\x12",
            ADDR_MEAS_RO: struct.pack("<H", 0x5678),
            ADDR_REFUSED: b"\x05\x06\x07\x08",
            ADDR_OVERSIZE: bytes([(i + 1) & 0xFF for i in range(300)]),
            ADDR_LONG_NAME: b"NEWLONG!",
            ADDR_HOSTILE_BYTES: HOSTILE_FW_BYTES,
            ADDR_WIDE20: bytes(range(0xB0, 0xC4)),
        },
    )
    a2l_lines = [
        "ASAP2_VERSION 1 71",
        '/begin PROJECT PUX3_PROJ ""',
        '  /begin MODULE ECU_PUX3 ""',
        '    /begin MOD_COMMON ""',
        "      BYTE_ORDER MSB_LAST",
        "    /end MOD_COMMON",
        "    /begin RECORD_LAYOUT RL_U8",
        "      FNC_VALUES 1 UBYTE ROW_DIR DIRECT",
        "    /end RECORD_LAYOUT",
        "    /begin RECORD_LAYOUT RL_S8",
        "      FNC_VALUES 1 SBYTE ROW_DIR DIRECT",
        "    /end RECORD_LAYOUT",
        "    /begin RECORD_LAYOUT RL_U16",
        "      FNC_VALUES 1 UWORD ROW_DIR DIRECT",
        "    /end RECORD_LAYOUT",
        "    /begin RECORD_LAYOUT RL_S16",
        "      FNC_VALUES 1 SWORD ROW_DIR DIRECT",
        "    /end RECORD_LAYOUT",
        '    /begin COMPU_METHOD CM_IDENT ""',
        '      IDENTICAL "%6.0" "cnt"',
        "    /end COMPU_METHOD",
        '    /begin CHARACTERISTIC A_CAL_STR "8-byte ASCII calibration string"',
        f"      ASCII 0x{ADDR_STR:X} RL_U8 0 NO_COMPU_METHOD 0 255",
        "      NUMBER 8",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_U16_LE "Unsigned 16-bit LE scalar"',
        f"      VALUE 0x{ADDR_U16_LE:X} RL_U16 0 CM_IDENT 0 65535",
        "      BYTE_ORDER MSB_LAST",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_S16_LE "Signed 16-bit LE scalar"',
        f"      VALUE 0x{ADDR_S16_LE:X} RL_S16 0 CM_IDENT -32768 32767",
        "      BYTE_ORDER MSB_LAST",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_U16_BE "Unsigned 16-bit BE scalar"',
        f"      VALUE 0x{ADDR_U16_BE:X} RL_U16 0 CM_IDENT 0 65535",
        "      BYTE_ORDER MSB_FIRST",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_S8 "Signed 8-bit scalar"',
        f"      VALUE 0x{ADDR_S8:X} RL_S8 0 CM_IDENT -128 127",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_BLK8 "8-byte UBYTE block"',
        f"      VAL_BLK 0x{ADDR_BLK8:X} RL_U8 0 NO_COMPU_METHOD 0 255",
        "      MATRIX_DIM 8 1 1",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_BITMASK "Bit-masked UWORD"',
        f"      VALUE 0x{ADDR_BITMASK:X} RL_U16 0 CM_IDENT 0 65535",
        "      BIT_MASK 0x00F0",
        "    /end CHARACTERISTIC",
        '    /begin MEASUREMENT A_MEAS_RO "Read-only UWORD measurement"',
        "      UWORD CM_IDENT 0 0 0 65535",
        f"      ECU_ADDRESS 0x{ADDR_MEAS_RO:X}",
        "    /end MEASUREMENT",
        '    /begin CHARACTERISTIC A_CAL_REFUSED "Refused symbol with undefined layout"',
        f"      VALUE 0x{ADDR_REFUSED:X} RL_UNDEFINED_LAYOUT 0 CM_IDENT 0 65535",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_OVERSIZE "300-byte block exceeding 256-byte cap"',
        f"      VAL_BLK 0x{ADDR_OVERSIZE:X} RL_U8 0 NO_COMPU_METHOD 0 255",
        "      MATRIX_DIM 300 1 1",
        "    /end CHARACTERISTIC",
        f'    /begin CHARACTERISTIC {LONG_SYMBOL_NAME} "Long canonical symbol > 96 chars"',
        f"      ASCII 0x{ADDR_LONG_NAME:X} RL_U8 0 NO_COMPU_METHOD 0 255",
        "      NUMBER 8",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_HOSTILE_BYTES "Symbol holding hostile firmware bytes"',
        f"      ASCII 0x{ADDR_HOSTILE_BYTES:X} RL_U8 0 NO_COMPU_METHOD 0 255",
        f"      NUMBER {len(HOSTILE_FW_BYTES)}",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_WIDE20 "20-byte block exceeding 16-col byte map window"',
        f"      VAL_BLK 0x{ADDR_WIDE20:X} RL_U8 0 NO_COMPU_METHOD 0 255",
        "      MATRIX_DIM 20 1 1",
        "    /end CHARACTERISTIC",
        "  /end MODULE",
        "/end PROJECT",
        "",
    ]
    a2l_path = workdir / "pux3_fixture.a2l"
    a2l_path.write_text("\n".join(a2l_lines), encoding="utf-8")
    return {"s19_a": s19_a, "s19_b": s19_b, "a2l": a2l_path}


@pytest.fixture(scope="module")
def pux3_fixture(tmp_path_factory) -> dict:
    return _build_pux3_fixture(tmp_path_factory.mktemp("pux3_fixture"))


# --------------------------------------------------------------------------- #
# Lazy inc-3 seam lookups & defensive TypeOverResult accessors
# --------------------------------------------------------------------------- #


def _require_prp(name: str):
    assert hasattr(prp, name), f"s19_app.tui.patch_raw_packer missing inc-3 symbol {name!r}"
    return getattr(prp, name)


def _res_written(res) -> tuple[int, ...]:
    val = getattr(res, "written_bytes", getattr(res, "written", None))
    assert val is not None, f"TypeOverResult missing written_bytes/written: {res!r}"
    return tuple(val)


def _res_merged(res) -> tuple[int | None, ...]:
    val = getattr(res, "merged_bytes", getattr(res, "merged", None))
    assert val is not None, f"TypeOverResult missing merged_bytes/merged: {res!r}"
    return tuple(val)


def _res_changed(res) -> tuple[int, ...]:
    val = getattr(res, "changed_offsets", getattr(res, "changed", None))
    assert val is not None, f"TypeOverResult missing changed_offsets/changed: {res!r}"
    return tuple(val)


def _res_stage_bytes(res) -> tuple[int, ...]:
    val = getattr(res, "stage_bytes", None)
    assert val is not None, f"TypeOverResult missing stage_bytes: {res!r}"
    return tuple(val)


def _res_symbol_for_stage(res) -> str | None:
    if hasattr(res, "symbol_for_stage"):
        return res.symbol_for_stage
    if hasattr(res, "stage_symbol"):
        return res.stage_symbol
    raise AssertionError(f"TypeOverResult missing symbol_for_stage: {res!r}")


def _res_readout(res):
    val = getattr(res, "readout", getattr(res, "five_bases", None))
    assert val is not None, f"TypeOverResult missing readout/five_bases: {res!r}"
    return val


# --------------------------------------------------------------------------- #
# Shared Pilot, UI inspection, colour, and sanitization helpers
# --------------------------------------------------------------------------- #


def _label_text(widget) -> str:
    lbl = widget.label
    return lbl.plain if hasattr(lbl, "plain") else str(lbl)


def _plain(widget) -> str:
    rendered = widget.render()
    return rendered.plain if hasattr(rendered, "plain") else str(rendered)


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


def _assert_no_hostile_controls(text: str, *, label: str = "text") -> None:
    assert "\x1b" not in text, f"{label}: ESC leaked: {text!r}"
    assert "\x9b" not in text, f"{label}: C1 CSI leaked: {text!r}"
    assert "\x9d" not in text, f"{label}: C1 OSC leaked: {text!r}"
    assert "\x9c" not in text, f"{label}: C1 ST leaked: {text!r}"
    assert "\x90" not in text, f"{label}: C1 DCS leaked: {text!r}"
    assert "\x07" not in text, f"{label}: BEL leaked: {text!r}"
    assert "\x00" not in text, f"{label}: NUL leaked: {text!r}"
    bad_ctrl = [ch for ch in text if ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F]
    assert not bad_ctrl, f"{label}: control chars leaked {bad_ctrl!r} in {text!r}"
    bad_bidi = [ch for ch in text if ch in BIDI_CONTROLS]
    assert not bad_bidi, f"{label}: bidi controls leaked {bad_bidi!r} in {text!r}"
    bad_inv = [ch for ch in text if ch in INVISIBLE_CONTROLS]
    assert not bad_inv, f"{label}: invisible/line-sep chars leaked {bad_inv!r} in {text!r}"
    bad_tag = [ch for ch in text if 0xE0000 <= ord(ch) <= 0xE007F]
    assert not bad_tag, f"{label}: Unicode tag chars leaked {bad_tag!r} in {text!r}"


def _assert_sanitized_clean(text: str, *, label: str = "text") -> None:
    _assert_no_hostile_controls(text, label=label)
    assert "[31m" not in text, f"{label}: ANSI CSI fragment leaked: {text!r}"
    assert "[2J" not in text, f"{label}: ANSI ED fragment leaked: {text!r}"
    assert "]0;" not in text, f"{label}: OSC prefix leaked: {text!r}"
    assert "Pq#0;2" not in text and "q#0;2" not in text, f"{label}: DCS payload leaked: {text!r}"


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


async def _open_whole_bytes(pilot, panel, *, via_button: bool = False) -> None:
    if via_button:
        need(panel, "#patch_whole_bytes_button", Button).press()
    else:
        await pilot.press("alt+r")
    await _wait_for(
        pilot,
        lambda: need(panel, "#patch_sheet_switcher").current == "patch_raw_target_pane",
        "Whole-Bytes Type-Over pane becomes active",
    )
    await settle(pilot, 4)


def _find_pill(container, *labels: str) -> Static:
    wanted = {lbl.strip().lower() for lbl in labels}
    found: list[Static] = []
    for w in container.query(Static):
        if isinstance(w, Button):
            continue
        if not is_displayed(w) or w.region.area <= 0:
            continue
        txt = _plain(w).strip().lower()
        norm = re.sub(r"^[^a-z0-9]+|[^a-z0-9]+$", "", txt)
        if txt in wanted or norm in wanted:
            found.append(w)
    assert found, (
        f"no visible non-Button Static pill matching {labels!r} in #{container.id}; "
        f"saw {[(_plain(w).strip(), type(w).__name__, is_displayed(w), w.region) for w in container.query(Static)]}"
    )
    pill = found[0]
    assert pill.can_focus is False, f"pill {_plain(pill)!r} must have can_focus=False"
    return pill


async def _click_pill(pilot, container, *labels: str) -> Static:
    pill = _find_pill(container, *labels)
    ok = await pilot.click(pill, offset=(max(0, pill.region.width // 2), 0))
    assert ok, f"click missed pill {_plain(pill)!r} at region {pill.region}"
    await settle(pilot, 3)
    return pill


def _assert_tabs_fit(panel, context: str) -> None:
    tabs = need(panel, "#patch_tabs")
    assert tabs.max_scroll_x == 0, f"{context}: #patch_tabs overflows horizontally (max_scroll_x={tabs.max_scroll_x})"
    wb = need(panel, "#patch_whole_bytes_button", Button)
    assert tabs in wb.ancestors, f"{context}: #patch_whole_bytes_button must sit inside #patch_tabs"
    visible_btns = [b for b in tabs.query(Button) if is_displayed(b)]
    assert wb in visible_btns, f"{context}: #patch_whole_bytes_button not displayed in #patch_tabs"
    for b in visible_btns:
        assert b.region.area > 0, f"{context}: #{b.id} has zero area: {b.region}"
        assert tabs.region.x <= b.region.x and b.region.right <= tabs.region.right, (
            f"{context}: #{b.id} {b.region} clips outside #patch_tabs {tabs.region}"
        )
        assert panel.region.x <= b.region.x and b.region.right <= panel.region.right, (
            f"{context}: #{b.id} {b.region} clips outside panel {panel.region}"
        )
    for i, a in enumerate(visible_btns):
        for b in visible_btns[i + 1 :]:
            assert not a.region.overlaps(b.region), (
                f"{context}: #{a.id} {a.region} overlaps #{b.id} {b.region}"
            )


def _assert_raw_pane_fit(panel, context: str) -> None:
    win = need(panel, "#patch_sheet_win")
    pane = need(panel, "#patch_raw_target_pane")
    assert list(pane.query(Button)) == [], (
        f"{context}: #patch_raw_target_pane must mount 0 Button widgets, found {list(pane.query(Button))}"
    )
    assert pane.max_scroll_y == 0, f"{context}: #patch_raw_target_pane overflows vertically (max_scroll_y={pane.max_scroll_y})"
    assert pane.max_scroll_x == 0, f"{context}: #patch_raw_target_pane overflows horizontally (max_scroll_x={pane.max_scroll_x})"
    leaf_widgets = [
        w
        for w in pane.query("*")
        if is_displayed(w) and isinstance(w, (Input, Label, Static)) and not isinstance(w, Button)
    ]
    assert leaf_widgets, f"{context}: no visible widgets in #patch_raw_target_pane"
    for w in leaf_widgets:
        assert w.region.area > 0, f"{context}: widget {w!r} has zero area {w.region}"
        assert win.content_region.contains_region(w.region), (
            f"{context}: widget {w!r} {w.region} overflows #patch_sheet_win content {win.content_region}"
        )
    for i, a in enumerate(leaf_widgets):
        for b in leaf_widgets[i + 1 :]:
            if a in b.ancestors or b in a.ancestors:
                continue
            assert not a.region.overlaps(b.region), (
                f"{context}: {a!r} {a.region} overlaps {b!r} {b.region}"
            )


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
# R-PUX3-001 — Whole Bytes button, subtitle hint, 0 Button widgets, 80x24/120x34 fit
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("size", [NARROW_SIZE, WIDE_SIZE], ids=["80x24", "120x34"])
def test_pux3_001_whole_bytes_button_subtitle_and_layout_fit_80x24_and_120x34(
    tmp_path: Path, pux3_fixture: dict, size: tuple[int, int]
) -> None:
    """R-PUX3-001/1: #patch_whole_bytes_button fits inside #patch_tabs with zero overflow/overlap,
    StagingSheet subtitle advertises Alt+R whole bytes, button label switches to Back to Sheet
    (or Sheet at 80x24), #patch_raw_target_pane has 0 Button widgets and max_scroll_y == 0 in
    both Symbol Type-Over and detached modes."""

    async def body_a2l(app, pilot, panel, sheet):
        tag = f"a2l-{size[0]}x{size[1]}"
        _assert_tabs_fit(panel, f"{tag} sheet")
        wb_btn = need(panel, "#patch_whole_bytes_button", Button)
        win = need(panel, "#patch_sheet_win")
        assert win.border_title == "STAGING SHEET", win.border_title
        sub = win.border_subtitle or ""
        assert sub.startswith("enter edit · ↑↓ row"), f"StagingSheet subtitle prefix drifted: {sub!r}"
        assert "alt+r whole bytes" in sub.lower(), f"StagingSheet subtitle missing Alt+R hint: {sub!r}"

        lbl_sheet = _label_text(wb_btn).strip()
        if size == WIDE_SIZE:
            assert lbl_sheet == "Whole Bytes", lbl_sheet
        else:
            assert lbl_sheet in ("Bytes", "Whole Bytes"), lbl_sheet

        # Open Symbol Type-Over via button click
        await _select_sheet_row(pilot, sheet, "A_CAL_STR")
        await _open_whole_bytes(pilot, panel, via_button=True)

        assert win.border_title == "WHOLE-BYTES TYPE-OVER", win.border_title
        assert "●" not in (win.border_subtitle or ""), win.border_subtitle
        lbl_raw = _label_text(wb_btn).strip()
        if size == WIDE_SIZE:
            assert lbl_raw == "Back to Sheet", lbl_raw
        else:
            assert lbl_raw in ("Sheet", "Back to Sheet"), lbl_raw
        _assert_tabs_fit(panel, f"{tag} symbol-typeover")
        _assert_raw_pane_fit(panel, f"{tag} symbol-typeover")

        # Clicking Back to Sheet restores StagingSheet & label
        wb_btn.press()
        await _wait_for(
            pilot,
            lambda: need(panel, "#patch_sheet_switcher").current == "patch_sheet",
            "Back to Sheet button closes Whole Bytes",
        )
        await settle(pilot, 3)
        assert _label_text(wb_btn).strip() == lbl_sheet

    _drive(tmp_path / "a2l", body_a2l, size=size, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])

    # Also verify detached S19-only mode at this viewport has 0 Button widgets and max_scroll_y == 0
    async def body_s19(app, pilot, panel, sheet):
        tag = f"detached-{size[0]}x{size[1]}"
        assert need(panel, "#patch_sheet_switcher").current == "patch_raw_target_pane"
        _assert_tabs_fit(panel, tag)
        _assert_raw_pane_fit(panel, tag)

    _drive(tmp_path / "s19", body_s19, size=size, a2l=None, image=pux3_fixture["s19_a"])


def test_pux3_001_resize_resyncs_whole_bytes_button_and_compact_pills(
    tmp_path: Path, pux3_fixture: dict
) -> None:
    """R-PUX3-001/2: Resizing 120x34 -> 80x24 -> 120x34 while Whole Bytes is active re-syncs
    #patch_whole_bytes_button label and compact pills with zero clipping or vertical scroll."""

    async def body(app, pilot, panel, sheet):
        await _select_sheet_row(pilot, sheet, "A_CAL_STR")
        await _open_whole_bytes(pilot, panel, via_button=True)
        wb_btn = need(panel, "#patch_whole_bytes_button", Button)
        assert _label_text(wb_btn).strip() == "Back to Sheet"
        _assert_tabs_fit(panel, "120x34 open")
        _assert_raw_pane_fit(panel, "120x34 open")

        # Shrink to 80x24 -> strictly compact labels (F-16)
        await pilot.resize_terminal(NARROW_SIZE[0], NARROW_SIZE[1])
        await settle(pilot, 6)
        assert _label_text(wb_btn).strip() == "Sheet", _label_text(wb_btn)
        assert _plain(need(panel, "#patch_raw_pill_ascii")).strip() == "ASC"
        assert _plain(need(panel, "#patch_raw_pill_utf")).strip() == "UTF"
        assert _plain(need(panel, "#patch_raw_pill_stage")).strip() == "Stage"
        assert _plain(need(panel, "#patch_raw_pill_back")).strip() == "Back"
        _assert_tabs_fit(panel, "resized 120x34->80x24")
        _assert_raw_pane_fit(panel, "resized 120x34->80x24")

        # Expand back to 120x34 -> strictly full labels (F-16)
        await pilot.resize_terminal(WIDE_SIZE[0], WIDE_SIZE[1])
        await settle(pilot, 6)
        assert _label_text(wb_btn).strip() == "Back to Sheet", _label_text(wb_btn)
        assert _plain(need(panel, "#patch_raw_pill_ascii")).strip() == "ASCII"
        assert _plain(need(panel, "#patch_raw_pill_utf")).strip() == "UTF-8"
        assert _plain(need(panel, "#patch_raw_pill_stage")).strip() == "Stage Overwrite"
        assert _plain(need(panel, "#patch_raw_pill_back")).strip() == "Back to Sheet"
        _assert_tabs_fit(panel, "resized 80x24->120x34")
        _assert_raw_pane_fit(panel, "resized 80x24->120x34")

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX3-002 — Prefill from editable A2L symbol, focus, refusals, 3 exit paths
# --------------------------------------------------------------------------- #


def test_pux3_002_open_prefill_focus_and_all_three_exit_paths(
    tmp_path: Path, pux3_fixture: dict
) -> None:
    """R-PUX3-002/1: Opening via button and Alt+R prefills symbol, canonical 0x address, span,
    byte order, and live image/staged bytes, focuses #patch_raw_value_input, and exits cleanly
    to #patch_sheet_body via Escape, Back pill click, and Alt+R."""

    async def body(app, pilot, panel, sheet):
        pane = need(panel, "#patch_raw_target_pane")
        sw = need(panel, "#patch_sheet_switcher")

        # 1. Open A_CAL_STR via #patch_whole_bytes_button -> prefills ASCII, 0x1000, 8 B, image bytes
        await _select_sheet_row(pilot, sheet, "A_CAL_STR")
        await _open_whole_bytes(pilot, panel, via_button=True)

        ctx_bar = need(panel, "#patch_raw_context_bar")
        assert is_displayed(ctx_bar), "#patch_raw_context_bar must be visible in Symbol Type-Over mode"
        ctx_txt = " ".join(_plain(w).strip() for w in ctx_bar.query(Static) if is_displayed(w))
        assert "A_CAL_STR" in ctx_txt, f"context bar missing symbol name: {ctx_txt!r}"
        assert f"0x{ADDR_STR:X}".lower() in ctx_txt.lower(), f"context bar missing address: {ctx_txt!r}"
        assert "8" in ctx_txt, f"context bar missing span length: {ctx_txt!r}"
        assert need(pane, "#patch_raw_addr_input", Input).value.lower() == f"0x{ADDR_STR:x}"
        assert need(pane, "#patch_raw_value_input", Input).value == ""
        assert need(pane, "#patch_raw_offset_input", Input).value == "0"
        assert getattr(pane, "_typeover_kind", None) == "ascii"
        assert getattr(app.focused, "id", None) == "patch_raw_value_input", app.focused
        preview_txt = _plain(need(pane, "#patch_raw_mem_preview"))
        assert "41 42 43 44 45 46 47 48" in preview_txt, preview_txt

        # Exit path 1: Escape -> returns focus to #patch_sheet_body
        await pilot.press("escape")
        await _wait_for(pilot, lambda: sw.current == "patch_sheet", "Escape closes Whole Bytes")
        await settle(pilot, 4)
        assert getattr(app.focused, "id", None) == "patch_sheet_body", app.focused

        # 2. Pre-stage A_CAL_U16_BE with custom bytes (0x02, 0x58 = 600) so prefill shows staged overlay
        app._change_service.document.entries.append(
            ChangeEntry("bytes", ADDR_U16_BE, (0x02, 0x58), symbol="A_CAL_U16_BE")
        )
        app._refresh_patch_history_view()
        await settle(pilot, 3)

        await _select_sheet_row(pilot, sheet, "A_CAL_U16_BE")
        await _open_whole_bytes(pilot, panel, via_button=False)  # Alt+R
        assert getattr(pane, "_typeover_kind", None) == "int"
        assert getattr(pane, "_byte_order", None) == "big"
        assert need(pane, "#patch_raw_addr_input", Input).value.lower() == f"0x{ADDR_U16_BE:x}"
        assert getattr(app.focused, "id", None) == "patch_raw_value_input", app.focused
        be_preview = _plain(need(pane, "#patch_raw_mem_preview"))
        assert "01 F4" in be_preview and "02 58" in be_preview, (
            f"prefill Byte Map must reflect IMG (01 F4) and staged NOW (02 58): {be_preview!r}"
        )

        # Exit path 2: Back to Sheet pill click -> returns focus to #patch_sheet_body
        await _click_pill(pilot, ctx_bar, "Back to Sheet", "Back")
        await _wait_for(pilot, lambda: sw.current == "patch_sheet", "Back pill closes Whole Bytes")
        await settle(pilot, 4)
        assert getattr(app.focused, "id", None) == "patch_sheet_body", app.focused

        # 3. Open via Alt+R again and exit via Alt+R (Exit path 3)
        await _select_sheet_row(pilot, sheet, "A_CAL_S16_LE")
        await _open_whole_bytes(pilot, panel, via_button=False)
        assert getattr(app.focused, "id", None) == "patch_raw_value_input", app.focused
        await pilot.press("alt+r")
        await _wait_for(pilot, lambda: sw.current == "patch_sheet", "Alt+R closes Whole Bytes")
        await settle(pilot, 4)
        assert getattr(app.focused, "id", None) == "patch_sheet_body", app.focused
        # F-11: While Whole Bytes is closed, Escape action must be disabled via check_action so Escape propagates
        assert panel.check_action("close_raw_target_if_open", ()) is False, (
            "close_raw_target_if_open must return False from check_action when Whole Bytes is closed (F-11)"
        )

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])


def test_pux3_002_refuses_measurement_bitmask_and_refused_symbols(
    tmp_path: Path, pux3_fixture: dict, monkeypatch
) -> None:
    """R-PUX3-002/2: Opening Whole Bytes on read-only MEASUREMENT, BIT_MASK, or refused symbols
    refuses cleanly with a sanitized status message and keeps StagingSheet active."""
    statuses = record_statuses(monkeypatch)

    async def body(app, pilot, panel, sheet):
        # Verify fixture preconditions against committed A2L model
        a2l = app.current_file.a2l_data
        assert model.describe_definition("A_MEAS_RO", a2l).section == "MEASUREMENT"
        assert model.describe_definition("A_CAL_BITMASK", a2l).bit_mask == 0x00F0
        assert model.describe_definition("A_CAL_REFUSED", a2l).refusal is not None

        sw = need(panel, "#patch_sheet_switcher")
        wb_btn = need(panel, "#patch_whole_bytes_button", Button)
        for sym in ("A_MEAS_RO", "A_CAL_BITMASK", "A_CAL_REFUSED"):
            await _select_sheet_row(pilot, sheet, sym)
            for trigger in ("alt+r", "button"):
                mark = len(statuses)
                if trigger == "alt+r":
                    await pilot.press("alt+r")
                else:
                    wb_btn.press()
                await settle(pilot, 4)
                assert sw.current == "patch_sheet", (
                    f"{sym} via {trigger} must NOT open Whole Bytes pane"
                )
                assert len(app._change_service.document.entries) == 0
                assert statuses[mark:], f"{sym} via {trigger} must emit refusal status"
                for msg in statuses[mark:]:
                    _assert_sanitized_clean(msg, label=f"{sym} refusal status")

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])


def test_pux3_002_resolve_typeover_layout_pure_mapping() -> None:
    """R-PUX3-002/3: Pure resolve_typeover_layout maps ASCII, signed/unsigned scalars,
    multi-element arrays, floats, and unknown types accurately."""
    resolve_layout = _require_prp("resolve_typeover_layout")

    assert resolve_layout("UBYTE", "ASCII", "text", 8) == ("ascii", 1, False)
    assert resolve_layout("UBYTE", "ASCII", None, 4) == ("ascii", 1, False)
    assert resolve_layout("ASCII", "VALUE", None, 8) == ("ascii", 1, False)
    assert resolve_layout("SBYTE", "VALUE", "number", 1) == ("int", 1, True)
    assert resolve_layout("UBYTE", "VALUE", "number", 1) == ("int", 1, False)
    assert resolve_layout("SWORD", "VALUE", "scalar", 2) == ("int", 2, True)
    assert resolve_layout("UWORD", "VALUE", "number", 2) == ("int", 2, False)
    assert resolve_layout("SLONG", "VALUE", "number", 4) == ("int", 4, True)
    assert resolve_layout("ULONG", "VALUE", "number", 4) == ("int", 4, False)
    assert resolve_layout("A_INT64", "VALUE", "number", 8) == ("int", 8, True)
    assert resolve_layout("A_UINT64", "VALUE", "number", 8) == ("int", 8, False)
    # Multi-element VAL_BLK defaults to hex while keeping elem_width and signedness
    assert resolve_layout("UWORD", "VAL_BLK", "array", 8) == ("hex", 2, False)
    assert resolve_layout("SWORD", "VAL_BLK", "array", 8) == ("hex", 2, True)
    # Float / unknown fall back to ("hex", 1, False)
    assert resolve_layout("FLOAT32_IEEE", "VALUE", "number", 4) == ("hex", 1, False)
    assert resolve_layout(None, None, None, 4) == ("hex", 1, False)


# --------------------------------------------------------------------------- #
# R-PUX3-003 — Hex & Int overwrite with zero forced padding and sign/width guards
# --------------------------------------------------------------------------- #


def test_pux3_003_pure_hex_and_int_typeover_zero_padding_and_sign_guards() -> None:
    """R-PUX3-003/1: Pure pack_typeover hex at offset 0 and +2 preserves prefix/tail with zero
    padding, LE/BE int encodes exact bytes, signed accepts negative, unsigned refuses negative,
    and scalar width overflow is refused without silent widening."""
    pack_typeover = _require_prp("pack_typeover")
    base8 = tuple(range(0x41, 0x49))  # ABCDEFGH

    # Hex at offset 0 (zero forced padding across tail 2..7)
    r0 = pack_typeover("A_CAL_BLK8", ADDR_BLK8, 8, base8, "DE AD", kind="hex", offset_text="0")
    assert r0.ok is True, r0.error
    assert _res_written(r0) == (0xDE, 0xAD)
    assert _res_merged(r0) == (0xDE, 0xAD, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48)
    assert _res_changed(r0) == (0, 1)
    assert r0.stage_address == ADDR_BLK8

    # Hex at non-zero offset +2 preserving prefix 0..1 and tail 4..7
    r2 = pack_typeover("A_CAL_BLK8", ADDR_BLK8, 8, base8, "DE AD", kind="hex", offset_text="2")
    assert r2.ok is True, r2.error
    assert _res_written(r2) == (0xDE, 0xAD)
    assert _res_merged(r2) == (0x41, 0x42, 0xDE, 0xAD, 0x45, 0x46, 0x47, 0x48)
    assert _res_changed(r2) == (2, 3)

    # LE vs BE integer on 2-byte UWORD
    r_le = pack_typeover(
        "A_CAL_U16_LE", ADDR_U16_LE, 2, (0x00, 0x00), "500",
        kind="int", offset_text="0", byte_order="little", elem_width=2, signed=False,
    )
    r_be = pack_typeover(
        "A_CAL_U16_BE", ADDR_U16_BE, 2, (0x00, 0x00), "500",
        kind="int", offset_text="0", byte_order="big", elem_width=2, signed=False,
    )
    assert r_le.ok and _res_written(r_le) == tuple(struct.pack("<H", 500))
    assert r_be.ok and _res_written(r_be) == tuple(struct.pack(">H", 500))

    # Negative integer refused on unsigned scalar and unsigned buffer
    r_neg_u = pack_typeover(
        "A_CAL_U16_LE", ADDR_U16_LE, 2, (0x00, 0x00), "-5",
        kind="int", byte_order="little", elem_width=2, signed=False,
    )
    assert r_neg_u.ok is False and r_neg_u.error

    # Signed negative accepted on SWORD LE, SWORD BE, and SBYTE
    r_neg_s16_le = pack_typeover(
        "A_CAL_S16_LE", ADDR_S16_LE, 2, (0x00, 0x00), "-5",
        kind="int", byte_order="little", elem_width=2, signed=True,
    )
    r_neg_s16_be = pack_typeover(
        "A_CAL_S16_LE", ADDR_S16_LE, 2, (0x00, 0x00), "-5",
        kind="int", byte_order="big", elem_width=2, signed=True,
    )
    r_neg_s8 = pack_typeover(
        "A_CAL_S8", ADDR_S8, 1, (0x0C,), "-5",
        kind="int", byte_order="little", elem_width=1, signed=True,
    )
    assert r_neg_s16_le.ok and _res_written(r_neg_s16_le) == tuple(struct.pack("<h", -5))
    assert r_neg_s16_be.ok and _res_written(r_neg_s16_be) == tuple(struct.pack(">h", -5))
    assert r_neg_s8.ok and _res_written(r_neg_s8) == tuple(struct.pack("<b", -5))

    # Scalar width overflow refused (no silent widening!)
    for val, ew, sgn in (("70000", 2, False), ("32768", 2, True), ("-32769", 2, True), ("256", 1, False)):
        r_ov = pack_typeover(
            "SCALAR", ADDR_U16_LE, ew, (0x00,) * ew, val,
            kind="int", byte_order="little", elem_width=ew, signed=sgn,
        )
        assert r_ov.ok is False and r_ov.error, f"must refuse scalar overflow {val!r} for width={ew} signed={sgn}"

    # Multi-byte buffer int at non-zero offset uses smallest width fitting value without padding tail
    r_buf = pack_typeover(
        "A_CAL_BLK8", ADDR_BLK8, 8, base8, "500",
        kind="int", offset_text="2", byte_order="little", elem_width=1, signed=False,
    )
    assert r_buf.ok and _res_written(r_buf) == tuple(struct.pack("<H", 500))
    assert _res_merged(r_buf) == (0x41, 0x42, 0xF4, 0x01, 0x45, 0x46, 0x47, 0x48)


def test_pux3_003_pilot_hex_and_int_overwrite_end_to_end(
    tmp_path: Path, pux3_fixture: dict
) -> None:
    """R-PUX3-003/2: Pilot end-to-end hex partial at +2, unsigned LE/BE int, negative unsigned
    and overflow refusal, and signed SWORD negative overwrite."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        pane = need(panel, "#patch_raw_target_pane")
        val_inp = need(pane, "#patch_raw_value_input", Input)
        off_inp = need(pane, "#patch_raw_offset_input", Input)

        # 1. Hex at offset +2 on 8-byte A_CAL_BLK8 ([0x10..0x17])
        await _select_sheet_row(pilot, sheet, "A_CAL_BLK8")
        await _open_whole_bytes(pilot, panel)
        off_inp.value = "2"
        val_inp.focus()
        val_inp.value = "DE AD"
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 1, "stage hex partial on A_CAL_BLK8")
        e_blk = svc.document.entries[0]
        assert e_blk.address == ADDR_BLK8 and e_blk.symbol == "A_CAL_BLK8"
        assert tuple(e_blk.encoded_bytes) == (0x10, 0x11, 0xDE, 0xAD, 0x14, 0x15, 0x16, 0x17)
        await pilot.press("escape")
        await settle(pilot, 3)

        # 2. Unsigned U16 LE: refuse negative "-5" and overflow "70000", then stage "500" -> F4 01
        await _select_sheet_row(pilot, sheet, "A_CAL_U16_LE")
        await _open_whole_bytes(pilot, panel)
        for bad in ("-5", "70000"):
            val_inp.focus()
            val_inp.value = bad
            await settle(pilot, 3)
            await pilot.press("enter")
            await settle(pilot, 3)
            assert len(svc.document.entries) == 1, f"invalid unsigned int {bad!r} must not stage"
        val_inp.value = "500"
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 2, "stage LE int 500")
        assert tuple(svc.document.entries[-1].encoded_bytes) == tuple(struct.pack("<H", 500))
        await pilot.press("escape")
        await settle(pilot, 3)

        # 3. Unsigned U16 BE: stage "513" -> 02 01
        await _select_sheet_row(pilot, sheet, "A_CAL_U16_BE")
        await _open_whole_bytes(pilot, panel)
        val_inp.focus()
        val_inp.value = "513"
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 3, "stage BE int 513")
        assert tuple(svc.document.entries[-1].encoded_bytes) == tuple(struct.pack(">H", 513))
        await pilot.press("escape")
        await settle(pilot, 3)

        # 4. Signed S16 LE: stage "-5" -> FB FF
        await _select_sheet_row(pilot, sheet, "A_CAL_S16_LE")
        await _open_whole_bytes(pilot, panel)
        val_inp.focus()
        val_inp.value = "-5"
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 4, "stage signed SWORD -5")
        assert tuple(svc.document.entries[-1].encoded_bytes) == tuple(struct.pack("<h", -5))

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX3-004 — Bool overwrite (tokens, 0b bitstrings, multi-byte, ambiguous refusal)
# --------------------------------------------------------------------------- #


def test_pux3_004_pure_bool_tokens_bitstrings_and_ambiguous_refusal() -> None:
    """R-PUX3-004/1: Pure pack_typeover in bool mode encodes tokens and MSB-first bitstrings
    with zero forced padding, preserves prefix/tail at non-zero offsets, and refuses ambiguous
    non-8-bit multi-byte bitstrings."""
    pack_typeover = _require_prp("pack_typeover")
    base8 = tuple(range(0x10, 0x18))

    for tok in ("true", "TRUE", "1", "on", "yes"):
        r = pack_typeover("A_CAL_BLK8", ADDR_BLK8, 8, base8, tok, kind="bool", offset_text="1")
        assert r.ok, f"bool token {tok!r} failed: {r.error}"
        assert _res_written(r) == (0x01,)
        assert _res_merged(r) == (0x10, 0x01, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17)

    for tok in ("false", "FALSE", "0", "off", "no"):
        r = pack_typeover("A_CAL_BLK8", ADDR_BLK8, 8, base8, tok, kind="bool", offset_text="2")
        assert r.ok, f"bool token {tok!r} failed: {r.error}"
        assert _res_written(r) == (0x00,)
        assert _res_merged(r) == (0x10, 0x11, 0x00, 0x13, 0x14, 0x15, 0x16, 0x17)

    # 8-bit, <=8-bit (0b101 -> 0x05), and 16-bit MSB-first bitstrings
    r_8 = pack_typeover("A_CAL_BLK8", ADDR_BLK8, 8, base8, "0b10100101", kind="bool", offset_text="0")
    assert r_8.ok and _res_written(r_8) == (0xA5,) and _res_merged(r_8)[1:] == base8[1:]

    r_short = pack_typeover("A_CAL_BLK8", ADDR_BLK8, 8, base8, "0b101", kind="bool", offset_text="1")
    assert r_short.ok and _res_written(r_short) == (0x05,) and _res_merged(r_short)[0] == 0x10 and _res_merged(r_short)[2:] == base8[2:]

    r_16 = pack_typeover(
        "A_CAL_BLK8", ADDR_BLK8, 8, base8, "0b1010010100001111", kind="bool", offset_text="2"
    )
    assert r_16.ok and _res_written(r_16) == (0xA5, 0x0F)
    assert _res_merged(r_16) == (0x10, 0x11, 0xA5, 0x0F, 0x14, 0x15, 0x16, 0x17)

    # Ambiguous 9-bit, 10-bit, non-byte-aligned multi-token, overflow, and invalid syntax REFUSED (F-16)
    for bad in ("0b101010101", "0b1010101010", "0b1 0b0101010", "0b" + "1" * 72, "maybe", "2"):
        r_bad = pack_typeover("A_CAL_BLK8", ADDR_BLK8, 8, base8, bad, kind="bool", offset_text="0")
        assert r_bad.ok is False and r_bad.error, f"must refuse bool input {bad!r}"


def test_pux3_004_pilot_bool_overwrite_preserves_untouched_tail(
    tmp_path: Path, pux3_fixture: dict
) -> None:
    """R-PUX3-004/2: Pilot Bool pill selection stages 0b10100101 at +1 and true at +3 while
    preserving every untouched byte and refusing ambiguous 9-bit bitstring."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        pane = need(panel, "#patch_raw_target_pane")
        mode_bar = need(pane, "#patch_raw_mode_bar")
        val_inp = need(pane, "#patch_raw_value_input", Input)
        off_inp = need(pane, "#patch_raw_offset_input", Input)

        await _select_sheet_row(pilot, sheet, "A_CAL_BLK8")
        await _open_whole_bytes(pilot, panel)
        await _click_pill(pilot, mode_bar, "Bool")
        assert getattr(pane, "_typeover_kind", None) == "bool"

        # Ambiguous 9-bit bitstring refused
        off_inp.value = "1"
        val_inp.focus()
        val_inp.value = "0b101010101"
        await settle(pilot, 3)
        await pilot.press("enter")
        await settle(pilot, 3)
        assert len(svc.document.entries) == 0

        # Valid 8-bit bitstring at +1
        val_inp.value = "0b10100101"
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 1, "stage bool bitstring")
        assert tuple(svc.document.entries[0].encoded_bytes) == (0x10, 0xA5, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17)

        # Follow up with "true" at +3 (zero forced padding across remaining tail)
        off_inp.value = "3"
        val_inp.focus()
        val_inp.value = "true"
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(
            pilot,
            lambda: tuple(svc.document.entries[0].encoded_bytes)[3] == 0x01,
            "stage bool true at +3",
        )
        assert tuple(svc.document.entries[0].encoded_bytes) == (0x10, 0xA5, 0x12, 0x01, 0x14, 0x15, 0x16, 0x17)

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX3-005 — Strict ASCII overwrite preserving significant spaces & untouched bytes
# --------------------------------------------------------------------------- #


def test_pux3_005_pure_ascii_exact_bytes_spaces_and_non_ascii_refusal() -> None:
    """R-PUX3-005/1: Pure pack_typeover in ascii mode writes exact 7-bit ASCII with zero NUL
    padding, preserves leading/trailing spaces without .strip(), preserves prefix/tail at
    non-zero offsets, and refuses non-ASCII directing to UTF-8."""
    pack_typeover = _require_prp("pack_typeover")
    base = tuple(b"ABCDEFGH")

    r_hi = pack_typeover("A_CAL_STR", ADDR_STR, 8, base, "HI", kind="ascii", offset_text="0")
    assert r_hi.ok and _res_written(r_hi) == tuple(b"HI")
    assert _res_merged(r_hi) == tuple(b"HICDEFGH")  # zero NUL padding!

    r_sp = pack_typeover("A_CAL_STR", ADDR_STR, 8, base, " HI ", kind="ascii", offset_text="0")
    assert r_sp.ok and _res_written(r_sp) == tuple(b" HI ")
    assert _res_merged(r_sp) == tuple(b" HI EFGH")  # spaces never stripped!

    r_off = pack_typeover("A_CAL_STR", ADDR_STR, 8, base, " X ", kind="ascii", offset_text="2")
    assert r_off.ok and _res_written(r_off) == tuple(b" X ")
    assert _res_merged(r_off) == tuple(b"AB X FGH")

    r_non = pack_typeover("A_CAL_STR", ADDR_STR, 8, base, "café", kind="ascii", offset_text="0")
    assert r_non.ok is False and r_non.error
    assert "utf" in r_non.error.lower(), f"non-ASCII error must direct operator to UTF-8: {r_non.error!r}"

    for bad_ctrl in ("A\x00B", "A\nB", "A\tB", "A\x7fB"):
        r_ctrl = pack_typeover("A_CAL_STR", ADDR_STR, 8, base, bad_ctrl, kind="ascii", offset_text="0")
        assert r_ctrl.ok is False and r_ctrl.error


def test_pux3_005_pilot_ascii_overwrite_spaces_and_non_ascii_rejection(
    tmp_path: Path, pux3_fixture: dict
) -> None:
    """R-PUX3-005/2: Pilot ASCII mode refuses 'café' directing to UTF-8 and stages ' HI ' at
    offset +1 preserving prefix 'A' and tail 'FGH' with zero NUL padding."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        pane = need(panel, "#patch_raw_target_pane")
        val_inp = need(pane, "#patch_raw_value_input", Input)
        off_inp = need(pane, "#patch_raw_offset_input", Input)
        verdict = need(pane, "#patch_raw_verdict")

        await _select_sheet_row(pilot, sheet, "A_CAL_STR")
        await _open_whole_bytes(pilot, panel)
        assert getattr(pane, "_typeover_kind", None) == "ascii"

        # Non-ASCII rejected with UTF-8 guidance
        val_inp.focus()
        val_inp.value = "café"
        await settle(pilot, 3)
        v_non = _plain(verdict)
        assert "utf" in v_non.lower(), f"ASCII non-ASCII verdict must mention UTF-8: {v_non!r}"
        await pilot.press("enter")
        await settle(pilot, 3)
        assert len(svc.document.entries) == 0

        # Significant leading/trailing spaces at offset +1 preserved verbatim
        off_inp.value = "1"
        val_inp.focus()
        val_inp.value = " HI "
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 1, "stage ASCII ' HI ' at +1")
        assert tuple(svc.document.entries[0].encoded_bytes) == tuple(b"A HI FGH")

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX3-006 — UTF-8 multibyte overwrite and UTF-8 byte-length overflow guard
# --------------------------------------------------------------------------- #


def test_pux3_006_pure_utf8_multibyte_fit_and_byte_length_overflow_refusal() -> None:
    """R-PUX3-006/1: Pure pack_typeover in utf mode encodes multibyte UTF-8 with zero padding,
    preserves untouched bytes at offset 0 and non-zero offsets, and refuses UTF-8 byte-length
    overflow even when len(chars) <= remaining."""
    pack_typeover = _require_prp("pack_typeover")
    base = tuple(b"ABCDEFGH")

    r_eur = pack_typeover("A_CAL_STR", ADDR_STR, 8, base, "€", kind="utf", offset_text="0")
    assert r_eur.ok and _res_written(r_eur) == tuple("€".encode("utf-8"))
    assert _res_merged(r_eur) == tuple("€".encode("utf-8") + b"DEFGH")

    r_acc = pack_typeover("A_CAL_STR", ADDR_STR, 8, base, "é", kind="utf", offset_text="1")
    assert r_acc.ok and _res_written(r_acc) == tuple("é".encode("utf-8"))
    assert _res_merged(r_acc) == tuple(b"A" + "é".encode("utf-8") + b"DEFGH")

    # Significant spaces preserved in utf mode too
    r_sp = pack_typeover("A_CAL_STR", ADDR_STR, 8, base, " é ", kind="utf", offset_text="2")
    assert r_sp.ok and _res_written(r_sp) == tuple(" é ".encode("utf-8"))
    assert _res_merged(r_sp) == tuple(b"AB" + " é ".encode("utf-8") + b"GH")

    # UTF-8 byte overflow when char length fits (3 chars <= 5 remaining, 6 UTF-8 bytes > 5!)
    r_ov1 = pack_typeover("A_CAL_STR", ADDR_STR, 8, base, "ééé", kind="utf", offset_text="3")
    assert r_ov1.ok is False and r_ov1.error

    # 3 chars <= 8 remaining, 9 UTF-8 bytes > 8!
    r_ov2 = pack_typeover("A_CAL_STR", ADDR_STR, 8, base, "€€€", kind="utf", offset_text="0")
    assert r_ov2.ok is False and r_ov2.error


def test_pux3_006_pilot_utf8_multibyte_stage_and_overflow_refusal(
    tmp_path: Path, pux3_fixture: dict
) -> None:
    """R-PUX3-006/2: Pilot UTF-8 pill refuses 'ééé' (6 B > 5 B remaining at +3) and stages 'é'
    at +3 preserving prefix 'ABC' and tail 'FGH'."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        pane = need(panel, "#patch_raw_target_pane")
        mode_bar = need(pane, "#patch_raw_mode_bar")
        val_inp = need(pane, "#patch_raw_value_input", Input)
        off_inp = need(pane, "#patch_raw_offset_input", Input)

        await _select_sheet_row(pilot, sheet, "A_CAL_STR")
        await _open_whole_bytes(pilot, panel)
        await _click_pill(pilot, mode_bar, "UTF-8", "UTF")
        assert getattr(pane, "_typeover_kind", None) == "utf"

        # Overflow: 3 chars, 6 UTF-8 bytes at offset +3 (remaining 5 B) -> refused!
        off_inp.value = "3"
        val_inp.focus()
        val_inp.value = "ééé"
        await settle(pilot, 3)
        await pilot.press("enter")
        await settle(pilot, 3)
        assert len(svc.document.entries) == 0

        # Valid 2-byte UTF-8 'é' at offset +3 -> C3 A9 preserving ABC and FGH
        val_inp.value = "é"
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 1, "stage UTF-8 'é' at +3")
        assert tuple(svc.document.entries[0].encoded_bytes) == tuple(b"ABC\xc3\xa9FGH")

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX3-007 — Mode pills, Alt+T, Alt+E, 4-row Byte Map, 5-representation readout
# --------------------------------------------------------------------------- #


def test_pux3_007_pure_five_bases_and_four_row_byte_map() -> None:
    """R-PUX3-007/1: Pure format_five_bases covers LE/BE/signed/multi-byte/partial spans;
    build_byte_map builds aligned 4-row OFF/IMG/NOW/CHR with hex offsets 00..FF, window
    ellipsis past 16 bytes, and bold green/yellow change highlights."""
    format_five_bases = _require_prp("format_five_bases")
    build_byte_map = _require_prp("build_byte_map")

    # 1. Five-base readout on 2-byte LE vs BE
    fb_le = format_five_bases((0xF4, 0x01), "little")
    fb_be = format_five_bases((0xF4, 0x01), "big")
    assert "F4 01" in fb_le.hex_text
    assert "500" in fb_le.int_text
    assert "11110100" in fb_le.bool_bin_text and "00000001" in fb_le.bool_bin_text
    assert "·" in fb_le.ascii_text
    assert "invalid" in fb_le.utf8_text.lower()
    assert "62465" in fb_be.int_text and "-3071" in fb_be.int_text

    # Non-scalar 3-byte span and partial image
    fb_3 = format_five_bases((0x48, 0x49, 0x21), "little")
    assert "3 B" in fb_3.int_text or "3B" in fb_3.int_text
    assert "HI!" in fb_3.ascii_text and "HI!" in fb_3.utf8_text
    fb_part = format_five_bases((0x41, None), "little")
    assert "--" in fb_part.hex_text
    assert "partial" in fb_part.int_text.lower()

    # 2. 4-row Byte Map on 8-byte ASCII overwrite with known image (bold green)
    base = tuple(b"ABCDEFGH")
    merged = tuple(b"HICDEFGH")
    bm = build_byte_map(0, base, merged, image_bytes=base, changed_offsets=(0, 1), window_cols=16)
    assert isinstance(bm, Text)
    lines = bm.plain.splitlines()
    assert len(lines) == 4, lines
    assert [ln.split()[0] for ln in lines] == ["OFF", "IMG", "NOW", "CHR"], lines
    assert "00" in lines[0] and "07" in lines[0]
    assert "41 42" in lines[1] and "48 49" in lines[2]
    styles_known = [str(sp.style).lower() for sp in bm.spans]
    assert any(
        "bold" in st and ("green" in st or any(_is_green_hex(tok) for tok in st.split()))
        for st in styles_known
    ), styles_known

    # 3. Missing image bytes show "--" and bold yellow highlight on changed offsets
    bm_noimg = build_byte_map(
        0, (None,) * 4, (0x48, 0x49, None, None), image_bytes=(None,) * 4, changed_offsets=(0, 1)
    )
    assert "--" in bm_noimg.plain
    styles_noimg = [str(sp.style).lower() for sp in bm_noimg.spans]
    assert any(
        "bold" in st and ("yellow" in st or any(_is_yellow_hex(tok) for tok in st.split()))
        for st in styles_noimg
    ), styles_noimg

    # 4. 20-byte span (>16 cols): hex offsets 00..0F + ellipsis, then shifted window at offset 16 -> 10..13
    wide = tuple(range(0xA0, 0xB4))
    bm_w0 = build_byte_map(0, wide, wide, image_bytes=wide, changed_offsets=(), window_cols=16)
    off_line0 = bm_w0.plain.splitlines()[0]
    assert "0A" in off_line0 and "0F" in off_line0 and "…" in bm_w0.plain, off_line0
    bm_w16 = build_byte_map(16, wide, wide, image_bytes=wide, changed_offsets=(16,), window_cols=16)
    off_line16 = bm_w16.plain.splitlines()[0]
    assert "10" in off_line16 and "13" in off_line16, off_line16


def test_pux3_007_pilot_mode_pills_alt_t_alt_e_byte_map_and_five_base_80x24(
    tmp_path: Path, pux3_fixture: dict
) -> None:
    """R-PUX3-007/2: At 80x24, clickable mode pills fit without clipping, switch all 5 modes
    and LE/BE, Alt+T cycles all 5 TYPEOVER_KINDS, Alt+E flips byte order updating the 4-row
    Byte Map and 2-row 5-representation readout live."""
    typeover_kinds = tuple(_require_prp("TYPEOVER_KINDS"))
    assert typeover_kinds == ("hex", "int", "bool", "ascii", "utf")

    async def body(app, pilot, panel, sheet):
        pane = need(panel, "#patch_raw_target_pane")
        mode_bar = need(pane, "#patch_raw_mode_bar")
        val_inp = need(pane, "#patch_raw_value_input", Input)
        preview = need(pane, "#patch_raw_mem_preview")
        five = need(pane, "#patch_raw_five_base")

        await _select_sheet_row(pilot, sheet, "A_CAL_U16_LE")
        await _open_whole_bytes(pilot, panel)
        _assert_raw_pane_fit(panel, "80x24 pills & readout")
        assert is_displayed(five) and five.region.height <= 2, f"#patch_raw_five_base region={five.region}"

        # 1. Click all 5 mode pills at 80x24
        for expected_kind, labels in (
            ("hex", ("Hex",)),
            ("int", ("Int",)),
            ("bool", ("Bool",)),
            ("ascii", ("ASCII", "ASC")),
            ("utf", ("UTF-8", "UTF")),
        ):
            await _click_pill(pilot, mode_bar, *labels)
            assert getattr(pane, "_typeover_kind", None) == expected_kind, (
                f"clicking {labels} did not switch to {expected_kind}"
            )
        _assert_raw_pane_fit(panel, "80x24 after pill clicks")

        # 2. Alt+T cycles all 5 TYPEOVER_KINDS and wraps cleanly
        await _click_pill(pilot, mode_bar, "Hex")
        seen = [getattr(pane, "_typeover_kind", None)]
        for _ in range(5):
            await pilot.press("alt+t")
            await settle(pilot, 2)
            seen.append(getattr(pane, "_typeover_kind", None))
        assert tuple(seen) == (*typeover_kinds, typeover_kinds[0]), seen

        # 3. Enter "500" in Int mode -> 4-row Byte Map shows F4 01 with green highlight + 5-base shows 500 & binary
        await _click_pill(pilot, mode_bar, "Int")
        val_inp.focus()
        val_inp.value = "500"
        await settle(pilot, 3)

        bm_lines_le = [ln for ln in _plain(preview).splitlines() if ln.strip()]
        assert len(bm_lines_le) == 4, bm_lines_le
        assert [ln.split()[0] for ln in bm_lines_le] == ["OFF", "IMG", "NOW", "CHR"], bm_lines_le
        assert "E8 03" in bm_lines_le[1] and "F4 01" in bm_lines_le[2], bm_lines_le
        fg_cols = _strip_fg_colours(app, preview)
        assert any(_is_green_hex(c) for c in fg_cols), f"changed byte highlight must paint green, got {fg_cols}"

        five_le = _plain(five)
        assert len([ln for ln in five_le.splitlines() if ln.strip()]) <= 2, five_le
        assert "F4 01" in five_le and "500" in five_le and "11110100" in five_le, five_le

        # 4. Alt+E flips LE -> BE updating Byte Map (01 F4) & 5-base readout live
        await pilot.press("alt+e")
        await settle(pilot, 3)
        assert getattr(pane, "_byte_order", None) == "big"
        assert "01 F4" in _plain(preview), _plain(preview)
        assert "01 F4" in _plain(five) and "500" in _plain(five), _plain(five)

        # 5. Also verify endian flip updates Int readout on static bytes (Hex mode on E8 03 -> 1000 vs 59395)
        await _click_pill(pilot, mode_bar, "Hex")
        val_inp.value = ""
        await settle(pilot, 3)
        five_be_static = _plain(five)
        assert "59395" in five_be_static, f"BE Int readout of E8 03 must show 59395: {five_be_static!r}"

        # Click endian pill BE -> LE
        await _click_pill(pilot, mode_bar, "BE", "LE")
        assert getattr(pane, "_byte_order", None) == "little"
        five_le_static = _plain(five)
        assert "1000" in five_le_static, f"LE Int readout of E8 03 must show 1000: {five_le_static!r}"

    _drive(tmp_path, body, size=NARROW_SIZE, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX3-008 — Validation refusals (offset, syntax, overflow, no-op, >256 B cap)
# --------------------------------------------------------------------------- #


def test_pux3_008_pure_offset_syntax_overflow_noop_and_256b_cap() -> None:
    """R-PUX3-008/1: Pure parse_raw_offset and pack_typeover reject out-of-range/negative/
    non-ASCII/overlong offsets, empty/bad syntax, overflow, no-op identical bytes, and >256 B spans."""
    parse_raw_offset = _require_prp("parse_raw_offset")
    pack_typeover = _require_prp("pack_typeover")

    assert parse_raw_offset("", 8) == (0, None)
    assert parse_raw_offset("0", 8) == (0, None)
    assert parse_raw_offset("4", 8) == (4, None)
    assert parse_raw_offset("0x7", 8) == (7, None)
    for bad_off in ("8", "-1", "abc", "\uff11", "9" * 50, "0x" + "F" * 20):
        off_val, err = parse_raw_offset(bad_off, 8)
        assert off_val is None and err and "\n" not in err, (bad_off, off_val, err)

    base = tuple(b"ABCDEFGH")
    cases = (
        ("bad_offset", "hex", "8", "AA"),
        ("empty_payload", "hex", "0", ""),
        ("bad_hex_syntax", "hex", "0", "ZZ"),
        ("bad_int_syntax", "int", "0", "12.5"),
        ("bad_bool_syntax", "bool", "0", "maybe"),
        ("overflow_hex", "hex", "6", "AA BB CC"),
        ("overflow_ascii", "ascii", "5", "HELLO"),
        ("noop_hex", "hex", "0", "41 42"),
        ("noop_ascii", "ascii", "2", "CD"),
    )
    for label, kind, off, val in cases:
        res = pack_typeover("A_CAL_STR", ADDR_STR, 8, base, val, kind=kind, offset_text=off)
        assert res.ok is False and res.error and "\n" not in res.error, (label, res)

    # > 256 byte span refused
    r_big = pack_typeover("BIG", ADDR_OVERSIZE, 257, (0x00,) * 257, "AA", kind="hex", offset_text="0")
    assert r_big.ok is False and r_big.error

    # F-16: Hex token containing substring "cap" must report invalid hex, NOT overflow
    r_cap = pack_typeover("A_CAL_STR", ADDR_STR, 8, base, "cap", kind="hex", offset_text="0")
    assert r_cap.ok is False and r_cap.error and "exceeds" not in r_cap.error.lower(), r_cap.error


def test_pux3_008_pilot_invalid_noop_and_oversize_symbol_refused_without_undo(
    tmp_path: Path, pux3_fixture: dict, monkeypatch
) -> None:
    """R-PUX3-008/2: Pilot refuses >256-byte symbol opening, bad offset, empty payload,
    overflow, bad syntax, and no-op identical writes with single-line error verdict without
    mutating entries or Undo history."""
    statuses = record_statuses(monkeypatch)

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        sw = need(panel, "#patch_sheet_switcher")

        # 1. >256-byte symbol A_CAL_OVERSIZE (300 B) refused on open
        await _select_sheet_row(pilot, sheet, "A_CAL_OVERSIZE")
        mark = len(statuses)
        await pilot.press("alt+r")
        await settle(pilot, 4)
        assert sw.current == "patch_sheet", ">256 B symbol must be refused without switching pane"
        assert statuses[mark:], ">256 B refusal must report status"
        assert len(svc.document.entries) == 0 and svc.history_depths()["back"] == 0

        # 2. Open A_CAL_STR and try all 5 invalid/no-op classes -> 0 entries, 0 Undo push
        await _select_sheet_row(pilot, sheet, "A_CAL_STR")
        await _open_whole_bytes(pilot, panel)
        pane = need(panel, "#patch_raw_target_pane")
        mode_bar = need(pane, "#patch_raw_mode_bar")
        val_inp = need(pane, "#patch_raw_value_input", Input)
        off_inp = need(pane, "#patch_raw_offset_input", Input)
        verdict = need(pane, "#patch_raw_verdict")

        undo_before = svc.history_depths()["back"]
        for tag, pill_labels, off, val in (
            ("bad_offset", ("ASCII", "ASC"), "99", "HI"),
            ("empty_payload", ("ASCII", "ASC"), "0", ""),
            ("overflow", ("ASCII", "ASC"), "5", "TOOLONG"),
            ("noop_identical", ("ASCII", "ASC"), "0", "AB"),
            ("bad_syntax_hex", ("Hex",), "0", "ZZ"),
        ):
            await _click_pill(pilot, mode_bar, *pill_labels)
            off_inp.value = off
            val_inp.focus()
            val_inp.value = val
            await settle(pilot, 3)
            await pilot.press("enter")
            await settle(pilot, 3)
            assert verdict.region.height == 1, f"{tag}: verdict not single-line: {verdict.region}"
            vtxt = _plain(verdict)
            assert "✗" in vtxt and "✓" not in vtxt, f"{tag}: expected error verdict with ✗, got {vtxt!r}"
            fg = _strip_fg_colours(app, verdict)
            assert any(_is_red_hex(c) for c in fg), f"{tag}: error verdict must paint red, got {fg}"
            assert len(svc.document.entries) == 0, f"{tag}: invalid input staged an entry"
            assert svc.history_depths()["back"] == undo_before, f"{tag}: invalid input pushed Undo"

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX3-009 — Single-dispatch live staging, sequential compose, Undo, image reload
# --------------------------------------------------------------------------- #


def test_pux3_009_single_dispatch_sequential_compose_undo_and_json_sync(
    tmp_path: Path, pux3_fixture: dict, monkeypatch
) -> None:
    """R-PUX3-009/1: Staging via Enter in value input, Enter in offset input, and Stage pill
    each dispatch exactly once (killing F-1 double-dispatch), compose sequential overwrites
    preserving canonical A2L symbol linkage, push 1 Undo snapshot each, sync StagingSheet,
    ledger, live JSON view, reset JSON verdict to unvalidated, and restore cleanly on Undo."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        # Spy on all mutating ChangeService methods to prove single-dispatch (F-1)
        mut_calls: list[str] = []
        for meth_name in ("stage_record", "add_entry", "edit_entry"):
            orig = getattr(svc, meth_name)

            def _wrap(fn, name):
                def _inner(*a, **kw):
                    mut_calls.append(name)
                    return fn(*a, **kw)

                return _inner

            monkeypatch.setattr(svc, meth_name, _wrap(orig, meth_name))

        # Validate empty JSON doc first so #patch_json_verdict starts green valid
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(
            pilot,
            lambda: "✓" in _plain(need(panel, "#patch_json_verdict")),
            "initial empty JSON doc validates green",
        )

        # Open Whole Bytes on A_CAL_STR (b"ABCDEFGH")
        await _select_sheet_row(pilot, sheet, "A_CAL_STR")
        await _open_whole_bytes(pilot, panel)
        pane = need(panel, "#patch_raw_target_pane")
        mode_bar = need(pane, "#patch_raw_mode_bar")
        val_inp = need(pane, "#patch_raw_value_input", Input)
        off_inp = need(pane, "#patch_raw_offset_input", Input)
        assert type(off_inp).__name__ == "OsClipboardInput", type(off_inp).__name__

        # Overwrite #1: +0 "HI" via Enter in #patch_raw_value_input -> b"HICDEFGH"
        mut_calls.clear()
        undo_0 = svc.history_depths()["back"]
        off_inp.value = "0"
        val_inp.focus()
        val_inp.value = "HI"
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 1, "stage overwrite #1")
        await settle(pilot, 4)

        assert len(mut_calls) == 1, f"F-1 single-dispatch violated on Enter in value: {mut_calls}"
        assert svc.history_depths()["back"] == undo_0 + 1
        assert svc.document.entries[0].symbol == "A_CAL_STR"
        assert tuple(svc.document.entries[0].encoded_bytes) == tuple(b"HICDEFGH")
        assert val_inp.value == "", "successful stage must clear payload input"

        # Live JSON view updated + JSON validation verdict reset to unvalidated!
        live_view = json.loads(need(panel, "#patch_json_view", TextArea).text)
        expected_doc = json.loads(serialize_change_document(svc.document).decode("utf-8"))
        assert live_view == expected_doc
        v_txt = _plain(need(panel, "#patch_json_verdict"))
        assert "unvalidated" in v_txt.lower() and "✓" not in v_txt, v_txt

        # Byte Map base refreshed synchronously to HICDEFGH without leaving Whole Bytes
        assert "48 49 43 44 45 46 47 48" in _plain(need(pane, "#patch_raw_mem_preview"))

        # Overwrite #2: +4 "XY" via Enter in #patch_raw_offset_input (F-10) -> b"HICDXYGH"
        mut_calls.clear()
        undo_1 = svc.history_depths()["back"]
        val_inp.value = "XY"
        off_inp.focus()
        off_inp.value = "4"
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(
            pilot,
            lambda: tuple(svc.document.entries[0].encoded_bytes) == tuple(b"HICDXYGH"),
            "stage overwrite #2 via Enter in offset input",
        )
        await settle(pilot, 4)
        assert len(mut_calls) == 1, f"F-1 single-dispatch violated on Enter in offset: {mut_calls}"
        assert len(svc.document.entries) == 1 and svc.document.entries[0].symbol == "A_CAL_STR"
        assert svc.history_depths()["back"] == undo_1 + 1

        # Overwrite #3: +2 "ZZ" via clicking Stage Overwrite pill -> b"HIZZXYGH"
        mut_calls.clear()
        undo_2 = svc.history_depths()["back"]
        off_inp.value = "2"
        val_inp.value = "ZZ"
        await settle(pilot, 3)
        await _click_pill(pilot, mode_bar, "Stage Overwrite", "Stage")
        await _wait_for(
            pilot,
            lambda: tuple(svc.document.entries[0].encoded_bytes) == tuple(b"HIZZXYGH"),
            "stage overwrite #3 via Stage pill",
        )
        await settle(pilot, 4)
        assert len(mut_calls) == 1, f"F-1 single-dispatch violated on Stage pill: {mut_calls}"
        assert svc.history_depths()["back"] == undo_2 + 1

        # Verify Patch script ledger reflects the staged entry
        await _show_tab(panel, pilot, "patch_tab_script", "patch_win_script")
        ledger = need(panel, "#patch_doc_entries_table", DataTable)
        assert ledger.row_count == 1

        # Undo #1 while Whole Bytes stays OPEN -> live Byte Map syncs back to HICDXYGH
        need(panel, "#patch_undo_button", Button).press()
        await _wait_for(
            pilot,
            lambda: tuple(svc.document.entries[0].encoded_bytes) == tuple(b"HICDXYGH"),
            "Undo while Whole Bytes open restores HICDXYGH",
        )
        await settle(pilot, 4)
        assert "48 49 43 44 58 59 47 48" in _plain(need(pane, "#patch_raw_mem_preview"))

        # Exit to StagingSheet -> Ctrl+Z restores HICDEFGH -> Ctrl+Z restores empty doc
        await pilot.press("escape")
        await settle(pilot, 4)
        assert getattr(app.focused, "id", None) == "patch_sheet_body"
        await pilot.press("ctrl+z")
        await _wait_for(
            pilot,
            lambda: tuple(svc.document.entries[0].encoded_bytes) == tuple(b"HICDEFGH"),
            "Ctrl+Z restores HICDEFGH",
        )
        await pilot.press("ctrl+z")
        await _wait_for(
            pilot,
            lambda: len(svc.document.entries) == 0,
            "second Ctrl+Z restores empty document",
        )

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])


def test_pux3_009_image_reload_while_open_merges_live_new_tail_and_long_symbol(
    tmp_path: Path, pux3_fixture: dict
) -> None:
    """R-PUX3-009/2: Replacing the loaded S19 image while Whole Bytes stays open refreshes live
    base bytes and merges against the NEW image tail (no stale snapshot), and staging a >96-char
    canonical A2L symbol preserves its full canonical name."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        pane = need(panel, "#patch_raw_target_pane")
        val_inp = need(pane, "#patch_raw_value_input", Input)
        off_inp = need(pane, "#patch_raw_offset_input", Input)
        preview = need(pane, "#patch_raw_mem_preview")

        # 1. Open Whole Bytes on A_CAL_STR with Image A (b"ABCDEFGH")
        await _select_sheet_row(pilot, sheet, "A_CAL_STR")
        await _open_whole_bytes(pilot, panel)
        assert "41 42 43 44 45 46 47 48" in _plain(preview)

        # Replace S19 image with Image B (b"12345678") while Whole Bytes stays OPEN!
        app.load_from_path(pux3_fixture["s19_b"])
        await _wait_for(
            pilot,
            lambda: app.current_file is not None
            and app.current_file.path.name == pux3_fixture["s19_b"].name
            and not app._busy.runs,
            "S19 image_b reload while Whole Bytes open",
        )
        await settle(pilot, 4)
        assert "31 32 33 34 35 36 37 38" in _plain(preview), (
            f"Byte Map kept stale pre-reload Image A bytes: {_plain(preview)!r}"
        )

        # Stage "HI" at +0 -> MUST merge against Image B tail ("345678"), NOT stale "CDEFGH"!
        off_inp.value = "0"
        val_inp.focus()
        val_inp.value = "HI"
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 1, "stage after image reload")
        assert tuple(svc.document.entries[0].encoded_bytes) == tuple(b"HI345678"), (
            f"stale pre-reload tail merged: {bytes(svc.document.entries[0].encoded_bytes)!r}"
        )
        assert svc.document.entries[0].symbol == "A_CAL_STR"

        # 2. >96-char canonical symbol name preserved verbatim in staged entry (F-6)
        await pilot.press("escape")
        await settle(pilot, 3)
        await _select_sheet_row(pilot, sheet, LONG_SYMBOL_NAME)
        await _open_whole_bytes(pilot, panel)

        ctx_bar = need(pane, "#patch_raw_context_bar")
        ctx_txt = " ".join(_plain(w).strip() for w in ctx_bar.query(Static) if is_displayed(w))
        assert "…" in ctx_txt, f"long >96-char symbol display should clip with ellipsis: {ctx_txt!r}"

        val_inp.focus()
        val_inp.value = "ZZ"
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 2, "stage >96-char symbol")
        long_entry = svc.document.entries[-1]
        assert long_entry.symbol == LONG_SYMBOL_NAME, (
            f"canonical >96-char symbol was truncated: len={len(long_entry.symbol or '')}"
        )
        assert tuple(long_entry.encoded_bytes) == tuple(b"ZZWLONG!")

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX3-010 — No-image partial sub-slices, zero fabricated 0x00, overlap refusal
# --------------------------------------------------------------------------- #


def test_pux3_010_pure_no_image_partial_slice_and_overlap_refusal() -> None:
    """R-PUX3-010/1: Pure pack_typeover without image displays '--', fabricates zero 0x00,
    emits address-form partial slices (symbol_for_stage=None), allows disjoint and exact-span
    updates, and refuses partially overlapping sub-slices fail-closed."""
    pack_typeover = _require_prp("pack_typeover")
    none8 = (None,) * 8

    r0 = pack_typeover(
        "A_CAL_STR", ADDR_STR, 8, none8, "HI", kind="ascii", offset_text="0", image_bytes=none8
    )
    assert r0.ok is True, r0.error
    assert r0.partial_stage is True
    assert r0.stage_address == ADDR_STR
    assert _res_stage_bytes(r0) == (0x48, 0x49)  # 2 bytes only, zero 0x00 fabricated!
    assert _res_symbol_for_stage(r0) is None
    assert "--" in r0.byte_map.plain

    r2 = pack_typeover(
        "A_CAL_STR", ADDR_STR, 8, none8, "HI", kind="ascii", offset_text="2", image_bytes=none8
    )
    assert r2.ok and r2.partial_stage is True
    assert r2.stage_address == ADDR_STR + 2
    assert _res_stage_bytes(r2) == (0x48, 0x49)
    assert _res_symbol_for_stage(r2) is None

    # Disjoint existing range allowed
    r_disj = pack_typeover(
        "A_CAL_STR", ADDR_STR, 8, none8, "XY",
        kind="ascii", offset_text="4", image_bytes=none8,
        existing_ranges=[(ADDR_STR, ADDR_STR + 2)],
    )
    assert r_disj.ok and r_disj.stage_address == ADDR_STR + 4

    # Exact-span replacement allowed
    r_exact = pack_typeover(
        "A_CAL_STR", ADDR_STR, 8, none8, "XY",
        kind="ascii", offset_text="2", image_bytes=none8,
        existing_ranges=[(ADDR_STR + 2, ADDR_STR + 4)],
    )
    assert r_exact.ok and r_exact.stage_address == ADDR_STR + 2

    # Partial overlap refused fail-closed!
    r_ovl = pack_typeover(
        "A_CAL_STR", ADDR_STR, 8, none8, "QQ",
        kind="ascii", offset_text="3", image_bytes=none8,
        existing_ranges=[(ADDR_STR + 4, ADDR_STR + 6)],
    )
    assert r_ovl.ok is False and r_ovl.error


def test_pux3_010_pilot_no_image_disjoint_slices_overlap_refusal_and_json_reload(
    tmp_path: Path, pux3_fixture: dict
) -> None:
    """R-PUX3-010/2: Pilot with A2L and no S19 image displays '--' without fabricating 0x00,
    stages disjoint +0 and +4 address-form slices (symbol=None), refuses partially overlapping
    +3 slice fail-closed, and passes JSON save + reload with A2L context with 0 CHG-SYMBOL-VALUE errors."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        pane = need(panel, "#patch_raw_target_pane")
        val_inp = need(pane, "#patch_raw_value_input", Input)
        off_inp = need(pane, "#patch_raw_offset_input", Input)
        preview = need(pane, "#patch_raw_mem_preview")

        await _select_sheet_row(pilot, sheet, "A_CAL_STR")
        await _open_whole_bytes(pilot, panel)
        assert "--" in _plain(preview), f"missing image bytes must display '--': {_plain(preview)!r}"

        # 1. Stage +0 "HI" -> 2-byte address-form entry at ADDR_STR, symbol=None (zero 0x00!)
        off_inp.value = "0"
        val_inp.focus()
        val_inp.value = "HI"
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 1, "stage no-image +0 slice")
        e0 = svc.document.entries[0]
        assert e0.address == ADDR_STR and tuple(e0.encoded_bytes) == (0x48, 0x49)
        assert e0.symbol is None, f"partial no-image slice must stage as address-form (symbol=None), got {e0.symbol!r}"

        # 2. Stage disjoint +4 "XY" -> succeeds as second address-form entry at ADDR_STR + 4
        off_inp.value = "4"
        val_inp.focus()
        val_inp.value = "XY"
        await settle(pilot, 3)
        await pilot.press("enter")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 2, "stage no-image disjoint +4 slice")
        e1 = svc.document.entries[1]
        assert e1.address == ADDR_STR + 4 and tuple(e1.encoded_bytes) == (0x58, 0x59)
        assert e1.symbol is None

        # 3. Partially overlapping +3 "QQ" (ADDR_STR+3..ADDR_STR+5 overlaps ADDR_STR+4..ADDR_STR+6) -> REFUSED!
        before = _entries_snapshot(svc)
        undo_before = svc.history_depths()["back"]
        off_inp.value = "3"
        val_inp.focus()
        val_inp.value = "QQ"
        await settle(pilot, 3)
        await pilot.press("enter")
        await settle(pilot, 4)
        assert _entries_snapshot(svc) == before, "partial overlap in no-image mode must refuse fail-closed"
        assert svc.history_depths()["back"] == undo_before

        # 3b. F-13: Filling the remaining disjoint gaps (+2 "CD" and final gap +6 "ZW") MUST NOT self-collide!
        for off_s, txt_s, want_addr, want_bytes, want_len in (
            ("2", "CD", ADDR_STR + 2, (0x43, 0x44), 3),
            ("6", "ZW", ADDR_STR + 6, (0x5A, 0x57), 4),
        ):
            off_inp.value = off_s
            val_inp.focus()
            val_inp.value = txt_s
            await settle(pilot, 3)
            await pilot.press("enter")
            await _wait_for(
                pilot, lambda n=want_len: len(svc.document.entries) == n, f"stage disjoint gap +{off_s}"
            )
            last_e = svc.document.entries[-1]
            assert last_e.address == want_addr and tuple(last_e.encoded_bytes) == want_bytes
            assert last_e.symbol is None

        # 4. Save JSON and reload with A2L context -> 0 errors (specifically 0 CHG-SYMBOL-VALUE!)
        saved_json = tmp_path / "no_image_slices.json"
        saved_json.write_bytes(serialize_change_document(svc.document))
        a2l_data = app.current_a2l_data
        reloaded_text = parse_change_document(saved_json.read_text(encoding="utf-8"), a2l_context=a2l_data)
        reloaded_file = read_change_document(str(saved_json), tmp_path, a2l_context=a2l_data)
        for label, doc in (("parse_change_document", reloaded_text), ("read_change_document", reloaded_file)):
            codes = [iss.code for iss in doc.issues]
            assert not doc.has_errors, f"{label} with A2L failed: {doc.issues}"
            assert "CHG-SYMBOL-VALUE" not in codes, (label, codes)
            assert [(e.address, tuple(e.encoded_bytes), e.symbol) for e in doc.entries] == [
                (ADDR_STR, (0x48, 0x49), None),
                (ADDR_STR + 4, (0x58, 0x59), None),
                (ADDR_STR + 2, (0x43, 0x44), None),
                (ADDR_STR + 6, (0x5A, 0x57), None),
            ], label

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux3_fixture["a2l"], image=None)


# --------------------------------------------------------------------------- #
# R-PUX3-011 — Detached S19-only backward compatibility & ledger Enter exit
# --------------------------------------------------------------------------- #


def test_pux3_011_detached_s19_only_auto_open_fit_tab_cycles_and_hidden_symbol_widgets(
    tmp_path: Path, pux3_fixture: dict
) -> None:
    """R-PUX3-011/1: Detached S19-only auto-open at 80x24 preserves RAW TARGET PACKER title
    (no '●'), hides symbol-only controls (#patch_raw_context_bar, #patch_raw_offset_input,
    #patch_raw_five_base), keeps max_scroll_y == 0, stages via single-Tab Address->Bytes->Enter,
    cycles all 6 RAW_KINDS via Alt+T, and flips LE/BE via Alt+E."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        win = need(panel, "#patch_sheet_win")
        pane = need(panel, "#patch_raw_target_pane")
        wb_btn = need(panel, "#patch_whole_bytes_button", Button)

        assert need(panel, "#patch_sheet_switcher").current == "patch_raw_target_pane"
        assert win.border_title == "RAW TARGET PACKER", win.border_title
        assert "●" not in (win.border_subtitle or ""), win.border_subtitle
        assert _label_text(wb_btn).strip() in ("Sheet", "Back to Sheet")
        _assert_raw_pane_fit(panel, "detached S19-only 80x24")

        # Symbol-only widgets hidden; detached address row visible & enabled
        assert not is_displayed(need(pane, "#patch_raw_context_bar"))
        assert not is_displayed(need(pane, "#patch_raw_offset_input"))
        assert not is_displayed(need(pane, "#patch_raw_five_base"))
        assert is_displayed(need(pane, "#patch_raw_addr_row"))
        assert need(pane, "#patch_raw_addr_input", Input).disabled is False

        # Alt+T cycles all 6 RAW_KINDS and wraps cleanly
        cycle = [pane._kind]
        for _ in range(6):
            await pilot.press("alt+t")
            await settle(pilot, 2)
            cycle.append(pane._kind)
        assert cycle == ["raw", "u8", "u16", "u32", "f32", "utf8", "raw"], cycle

        # Single-Tab Address -> Bytes -> Enter stages cleanly
        addr_inp = need(pane, "#patch_raw_addr_input", Input)
        addr_inp.focus()
        await settle(pilot, 2)
        await pilot.press(*list("0x1000"), "tab")
        await settle(pilot, 2)
        assert getattr(app.focused, "id", None) == "patch_raw_value_input", (
            f"single Tab from Address must focus #patch_raw_value_input, got {app.focused}"
        )
        await pilot.press(*list("DE AD BE EF"), "enter")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 1, "detached raw stage")
        assert svc.document.entries[0].address == 0x1000
        assert tuple(svc.document.entries[0].encoded_bytes) == (0xDE, 0xAD, 0xBE, 0xEF)

        # Alt+E flips LE <-> BE on u16 payload
        await pilot.press("alt+t", "alt+t")  # raw -> u8 -> u16
        need(pane, "#patch_raw_value_input", Input).value = "500"
        await settle(pilot, 3)
        v_le = _plain(need(pane, "#patch_raw_verdict"))
        await pilot.press("alt+e")
        await settle(pilot, 3)
        v_be = _plain(need(pane, "#patch_raw_verdict"))
        assert "F4 01" in v_le and "01 F4" in v_be, (v_le, v_be)

    _drive(tmp_path, body, size=NARROW_SIZE, a2l=None, image=pux3_fixture["s19_a"])


def test_pux3_011_ledger_enter_clears_active_symbol_context_and_reloads_detached(
    tmp_path: Path, pux3_fixture: dict
) -> None:
    """R-PUX3-011/2: Pressing Enter on a Patch script ledger row while Symbol Type-Over was
    active clears _symbol_ctx, hides symbol-only widgets, restores RAW TARGET PACKER, and
    reloads the ledger entry cleanly into detached raw mode."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        win = need(panel, "#patch_sheet_win")
        pane = need(panel, "#patch_raw_target_pane")

        # Seed a staged entry first
        svc.add_entry("0x1000", "", "CA FE BA BE")
        app._refresh_patch_history_view()
        await settle(pilot, 3)

        # Open Symbol Type-Over on A_CAL_STR so _symbol_ctx is active
        await _select_sheet_row(pilot, sheet, "A_CAL_STR")
        await _open_whole_bytes(pilot, panel)
        assert win.border_title == "WHOLE-BYTES TYPE-OVER"
        assert getattr(pane, "_symbol_ctx", None) is not None
        assert is_displayed(need(pane, "#patch_raw_five_base"))
        assert not is_displayed(need(pane, "#patch_raw_addr_row"))

        # Switch to Script tab and press Enter on ledger row 0 -> MUST exit Symbol Type-Over into detached mode!
        await _show_tab(panel, pilot, "patch_tab_script", "patch_win_script")
        table = need(panel, "#patch_doc_entries_table", DataTable)
        table.focus()
        await settle(pilot, 2)
        await pilot.press("enter")
        await settle(pilot, 5)

        assert getattr(pane, "_symbol_ctx", "STILL_SET") is None, "ledger Enter must clear _symbol_ctx"
        assert win.border_title == "RAW TARGET PACKER", win.border_title
        assert is_displayed(need(pane, "#patch_raw_addr_row"))
        assert not is_displayed(need(pane, "#patch_raw_context_bar"))
        assert not is_displayed(need(pane, "#patch_raw_offset_input"))
        assert not is_displayed(need(pane, "#patch_raw_five_base"))
        assert need(pane, "#patch_raw_addr_input", Input).value.lower() == "0x1000"
        assert need(pane, "#patch_raw_value_input", Input).value == "CA FE BA BE"
        assert getattr(app.focused, "id", None) == "patch_raw_value_input", app.focused

        # Editing reloaded detached bytes and pressing Enter replaces entry in place
        need(pane, "#patch_raw_value_input", Input).value = "DE AD BE EF"
        await settle(pilot, 2)
        await pilot.press("enter")
        await _wait_for(
            pilot,
            lambda: tuple(svc.document.entries[0].encoded_bytes) == (0xDE, 0xAD, 0xBE, 0xEF),
            "detached edit after ledger reload updates entry",
        )
        assert len(svc.document.entries) == 1

        # F-15: With A2L loaded and zero-match filter (no selected row), Alt+R falls back cleanly to detached mode
        await pilot.press("escape")
        await settle(pilot, 4)
        filt = need(panel, "#patch_param_filter", Input)
        filt.value = "__NO_MATCH_ZZZ__"
        await settle(pilot, 6)
        assert not sheet.rows
        await pilot.press("alt+r")
        await settle(pilot, 4)
        assert need(panel, "#patch_sheet_switcher").current == "patch_raw_target_pane"
        assert getattr(pane, "_symbol_ctx", "SET") is None
        assert win.border_title == "RAW TARGET PACKER"

        # F-12: Unloading A2L while Symbol Type-Over holds typed ASCII "12" MUST clear stale addr & value inputs
        await pilot.press("escape")
        await settle(pilot, 4)
        filt.value = ""
        await _wait_for(pilot, lambda: len(sheet.rows) > 0, "filter cleared")
        await _select_sheet_row(pilot, sheet, "A_CAL_STR")
        await _open_whole_bytes(pilot, panel)
        need(pane, "#patch_raw_value_input", Input).value = "12"
        await settle(pilot, 3)
        app._apply_unload("a2l")
        await settle(pilot, 5)
        assert getattr(pane, "_symbol_ctx", "SET") is None
        assert need(pane, "#patch_raw_addr_input", Input).value == "", (
            f"F-12: A2L unload leaked stale symbol address: {need(pane, '#patch_raw_addr_input', Input).value!r}"
        )
        assert need(pane, "#patch_raw_value_input", Input).value == "", (
            f"F-12: A2L unload leaked stale ASCII payload into raw hex: {need(pane, '#patch_raw_value_input', Input).value!r}"
        )

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX3-012 — Hostile symbol, firmware bytes, typed payloads, and DoS hardening
# --------------------------------------------------------------------------- #


@pytest.mark.serial_timing
def test_pux3_012_pure_sanitizer_linear_escapes_bidi_tags_firmware_and_dos() -> None:
    """R-PUX3-012/1: Pure _sanitize_raw_token, format_five_bases, pack_typeover, and
    pack_raw_target strip ANSI/C1/OSC/DCS/PM/APC/SOS/bidi/line-sep/zero-width/tag controls in
    linear time, scrub hostile firmware bytes, refuse controls/bidi in text modes, and refuse
    5000-digit int/hex/offset DoS inputs."""
    from tests.support.timing import report_margin

    sanitize = _require_prp("_sanitize_raw_token")
    format_five_bases = _require_prp("format_five_bases")
    pack_typeover = _require_prp("pack_typeover")

    # 1. All terminal escape families, bidi, line-sep, zero-width, tag chars, Rich markup
    cleaned = sanitize(HOSTILE_SYMBOL_RAW)
    _assert_sanitized_clean(cleaned, label="_sanitize_raw_token(HOSTILE_SYMBOL_RAW)")
    assert cleaned.strip() == "[red]PWN[/red]", cleaned

    # F-16: Invisible format/control Unicode categories (U+00AD, U+2061, U+180E, U+FFF9) stripped & refused in UTF
    for bad_ch in ("\u00ad", "\u2061", "\u206a", "\u180e", "\ufff9"):
        assert bad_ch not in sanitize(f"A{bad_ch}B"), f"F-16: {bad_ch!r} leaked in _sanitize_raw_token"
        r_inv = pack_typeover("A_CAL_STR", ADDR_STR, 8, tuple(b"ABCDEFGH"), f"A{bad_ch}B", kind="utf")
        assert r_inv.ok is False and r_inv.error, f"F-16: UTF mode must refuse {bad_ch!r}"
    assert "pwn" not in cleaned.replace("PWN", ""), cleaned

    for tag, raw, expect in (
        ("c1_csi", "A\x9b31mB", "AB"),
        ("osc_bel_nested_csi", "HEAD\x1b]0;pwn\x1b[31mSAFE\x07END", "HEADEND"),
        ("c1_pm_apc_sos", "A\x9eSEC\x9c\x9fAPC\x9c\x98SOS\x9cB", "AB"),
        ("two_byte_esc", "A\x1b(B\x1bcZ", "AZ"),
        ("zero_width_bom", "A\u200b\u200d\u2060\ufeffB", "AB"),
        ("line_sep_para_sep", "A\u2028B\u2029C", "A B C"),
        ("unicode_tag", "A\U000e0041\U000e007fB", "AB"),
    ):
        out = sanitize(raw)
        _assert_sanitized_clean(out, label=tag)
        assert out == expect, (tag, out, expect)

    # Clip strictly to <= limit with ellipsis
    clipped = sanitize("Q" * 300, limit=96)
    assert len(clipped) <= 96 and clipped.endswith("…"), (len(clipped), clipped)

    # Linear-time check against adversarial unclosed DCS/OSC (zero ReDoS)
    t0 = time.perf_counter()
    adv = sanitize("\x1bP" + ("A" * 5000) + "\x1b]0;" + ("B" * 5000))
    elapsed = time.perf_counter() - t0
    assert elapsed < report_margin("R-PUX3-012 sanitizer ReDoS", elapsed, 0.5), (
        f"sanitizer took too long ({elapsed:.3f}s) on adversarial escapes"
    )
    _assert_sanitized_clean(adv, label="adversarial ReDoS")

    # 2. Hostile firmware image bytes scrubbed in format_five_bases
    fb_fw1 = format_five_bases(tuple(b"\x1b[2J\xe2\x80\xaeOK"), "little")
    _assert_sanitized_clean(fb_fw1.utf8_text, label="hostile fw bytes 1")
    assert fb_fw1.utf8_text == "OK", fb_fw1.utf8_text

    fb_fw2 = format_five_bases(tuple(HOSTILE_FW_BYTES), "little")
    _assert_sanitized_clean(fb_fw2.utf8_text, label="hostile fw bytes 2")
    assert "OK" in fb_fw2.utf8_text and "pwn" not in fb_fw2.utf8_text.lower(), fb_fw2.utf8_text

    # 3. Text modes (ascii/utf) & detached pack_raw_target utf8 refuse controls, bidi, line-sep, tag
    base8 = tuple(b"ABCDEFGH")
    for hostile_txt in ("A\u202eB", "A\u2028B", "A\u200bB", "A\U000e0041B", "A\x1b[31mB"):
        r_u = pack_typeover("A_CAL_STR", ADDR_STR, 8, base8, hostile_txt, kind="utf")
        assert r_u.ok is False and r_u.error, f"utf mode must refuse {hostile_txt!r}"
        r_det = prp.pack_raw_target("0x1000", hostile_txt, "utf8", "little", None)
        assert r_det.ok is False and r_det.error, f"detached utf8 must refuse {hostile_txt!r}"

    # 4. 5000-digit int / hex / offset DoS inputs refused fast
    t1 = time.perf_counter()
    for kind, huge, off in (
        ("int", "9" * 5000, "0"),
        ("int", "0x" + "F" * 5000, "0"),
        ("hex", "FF" * 2500, "0"),
        ("hex", "AA", "9" * 5000),
    ):
        r_dos = pack_typeover("A_CAL_STR", ADDR_STR, 8, base8, huge, kind=kind, offset_text=off)
        assert r_dos.ok is False and r_dos.error
    elapsed_dos = time.perf_counter() - t1
    assert elapsed_dos < report_margin("R-PUX3-012 5000-digit DoS", elapsed_dos, 0.5), (
        "5000-digit int/hex/offset DoS check ran too slowly"
    )


def test_pux3_012_pilot_hostile_symbol_firmware_bytes_and_inputs_render_literally(
    tmp_path: Path, pux3_fixture: dict
) -> None:
    """R-PUX3-012/2: Pilot renders hostile firmware bytes, hostile symbol names (ANSI/C1/DCS/
    bidi/line-sep/tag/Rich markup), and hostile typed offset/value payloads literally on
    single-line context/verdict/readout bars with constant border title and zero crashes."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        win = need(panel, "#patch_sheet_win")
        pane = need(panel, "#patch_raw_target_pane")
        mode_bar = need(pane, "#patch_raw_mode_bar")
        ctx_bar = need(pane, "#patch_raw_context_bar")
        val_inp = need(pane, "#patch_raw_value_input", Input)
        off_inp = need(pane, "#patch_raw_offset_input", Input)
        verdict = need(pane, "#patch_raw_verdict")
        preview = need(pane, "#patch_raw_mem_preview")
        five = need(pane, "#patch_raw_five_base")

        # 1. Hostile firmware image bytes from real S19 (A_CAL_HOSTILE_BYTES)
        await _select_sheet_row(pilot, sheet, "A_CAL_HOSTILE_BYTES")
        await _open_whole_bytes(pilot, panel)
        for idx, line in enumerate(_plain(preview).splitlines()):
            _assert_no_hostile_controls(line, label=f"hostile fw Byte Map row {idx}")
        five_lines = _plain(five).splitlines()
        for idx, line in enumerate(five_lines):
            _assert_no_hostile_controls(line, label=f"hostile fw 5-base readout row {idx}")
        # UTF-8 decoded portion must strip \x1b[2J, \u202e, and \x9d0;pwn\x9c completely
        utf8_seg = _plain(five).split("UTF-8 ", 1)[-1]
        _assert_sanitized_clean(utf8_seg, label="hostile fw 5-base UTF-8")
        assert "OK" in utf8_seg and "pwn" not in utf8_seg.lower() and "[2J" not in utf8_seg, utf8_seg

        # 2. Hostile symbol name loaded into context bar -> single line, literal markup, constant title
        assert hasattr(pane, "load_symbol_context"), "RawTargetPane missing load_symbol_context"
        pane.load_symbol_context(
            HOSTILE_SYMBOL_RAW,
            ADDR_STR,
            8,
            "UBYTE",
            "ASCII",
            "text",
            "little",
            tuple(b"ABCDEFGH"),
            image_bytes=tuple(b"ABCDEFGH"),
        )
        await settle(pilot, 3)

        assert win.border_title == "WHOLE-BYTES TYPE-OVER", (
            f"border_title must stay constant, got {win.border_title!r}"
        )
        assert ctx_bar.region.height == 1, f"#patch_raw_context_bar must stay single-line: {ctx_bar.region}"
        ctx_painted = painted_rows(app, ctx_bar)
        assert len(ctx_painted) == 1, ctx_painted
        _assert_sanitized_clean(ctx_painted[0], label="hostile symbol painted context bar")
        assert "[red]PWN[/red]" in ctx_painted[0], (
            f"Rich markup in symbol name must render literally on screen: {ctx_painted[0]!r}"
        )
        assert "pwn" not in ctx_painted[0].lower().replace("[red]pwn[/red]", ""), ctx_painted[0]

        # 3. Hostile typed offset & payload (markup, escapes, bidi, 5000-digit DoS) -> refused cleanly
        off_inp.value = "[red]BAD[/red]"
        val_inp.focus()
        val_inp.value = "HI"
        await settle(pilot, 3)
        await pilot.press("enter")
        await settle(pilot, 3)
        assert verdict.region.height == 1
        v_off = painted_rows(app, verdict)[0]
        _assert_sanitized_clean(v_off, label="hostile offset verdict")
        assert len(svc.document.entries) == 0

        off_inp.value = "0"
        await _click_pill(pilot, mode_bar, "UTF-8", "UTF")
        val_inp.value = "A\u202eB"
        await settle(pilot, 3)
        await pilot.press("enter")
        await settle(pilot, 3)
        assert verdict.region.height == 1
        _assert_sanitized_clean(_plain(verdict), label="hostile bidi utf verdict")
        assert len(svc.document.entries) == 0

        await _click_pill(pilot, mode_bar, "Int")
        val_inp.value = "9" * 5000
        await settle(pilot, 3)
        await pilot.press("enter")
        await settle(pilot, 3)
        assert verdict.region.height == 1
        _assert_sanitized_clean(_plain(verdict), label="hostile 5000-digit int verdict")
        assert len(svc.document.entries) == 0

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux3_fixture["a2l"], image=pux3_fixture["s19_a"])
