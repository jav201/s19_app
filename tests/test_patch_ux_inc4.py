"""Patch Editor UX and Funnel — Increment 4 blind verification suite (Group G1 + black-box ATs).

User story:   US-PUX4 (Guided Patch Editor <-> Funnel ``${VAR}`` Binding & Flow Builder Sync)
Requirements: ``.dev-flow/2026-12-19-patch-editor-ux/inc-4/01-requirements.md`` (R-PUX4-001 .. R-PUX4-012).
Cases:        ``.dev-flow/2026-12-19-patch-editor-ux/inc-4/02-test-cases-G1.md``.

Drives the real ``S19TuiApp`` under Textual Pilot, the real change document reader/writer,
the real ``ChangeService``, the real ``FlowBuilderPanel``, and the real ``run_flow`` engine
over generated synthetic A2L, S19, and project fixtures.

New inc-4 symbols (``is_safe_funnel_value``, ``funnel_default_value``,
``CHG_FUNNEL_DEFAULT_MISSING``, ``CHG_FUNNEL_DUPLICATE``, ``CHG_FUNNEL_QUOTA``,
``CHG_FUNNEL_STALE_META``, ``suggest_funnel_var_name``, ``evaluate_funnel_contract``,
``bind_funnel_var``, ``unbind_funnel_var``, ``funnel_defaults``, ``validate_funnel_bindings``,
``#patch_funnel_button``, ``#patch_funnel_pane``, ``#flow_funnel_remove``,
``#flow_funnel_detect``, ``merge_funnel_vars``) are accessed lazily inside each test body so
pytest collection succeeds with 0 errors on E3 baseline commit ``9a111dfa0`` and every test
fails cleanly RED on its own behavioral assertion.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, ".")
import s19_app

print(f"S19_APP_UNDER_TEST={s19_app.__file__}", flush=True)

import pytest
from textual.widgets import Button, DataTable, Input, Label, Static, TextArea

from s19_app.core import S19File
from s19_app.tui.app import S19TuiApp
from s19_app.tui.changes import io as chg_io
from s19_app.tui.changes import model as chg_model
from s19_app.tui.changes.io import (
    CHG_BYTES_SYNTAX,
    FORMAT_ID,
    FORMAT_VERSION,
    parse_change_document,
    read_change_document,
    serialize_change_document,
)
from s19_app.tui.changes.model import ChangeDocument, ChangeEntry
from s19_app.tui.flow_screens import FlowBuilderPanel
from s19_app.tui.screens import ChangeSetJsonScreen
from s19_app.tui.services.change_service import ChangeService
from s19_app.tui.services.flow_execution_service import run_flow
from s19_app.tui.services.flow_model import (
    BLOCK_STATUS_ERROR,
    BLOCK_STATUS_NOTICES,
    FLOW_STATUS_ISSUES,
    FLOW_STATUS_OK,
    CheckBlock,
    Flow,
    FlowContext,
    PatchBlock,
    SourceBlock,
    WriteOutBlock,
    substitute_funnel,
)
from s19_app.tui.services.load_service import build_loaded_s19
from tests.b97_probes import is_displayed
from tests.support.b100_workers import settle_workers
from tests.support.b103_inc8_p import MIN_SIZE, need, selected_name, settle
from tests.support.timing import wait_until

WIDE_SIZE = (120, 34)
NARROW_SIZE = MIN_SIZE  # (80, 24)

ADDR_STR = 0x1000
ADDR_U16_LE = 0x1010
ADDR_U16_B = 0x1020
ADDR_BIN = 0x1030
ADDR_BLK85 = 0x1100
ADDR_BLK86 = 0x1180
ADDR_LONG_NAME = 0x1220
ADDR_OVERSIZE = 0x1240

LONG_SYMBOL_NAME = "A_CAL_FUNNEL_LONG_" + ("X" * 88)  # 106 chars > 96 clip limit
HOSTILE_SYMBOL_RAW = (
    "\x1b[31m\x9d0;pwn\x9c\x1bPq#0;2\x1b\\\u202e\u2028\U000e0041[red]PWN[/red]Boost-Max"
)

BIDI_CONTROLS = frozenset(
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c"
)
INVISIBLE_CONTROLS = frozenset("\u200b\u200c\u200d\u2060\ufeff\u2028\u2029")

_BASE_S19_16 = (
    "S1131000000102030405060708090A0B0C0D0E0F64\n"
    "S9030000FC\n"
)


# --------------------------------------------------------------------------- #
# Isolation fixture — never touch ~/.cache/s19_app/a2l/ or ~/.local/state
# --------------------------------------------------------------------------- #


@pytest.fixture(autouse=True)
def _isolate_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache_dir = tmp_path / "_xdg_cache"
    state_dir = tmp_path / "_xdg_state"
    cache_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_dir))
    monkeypatch.setenv("XDG_STATE_HOME", str(state_dir))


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


def _build_pux4_fixture(workdir: Path) -> dict:
    workdir.mkdir(parents=True, exist_ok=True)
    s19_a = _write_s19(
        workdir / "pux4_image_a.s19",
        0x1000,
        0x400,
        {
            ADDR_STR: b"ABCDEFGH",
            ADDR_U16_LE: struct.pack("<H", 1000),
            ADDR_U16_B: struct.pack("<H", 2000),
            ADDR_BIN: b"\xff\xfe",
            ADDR_BLK85: bytes(((i + 1) & 0xFF) for i in range(85)),
            ADDR_BLK86: bytes(((i + 1) & 0xFF) for i in range(86)),
            ADDR_LONG_NAME: b"LONGNAME",
            ADDR_OVERSIZE: bytes((i & 0xFF) for i in range(300)),
        },
    )
    s19_b = _write_s19(
        workdir / "pux4_image_b.s19",
        0x1000,
        0x400,
        {
            ADDR_STR: b"12345678",
            ADDR_U16_LE: struct.pack("<H", 1500),
            ADDR_U16_B: struct.pack("<H", 2500),
            ADDR_BIN: b"\xfe\xff",
            ADDR_BLK85: bytes(((i + 2) & 0xFF) for i in range(85)),
            ADDR_BLK86: bytes(((i + 2) & 0xFF) for i in range(86)),
            ADDR_LONG_NAME: b"NEWLONG!",
            ADDR_OVERSIZE: bytes(((i + 1) & 0xFF) for i in range(300)),
        },
    )
    a2l_lines = [
        "ASAP2_VERSION 1 71",
        '/begin PROJECT PUX4_PROJ ""',
        '  /begin MODULE ECU_PUX4 ""',
        '    /begin MOD_COMMON ""',
        "      BYTE_ORDER MSB_LAST",
        "    /end MOD_COMMON",
        "    /begin RECORD_LAYOUT RL_U8",
        "      FNC_VALUES 1 UBYTE ROW_DIR DIRECT",
        "    /end RECORD_LAYOUT",
        "    /begin RECORD_LAYOUT RL_U16",
        "      FNC_VALUES 1 UWORD ROW_DIR DIRECT",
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
        '    /begin CHARACTERISTIC A_CAL_U16_B "Second unsigned 16-bit LE scalar"',
        f"      VALUE 0x{ADDR_U16_B:X} RL_U16 0 CM_IDENT 0 65535",
        "      BYTE_ORDER MSB_LAST",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_BIN "2-byte binary non-UTF-8 block"',
        f"      VAL_BLK 0x{ADDR_BIN:X} RL_U8 0 NO_COMPU_METHOD 0 255",
        "      MATRIX_DIM 2 1 1",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_BLK85 "85-byte max hex Funnel block"',
        f"      VAL_BLK 0x{ADDR_BLK85:X} RL_U8 0 NO_COMPU_METHOD 0 255",
        "      MATRIX_DIM 85 1 1",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_BLK86 "86-byte over-ceiling hex block"',
        f"      VAL_BLK 0x{ADDR_BLK86:X} RL_U8 0 NO_COMPU_METHOD 0 255",
        "      MATRIX_DIM 86 1 1",
        "    /end CHARACTERISTIC",
        f'    /begin CHARACTERISTIC {LONG_SYMBOL_NAME} "Long canonical symbol > 96 chars"',
        f"      ASCII 0x{ADDR_LONG_NAME:X} RL_U8 0 NO_COMPU_METHOD 0 255",
        "      NUMBER 8",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_OVERSIZE "300-byte block exceeding 256-byte cap"',
        f"      VAL_BLK 0x{ADDR_OVERSIZE:X} RL_U8 0 NO_COMPU_METHOD 0 255",
        "      MATRIX_DIM 300 1 1",
        "    /end CHARACTERISTIC",
        "  /end MODULE",
        "/end PROJECT",
        "",
    ]
    a2l_path = workdir / "pux4_fixture.a2l"
    a2l_path.write_text("\n".join(a2l_lines), encoding="utf-8")
    return {"s19_a": s19_a, "s19_b": s19_b, "a2l": a2l_path}


@pytest.fixture(scope="module")
def pux4_fixture(tmp_path_factory) -> dict:
    return _build_pux4_fixture(tmp_path_factory.mktemp("pux4_fixture"))


# --------------------------------------------------------------------------- #
# Lazy inc-4 seam lookup & shared helpers
# --------------------------------------------------------------------------- #


def _require_attr(obj, name: str):
    assert hasattr(obj, name), f"{obj!r} missing inc-4 symbol {name!r}"
    return getattr(obj, name)


def _label_text(widget) -> str:
    lbl = widget.label
    return lbl.plain if hasattr(lbl, "plain") else str(lbl)


def _plain(widget) -> str:
    rendered = widget.render()
    return rendered.plain if hasattr(rendered, "plain") else str(rendered)


def _table_rows_plain(table: DataTable) -> list[list[str]]:
    out: list[list[str]] = []
    for r in range(table.row_count):
        row = table.get_row_at(r)
        out.append([c.plain if hasattr(c, "plain") else str(c) for c in row])
    return out


def _assert_no_hostile_controls(text: str, *, label: str = "text") -> None:
    assert "\x1b" not in text, f"{label}: ESC leaked: {text!r}"
    assert "\x9b" not in text, f"{label}: C1 CSI leaked: {text!r}"
    assert "\x9d" not in text, f"{label}: C1 OSC leaked: {text!r}"
    assert "\x9c" not in text, f"{label}: C1 ST leaked: {text!r}"
    assert "\x90" not in text, f"{label}: C1 DCS leaked: {text!r}"
    assert "\x07" not in text, f"{label}: BEL leaked: {text!r}"
    assert "\x00" not in text, f"{label}: NUL leaked: {text!r}"
    bad_ctrl = [
        ch
        for ch in text
        if (ord(ch) < 0x20 and ch != "\n") or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F
    ]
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


async def _open_funnel_studio(pilot, panel) -> object:
    btn = need(panel, "#patch_funnel_button", Button)
    btn.press()
    await _wait_for(
        pilot,
        lambda: need(panel, "#patch_sheet_switcher").current == "patch_funnel_pane",
        "Funnel Contract Studio pane becomes active",
    )
    await settle(pilot, 4)
    return need(panel, "#patch_funnel_pane")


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


_NON_PILL_IDS = frozenset(
    {
        "patch_funnel_header_text",
        "patch_funnel_guards",
        "patch_funnel_emit_preview",
        "patch_funnel_empty",
    }
)


def _find_funnel_pill(pane, *keywords: str) -> Static:
    wanted = [k.strip().lower() for k in keywords]
    found: list[Static] = []
    for w in pane.query(Static):
        if isinstance(w, Button):
            continue
        if w.id in _NON_PILL_IDS:
            continue
        if not is_displayed(w) or w.region.area <= 0 or w.region.height != 1:
            continue
        txt = _plain(w).strip().lower()
        if any(k == txt or k in txt for k in wanted):
            found.append(w)
    assert found, (
        f"no visible non-Button single-line Static pill matching {keywords!r} in #{pane.id}; "
        f"saw {[(w.id, _plain(w).strip(), type(w).__name__, is_displayed(w), w.region) for w in pane.query(Static)]}"
    )
    pill = found[0]
    assert pill.can_focus is False, f"pill {_plain(pill)!r} must have can_focus=False"
    return pill


async def _click_funnel_pill(pilot, pane, *keywords: str) -> Static:
    pill = _find_funnel_pill(pane, *keywords)
    ok = await pilot.click(pill, offset=(max(0, pill.region.width // 2), 0))
    assert ok, f"click missed pill {_plain(pill)!r} at region {pill.region}"
    await settle(pilot, 4)
    return pill


def _assert_tabs_fit_with_funnel(panel, context: str) -> None:
    tabs = need(panel, "#patch_tabs")
    assert tabs.max_scroll_x == 0, f"{context}: #patch_tabs overflows horizontally (max_scroll_x={tabs.max_scroll_x})"
    wb = need(panel, "#patch_whole_bytes_button", Button)
    fb = need(panel, "#patch_funnel_button", Button)
    assert tabs in fb.ancestors, f"{context}: #patch_funnel_button must sit inside #patch_tabs"
    visible_btns = [b for b in tabs.query(Button) if is_displayed(b)]
    assert wb in visible_btns and fb in visible_btns, f"{context}: #patch_funnel_button not displayed in #patch_tabs"
    assert visible_btns.index(fb) == visible_btns.index(wb) + 1, (
        f"{context}: #patch_funnel_button must sit immediately after #patch_whole_bytes_button; "
        f"order={[b.id for b in visible_btns]}"
    )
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


def _assert_funnel_pane_fit(panel, context: str) -> None:
    win = need(panel, "#patch_sheet_win")
    pane = need(panel, "#patch_funnel_pane")
    assert list(pane.query(Button)) == [], (
        f"{context}: #patch_funnel_pane must mount 0 Button widgets, found {list(pane.query(Button))}"
    )
    assert pane.max_scroll_y == 0, f"{context}: #patch_funnel_pane overflows vertically (max_scroll_y={pane.max_scroll_y})"
    assert pane.max_scroll_x == 0, f"{context}: #patch_funnel_pane overflows horizontally (max_scroll_x={pane.max_scroll_x})"
    guards = need(pane, "#patch_funnel_guards", Static)
    emit_prev = need(pane, "#patch_funnel_emit_preview", Static)
    assert guards.region.height == 2, f"{context}: #patch_funnel_guards must be fixed height 2, got {guards.region}"
    assert emit_prev.region.height == 3, f"{context}: #patch_funnel_emit_preview must be fixed height 3, got {emit_prev.region}"
    leaf_widgets = [
        w
        for w in pane.query("*")
        if is_displayed(w)
        and isinstance(w, (Input, Label, Static, DataTable))
        and not isinstance(w, Button)
    ]
    assert leaf_widgets, f"{context}: no visible widgets in #patch_funnel_pane"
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


def _make_project(tmp_path: Path, files: dict[str, str], name: str = "proj") -> Path:
    project_dir = tmp_path / ".s19tool" / "workarea" / name
    project_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = project_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return project_dir


def _out_mem_map(project: Path, name: str) -> dict[int, int]:
    path = project / name
    return build_loaded_s19(path, S19File(str(path)), None, None).mem_map


def _make_doc(
    entries: list[ChangeEntry],
    *,
    kind: str = "change",
    encoding: str = "utf-8",
    value_mode: str = "text",
) -> ChangeDocument:
    return ChangeDocument(
        format=FORMAT_ID,
        version=FORMAT_VERSION,
        kind=kind,
        encoding=encoding,
        value_mode=value_mode,
        entries=list(entries),
    )


def _make_v2_json(entries: list[dict], *, kind: str = "change", encoding: str = "utf-8", value_mode: str = "text") -> str:
    return json.dumps(
        {
            "format": FORMAT_ID,
            "version": FORMAT_VERSION,
            "kind": kind,
            "encoding": encoding,
            "value_mode": value_mode,
            "entries": entries,
        },
        indent=2,
    )


def _make_a2l_context() -> dict:
    return {
        "tags": [
            {"name": "BoostLim", "address": 0x1000, "length": 2, "datatype": "UWORD"},
            {"name": "TrqLim", "address": 0x1010, "length": 2, "datatype": "UWORD"},
            {"name": "HugeTag", "address": 0x1100, "length": 300, "datatype": "UBYTE"},
        ]
    }


def _drive(
    tmp_path: Path,
    body,
    *,
    size=WIDE_SIZE,
    a2l: Path | None = None,
    image: Path | None = None,
    screen: str = "patch",
    project_dir: Path | None = None,
):
    async def _run():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await settle(pilot)
            if project_dir is not None:
                app.current_project_dir = project_dir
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
            app.action_show_screen(screen)
            await settle(pilot, 6)
            panel = app.query_one("#patch_editor_panel")
            sheet = panel.query_one("#patch_sheet")
            return await body(app, pilot, panel, sheet)

    return asyncio.run(_run())


# --------------------------------------------------------------------------- #
# R-PUX4-001 — Funnel button, 3-step studio fit (80x24 & 120x34), 0 Buttons,
#              mutual exclusion, refresh survival, keyboard bindings & Escape
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("size", [NARROW_SIZE, WIDE_SIZE], ids=["80x24", "120x34"])
def test_pux4_001_funnel_button_and_studio_layout_fit_80x24_and_120x34(
    tmp_path: Path, pux4_fixture: dict, size: tuple[int, int]
) -> None:
    """R-PUX4-001/1: #patch_funnel_button sits in #patch_tabs after #patch_whole_bytes_button
    with zero overflow/overlap, opens #patch_funnel_pane (0 Button widgets, fixed-height
    guards=2 and emit_preview=3, max_scroll_y==0, max_scroll_x==0) at 80x24 and 120x34
    including long >96-char symbol, 85-byte entry, long error reason, and live resize."""

    async def body(app, pilot, panel, sheet):
        tag = f"pux4-001-{size[0]}x{size[1]}"
        _assert_tabs_fit_with_funnel(panel, f"{tag} initial")
        fb = need(panel, "#patch_funnel_button", Button)
        win = need(panel, "#patch_sheet_win")
        init_lbl = _label_text(fb).strip()
        if size == WIDE_SIZE:
            assert init_lbl == "Funnel", init_lbl
        else:
            assert init_lbl == "${VAR}", init_lbl

        # Stage a >96-char symbol entry AND an 85-byte block entry to stress layout height/width
        svc = app._change_service
        svc.document.entries.append(
            ChangeEntry("bytes", ADDR_LONG_NAME, b"LONGNAME", symbol=LONG_SYMBOL_NAME)
        )
        svc.document.entries.append(
            ChangeEntry("bytes", ADDR_BLK85, bytes(((i + 1) & 0xFF) for i in range(85)), symbol="A_CAL_BLK85")
        )
        app._refresh_patch_history_view()
        await settle(pilot, 4)

        pane = await _open_funnel_studio(pilot, panel)
        assert win.border_title == "FUNNEL CONTRACT", win.border_title
        sub = (win.border_subtitle or "").lower()
        for tok in ("f2", "f3", "f4", "f5", "esc"):
            assert tok in sub, f"missing {tok!r} hint in Funnel subtitle: {win.border_subtitle!r}"

        open_lbl = _label_text(fb).strip()
        if size == WIDE_SIZE:
            assert open_lbl == "Back to Sheet", open_lbl
        else:
            assert open_lbl == "Sheet", open_lbl

        # Trigger a failing long-reason guard on the 85-byte entry to stress guard/preview wrapping
        table = need(pane, "#patch_funnel_entries_table", DataTable)
        assert table.row_count == 2
        var_inp = need(pane, "#patch_funnel_var_input", Input)
        var_inp.value = "lowercase_invalid_name_forcing_a_long_reason"
        await settle(pilot, 5)

        _assert_tabs_fit_with_funnel(panel, f"{tag} funnel-open")
        _assert_funnel_pane_fit(panel, f"{tag} funnel-open")

        # Live resize round-trip while FunnelPane remains open
        other = NARROW_SIZE if size == WIDE_SIZE else WIDE_SIZE
        await pilot.resize_terminal(*other)
        await settle(pilot, 6)
        _assert_tabs_fit_with_funnel(panel, f"{tag} resized-{other[0]}x{other[1]}")
        _assert_funnel_pane_fit(panel, f"{tag} resized-{other[0]}x{other[1]}")
        if other == NARROW_SIZE:
            assert _label_text(fb).strip() == "Sheet"
        else:
            assert _label_text(fb).strip() == "Back to Sheet"

        await pilot.resize_terminal(*size)
        await settle(pilot, 6)
        _assert_tabs_fit_with_funnel(panel, f"{tag} restored")
        _assert_funnel_pane_fit(panel, f"{tag} restored")

        # Back to Sheet via button returns cleanly
        fb.press()
        await _wait_for(
            pilot,
            lambda: need(panel, "#patch_sheet_switcher").current == "patch_sheet",
            "Back to Sheet button closes FunnelPane",
        )
        await settle(pilot, 3)
        assert _label_text(fb).strip() == init_lbl

    _drive(tmp_path, body, size=size, a2l=pux4_fixture["a2l"], image=pux4_fixture["s19_a"])


def test_pux4_001_mutual_exclusion_refresh_survival_and_keyboard_bindings(
    tmp_path: Path, pux4_fixture: dict
) -> None:
    """R-PUX4-001/2: FunnelPane and RawTargetPane are mutually exclusive, image/A2L refresh
    never clobbers an open FunnelPane, pane-local keyboard bindings F2/F3/Enter/F4/F5/Esc
    drive Auto/Mode/Bind/Clear/Send/Back end-to-end, and Escape propagates once both close."""

    async def body(app, pilot, panel, sheet):
        # Stage an editable ASCII symbol entry so both Hex and Text modes succeed
        svc = app._change_service
        svc.document.entries.append(ChangeEntry("bytes", ADDR_STR, b"ABCDEFGH", symbol="A_CAL_STR"))
        app._refresh_patch_history_view()
        await settle(pilot, 4)

        # Open Whole Bytes on A_CAL_STR first, then switch directly to Funnel -> mutual exclusion
        await _select_sheet_row(pilot, sheet, "A_CAL_STR")
        await _open_whole_bytes(pilot, panel, via_button=True)
        raw_pane = need(panel, "#patch_raw_target_pane")
        assert getattr(raw_pane, "_symbol_ctx", None) is not None

        pane = await _open_funnel_studio(pilot, panel)
        assert need(panel, "#patch_sheet_switcher").current == "patch_funnel_pane"
        assert getattr(raw_pane, "_symbol_ctx", None) is None, (
            "opening FunnelPane must clear RawTargetPane symbol context"
        )

        # Refresh via S19 image swap while FunnelPane is open -> MUST NOT clobber FunnelPane!
        app.load_from_path(Path(pux4_fixture["s19_b"]))
        await _wait_for(
            pilot,
            lambda: app.current_file is not None
            and app.current_file.path.name == pux4_fixture["s19_b"].name
            and not app._busy.runs,
            "S19 image_b reload while FunnelPane open",
        )
        await settle(pilot, 4)
        assert need(panel, "#patch_sheet_switcher").current == "patch_funnel_pane", (
            "image reload clobbered open FunnelPane"
        )

        # Keyboard shortcuts inside FunnelPane: F2 Auto -> F3 Mode -> Enter Bind -> F4 Clear
        var_inp = need(pane, "#patch_funnel_var_input", Input)
        var_inp.focus()
        await settle(pilot, 2)
        await pilot.press("f2")
        await _wait_for(pilot, lambda: bool(var_inp.value.strip()), "F2 Auto populates var name")
        auto_name = var_inp.value.strip()
        assert re.fullmatch(r"[A-Z0-9_]{1,32}", auto_name), auto_name

        # F3 toggles Hex -> Text (preview updates to value) then back to Hex
        emit_prev = need(pane, "#patch_funnel_emit_preview", Static)
        await pilot.press("f3")
        await _wait_for(pilot, lambda: '"value"' in _plain(emit_prev), "F3 switches emit preview to text/value")
        await pilot.press("f3")
        await _wait_for(pilot, lambda: '"bytes"' in _plain(emit_prev), "F3 switches emit preview back to hex/bytes")

        # Enter binds the entry
        await pilot.press("enter")
        await _wait_for(
            pilot,
            lambda: svc.document.entries[0].funnel_var == auto_name,
            "Enter commits Funnel variable binding",
        )

        # F5 Send to Flow switches to flow screen and merges variable
        await pilot.press("f5")
        await _wait_for(
            pilot,
            lambda: getattr(app, "_active_screen_key", None) == "flow",
            "F5 Send to Flow switches to Flow Builder",
        )
        flow_panel = app.query_one("#flow_panel", FlowBuilderPanel)
        assert any(n == auto_name for n, _ in flow_panel._funnel), flow_panel._funnel

        # Return to Patch Editor (FunnelPane still active) -> F4 Clear unbinds
        app.action_show_screen("patch")
        await settle(pilot, 4)
        assert need(panel, "#patch_sheet_switcher").current == "patch_funnel_pane"
        need(pane, "#patch_funnel_var_input", Input).focus()
        await settle(pilot, 2)
        await pilot.press("f4")
        await _wait_for(
            pilot,
            lambda: svc.document.entries[0].funnel_var is None,
            "F4 Clear unbinds Funnel variable",
        )

        # Opening Whole Bytes from FunnelPane closes FunnelPane cleanly
        await _open_whole_bytes(pilot, panel, via_button=True)
        assert need(panel, "#patch_sheet_switcher").current == "patch_raw_target_pane"
        assert getattr(panel, "_funnel_studio_open", False) is False

        # Re-open FunnelPane then Escape -> returns focus to #patch_sheet_body & disables Escape action
        await _open_funnel_studio(pilot, panel)
        assert panel.check_action("close_raw_target_if_open", ()) is True
        await pilot.press("escape")
        await _wait_for(
            pilot,
            lambda: need(panel, "#patch_sheet_switcher").current == "patch_sheet",
            "Escape closes FunnelPane to Staging Sheet",
        )
        await settle(pilot, 3)
        assert getattr(app.focused, "id", None) == "patch_sheet_body", getattr(app.focused, "id", None)
        assert panel.check_action("close_raw_target_if_open", ()) is False, (
            "Escape action must be disabled once both FunnelPane and RawTargetPane are closed"
        )

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux4_fixture["a2l"], image=pux4_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX4-002 — ChangeEntry metadata, derived live defaults, ASCII-safe wire
# --------------------------------------------------------------------------- #


def test_pux4_002_entry_metadata_derived_default_and_construction_guards() -> None:
    """R-PUX4-002/1: ChangeEntry stores optional funnel_var/funnel_mode/funnel_unresolved,
    derives canonical funnel_default_value() live from encoded_bytes/value, and rejects
    orphan, trailing-newline, malformed, >85B hex, symbol-on-text, and unsafe metadata."""
    # Valid hex binding with symbol -> live derived canonical uppercase hex default
    hex_e = ChangeEntry(
        "bytes",
        0x1000,
        (0xDE, 0xAD),
        symbol="BoostLim",
        funnel_var="BOOST",
        funnel_mode="hex",
    )
    fn_default = _require_attr(hex_e, "funnel_default_value")
    assert fn_default() == "DE AD"

    # Edited concrete bytes derive updated default live (never stale!)
    hex_e2 = ChangeEntry(
        "bytes",
        0x1000,
        (0x12, 0xAB),
        symbol="BoostLim",
        funnel_var="BOOST",
        funnel_mode="hex",
    )
    assert hex_e2.funnel_default_value() == "12 AB"

    # Valid text binding without symbol -> live derived value
    txt_e = ChangeEntry(
        "string",
        0x1000,
        tuple(b"ECU_V1"),
        value="ECU_V1",
        funnel_var="SW_REV",
        funnel_mode="text",
    )
    assert txt_e.funnel_default_value() == "ECU_V1"

    # Unbound entry and unresolved bare placeholder entry derive None
    unbound = ChangeEntry("bytes", 0x1000, (0xAA, 0xBB))
    assert unbound.funnel_default_value() is None
    unresolved = ChangeEntry(
        "bytes",
        0x1000,
        (0x00,),
        funnel_var="TRQ_LIM",
        funnel_mode="hex",
        funnel_unresolved=True,
    )
    assert unresolved.funnel_default_value() is None

    # Construction guards — every malformed/orphan/unsafe combination raises ValueError
    invalid_kwargs = [
        # Orphan metadata with funnel_var=None
        dict(entry_type="bytes", address=0x1000, encoded_bytes=(0xAA,), funnel_var=None, funnel_mode="hex"),
        dict(entry_type="bytes", address=0x1000, encoded_bytes=(0xAA,), funnel_var=None, funnel_unresolved=True),
        # Trailing newline bypass on FUNNEL_NAME_RE (F-8)
        dict(entry_type="bytes", address=0x1000, encoded_bytes=(0xAA,), funnel_var="BOOST\n", funnel_mode="hex"),
        # Lowercase / empty / >32-char var name
        dict(entry_type="bytes", address=0x1000, encoded_bytes=(0xAA,), funnel_var="boost", funnel_mode="hex"),
        dict(entry_type="bytes", address=0x1000, encoded_bytes=(0xAA,), funnel_var="", funnel_mode="hex"),
        dict(entry_type="bytes", address=0x1000, encoded_bytes=(0xAA,), funnel_var="A" * 33, funnel_mode="hex"),
        # Missing or invalid funnel_mode
        dict(entry_type="bytes", address=0x1000, encoded_bytes=(0xAA,), funnel_var="BOOST", funnel_mode=None),
        dict(entry_type="bytes", address=0x1000, encoded_bytes=(0xAA,), funnel_var="BOOST", funnel_mode="raw"),
        # Cross-field entry_type <-> funnel_mode mismatch
        dict(entry_type="string", address=0x1000, encoded_bytes=tuple(b"AB"), value="AB", funnel_var="BOOST", funnel_mode="hex"),
        dict(entry_type="bytes", address=0x1000, encoded_bytes=(0x41, 0x42), funnel_var="BOOST", funnel_mode="text"),
        # Symbol forbidden on text mode
        dict(entry_type="string", address=0x1000, encoded_bytes=tuple(b"AB"), value="AB", symbol="BoostLim", funnel_var="TAG", funnel_mode="text"),
        # Unresolved forbidden on text mode
        dict(entry_type="string", address=0x1000, encoded_bytes=tuple(b"AB"), value="AB", funnel_var="TAG", funnel_mode="text", funnel_unresolved=True),
        # Unsafe text default value (quote, nested placeholder, whitespace)
        dict(entry_type="string", address=0x1000, encoded_bytes=tuple(b'A"B'), value='A"B', funnel_var="TAG", funnel_mode="text"),
        dict(entry_type="string", address=0x1000, encoded_bytes=tuple(b"${X}"), value="${X}", funnel_var="TAG", funnel_mode="text"),
        dict(entry_type="string", address=0x1000, encoded_bytes=tuple(b"   "), value="   ", funnel_var="TAG", funnel_mode="text"),
        # Resolved hex entry > 85 bytes (3*86 - 1 = 257 > 256 chars)
        dict(entry_type="bytes", address=0x1000, encoded_bytes=tuple([0xAA] * 86), funnel_var="BIG", funnel_mode="hex"),
        # Non-bool funnel_unresolved
        dict(entry_type="bytes", address=0x1000, encoded_bytes=(0xAA,), funnel_var="BOOST", funnel_mode="hex", funnel_unresolved=1),
    ]
    for idx, kw in enumerate(invalid_kwargs):
        with pytest.raises(ValueError, match=r".+"):
            ChangeEntry(**kw)  # type: ignore[arg-type]


def test_pux4_002_serialize_hex_text_unbound_and_unresolved_ascii_safe() -> None:
    """R-PUX4-002/2: serialize_change_document emits byte-identical JSON for unbound entries,
    ASCII-safe ${VAR} + additive metadata for hex (keeping symbol) and text (omitting symbol),
    and omits funnel_default / fabricated 00 bytes on unresolved placeholders."""
    # Unbound document — verify zero funnel_* keys emitted
    unbound_doc = _make_doc(
        [
            ChangeEntry("bytes", 0x1000, (0xDE, 0xAD), symbol="BoostLim"),
            ChangeEntry("string", 0x1010, tuple(b"OK"), value="OK"),
        ]
    )
    raw_unbound = serialize_change_document(unbound_doc)
    parsed_unbound = json.loads(raw_unbound.decode("ascii"))
    assert parsed_unbound["entries"] == [
        {"type": "bytes", "address": "0x1000", "bytes": "DE AD", "symbol": "BoostLim"},
        {"type": "string", "address": "0x1010", "value": "OK"},
    ]

    # Bound hex (with symbol), bound text (with non-ASCII UTF-8 -> ASCII escaped!), unresolved bare
    bound_doc = _make_doc(
        [
            ChangeEntry("bytes", 0x1000, (0xDE, 0xAD), symbol="BoostLim", funnel_var="BOOST", funnel_mode="hex"),
            ChangeEntry("string", 0x1010, tuple("café".encode("utf-8")), value="café", funnel_var="LABEL", funnel_mode="text"),
            ChangeEntry("bytes", 0x1020, (0x00,), funnel_var="TRQ_LIM", funnel_mode="hex", funnel_unresolved=True),
        ]
    )
    raw_bound = serialize_change_document(bound_doc)
    # Must be pure ASCII (ensure_ascii=True, F-2) so .decode("ascii") never fails
    ascii_text = raw_bound.decode("ascii")
    wire = json.loads(ascii_text)
    e_hex, e_txt, e_unres = wire["entries"]

    assert e_hex == {
        "type": "bytes",
        "address": "0x1000",
        "bytes": "${BOOST}",
        "symbol": "BoostLim",
        "funnel_var": "BOOST",
        "funnel_mode": "hex",
        "funnel_default": "DE AD",
    }
    assert e_txt == {
        "type": "string",
        "address": "0x1010",
        "value": "${LABEL}",
        "funnel_var": "LABEL",
        "funnel_mode": "text",
        "funnel_default": "café",
    }
    assert "symbol" not in e_txt
    assert e_unres == {
        "type": "bytes",
        "address": "0x1020",
        "bytes": "${TRQ_LIM}",
    }
    assert "funnel_default" not in e_unres
    assert "00" not in str(e_unres)


# --------------------------------------------------------------------------- #
# R-PUX4-003 — Lossless reload (preserve_funnel=True), Edit JSON round-trip,
#              duplicate error, bare CDFX placeholder blocking
# --------------------------------------------------------------------------- #


def test_pux4_003_roundtrip_parse_read_service_load_and_edit_entry_json(tmp_path: Path) -> None:
    """R-PUX4-003/1: parse_change_document, read_change_document, ChangeService.load,
    load_text, and edit_entry_json preserve hex (with symbol) and text Funnel bindings with
    0 CHG-BYTES-SYNTAX errors, flag duplicate bindings as CHG-FUNNEL-DUPLICATE, refuse
    sibling duplicates in edit_entry_json, and warn CHG-FUNNEL-STALE-META on concrete stale meta."""
    a2l_ctx = _make_a2l_context()
    orig = _make_doc(
        [
            ChangeEntry("bytes", 0x1000, (0xDE, 0xAD), symbol="BoostLim", funnel_var="BOOST", funnel_mode="hex"),
            ChangeEntry("string", 0x1010, tuple(b"REV_A"), value="REV_A", funnel_var="SW_TAG", funnel_mode="text"),
        ]
    )
    text = serialize_change_document(orig).decode("ascii")

    # 1. parse_change_document(..., preserve_funnel=True)
    reparsed = parse_change_document(text, a2l_context=a2l_ctx, preserve_funnel=True)
    assert not reparsed.has_errors, reparsed.issues
    assert len(reparsed.entries) == 2
    assert reparsed.entries[0].encoded_bytes == (0xDE, 0xAD)
    assert reparsed.entries[0].symbol == "BoostLim"
    assert reparsed.entries[0].funnel_var == "BOOST"
    assert reparsed.entries[0].funnel_mode == "hex"
    assert reparsed.entries[0].funnel_unresolved is False
    assert reparsed.entries[0].funnel_default_value() == "DE AD"
    assert reparsed.entries[1].encoded_bytes == tuple(b"REV_A")
    assert reparsed.entries[1].value == "REV_A"
    assert reparsed.entries[1].funnel_var == "SW_TAG"
    assert reparsed.entries[1].funnel_mode == "text"
    assert reparsed.entries[1].funnel_default_value() == "REV_A"

    # 2. read_change_document + ChangeService.load + ChangeService.load_text
    doc_path = tmp_path / "bound.json"
    doc_path.write_text(text, encoding="utf-8")
    read_doc = read_change_document(str(doc_path), tmp_path, a2l_context=a2l_ctx, preserve_funnel=True)
    assert not read_doc.has_errors, read_doc.issues
    assert [e.funnel_var for e in read_doc.entries] == ["BOOST", "SW_TAG"]

    svc = ChangeService()
    res_load = svc.load(str(doc_path), tmp_path, a2l_context=a2l_ctx)
    assert res_load.ok, res_load.issues
    assert [e.funnel_var for e in svc.document.entries] == ["BOOST", "SW_TAG"]

    res_text = svc.load_text(text, a2l_context=a2l_ctx, preserve_source_path=True)
    assert res_text.ok, res_text.issues
    assert svc.document.source_path == doc_path
    assert [e.funnel_var for e in svc.document.entries] == ["BOOST", "SW_TAG"]

    # 3. edit_entry_json preserves Funnel metadata AND refuses sibling duplicate
    ok_edit = svc.edit_entry_json(
        0,
        json.dumps(
            {
                "type": "bytes",
                "address": "0x1000",
                "bytes": "${BOOST}",
                "symbol": "BoostLim",
                "funnel_var": "BOOST",
                "funnel_mode": "hex",
                "funnel_default": "11 22",
            }
        ),
        a2l_context=a2l_ctx,
    )
    assert ok_edit.ok, ok_edit.issues
    assert svc.document.entries[0].encoded_bytes == (0x11, 0x22)
    assert svc.document.entries[0].funnel_default_value() == "11 22"

    dup_edit = svc.edit_entry_json(
        0,
        json.dumps(
            {
                "type": "bytes",
                "address": "0x1000",
                "bytes": "${SW_TAG}",
                "symbol": "BoostLim",
                "funnel_var": "SW_TAG",
                "funnel_mode": "hex",
                "funnel_default": "33 44",
            }
        ),
        a2l_context=a2l_ctx,
    )
    assert not dup_edit.ok, "edit_entry_json must refuse sibling duplicate funnel_var"
    assert svc.document.entries[0].funnel_var == "BOOST"

    # 4. Duplicate funnel_var in document reload -> blocking ERROR CHG-FUNNEL-DUPLICATE
    dup_json = _make_v2_json(
        [
            {"type": "bytes", "address": "0x1000", "bytes": "${DUP}", "funnel_var": "DUP", "funnel_mode": "hex", "funnel_default": "AA"},
            {"type": "bytes", "address": "0x1010", "bytes": "${DUP}", "funnel_var": "DUP", "funnel_mode": "hex", "funnel_default": "BB"},
        ]
    )
    dup_doc = parse_change_document(dup_json, preserve_funnel=True)
    assert dup_doc.has_errors
    assert any(i.code == "CHG-FUNNEL-DUPLICATE" for i in dup_doc.issues), dup_doc.issues

    # 5. Concrete entry still carrying stale funnel_var under preserve_funnel=True -> WARNING CHG-FUNNEL-STALE-META
    stale_meta_json = _make_v2_json(
        [
            {"type": "bytes", "address": "0x1000", "bytes": "AA BB", "funnel_var": "OLD_VAR", "funnel_mode": "hex", "funnel_default": "DE AD"},
        ]
    )
    stale_doc = parse_change_document(stale_meta_json, preserve_funnel=True)
    assert not stale_doc.has_errors, stale_doc.issues
    assert stale_doc.entries[0].encoded_bytes == (0xAA, 0xBB)
    assert stale_doc.entries[0].funnel_var is None
    assert any(
        i.code == "CHG-FUNNEL-STALE-META" and i.severity.value == "warning"
        for i in stale_doc.issues
    ), stale_doc.issues


def test_pux4_003_pilot_live_seeded_edit_json_preserves_funnel_bindings(
    tmp_path: Path, pux4_fixture: dict
) -> None:
    """R-PUX4-003/2: Opening live-seeded Edit JSON on a Funnel-bound document with an active
    source_path and confirming restores every Funnel binding and source_path with zero errors."""
    bound_file = tmp_path / "live_funnel.json"
    bound_doc = _make_doc(
        [
            ChangeEntry("bytes", ADDR_U16_LE, (0xDE, 0xAD), symbol="A_CAL_U16_LE", funnel_var="BOOST", funnel_mode="hex"),
            ChangeEntry("string", ADDR_STR, tuple(b"CALIB_V1"), value="CALIB_V1", funnel_var="SW_ID", funnel_mode="text"),
        ]
    )
    bound_file.write_text(serialize_change_document(bound_doc).decode("ascii"), encoding="utf-8")

    async def body(app, pilot, panel, sheet):
        # Load the Funnel-bound file through the real Patch Editor load bar
        need(panel, "#patch_doc_path_input", Input).value = str(bound_file)
        need(panel, "#patch_doc_load_button", Button).press()
        await _wait_for(
            pilot,
            lambda: not app._busy.runs and app._change_service.document.source_path == bound_file,
            "load Funnel-bound file into Patch Editor",
        )
        await settle(pilot, 4)
        svc = app._change_service
        assert not svc.document.has_errors, svc.issues
        assert [e.funnel_var for e in svc.document.entries] == ["BOOST", "SW_ID"]

        # Switch to JSON tab, open Edit JSON modal, tweak hex default inside seeded JSON, Confirm
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        need(panel, "#patch_edit_json_button", Button).press()
        await _wait_for(
            pilot,
            lambda: isinstance(app.screen, ChangeSetJsonScreen)
            and len(app.screen.query("#changeset_json_text")) == 1,
            "ChangeSetJsonScreen modal opens",
        )
        await settle(pilot, 3)
        editor = app.screen.query_one("#changeset_json_text", TextArea)
        assert '"${BOOST}"' in editor.text and '"${SW_ID}"' in editor.text
        editor.text = editor.text.replace('"DE AD"', '"12 34"')
        app.screen.query_one("#changeset_json_confirm", Button).press()
        await _wait_for(
            pilot,
            lambda: not isinstance(app.screen, ChangeSetJsonScreen),
            "ChangeSetJsonScreen modal closes on Confirm",
        )
        await settle(pilot, 5)

        assert not svc.document.has_errors, svc.issues
        assert svc.document.source_path == bound_file, "Edit JSON must preserve source_path"
        assert [e.funnel_var for e in svc.document.entries] == ["BOOST", "SW_ID"]
        assert svc.document.entries[0].encoded_bytes == (0x12, 0x34)
        assert svc.document.entries[0].funnel_default_value() == "12 34"
        live_json = need(panel, "#patch_json_view", TextArea).text
        assert '"${BOOST}"' in live_json and '"12 34"' in live_json

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux4_fixture["a2l"], image=pux4_fixture["s19_a"])


def test_pux4_003_bare_cdfx_placeholder_preserved_unresolved_and_blocks_all_mutations(
    tmp_path: Path,
) -> None:
    """R-PUX4-003/3: Bare CDFX 'bytes': '${TRQ_LIM}' without funnel_default reloads with
    funnel_unresolved=True, bounded span, CHG-FUNNEL-DEFAULT-MISSING, '(no default)' row text,
    and refuses evaluate_funnel_contract, bind_funnel_var, unbind_funnel_var, and apply
    (even if document.issues is cleared manually) without fabricating 0x00 bytes."""
    a2l_ctx = _make_a2l_context()
    bare_json = _make_v2_json(
        [
            {"type": "bytes", "address": "0x1010", "bytes": "${TRQ_LIM}", "symbol": "TrqLim"},
            {"type": "bytes", "address": "0x1100", "bytes": "${HUGE_VAR}", "symbol": "HugeTag"},
        ]
    )
    bare_file = tmp_path / "cdfx_bare.json"
    bare_file.write_text(bare_json, encoding="utf-8")

    # Strict preserve_funnel=False must refuse with CHG-BYTES-SYNTAX
    strict_doc = read_change_document(str(bare_file), tmp_path, a2l_context=a2l_ctx, preserve_funnel=False)
    assert any(i.code == CHG_BYTES_SYNTAX for i in strict_doc.issues), strict_doc.issues

    # Patch Editor preserve_funnel=True preserves entries with funnel_unresolved=True
    svc = ChangeService()
    res = svc.load(str(bare_file), tmp_path, a2l_context=a2l_ctx)
    assert not res.ok, "bare unresolved placeholder must be a blocking error"
    assert any(i.code == "CHG-FUNNEL-DEFAULT-MISSING" for i in res.issues), res.issues
    assert len(svc.document.entries) == 2

    e0, e1 = svc.document.entries
    assert e0.funnel_var == "TRQ_LIM"
    assert e0.funnel_mode == "hex"
    assert e0.funnel_unresolved is True
    assert e0.funnel_default_value() is None
    assert len(e0.encoded_bytes) == 2  # resolved TrqLim tag_length (2 <= 256)
    # Oversize 300-byte tag must be bounded (1 <= len <= 256, F-8)
    assert e1.funnel_unresolved is True
    assert 1 <= len(e1.encoded_bytes) <= 256

    # rows() displays ${TRQ_LIM} and (no default), never fabricated 00 00!
    rows = svc.rows([(0x1000, 0x1300)])
    assert "${TRQ_LIM}" in rows[0].value_text and "no default" in rows[0].value_text.lower(), rows[0].value_text
    assert "00 00" not in rows[0].value_text
    assert getattr(rows[0], "funnel_unresolved", False) is True

    # evaluate_funnel_contract, bind_funnel_var, unbind_funnel_var all refuse fail-closed
    eval_fn = _require_attr(svc, "evaluate_funnel_contract")
    bind_fn = _require_attr(svc, "bind_funnel_var")
    unbind_fn = _require_attr(svc, "unbind_funnel_var")

    prev = eval_fn(0, "TRQ_LIM", "hex", a2l_context=a2l_ctx)
    assert prev.ok is False, prev
    assert "00 00" not in (prev.default_value or "")

    b_res = bind_fn(0, "TRQ_LIM", "hex", a2l_context=a2l_ctx)
    assert b_res.ok is False, b_res
    assert svc.document.entries[0].funnel_unresolved is True

    u_res = unbind_fn(0)
    assert u_res.ok is False, u_res
    assert svc.document.entries[0].funnel_unresolved is True

    # Manually clearing document.issues MUST NOT bypass apply's structural Funnel gate!
    svc.document.issues.clear()
    mem_map = {addr: 0xAA for addr in range(0x1000, 0x1300)}
    summary = svc.apply(mem_map, [(0x1000, 0x1300)], None, None, a2l_context=a2l_ctx)
    assert summary.counts["applied"] == 0, summary.counts
    assert mem_map[0x1010] == 0xAA and mem_map[0x1011] == 0xAA, "unresolved placeholder must never write to mem_map"
    assert any(i.code == "CHG-FUNNEL-DEFAULT-MISSING" for i in summary.issues), summary.issues


# --------------------------------------------------------------------------- #
# R-PUX4-004 — Strict preserve_funnel=False Flow Execution semantics
# --------------------------------------------------------------------------- #


def test_pux4_004_flow_execution_applies_overrides_and_preserves_literal_string(
    tmp_path: Path,
) -> None:
    """R-PUX4-004/1: Real run_flow + substitute_funnel applies Flow hex and text override
    values (not stale funnel_default metadata), and preserves unsubstituted string '${MISSING}'
    as literal text with a named notice."""
    doc = _make_doc(
        [
            ChangeEntry("bytes", 0x1001, (0xDE, 0xAD), funnel_var="BOOST", funnel_mode="hex"),
            ChangeEntry("string", 0x1005, tuple(b"OLD"), value="OLD", funnel_var="TAG", funnel_mode="text"),
        ]
    )
    serialized = serialize_change_document(doc).decode("ascii")
    project = _make_project(tmp_path, {"base.s19": _BASE_S19_16, "ch.json": serialized})

    # 1. Both vars declared in Flow -> Flow overrides win over defaults ("DE AD", "OLD")
    flow = Flow(
        name="override_both",
        blocks=[SourceBlock("base.s19"), PatchBlock("ch.json"), WriteOutBlock("out.s19")],
        funnel=(("BOOST", "11 22"), ("TAG", "NEW")),
    )
    res = run_flow(flow, FlowContext(project_dir=project))
    assert res.status == FLOW_STATUS_OK, res
    mem = _out_mem_map(project, "out.s19")
    assert (mem[0x1001], mem[0x1002]) == (0x11, 0x22), "Flow hex override must beat stale funnel_default"
    assert bytes(mem[0x1005 + i] for i in range(3)) == b"NEW", "Flow text override must beat stale funnel_default"

    # 2. String placeholder MISSING undeclared (even though funnel_default="OLD" sits in JSON!)
    doc_missing_str = _make_doc(
        [
            ChangeEntry("bytes", 0x1001, (0xDE, 0xAD), funnel_var="BOOST", funnel_mode="hex"),
            ChangeEntry("string", 0x1004, tuple(b"OLD"), value="OLD", funnel_var="MISSING", funnel_mode="text"),
        ]
    )
    (project / "ch_lit.json").write_text(
        serialize_change_document(doc_missing_str).decode("ascii"), encoding="utf-8"
    )
    flow_partial = Flow(
        name="literal_str",
        blocks=[SourceBlock("base.s19"), PatchBlock("ch_lit.json"), WriteOutBlock("out_lit.s19")],
        funnel=(("BOOST", "AB CD"),),
    )
    res_p = run_flow(flow_partial, FlowContext(project_dir=project))
    assert res_p.status == FLOW_STATUS_ISSUES, res_p
    assert res_p.block_results[1].status == BLOCK_STATUS_NOTICES
    assert any("MISSING" in f.message for f in res_p.block_results[1].findings)
    mem_lit = _out_mem_map(project, "out_lit.s19")
    assert (mem_lit[0x1001], mem_lit[0x1002]) == (0xAB, 0xCD)
    assert bytes(mem_lit[0x1004 + i] for i in range(10)) == b"${MISSING}"


def test_pux4_004_strict_preserve_funnel_false_refuses_unsubstituted_bytes_even_with_default(
    tmp_path: Path,
) -> None:
    """R-PUX4-004/2: Strict parse_change_document(..., preserve_funnel=False) and run_flow
    refuse every unsubstituted bytes '${BOOST}' placeholder with CHG-BYTES-SYNTAX even when
    funnel_default is present on the wire entry — never flashing stale defaults."""
    doc = _make_doc(
        [
            ChangeEntry("bytes", 0x1001, (0xDE, 0xAD), funnel_var="BOOST", funnel_mode="hex"),
        ]
    )
    serialized = serialize_change_document(doc).decode("ascii")
    assert '"funnel_default": "DE AD"' in serialized

    # Direct strict parse (preserve_funnel=False) MUST fail with CHG-BYTES-SYNTAX
    strict_parsed = parse_change_document(serialized, preserve_funnel=False)
    assert strict_parsed.has_errors
    assert any(i.code == CHG_BYTES_SYNTAX for i in strict_parsed.issues), strict_parsed.issues
    assert strict_parsed.entries == []

    # After substitute_funnel replaces ${BOOST} with "77 88", strict parse yields concrete bytes
    substituted, missing = substitute_funnel(serialized, [("BOOST", "77 88")])
    assert missing == []
    sub_parsed = parse_change_document(substituted, preserve_funnel=False)
    assert not sub_parsed.has_errors, sub_parsed.issues
    assert sub_parsed.entries[0].encoded_bytes == (0x77, 0x88)
    assert sub_parsed.entries[0].funnel_var is None

    # run_flow with BOOST missing MUST fail PatchBlock (never apply "DE AD"!)
    project = _make_project(tmp_path, {"base.s19": _BASE_S19_16, "ch.json": serialized})
    flow_missing = Flow(
        name="missing_bytes_var",
        blocks=[SourceBlock("base.s19"), PatchBlock("ch.json"), WriteOutBlock("out_fail.s19")],
        funnel=(("OTHER", "11"),),
    )
    res_fail = run_flow(flow_missing, FlowContext(project_dir=project))
    assert res_fail.block_results[1].status == BLOCK_STATUS_ERROR, res_fail.block_results[1]
    assert not (project / "out_fail.s19").exists()


# --------------------------------------------------------------------------- #
# R-PUX4-005 — Auto naming, 4 live guards, 32-var quota + self-rebind,
#              85-byte hex ceiling, stale request_seq drop
# --------------------------------------------------------------------------- #


def test_pux4_005_auto_naming_sanitization_collision_and_four_guards() -> None:
    """R-PUX4-005/1: suggest_funnel_var_name strips terminal escapes before normalizing, falls
    back to PATCH_<ADDR>, and avoids collisions clipped <= 32 chars; evaluate_funnel_contract
    enforces all 4 guards (name fullmatch, uniqueness, 32-var quota without self double-count,
    and <= 85 B hex / <= 256-char strict round-trip)."""
    svc = ChangeService()
    suggest = _require_attr(svc, "suggest_funnel_var_name")
    evaluate = _require_attr(svc, "evaluate_funnel_contract")

    # 1. Auto naming strips ANSI escape BEFORE normalizing (no "31M" residue!)
    svc.document.entries = [
        ChangeEntry("bytes", 0x1000, (0xDE, 0xAD), symbol="\x1b[31mBoost-Max.Lim"),
        ChangeEntry("bytes", 0x1010, (0x11, 0x22), symbol=None),
        ChangeEntry("bytes", 0x1020, (0x33, 0x44), symbol="A" * 40),
    ]
    assert suggest(0) == "BOOST_MAX_LIM"
    assert suggest(1) == "PATCH_1010"
    long_name = suggest(2)
    assert len(long_name) == 32 and long_name == "A" * 32

    # Collision suffix clipped <= 32 chars
    svc.document.entries.append(
        ChangeEntry("bytes", 0x1030, (0x55, 0x66), symbol="A" * 40, funnel_var="A" * 32, funnel_mode="hex")
    )
    collided = suggest(2)
    assert len(collided) <= 32 and collided.endswith("_2") and collided != "A" * 32

    # 2. Guard checks: invalid name, duplicate name
    bad_names = ["", "boost", "BAD NAME", "BOOST\n", "A" * 33]
    for bad in bad_names:
        p = evaluate(0, bad, "hex")
        assert p.name_ok is False and p.ok is False, (bad, p)

    p_dup = evaluate(0, "A" * 32, "hex")
    assert p_dup.unique_ok is False and p_dup.ok is False, p_dup

    # 3. 32-var quota: 32 bound entries + 33rd unbound -> quota_ok=False; self-rebind -> quota_ok=True!
    svc32 = ChangeService()
    svc32.document.entries = [
        ChangeEntry("bytes", 0x2000 + i * 4, (0xAA,), funnel_var=f"VAR_{i:02d}", funnel_mode="hex")
        for i in range(32)
    ]
    svc32.document.entries.append(ChangeEntry("bytes", 0x2900, (0xBB,)))
    p_over = svc32.evaluate_funnel_contract(32, "VAR_33", "hex")
    assert p_over.quota_ok is False and p_over.ok is False, p_over

    # Rebinding already-bound entry 0 to a fresh name MUST NOT double-count against 32 quota!
    p_rebind = svc32.evaluate_funnel_contract(0, "REBOUND_ZERO", "hex")
    assert p_rebind.quota_ok is True and p_rebind.ok is True, p_rebind

    # 4. Hex 85-byte ceiling (254 chars <= 256 passes; 86 bytes -> 257 chars > 256 fails!)
    svc_len = ChangeService()
    svc_len.document.entries = [
        ChangeEntry("bytes", 0x3000, tuple([0xAB] * 85)),
        ChangeEntry("bytes", 0x3100, tuple([0xAB] * 86)),
    ]
    p85 = svc_len.evaluate_funnel_contract(0, "OK_85B", "hex")
    assert p85.ok is True and p85.roundtrip_ok is True and len(p85.default_value) == 254, p85
    p86 = svc_len.evaluate_funnel_contract(1, "TOO_BIG_86B", "hex")
    assert p86.ok is False and p86.roundtrip_ok is False, p86


def test_pux4_005_pilot_live_guards_auto_pill_and_stale_request_seq_drop(
    tmp_path: Path, pux4_fixture: dict
) -> None:
    """R-PUX4-005/2: Inside FunnelPane, Auto pill fills a valid name with 4 checkmarks, typing
    an invalid name updates the Name guard to fail, and apply_contract_preview drops stale
    responses with request_seq < pane._preview_seq."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        svc.document.entries.append(
            ChangeEntry("bytes", ADDR_U16_LE, struct.pack("<H", 1000), symbol="A_CAL_U16_LE")
        )
        app._refresh_patch_history_view()
        await settle(pilot, 4)

        pane = await _open_funnel_studio(pilot, panel)
        await _click_funnel_pill(pilot, pane, "auto")
        var_inp = need(pane, "#patch_funnel_var_input", Input)
        guards = need(pane, "#patch_funnel_guards", Static)
        emit_prev = need(pane, "#patch_funnel_emit_preview", Static)

        await _wait_for(
            pilot,
            lambda: var_inp.value.strip() == "A_CAL_U16_LE" and _plain(guards).count("✓") >= 4,
            "Auto pill sets name and all 4 guards pass",
        )
        assert "${A_CAL_U16_LE}" in _plain(emit_prev)

        # Typing an invalid lowercase name updates live guard to fail
        var_inp.value = "bad_var"
        await _wait_for(
            pilot,
            lambda: "✗" in _plain(guards),
            "invalid name flips guard preview to ✗",
        )
        guards_before = _plain(guards)
        emit_before = _plain(emit_prev)

        # Monotonic request_seq drop: craft a stale preview with seq < pane._preview_seq
        cur_seq = getattr(pane, "_preview_seq", None)
        assert isinstance(cur_seq, int) and cur_seq >= 1, f"FunnelPane missing monotonic _preview_seq: {cur_seq!r}"
        stale_preview = SimpleNamespace(
            ok=True,
            request_seq=cur_seq - 1,
            var_name="STALE_DROP_SENTINEL",
            mode="hex",
            default_value="FF FF",
            emit_preview_line='"bytes": "${STALE_DROP_SENTINEL}"',
            default_preview_line="STALE_DROP_SENTINEL = FF FF",
            symbol_caution="",
            all_defaults=(),
            name_ok=True,
            unique_ok=True,
            quota_ok=True,
            roundtrip_ok=True,
            name_reason="",
            unique_reason="",
            quota_reason="",
            roundtrip_reason="",
        )
        apply_fn = _require_attr(pane, "apply_contract_preview")
        apply_fn(stale_preview)
        await settle(pilot, 3)

        assert "STALE_DROP_SENTINEL" not in _plain(guards), "stale request_seq preview was not dropped!"
        assert "STALE_DROP_SENTINEL" not in _plain(emit_prev), "stale request_seq preview was not dropped!"
        assert _plain(guards) == guards_before
        assert _plain(emit_prev) == emit_before

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux4_fixture["a2l"], image=pux4_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX4-006 — Hex vs Text emit modes, symbol caution, UTF-8/codec/safety/codes
# --------------------------------------------------------------------------- #


def test_pux4_006_text_mode_guards_utf8_codec_safety_and_codes_mode(
    pux4_fixture: dict,
) -> None:
    """R-PUX4-006/1: evaluate_funnel_contract derives uppercase hex in hex mode, derives UTF-8
    and document-codec verified text with non-blocking symbol caution in text mode, and refuses
    text mode on non-UTF-8 bytes, codec mismatch, quote, backslash, whitespace-only, nested
    placeholder, and value_mode='codes'."""
    from s19_app.tui.a2l import parse_a2l_file

    svc = ChangeService()
    evaluate = _require_attr(svc, "evaluate_funnel_contract")

    # Symbol-bearing ASCII entry: hex ok (no caution), text ok (non-blocking symbol caution!)
    a2l_ctx = parse_a2l_file(pux4_fixture["a2l"])
    svc.document.entries = [
        ChangeEntry("bytes", ADDR_STR, tuple(b"CALIB012"), symbol="A_CAL_STR"),
    ]
    p_hex = evaluate(0, "CAL_ID", "hex", a2l_context=a2l_ctx)
    assert p_hex.ok is True, p_hex
    assert p_hex.default_value == "43 41 4C 49 42 30 31 32"
    assert '"bytes"' in p_hex.emit_preview_line and "${CAL_ID}" in p_hex.emit_preview_line
    assert not p_hex.symbol_caution

    p_txt = evaluate(0, "CAL_ID", "text", a2l_context=a2l_ctx)
    assert p_txt.ok is True and p_txt.roundtrip_ok is True, p_txt
    assert p_txt.default_value == "CALIB012"
    assert '"value"' in p_txt.emit_preview_line and "${CAL_ID}" in p_txt.emit_preview_line
    assert p_txt.symbol_caution and "symbol" in p_txt.symbol_caution.lower(), p_txt.symbol_caution

    # Refused payloads in text mode
    refused_payloads = [
        ("non_utf8", (0xFF, 0xFE)),
        ("quote", tuple(b'A"B')),
        ("backslash", tuple(b"A\\B")),
        ("whitespace_only", tuple(b"   ")),
        ("nested_placeholder", tuple(b"${OTHER}")),
    ]
    for label, raw in refused_payloads:
        s = ChangeService()
        s.document.entries = [ChangeEntry("bytes", 0x1000, raw)]
        p = s.evaluate_funnel_contract(0, "VAR_OK", "text")
        assert p.roundtrip_ok is False and p.ok is False, f"{label} must fail text mode: {p}"

    # Document codec mismatch: UTF-8 "€" under encoding="ascii"
    s_ascii = ChangeService()
    s_ascii.document = _make_doc(
        [ChangeEntry("bytes", 0x1000, tuple("€".encode("utf-8")))],
        encoding="ascii",
        value_mode="text",
    )
    p_codec = s_ascii.evaluate_funnel_contract(0, "EURO_VAR", "text")
    assert p_codec.roundtrip_ok is False and p_codec.ok is False, p_codec

    # value_mode="codes" document refuses text mode
    s_codes = ChangeService()
    s_codes.document = _make_doc(
        [ChangeEntry("bytes", 0x1000, tuple(b"ABC"))],
        encoding="utf-8",
        value_mode="codes",
    )
    p_codes = s_codes.evaluate_funnel_contract(0, "CODES_VAR", "text")
    assert p_codes.roundtrip_ok is False and p_codes.ok is False, p_codes


def test_pux4_006_pilot_mode_switch_updates_preview_and_refuses_binary_text(
    tmp_path: Path, pux4_fixture: dict
) -> None:
    """R-PUX4-006/2: Switching Hex <-> Text inside FunnelPane updates emit preview, Flow default,
    and symbol caution live, and refuses binding Text mode on non-UTF-8 (0xFF, 0xFE) bytes."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        svc.document.entries = [
            ChangeEntry("bytes", ADDR_STR, b"ABCDEFGH", symbol="A_CAL_STR"),
            ChangeEntry("bytes", ADDR_BIN, (0xFF, 0xFE), symbol="A_CAL_BIN"),
        ]
        app._refresh_patch_history_view()
        await settle(pilot, 4)

        pane = await _open_funnel_studio(pilot, panel)
        var_inp = need(pane, "#patch_funnel_var_input", Input)
        emit_prev = need(pane, "#patch_funnel_emit_preview", Static)
        guards = need(pane, "#patch_funnel_guards", Static)

        var_inp.value = "STR_VAR"
        await _wait_for(
            pilot,
            lambda: '"bytes"' in _plain(emit_prev) and "41 42 43 44 45 46 47 48" in _plain(emit_prev),
            "hex emit preview and uppercase hex default shown",
        )

        # Switch to Text (value) via pill -> updates emit preview, default text, and shows symbol caution
        await _click_funnel_pill(pilot, pane, "text")
        await _wait_for(
            pilot,
            lambda: '"value"' in _plain(emit_prev) and "ABCDEFGH" in _plain(emit_prev),
            "text emit preview and decoded default shown",
        )
        assert "symbol" in _plain(emit_prev).lower(), f"missing symbol caution in preview: {_plain(emit_prev)!r}"

        # Switch back to Hex (bytes) via pill -> restores bytes preview
        await _click_funnel_pill(pilot, pane, "hex")
        await _wait_for(pilot, lambda: '"bytes"' in _plain(emit_prev), "hex emit preview restored")

        # Select binary row 1 (0xFF, 0xFE) and switch to Text -> Round-trip fails & Bind refused!
        table = need(pane, "#patch_funnel_entries_table", DataTable)
        table.focus()
        await settle(pilot, 2)
        await pilot.press("down")
        await _wait_for(pilot, lambda: table.cursor_row == 1, "move Funnel table cursor to binary row 1")
        await settle(pilot, 3)
        var_inp.value = "BIN_VAR"
        await settle(pilot, 3)
        await _click_funnel_pill(pilot, pane, "text")
        await _wait_for(pilot, lambda: "✗" in _plain(guards), "binary entry fails text mode guard")

        undo_before = svc.history_depths()["back"]
        await _click_funnel_pill(pilot, pane, "bind")
        await settle(pilot, 4)
        assert svc.document.entries[1].funnel_var is None, "invalid text bind must not mutate document"
        assert svc.history_depths()["back"] == undo_before

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux4_fixture["a2l"], image=pux4_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX4-007 — Guarded bind/unbind, stale-entry refusal, hex byte edit
#              preservation, Live JSON / ledger / badge / verdict / Undo+Redo
# --------------------------------------------------------------------------- #


def test_pux4_007_service_guarded_bind_stale_refusal_hex_edit_preservation_and_undo(
    pux4_fixture: dict,
) -> None:
    """R-PUX4-007/1: bind_funnel_var/unbind_funnel_var enforce stale-entry (address, entry_type)
    and guard checks without mutating doc/Undo, preserve hex binding with updated derived
    default across equal-span <=85 B edits, expose ${VAR} in rows(), and round-trip Undo/Redo."""
    from s19_app.tui.a2l import parse_a2l_file

    svc = ChangeService()
    bind_fn = _require_attr(svc, "bind_funnel_var")
    unbind_fn = _require_attr(svc, "unbind_funnel_var")

    a2l_ctx = parse_a2l_file(pux4_fixture["a2l"])
    svc.document.entries = [ChangeEntry("bytes", ADDR_U16_LE, (0xDE, 0xAD), symbol="A_CAL_U16_LE")]
    undo_0 = svc.history_depths()["back"]

    # Stale address / wrong entry_type / invalid var -> refused without touching doc or Undo
    for bad in (
        bind_fn(0, "BOOST", "hex", a2l_context=a2l_ctx, expected=(0x9999, "bytes")),
        bind_fn(0, "BOOST", "hex", a2l_context=a2l_ctx, expected=(ADDR_U16_LE, "string")),
        bind_fn(0, "bad_var", "hex", a2l_context=a2l_ctx, expected=(ADDR_U16_LE, "bytes")),
    ):
        assert bad.ok is False
        assert svc.document.entries[0].funnel_var is None
        assert svc.history_depths()["back"] == undo_0

    # Valid bind commits with 1 Undo snapshot
    ok_b = bind_fn(0, "BOOST", "hex", a2l_context=a2l_ctx, expected=(ADDR_U16_LE, "bytes"))
    assert ok_b.ok is True, ok_b
    assert svc.document.entries[0].funnel_var == "BOOST"
    assert svc.document.entries[0].funnel_mode == "hex"
    assert svc.history_depths()["back"] == undo_0 + 1

    # rows() exposes funnel_var, funnel_default, and ${BOOST} in value_text
    r0 = svc.rows([(0x1000, 0x1200)])[0]
    assert getattr(r0, "funnel_var", None) == "BOOST"
    assert getattr(r0, "funnel_mode", None) == "hex"
    assert getattr(r0, "funnel_default", None) == "DE AD"
    assert "${BOOST}" in r0.value_text

    # Equal-span byte edit (<= 85 B) via _stage_encoded preserves hex binding & derives live default!
    encoded = SimpleNamespace(address=ADDR_U16_LE, data=b"\x12\x34")
    stage_res = svc._stage_encoded("A_CAL_U16_LE", encoded, "0x1234")
    assert stage_res.ok is True
    assert svc.document.entries[0].encoded_bytes == (0x12, 0x34)
    assert svc.document.entries[0].funnel_var == "BOOST", "equal-span hex edit must preserve Funnel binding"
    assert svc.document.entries[0].funnel_mode == "hex"
    assert svc.document.entries[0].funnel_default_value() == "12 34"

    # Stale expected on unbind refuses
    undo_pre_unbind = svc.history_depths()["back"]
    assert unbind_fn(0, expected=(0x9999, "bytes")).ok is False
    assert svc.document.entries[0].funnel_var == "BOOST"
    assert svc.history_depths()["back"] == undo_pre_unbind

    # Valid unbind clears binding, keeps concrete bytes, pushes 1 Undo snapshot
    ok_u = unbind_fn(0, expected=(ADDR_U16_LE, "bytes"))
    assert ok_u.ok is True
    assert svc.document.entries[0].funnel_var is None
    assert svc.document.entries[0].encoded_bytes == (0x12, 0x34)
    assert svc.history_depths()["back"] == undo_pre_unbind + 1

    # Undo restores binding -> Redo re-clears it
    svc.undo()
    assert svc.document.entries[0].funnel_var == "BOOST"
    assert svc.document.entries[0].funnel_default_value() == "12 34"
    svc.redo()
    assert svc.document.entries[0].funnel_var is None


def test_pux4_007_pilot_bind_clear_live_json_ledger_badge_verdict_and_undo_redo(
    tmp_path: Path, pux4_fixture: dict
) -> None:
    """R-PUX4-007/2: Binding in FunnelPane updates Live JSON to '${BOOST}', shows ${BOOST} in
    ledger and Funnel table, updates #patch_funnel_button to 'Funnel (1)' / 'Fun(1)', resets
    #patch_json_verdict to unvalidated, Clear restores concrete bytes, and Ctrl+Z/Ctrl+Y works."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        svc.document.entries.append(
            ChangeEntry("bytes", ADDR_U16_LE, struct.pack("<H", 1000), symbol="A_CAL_U16_LE")
        )
        app._refresh_patch_history_view()
        await settle(pilot, 4)

        # Validate first so #patch_json_verdict becomes Valid (so we can verify bind resets it!)
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(
            pilot,
            lambda: "valid" in _plain(need(panel, "#patch_json_verdict")).lower()
            and "unvalidated" not in _plain(need(panel, "#patch_json_verdict")).lower(),
            "JSON verdict becomes valid before bind",
        )

        # Open FunnelPane, type BOOST, press Enter (Bind)
        pane = await _open_funnel_studio(pilot, panel)
        var_inp = need(pane, "#patch_funnel_var_input", Input)
        var_inp.focus()
        var_inp.value = "BOOST"
        await settle(pilot, 4)
        await pilot.press("enter")
        await _wait_for(
            pilot,
            lambda: svc.document.entries[0].funnel_var == "BOOST",
            "bind commits BOOST",
        )
        await settle(pilot, 4)

        # Live JSON updated immediately + JSON verdict reset to unvalidated!
        live_json = json.loads(need(panel, "#patch_json_view", TextArea).text)
        assert live_json["entries"][0]["bytes"] == "${BOOST}"
        assert live_json["entries"][0]["funnel_var"] == "BOOST"
        assert live_json["entries"][0]["funnel_default"] == "E8 03"
        verdict = _plain(need(panel, "#patch_json_verdict")).lower()
        assert "unvalidated" in verdict, f"bind must reset JSON verdict to unvalidated, got {verdict!r}"

        # Funnel table and header reflect ${BOOST} and 1 bound
        f_rows = _table_rows_plain(need(pane, "#patch_funnel_entries_table", DataTable))
        assert any("${BOOST}" in cell for cell in f_rows[0]), f_rows
        assert "1" in _plain(need(pane, "#patch_funnel_header_text"))

        # Patch script ledger also shows ${BOOST}
        await _show_tab(panel, pilot, "patch_tab_script", "patch_win_script")
        ledger_rows = _table_rows_plain(need(panel, "#patch_doc_entries_table", DataTable))
        assert any("${BOOST}" in cell for cell in ledger_rows[0]), ledger_rows

        # Close FunnelPane -> button badge reflects count (1) at 120x34 and 80x24
        await pilot.press("escape")
        await _wait_for(
            pilot,
            lambda: need(panel, "#patch_sheet_switcher").current == "patch_sheet",
            "close FunnelPane to inspect badge",
        )
        fb = need(panel, "#patch_funnel_button", Button)
        assert _label_text(fb).strip() == "Funnel (1)", _label_text(fb)
        await pilot.resize_terminal(*NARROW_SIZE)
        await settle(pilot, 4)
        assert _label_text(fb).strip() == "${VAR}(1)", _label_text(fb)
        await pilot.resize_terminal(*WIDE_SIZE)
        await settle(pilot, 4)

        # Re-open FunnelPane -> Clear unbinds back to concrete bytes
        pane = await _open_funnel_studio(pilot, panel)
        await _click_funnel_pill(pilot, pane, "clear")
        await _wait_for(
            pilot,
            lambda: svc.document.entries[0].funnel_var is None,
            "Clear unbinds BOOST",
        )
        await settle(pilot, 4)
        live_after_clear = json.loads(need(panel, "#patch_json_view", TextArea).text)
        assert live_after_clear["entries"][0]["bytes"] == "E8 03"
        assert "funnel_var" not in live_after_clear["entries"][0]

        # Escape to StagingSheet -> Ctrl+Z restores BOOST binding -> Ctrl+Y re-clears!
        await pilot.press("escape")
        await settle(pilot, 4)
        assert getattr(app.focused, "id", None) == "patch_sheet_body"
        await pilot.press("ctrl+z")
        await _wait_for(
            pilot,
            lambda: svc.document.entries[0].funnel_var == "BOOST",
            "Ctrl+Z restores BOOST binding",
        )
        assert '"${BOOST}"' in need(panel, "#patch_json_view", TextArea).text
        assert _label_text(fb).strip() == "Funnel (1)"

        await pilot.press("ctrl+y")
        await _wait_for(
            pilot,
            lambda: svc.document.entries[0].funnel_var is None,
            "Ctrl+Y re-clears BOOST binding",
        )
        assert '"${BOOST}"' not in need(panel, "#patch_json_view", TextArea).text

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux4_fixture["a2l"], image=pux4_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX4-008 — Validate & Refresh, Alt+V, and Apply with a2l_context + issue clear
# --------------------------------------------------------------------------- #


def test_pux4_008_pilot_validate_refresh_and_alt_v_with_a2l_context(
    tmp_path: Path, pux4_fixture: dict
) -> None:
    """R-PUX4-008/1: Valid symbol-linked Funnel document validates cleanly with 0 errors via
    both Validate & Refresh and Alt+V (passing a2l_context), and Apply writes concrete bytes."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        svc.document.entries.append(
            ChangeEntry("bytes", ADDR_U16_LE, (0x12, 0x34), symbol="A_CAL_U16_LE", funnel_var="BOOST", funnel_mode="hex")
        )
        app._refresh_patch_history_view()
        await settle(pilot, 4)

        # 1. Validate & Refresh passes a2l_context -> clean Valid verdict (0 errors)
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await _wait_for(
            pilot,
            lambda: "valid" in _plain(need(panel, "#patch_json_verdict")).lower()
            and "unvalidated" not in _plain(need(panel, "#patch_json_verdict")).lower(),
            "Validate & Refresh validates symbol-linked Funnel doc cleanly",
        )
        assert not any(i.severity.value == "error" for i in svc.issues), svc.issues

        # 2. Alt+V document validate ALSO passes a2l_context -> 0 errors (F-7!)
        sheet.query_one("#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("alt+v")
        await settle(pilot, 5)
        assert not any(i.severity.value == "error" for i in svc.issues), (
            f"Alt+V must pass a2l_context (no false CHG-SYMBOL-UNRESOLVED): {svc.issues}"
        )

        # 3. Apply writes concrete default bytes (0x12, 0x34) cleanly into mem_map
        need(panel, "#patch_doc_apply_button", Button).press()
        await _wait_for(
            pilot,
            lambda: app.current_file.mem_map[ADDR_U16_LE] == 0x12
            and app.current_file.mem_map[ADDR_U16_LE + 1] == 0x34,
            "Apply writes concrete default bytes for valid Funnel-bound entry",
        )

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux4_fixture["a2l"], image=pux4_fixture["s19_a"])


def test_pux4_008_faulted_and_unresolved_block_apply_and_clear_on_removal(
    tmp_path: Path, pux4_fixture: dict
) -> None:
    """R-PUX4-008/2: Unresolved bare ${VAR} and duplicate Funnel docs produce blocking error
    verdicts (CHG-FUNNEL-DEFAULT-MISSING / CHG-FUNNEL-DUPLICATE), block Apply with zero writes,
    and clear stale CHG-FUNNEL-* issues once offending entries are removed."""
    bare_file = tmp_path / "bare_missing.json"
    bare_file.write_text(
        _make_v2_json([{"type": "bytes", "address": f"0x{ADDR_U16_LE:X}", "bytes": "${TRQ_LIM}"}]),
        encoding="utf-8",
    )

    async def body(app, pilot, panel, sheet):
        orig_b0 = app.current_file.mem_map[ADDR_U16_LE]
        orig_b1 = app.current_file.mem_map[ADDR_U16_LE + 1]

        need(panel, "#patch_doc_path_input", Input).value = str(bare_file)
        need(panel, "#patch_doc_load_button", Button).press()
        await _wait_for(
            pilot,
            lambda: not app._busy.runs and bool(app._change_service.issues),
            "load bare unresolved Funnel doc",
        )
        await settle(pilot, 4)
        assert any(i.code == "CHG-FUNNEL-DEFAULT-MISSING" for i in app._change_service.issues), (
            f"expected CHG-FUNNEL-DEFAULT-MISSING, got {app._change_service.issues}"
        )

        # Validate & Refresh surfaces error verdict naming CHG-FUNNEL-DEFAULT-MISSING
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await settle(pilot, 4)
        verdict = _plain(need(panel, "#patch_json_verdict"))
        assert "error" in verdict.lower() or "✗" in verdict or "fault" in verdict.lower(), verdict
        assert any(i.code == "CHG-FUNNEL-DEFAULT-MISSING" for i in app._change_service.issues)

        # Apply is blocked — mem_map untouched!
        need(panel, "#patch_doc_apply_button", Button).press()
        await settle(pilot, 5)
        assert (app.current_file.mem_map[ADDR_U16_LE], app.current_file.mem_map[ADDR_U16_LE + 1]) == (
            orig_b0,
            orig_b1,
        )

        # Remove the offending entry via ledger delete -> stale CHG-FUNNEL-* cleared on re-validate!
        await _show_tab(panel, pilot, "patch_tab_script", "patch_win_script")
        ledger_table = need(panel, "#patch_doc_entries_table", DataTable)
        ledger_table.focus()
        await settle(pilot, 2)
        need(panel, "#patch_ledger_delete_button", Button).press()
        await _wait_for(
            pilot,
            lambda: len(app._change_service.document.entries) == 0,
            "delete unresolved entry clears document",
        )
        await settle(pilot, 4)
        await _show_tab(panel, pilot, "patch_tab_json", "patch_win_json")
        need(panel, "#patch_json_validate_refresh_button", Button).press()
        await settle(pilot, 4)
        assert not any(i.code.startswith("CHG-FUNNEL-") for i in app._change_service.issues), (
            f"stale CHG-FUNNEL-* survived entry removal: {app._change_service.issues}"
        )

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux4_fixture["a2l"], image=pux4_fixture["s19_a"])

    # Also verify duplicate Funnel var error clears after deleting duplicate entry in ChangeService
    svc = ChangeService()
    validate_fn = _require_attr(svc, "validate_funnel_bindings")
    svc.document.entries = [
        ChangeEntry("bytes", 0x1000, (0xAA,), funnel_var="DUP", funnel_mode="hex"),
        ChangeEntry("bytes", 0x1010, (0xBB,), funnel_var="DUP", funnel_mode="hex"),
    ]
    assert any(i.code == "CHG-FUNNEL-DUPLICATE" for i in validate_fn())
    res_bad = svc.validate([(0x1000, 0x1100)])
    assert not res_bad.ok
    svc.remove_entry_at(1)
    res_clean = svc.validate([(0x1000, 0x1100)])
    assert res_clean.ok and not any(i.code.startswith("CHG-FUNNEL-") for i in res_clean.issues)


# --------------------------------------------------------------------------- #
# R-PUX4-009 — Send to Flow Builder sync, refusals staying on Patch, atomic
#              quota guard, and manual Add var hardening
# --------------------------------------------------------------------------- #


def test_pux4_009_pilot_send_to_flow_refusals_stay_on_patch(
    tmp_path: Path, pux4_fixture: dict
) -> None:
    """R-PUX4-009/1: Send to Flow Builder refuses cleanly without leaving Patch Editor on
    0 bound vars, on a faulted/unresolved Funnel doc, and atomically on >32 Flow quota overflow."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        flow_panel = app.query_one("#flow_panel", FlowBuilderPanel)
        pane = await _open_funnel_studio(pilot, panel)

        # 1. Zero bound variables -> stays on Patch Editor
        await _click_funnel_pill(pilot, pane, "send")
        assert getattr(app, "_active_screen_key", None) == "patch"
        assert flow_panel._funnel == []

        # 2. Faulted Funnel doc (unresolved bare placeholder) -> stays on Patch Editor
        svc.document.entries = [
            ChangeEntry("bytes", ADDR_U16_LE, (0x00,), funnel_var="TRQ_LIM", funnel_mode="hex", funnel_unresolved=True)
        ]
        app._refresh_patch_history_view()
        await settle(pilot, 4)
        await _click_funnel_pill(pilot, pane, "send")
        assert getattr(app, "_active_screen_key", None) == "patch"
        assert flow_panel._funnel == []

        # 3. >32 Flow quota overflow -> atomic refusal (0 partial additions!) & stays on Patch
        existing_31 = [(f"V_{i:02d}", "AA") for i in range(31)]
        flow_panel._funnel = list(existing_31)
        flow_panel._dirty = False
        svc.document.entries = [
            ChangeEntry("bytes", ADDR_U16_LE, (0xDE, 0xAD), funnel_var="BOOST", funnel_mode="hex"),
            ChangeEntry("bytes", ADDR_U16_B, (0x11, 0x22), funnel_var="REV", funnel_mode="hex"),
        ]
        app._refresh_patch_history_view()
        await settle(pilot, 4)
        await _click_funnel_pill(pilot, pane, "send")
        assert getattr(app, "_active_screen_key", None) == "patch", "quota overflow must stay on Patch Editor"
        assert flow_panel._funnel == existing_31, "quota overflow must be atomic with zero partial additions"
        assert flow_panel.is_dirty is False

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux4_fixture["a2l"], image=pux4_fixture["s19_a"])


def test_pux4_009_pilot_send_to_flow_merges_updates_opens_editor_and_hardens_manual_add(
    tmp_path: Path, pux4_fixture: dict
) -> None:
    """R-PUX4-009/2: Send to Flow Builder merges new vars, updates existing vars in place while
    preserving unrelated vars, opens #flow_funnel_editor, marks Flow dirty, names added/updated
    vars in notice, and switches to Flow Builder; manual Add var enforces safe-value & 32-var guards."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        flow_panel = app.query_one("#flow_panel", FlowBuilderPanel)
        _require_attr(flow_panel, "merge_funnel_vars")

        # Seed existing Flow vars: KEEP_ME (unrelated) and BOOST (to be updated)
        flow_panel._funnel = [("KEEP_ME", "AA"), ("BOOST", "00 00")]
        flow_panel._dirty = False
        flow_panel._refresh_funnel_list()

        # Bind BOOST (hex DE AD) and TAG (text HI) in Patch Editor
        svc.document.entries = [
            ChangeEntry("bytes", ADDR_U16_LE, (0xDE, 0xAD), funnel_var="BOOST", funnel_mode="hex"),
            ChangeEntry("string", ADDR_STR, tuple(b"HI"), value="HI", funnel_var="TAG", funnel_mode="text"),
        ]
        app._refresh_patch_history_view()
        await settle(pilot, 4)

        pane = await _open_funnel_studio(pilot, panel)
        await _click_funnel_pill(pilot, pane, "send")
        await _wait_for(
            pilot,
            lambda: getattr(app, "_active_screen_key", None) == "flow",
            "Send to Flow Builder switches to Flow screen",
        )
        await settle(pilot, 4)

        assert is_displayed(flow_panel.query_one("#flow_funnel_editor")), "Flow variable editor must open"
        assert flow_panel.is_dirty is True
        assert dict(flow_panel._funnel) == {"KEEP_ME": "AA", "BOOST": "DE AD", "TAG": "HI"}
        assert _label_text(flow_panel.query_one("#flow_funnel_toggle", Button)) == "Variables (3)"
        notice = _plain(flow_panel.query_one("#flow_wiring_notice", Static))
        assert "TAG" in notice and "BOOST" in notice, f"notice must name added/updated vars: {notice!r}"

        # No-op merge with identical pairs must NOT mark dirty
        flow_panel._dirty = False
        added, updated, err = flow_panel.merge_funnel_vars([("BOOST", "DE AD")], open_editor=True)
        assert (added, updated, err) == (0, 0, None)
        assert flow_panel.is_dirty is False

        # Manual Add var hardening: rejects JSON injection, nested ${}, >256 chars, whitespace, newline name, >32 cap
        snapshot = list(flow_panel._funnel)
        hostile_manual = [
            ("INJ_Q", 'AA"},{"type":"bytes"'),
            ("INJ_BS", r"AA\BB"),
            ("INJ_NEST", "${OTHER}"),
            ("INJ_LONG", "A" * 257),
            ("INJ_WS", "   "),
            ("BAD_NL\n", "AA"),
        ]
        for bad_n, bad_v in hostile_manual:
            flow_panel.query_one("#flow_funnel_name", Input).value = bad_n
            flow_panel.query_one("#flow_funnel_value", Input).value = bad_v
            flow_panel.query_one("#flow_funnel_add", Button).press()
            await settle(pilot, 2)
            assert flow_panel._funnel == snapshot, f"manual Add var accepted hostile ({bad_n!r}, {bad_v!r})"

        # Manual Add var 32-variable quota guard
        flow_panel._funnel = [(f"Q_{i:02d}", "11") for i in range(32)]
        flow_panel._refresh_funnel_list()
        flow_panel.query_one("#flow_funnel_name", Input).value = "Q_OVER"
        flow_panel.query_one("#flow_funnel_value", Input).value = "22"
        flow_panel.query_one("#flow_funnel_add", Button).press()
        await settle(pilot, 2)
        assert len(flow_panel._funnel) == 32 and all(n != "Q_OVER" for n, _ in flow_panel._funnel)

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux4_fixture["a2l"], image=pux4_fixture["s19_a"])


# --------------------------------------------------------------------------- #
# R-PUX4-010 — Flow Builder Detect (defaults, preserve existing, conflicts,
#              missing defaults + CheckBlock note + empty/no-project states)
# --------------------------------------------------------------------------- #


def test_pux4_010_pilot_detect_autopopulates_preserves_existing_and_flags_conflicts(
    tmp_path: Path,
) -> None:
    """R-PUX4-010/1: Detect scans project Patch JSON files, auto-populates unambiguous defaults,
    preserves already-declared Flow values without overwriting, and refuses to silently pick a
    value when two files declare conflicting defaults for the same variable."""
    p1 = _make_v2_json(
        [
            {"type": "bytes", "address": "0x1000", "bytes": "${BOOST}", "funnel_var": "BOOST", "funnel_mode": "hex", "funnel_default": "de ad"},
            {"type": "bytes", "address": "0x1004", "bytes": "${EXISTING}", "funnel_var": "EXISTING", "funnel_mode": "hex", "funnel_default": "99 99"},
            {"type": "bytes", "address": "0x1008", "bytes": "${SHARED}", "funnel_var": "SHARED", "funnel_mode": "hex", "funnel_default": "11"},
        ]
    )
    p2 = _make_v2_json(
        [
            {"type": "bytes", "address": "0x100C", "bytes": "${SHARED}", "funnel_var": "SHARED", "funnel_mode": "hex", "funnel_default": "22"},
        ]
    )
    project = _make_project(tmp_path, {"base.s19": _BASE_S19_16, "p1.json": p1, "p2.json": p2})

    async def body(app, pilot, panel, sheet):
        flow_panel = app.query_one("#flow_panel", FlowBuilderPanel)
        flow = Flow(
            name="detect_conflicts",
            blocks=[SourceBlock("base.s19"), PatchBlock("p1.json"), PatchBlock("p2.json"), WriteOutBlock("out.s19")],
            funnel=(("EXISTING", "AA BB"),),
        )
        flow_panel.set_blocks(flow, "detect_conflicts")
        flow_panel.query_one("#flow_funnel_toggle", Button).press()
        await settle(pilot, 3)

        detect_btn = need(flow_panel, "#flow_funnel_detect", Button)
        detect_btn.press()
        await settle(pilot, 4)

        table = dict(flow_panel._funnel)
        assert table.get("BOOST") == "DE AD", f"unambiguous BOOST default not auto-added: {table}"
        assert table.get("EXISTING") == "AA BB", f"Detect overwrote existing operator value: {table}"
        assert "SHARED" not in table, f"Detect silently picked one conflicting default: {table}"
        assert flow_panel.query_one("#flow_funnel_name", Input).value == "SHARED"
        notice = _plain(flow_panel.query_one("#flow_wiring_notice", Static))
        assert "SHARED" in notice, notice

    _drive(tmp_path, body, size=WIDE_SIZE, screen="flow", project_dir=project)


def test_pux4_010_pilot_detect_missing_defaults_checkblock_note_and_empty_states(
    tmp_path: Path,
) -> None:
    """R-PUX4-010/2: Detect on missing-default Patch and CheckBlock files fabricates no dummy
    values, prefills first missing var, caps notice names cleanly, appends honest CheckBlock
    runtime note, and reports clear notices on zero placeholders and no active project."""
    patch_missing = _make_v2_json(
        [
            {"type": "bytes", "address": f"0x{0x1000 + i * 2:X}", "bytes": f"${{MISS_{i}}}"}
            for i in range(1, 7)
        ]
    )
    check_missing = _make_v2_json(
        [{"type": "bytes", "address": "0x1020", "bytes": "${CHK_ONLY}"}],
        kind="check",
    )
    plain_patch = _make_v2_json([{"type": "bytes", "address": "0x1000", "bytes": "AA BB"}])
    project = _make_project(
        tmp_path,
        {
            "base.s19": _BASE_S19_16,
            "patch_miss.json": patch_missing,
            "verify.chk.json": check_missing,
            "plain.json": plain_patch,
        },
    )

    async def body(app, pilot, panel, sheet):
        flow_panel = app.query_one("#flow_panel", FlowBuilderPanel)
        flow_panel.query_one("#flow_funnel_toggle", Button).press()
        await settle(pilot, 3)
        detect_btn = need(flow_panel, "#flow_funnel_detect", Button)

        # 1. Missing defaults in PatchBlock + CheckBlock -> no fabricated values, prefill, cap, CheckBlock note
        flow_miss = Flow(
            name="miss_and_check",
            blocks=[
                SourceBlock("base.s19"),
                PatchBlock("patch_miss.json"),
                CheckBlock("verify.chk.json"),
                WriteOutBlock("out.s19"),
            ],
        )
        flow_panel.set_blocks(flow_miss, "miss_and_check")
        detect_btn.press()
        await settle(pilot, 4)

        assert flow_panel._funnel == [], f"Detect must not fabricate defaults: {flow_panel._funnel}"
        prefilled = flow_panel.query_one("#flow_funnel_name", Input).value
        assert prefilled in {"MISS_1", "CHK_ONLY"} or prefilled.startswith("MISS_"), prefilled
        notice = _plain(flow_panel.query_one("#flow_wiring_notice", Static))
        assert "more" in notice.lower() or "+2" in notice, f"notice should cap >5 missing names: {notice!r}"
        assert "check" in notice.lower(), f"Detect must include honest CheckBlock runtime note: {notice!r}"

        # 2. Zero placeholders -> clear notice, table untouched
        flow_zero = Flow(
            name="no_placeholders",
            blocks=[SourceBlock("base.s19"), PatchBlock("plain.json"), WriteOutBlock("out.s19")],
        )
        flow_panel.set_blocks(flow_zero, "no_placeholders")
        detect_btn.press()
        await settle(pilot, 4)
        zero_notice = _plain(flow_panel.query_one("#flow_wiring_notice", Static))
        assert zero_notice.strip() != "" and flow_panel._funnel == []

        # 3. No active project -> honest notice, no crash
        app.current_project_dir = None
        flow_panel._session_dir = None
        detect_btn.press()
        await settle(pilot, 4)
        noproj_notice = _plain(flow_panel.query_one("#flow_wiring_notice", Static))
        assert "project" in noproj_notice.lower(), noproj_notice

    _drive(tmp_path, body, size=WIDE_SIZE, screen="flow", project_dir=project)


# --------------------------------------------------------------------------- #
# R-PUX4-011 — Flow Builder Drop var control, refusals, 80x24 & 120x34 layout
# --------------------------------------------------------------------------- #


def test_pux4_011_pilot_del_var_removes_declared_and_refuses_blank_or_unknown(
    tmp_path: Path,
) -> None:
    """R-PUX4-011/1: #flow_funnel_remove ('Drop var') removes declared variable, decrements
    Variables (N), refreshes #flow_funnel_list, marks dirty, and refuses blank or unknown names."""
    project = _make_project(tmp_path, {"base.s19": _BASE_S19_16})

    async def body(app, pilot, panel, sheet):
        flow_panel = app.query_one("#flow_panel", FlowBuilderPanel)
        flow_panel.set_blocks(
            Flow(name="del_var", blocks=[SourceBlock("base.s19")], funnel=(("BOOST", "DE AD"), ("KEEP", "11"))),
            "del_var",
        )
        flow_panel.query_one("#flow_funnel_toggle", Button).press()
        await settle(pilot, 3)

        del_btn = need(flow_panel, "#flow_funnel_remove", Button)
        assert _label_text(del_btn).strip() == "Drop var", _label_text(del_btn)
        assert flow_panel.is_dirty is False

        # Blank name refused -> table untouched, not dirtied
        flow_panel.query_one("#flow_funnel_name", Input).value = "   "
        del_btn.press()
        await settle(pilot, 3)
        assert flow_panel._funnel == [("BOOST", "DE AD"), ("KEEP", "11")]
        assert flow_panel.is_dirty is False
        assert _plain(flow_panel.query_one("#flow_wiring_notice", Static)).strip() != ""

        # Unknown name refused -> table untouched
        flow_panel.query_one("#flow_funnel_name", Input).value = "UNKNOWN_VAR"
        del_btn.press()
        await settle(pilot, 3)
        assert flow_panel._funnel == [("BOOST", "DE AD"), ("KEEP", "11")]
        assert flow_panel.is_dirty is False
        assert "UNKNOWN_VAR" in _plain(flow_panel.query_one("#flow_wiring_notice", Static))

        # Declared variable removed -> Variables (1), list updated, dirty=True
        flow_panel.query_one("#flow_funnel_name", Input).value = "BOOST"
        del_btn.press()
        await settle(pilot, 3)
        assert flow_panel._funnel == [("KEEP", "11")]
        assert _label_text(flow_panel.query_one("#flow_funnel_toggle", Button)) == "Variables (1)"
        rendered_list = _plain(flow_panel.query_one("#flow_funnel_list", Static))
        assert "BOOST" not in rendered_list and "KEEP" in rendered_list
        assert flow_panel.is_dirty is True

    _drive(tmp_path, body, size=WIDE_SIZE, screen="flow", project_dir=project)


@pytest.mark.parametrize("size", [NARROW_SIZE, WIDE_SIZE], ids=["80x24", "120x34"])
def test_pux4_011_flow_funnel_editor_layout_and_focus_order_80x24_and_120x34(
    tmp_path: Path, size: tuple[int, int]
) -> None:
    """R-PUX4-011/2: At 80x24 and 120x34, #flow_funnel_editor shows #flow_funnel_name,
    #flow_funnel_value (usable width), #flow_funnel_add, #flow_funnel_remove ('Drop var'), and
    #flow_funnel_detect ('Detect') with zero clipping/overlap and exact keyboard focus order."""
    project = _make_project(tmp_path, {"base.s19": _BASE_S19_16})

    async def body(app, pilot, panel, sheet):
        flow_panel = app.query_one("#flow_panel", FlowBuilderPanel)
        flow_panel.query_one("#flow_funnel_toggle", Button).press()
        await _wait_for(
            pilot,
            lambda: is_displayed(flow_panel.query_one("#flow_funnel_editor")),
            "Flow variable editor opens",
        )
        await settle(pilot, 4)

        editor = flow_panel.query_one("#flow_funnel_editor")
        expected_ids = [
            "flow_funnel_name",
            "flow_funnel_value",
            "flow_funnel_add",
            "flow_funnel_remove",
            "flow_funnel_detect",
        ]
        widgets = [need(flow_panel, f"#{wid}") for wid in expected_ids]
        assert _label_text(need(flow_panel, "#flow_funnel_remove", Button)).strip() == "Drop var"
        assert _label_text(need(flow_panel, "#flow_funnel_detect", Button)).strip() == "Detect"

        for w in widgets:
            assert is_displayed(w), f"#{w.id} not displayed at {size}"
            assert w.region.area > 0, f"#{w.id} has zero area at {size}: {w.region}"
            assert editor.region.x <= w.region.x and w.region.right <= editor.region.right, (
                f"#{w.id} {w.region} clips outside #flow_funnel_editor {editor.region} at {size}"
            )
        for i, a in enumerate(widgets):
            for b in widgets[i + 1 :]:
                assert not a.region.overlaps(b.region), (
                    f"#{a.id} {a.region} overlaps #{b.id} {b.region} at {size}"
                )

        # #flow_funnel_value retains usable width even at 80x24
        val_inp = need(flow_panel, "#flow_funnel_value", Input)
        assert val_inp.region.width >= 8, f"#flow_funnel_value too narrow at {size}: {val_inp.region}"

        # Focus order matches exact sequence
        chain = [w.id for w in app.screen.focus_chain if w.id in expected_ids]
        assert chain == expected_ids, f"focus order mismatch at {size}: {chain}"

    _drive(tmp_path, body, size=size, screen="flow", project_dir=project)


# --------------------------------------------------------------------------- #
# R-PUX4-012 — Hostile security suite (all 7 classes)
# --------------------------------------------------------------------------- #


def test_pux4_012_forged_metadata_json_injection_and_trailing_newline_rejected(
    tmp_path: Path,
) -> None:
    """R-PUX4-012/1: Hostile classes 1, 2, 6, 7 — forged/non-string/mismatched funnel_*
    metadata, JSON-breaking quotes/backslashes and nested ${OTHER}, >256-char and
    whitespace-only values, and trailing-newline variable names are rejected fail-closed."""
    is_safe = _require_attr(chg_model, "is_safe_funnel_value")

    # Positive controls
    assert is_safe("DE AD") is True
    assert is_safe("ECU_V2.1") is True
    assert is_safe("A" * 256) is True

    # Negative controls across all hostile value classes
    for bad_val in (
        None,
        123,
        True,
        "",
        "   ",
        "\t",
        "A" * 257,
        'AA"},{"type":"bytes"',
        r"AA\BB",
        "${OTHER}",
        "pre${X}post",
        "bad}brace",
        "\x1b[31mAA",
        "\x9d0;pwn\x9c",
        "\u202eAA",
        "\u200bAA",
        "A\u2028B",
        "A\u2029B",
        "\U000e0041AA",
        "A\nB",
        "A\x00B",
    ):
        assert is_safe(bad_val) is False, f"is_safe_funnel_value must reject {bad_val!r}"

    # Forged / mismatched / non-string / unsafe metadata in parse_change_document(preserve_funnel=True)
    forged_entries = [
        ("non_str_var", {"type": "bytes", "address": "0x1000", "bytes": "${BOOST}", "funnel_var": 123, "funnel_mode": "hex", "funnel_default": "DE AD"}),
        ("non_str_default", {"type": "bytes", "address": "0x1000", "bytes": "${BOOST}", "funnel_var": "BOOST", "funnel_mode": "hex", "funnel_default": ["DE", "AD"]}),
        ("mismatched_var", {"type": "bytes", "address": "0x1000", "bytes": "${BOOST}", "funnel_var": "OTHER", "funnel_mode": "hex", "funnel_default": "DE AD"}),
        ("mismatched_mode_hex", {"type": "bytes", "address": "0x1000", "bytes": "${BOOST}", "funnel_var": "BOOST", "funnel_mode": "text", "funnel_default": "DE AD"}),
        ("mismatched_mode_txt", {"type": "string", "address": "0x1000", "value": "${TAG}", "funnel_var": "TAG", "funnel_mode": "hex", "funnel_default": "DE AD"}),
        ("json_break_default", {"type": "string", "address": "0x1000", "value": "${TAG}", "funnel_var": "TAG", "funnel_mode": "text", "funnel_default": 'AA"},{"type":"bytes"'}),
        ("nested_var_default", {"type": "string", "address": "0x1000", "value": "${TAG}", "funnel_var": "TAG", "funnel_mode": "text", "funnel_default": "${OTHER}"}),
        ("oversize_default", {"type": "string", "address": "0x1000", "value": "${TAG}", "funnel_var": "TAG", "funnel_mode": "text", "funnel_default": "A" * 257}),
        ("whitespace_default", {"type": "string", "address": "0x1000", "value": "${TAG}", "funnel_var": "TAG", "funnel_mode": "text", "funnel_default": "   "}),
        ("trailing_nl_var", {"type": "bytes", "address": "0x1000", "bytes": "${BOOST}", "funnel_var": "BOOST\n", "funnel_mode": "hex", "funnel_default": "DE AD"}),
        ("bad_hex_default", {"type": "bytes", "address": "0x1000", "bytes": "${BOOST}", "funnel_var": "BOOST", "funnel_mode": "hex", "funnel_default": "ZZ GG"}),
    ]
    for label, entry_obj in forged_entries:
        doc = parse_change_document(_make_v2_json([entry_obj]), preserve_funnel=True)
        assert doc.has_errors, f"forged case {label} must produce an ERROR issue: {doc}"
        assert all(not (e.funnel_var and not e.funnel_unresolved) for e in doc.entries), (
            f"forged case {label} must not restore a resolved Funnel binding: {doc.entries}"
        )

    # Trailing-newline variable name and injection payloads refused atomically by merge_funnel_vars
    async def body(app, pilot, panel, sheet):
        flow_panel = app.query_one("#flow_panel", FlowBuilderPanel)
        merge_fn = _require_attr(flow_panel, "merge_funnel_vars")
        for bad_pairs in (
            [("BOOST\n", "AA")],
            [("BOOST", 'AA"},{"type":"bytes"')],
            [("BOOST", "${OTHER}")],
            [("BOOST", "   ")],
            [("BOOST", "A" * 257)],
            [("OK_VAR", "AA"), ("OK_VAR", "BB")],  # duplicate within batch
        ):
            added, updated, err = merge_fn(bad_pairs, open_editor=False)
            assert (added, updated) == (0, 0) and err, f"merge_funnel_vars accepted {bad_pairs!r}"
            assert flow_panel._funnel == []

    _drive(tmp_path, body, size=WIDE_SIZE, screen="flow")


def test_pux4_012_pilot_ansi_c1_bidi_markup_sanitized_in_funnel_and_flow(
    tmp_path: Path, pux4_fixture: dict
) -> None:
    """R-PUX4-012/2: Hostile class 3 — ANSI/C1/DCS/bidi/zero-width/line-sep/Unicode-tag/Rich
    markup payloads in symbols, var inputs, FunnelPane views, Flow variable lists, and wiring
    notices are stripped cleanly and rendered literally without crashes."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        svc.document.entries = [
            ChangeEntry("bytes", ADDR_U16_LE, (0xDE, 0xAD), symbol=HOSTILE_SYMBOL_RAW),
        ]
        app._refresh_patch_history_view()
        await settle(pilot, 4)

        pane = await _open_funnel_studio(pilot, panel)
        win = need(panel, "#patch_sheet_win")
        assert win.border_title == "FUNNEL CONTRACT"

        # Auto name strips ANSI/C1/DCS/bidi before normalizing (no 31M or PWN escape bleed)
        await _click_funnel_pill(pilot, pane, "auto")
        var_inp = need(pane, "#patch_funnel_var_input", Input)
        await _wait_for(pilot, lambda: bool(var_inp.value.strip()), "Auto name on hostile symbol")
        auto_name = var_inp.value.strip()
        assert re.fullmatch(r"[A-Z0-9_]{1,32}", auto_name), auto_name
        assert "31M" not in auto_name, f"ANSI parameter leaked into Auto name: {auto_name!r}"

        # Inspect every FunnelPane rendered text surface for hostile control leakage
        header_txt = _plain(need(pane, "#patch_funnel_header_text", Static))
        guards_txt = _plain(need(pane, "#patch_funnel_guards", Static))
        emit_txt = _plain(need(pane, "#patch_funnel_emit_preview", Static))
        table_cells = " ".join(c for row in _table_rows_plain(need(pane, "#patch_funnel_entries_table", DataTable)) for c in row)
        for lbl, txt in (
            ("header", header_txt),
            ("guards", guards_txt),
            ("emit", emit_txt),
            ("table", table_cells),
        ):
            _assert_sanitized_clean(txt, label=lbl)
        assert "\n" not in header_txt, f"header must remain single-line: {header_txt!r}"

        # Hostile typed variable name in #patch_funnel_var_input refused cleanly & sanitized
        var_inp.value = "\x1b[31m[red]PWN[/red]\u202e"
        await settle(pilot, 4)
        _assert_sanitized_clean(_plain(need(pane, "#patch_funnel_guards", Static)), label="hostile-input-guards")
        _assert_sanitized_clean(_plain(need(pane, "#patch_funnel_emit_preview", Static)), label="hostile-input-emit")

        # Flow Builder list & notice sanitize ANSI/C1/bidi and render Rich markup literally
        app.action_show_screen("flow")
        await settle(pilot, 4)
        flow_panel = app.query_one("#flow_panel", FlowBuilderPanel)
        flow_panel._funnel = [("MARKUP_OK", "[bold red]LITERAL[/bold red]"), ("RAW_HOSTILE", "\x1b[31m\x9d0;pwn\x9c\u202eSAFE")]
        flow_panel._refresh_funnel_list()
        list_rendered = _plain(flow_panel.query_one("#flow_funnel_list", Static))
        _assert_sanitized_clean(list_rendered, label="flow_funnel_list")
        assert "[bold red]LITERAL[/bold red]" in list_rendered, "Rich markup brackets must render literally"

        # Trigger refusal notice with hostile name -> sanitized notice
        flow_panel.query_one("#flow_funnel_toggle", Button).press()
        await settle(pilot, 2)
        flow_panel.query_one("#flow_funnel_name", Input).value = "\x1b[31m\u202e[red]BAD[/red]"
        need(flow_panel, "#flow_funnel_remove", Button).press()
        await settle(pilot, 3)
        notice_txt = _plain(flow_panel.query_one("#flow_wiring_notice", Static))
        _assert_sanitized_clean(notice_txt, label="flow_wiring_notice")

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux4_fixture["a2l"], image=pux4_fixture["s19_a"])


def test_pux4_012_pilot_detect_blocks_symlinks_traversal_oversize_and_deep_json(
    tmp_path: Path,
) -> None:
    """R-PUX4-012/3: Hostile classes 4 & 5 — Flow Builder Detect blocks .. traversal, leaf
    symlinks, intermediate directory symlinks, >2 MiB oversized files, and deeply nested JSON
    (RecursionError) fail-closed while still detecting valid in-project placeholders."""
    outside_dir = tmp_path / "outside_secret"
    outside_dir.mkdir(parents=True, exist_ok=True)
    secret_json = _make_v2_json(
        [
            {
                "type": "bytes",
                "address": "0x1000",
                "bytes": "${SECRET_OUTSIDE}",
                "funnel_var": "SECRET_OUTSIDE",
                "funnel_mode": "hex",
                "funnel_default": "DE AD",
            }
        ]
    )
    (outside_dir / "escape.json").write_text(secret_json, encoding="utf-8")

    # Also place an escape target one directory above project_dir for ../escape_parent.json
    project = _make_project(
        tmp_path,
        {
            "base.s19": _BASE_S19_16,
            "good.json": _make_v2_json(
                [
                    {
                        "type": "bytes",
                        "address": "0x1000",
                        "bytes": "${SAFE_OK}",
                        "funnel_var": "SAFE_OK",
                        "funnel_mode": "hex",
                        "funnel_default": "CA FE",
                    }
                ]
            ),
        },
    )
    (project.parent / "escape_parent.json").write_text(secret_json, encoding="utf-8")

    # Leaf symlink -> outside secret file
    os.symlink(outside_dir / "escape.json", project / "leaf_link.json")
    # Intermediate directory symlink -> outside secret dir
    os.symlink(outside_dir, project / "sublink")

    # > 2 MiB oversized JSON file carrying ${HUGE_VAR}
    pad = " " * (2 * 1024 * 1024 + 4096)
    huge_text = (
        '{"format":"s19app-changeset","version":"2.0","kind":"change","encoding":"utf-8",'
        '"value_mode":"text","entries":[{"type":"bytes","address":"0x1000","bytes":"${HUGE_VAR}",'
        '"funnel_var":"HUGE_VAR","funnel_mode":"hex","funnel_default":"11"}]'
        + pad
        + "}"
    )
    (project / "huge.json").write_text(huge_text, encoding="utf-8")

    # Deeply nested JSON triggering RecursionError on json.loads
    deep_text = ("[" * 2500) + "1" + ("]" * 2500)
    (project / "deep.json").write_text(deep_text, encoding="utf-8")

    async def body(app, pilot, panel, sheet):
        flow_panel = app.query_one("#flow_panel", FlowBuilderPanel)
        hostile_flow = Flow(
            name="hostile_detect",
            blocks=[
                SourceBlock("base.s19"),
                PatchBlock("../escape_parent.json"),
                PatchBlock("leaf_link.json"),
                PatchBlock("sublink/escape.json"),
                PatchBlock("huge.json"),
                PatchBlock("deep.json"),
                PatchBlock("good.json"),
                WriteOutBlock("out.s19"),
            ],
        )
        flow_panel.set_blocks(hostile_flow, "hostile_detect")
        flow_panel.query_one("#flow_funnel_toggle", Button).press()
        await settle(pilot, 3)

        need(flow_panel, "#flow_funnel_detect", Button).press()
        await settle(pilot, 5)

        detected = dict(flow_panel._funnel)
        assert "SECRET_OUTSIDE" not in detected, f"Detect leaked symlink/traversal target: {detected}"
        assert "HUGE_VAR" not in detected, f"Detect exceeded 2 MiB read cap: {detected}"
        assert detected.get("SAFE_OK") == "CA FE", f"valid in-project file should still be detected: {detected}"
        notice = _plain(flow_panel.query_one("#flow_wiring_notice", Static))
        _assert_sanitized_clean(notice, label="hostile_detect_notice")

    _drive(tmp_path, body, size=WIDE_SIZE, screen="flow", project_dir=project)


# --------------------------------------------------------------------------- #
# E5 Hardening Regression Tests (F-17..F-24)
# --------------------------------------------------------------------------- #


def _e5_v2_doc(entries: list[dict]) -> str:
    return json.dumps(
        {
            "format": FORMAT_ID,
            "version": FORMAT_VERSION,
            "kind": "change",
            "encoding": "utf-8",
            "value_mode": "text",
            "entries": entries,
        },
        indent=2,
    )


def test_pux4_e5_f17_f18_symbol_drift_retention_non_int_tag_and_stale_meta() -> None:
    """R-PUX4-003/4, R-PUX4-008/3, R-PUX4-012/4: Non-int/bool tag_address or tag_length in
    a2l_context never raises in _parse_entry (F-18); _refresh_funnel_issues retains prior
    symbol-fault CHG-FUNNEL-CONTRACT across rederive_for_save with a2l_context=None (F-17);
    concrete entries with orphan funnel_mode/funnel_default emit CHG-FUNNEL-STALE-META and
    clear on edit (F-17, F-24)."""
    from s19_app.tui.changes.io import CHG_FUNNEL_CONTRACT, CHG_FUNNEL_STALE_META

    # Non-int tag_address / tag_length on resolved hex Funnel entry -> CHG-SYMBOL-VALUE, no crash
    hex_payload = _e5_v2_doc(
        [
            {
                "type": "bytes",
                "address": "0x1000",
                "bytes": "${BOOST}",
                "symbol": "BadTag",
                "funnel_var": "BOOST",
                "funnel_mode": "hex",
                "funnel_default": "DE AD",
            }
        ]
    )
    bad_a2l = {"tags": [{"name": "BadTag", "address": "0x2000", "length": "bad"}]}
    parsed = parse_change_document(hex_payload, a2l_context=bad_a2l, preserve_funnel=True)
    assert parsed.entries == []
    assert any(iss.code == "CHG-SYMBOL-VALUE" for iss in parsed.issues), parsed.issues

    # Bool tag_address=True must NOT match integer address 1!
    bool_payload = _e5_v2_doc(
        [
            {
                "type": "bytes",
                "address": "0x1",
                "bytes": "${FLAG}",
                "symbol": "BoolTag",
                "funnel_var": "FLAG",
                "funnel_mode": "hex",
                "funnel_default": "AA",
            }
        ]
    )
    bool_a2l = {"tags": [{"name": "BoolTag", "address": True, "length": 1}]}
    parsed_bool = parse_change_document(bool_payload, a2l_context=bool_a2l, preserve_funnel=True)
    assert parsed_bool.entries == []
    assert any(iss.code == "CHG-SYMBOL-VALUE" for iss in parsed_bool.issues), parsed_bool.issues

    # F-17: rederive_for_save must NOT erase previously recorded symbol-drift CHG-FUNNEL-CONTRACT
    svc = ChangeService()
    svc.document.entries = [
        ChangeEntry("bytes", 0x1000, (0xDE, 0xAD), symbol="DriftSym", funnel_var="BOOST", funnel_mode="hex")
    ]
    drift_a2l = {"tags": [{"name": "DriftSym", "address": 0x2000, "length": 2}]}
    val_res = svc.validate([(0x1000, 0x1100)], a2l_context=drift_a2l)
    assert val_res.ok is False
    assert any(iss.code == CHG_FUNNEL_CONTRACT for iss in svc.document.issues), svc.document.issues
    # Mutating an unrelated entry or refreshing without a2l_context must retain the fault on 0x1000
    svc.add_entry("0x1020", "", "11")
    svc.remove_entry("0x1020")
    assert any(iss.code == CHG_FUNNEL_CONTRACT for iss in svc.document.issues), (
        f"Prior symbol-fault CHG-FUNNEL-CONTRACT was erased: {svc.document.issues}"
    )

    # F-24 + F-17: orphan funnel_mode/funnel_default without funnel_var emits CHG-FUNNEL-STALE-META and clears on edit
    stale_doc = _e5_v2_doc(
        [
            {
                "type": "bytes",
                "address": "0x1000",
                "bytes": "11 22",
                "funnel_mode": "hex",
                "funnel_default": "DE AD",
            }
        ]
    )
    svc2 = ChangeService()
    assert svc2.load_text(stale_doc).ok is True
    assert any(iss.code == CHG_FUNNEL_STALE_META for iss in svc2.document.issues), (
        svc2.document.issues
    )
    svc2.edit_entry("0x1000", "", "33 44")
    assert not any(iss.code == CHG_FUNNEL_STALE_META for iss in svc2.document.issues), (
        svc2.document.issues
    )


def test_pux4_e5_f19_f21_unbound_literal_string_and_unresolved_zero_projection() -> None:
    """R-PUX4-003/5, R-PUX4-008/4: validate_funnel_bindings does not reject an unrelated
    unbound literal string '${OTHER}' (F-19); ChangeDocument.concrete_entries() excludes
    funnel_unresolved entries and ChangeService.rows() exposes empty encoded_bytes=() while
    positional remove_entry_at still deletes the bare placeholder row cleanly (F-21);
    edit_entry and text-mode bind report cleared bindings / omitted symbols in messages (F-24)."""
    # F-19: Entry 0 bound to BOOST + Entry 1 unbound literal string "${OTHER}" must validate cleanly
    svc = ChangeService()
    svc.add_entry("0x1000", "", "DE AD")
    svc.add_entry("0x1010", "${OTHER}", "")
    assert svc.bind_funnel_var(0, "BOOST", "hex").ok is True
    issues = svc.validate_funnel_bindings()
    assert issues == [], f"Unbound literal string broke validate_funnel_bindings: {issues}"

    # F-24: text-mode bind on symbol-bearing entry notes symbol omission in result message
    svc_sym = ChangeService()
    svc_sym.document.entries = [ChangeEntry("bytes", 0x1000, tuple(b"ABCD"), symbol="A_SYM")]
    bind_res = svc_sym.bind_funnel_var(0, "SYM_TXT", "text")
    assert bind_res.ok is True
    assert "symbol" in bind_res.message.lower() or "A_SYM" in bind_res.message, bind_res.message

    # F-21: Bare placeholder exposes concrete_entries()==[] and row.encoded_bytes==()
    bare_doc = _e5_v2_doc([{"type": "bytes", "address": "0x1000", "bytes": "${BARE_ONLY}"}])
    svc_bare = ChangeService()
    svc_bare.load_text(bare_doc)
    assert len(svc_bare.document.entries) == 1
    assert svc_bare.document.concrete_entries() == []
    rows = svc_bare.rows([(0x1000, 0x1100)])
    assert len(rows) == 1
    assert rows[0].funnel_unresolved is True
    assert rows[0].encoded_bytes == (), (
        f"Unresolved placeholder exposed fabricated bytes: {rows[0].encoded_bytes}"
    )
    removed = svc_bare.remove_entry_at(0, expected=(rows[0].address, rows[0].encoded_bytes))
    assert removed.funnel_var == "BARE_ONLY"
    assert svc_bare.document.entries == []


def test_pux4_e5_f20_f24_row_gt0_draft_preservation_and_wide_button_margin(
    tmp_path: Path,
) -> None:
    """R-PUX4-001/4, R-PUX4-007/4: FunnelPane.set_entries(force_sync_inputs=False) preserves
    in-progress #patch_funnel_var_input on row > 0 without async RowHighlighted clobber (F-20),
    and #patch_funnel_button keeps >=1-col left gap from #patch_whole_bytes_button at 120x34 (F-24)."""
    fx = _build_pux4_fixture(tmp_path / "fx")

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        svc.add_entry("0x1000", "", "11 22")
        svc.add_entry("0x1010", "", "33 44")
        svc.add_entry("0x1020", "", "55 66")
        app._refresh_patch_history_view()
        await settle(pilot, 3)

        wb = need(panel, "#patch_whole_bytes_button", Button)
        fb = need(panel, "#patch_funnel_button", Button)
        assert fb.region.x >= wb.region.x + wb.region.width + 1, (
            f"Expected >=1-col gap between Whole Bytes {wb.region} and Funnel {fb.region}"
        )

        pane = await _open_funnel_studio(pilot, panel)
        table = need(pane, "#patch_funnel_entries_table", DataTable)
        table.move_cursor(row=2, animate=False)
        await settle(pilot, 4)

        var_inp = need(pane, "#patch_funnel_var_input", Input)
        var_inp.value = "MY_DRAFT"
        await settle(pilot, 2)

        pane.set_entries(svc.rows(app.current_file.ranges), force_sync_inputs=False)
        await settle(pilot, 5)
        assert pane._selected_index == 2
        assert var_inp.value == "MY_DRAFT", (
            f"Async RowHighlighted wiped draft on row > 0: {var_inp.value!r}"
        )

    _drive(tmp_path, body, size=WIDE_SIZE, a2l=fx["a2l"], image=fx["s19_a"])


def test_pux4_e5_f23_detect_shared_checkblock_mixed_bare_preserve_input_and_caps(
    tmp_path: Path,
) -> None:
    """R-PUX4-010/3: Flow Detect emits CheckBlock notice when PatchBlock and CheckBlock share
    the same file, treats mixed defaulted + bare occurrences as ambiguous without silent
    auto-add, preserves non-empty operator input in #flow_funnel_name/#flow_funnel_value, and
    caps total attempted refs with an explicit notice (F-23)."""
    project = _make_project(
        tmp_path,
        {
            "base.s19": _BASE_S19_16,
            "shared.json": _e5_v2_doc(
                [{"type": "bytes", "address": "0x1000", "bytes": "${SHARED_VAR}"}]
            ),
            "mix_a.json": _e5_v2_doc(
                [
                    {
                        "type": "bytes",
                        "address": "0x1000",
                        "bytes": "${MIXED_VAR}",
                        "funnel_var": "MIXED_VAR",
                        "funnel_mode": "hex",
                        "funnel_default": "DE AD",
                    }
                ]
            ),
            "mix_b.json": _e5_v2_doc(
                [{"type": "bytes", "address": "0x1010", "bytes": "${MIXED_VAR}"}]
            ),
        },
    )

    async def body(app, pilot, panel, sheet):
        flow_panel = app.query_one("#flow_panel", FlowBuilderPanel)
        # 1) Shared PatchBlock + CheckBlock on same file still emits CheckBlock note + preserves typing
        flow_panel.set_blocks(
            Flow(
                name="shared_chk",
                blocks=[
                    SourceBlock("base.s19"),
                    PatchBlock("shared.json"),
                    CheckBlock("shared.json"),
                    WriteOutBlock("out.s19"),
                ],
            ),
            "shared_chk",
        )
        flow_panel.query_one("#flow_funnel_toggle", Button).press()
        await settle(pilot, 3)

        name_inp = need(flow_panel, "#flow_funnel_name", Input)
        val_inp = need(flow_panel, "#flow_funnel_value", Input)
        name_inp.value = "KEEP_ME"
        val_inp.value = "99"
        await settle(pilot, 2)

        need(flow_panel, "#flow_funnel_detect", Button).press()
        await settle(pilot, 3)
        notice = _plain(flow_panel.query_one("#flow_wiring_notice", Static))
        assert "CheckBlock" in notice or "PatchBlock" in notice, (
            f"Shared file omitted CheckBlock runtime notice: {notice!r}"
        )
        assert name_inp.value == "KEEP_ME" and val_inp.value == "99", (
            f"Detect clobbered operator typing: name={name_inp.value!r}, val={val_inp.value!r}"
        )

        # 2) Mixed defaulted + bare MIXED_VAR must NOT silently auto-add
        name_inp.value = ""
        val_inp.value = ""
        flow_panel.set_blocks(
            Flow(
                name="mixed_var",
                blocks=[
                    SourceBlock("base.s19"),
                    PatchBlock("mix_a.json"),
                    PatchBlock("mix_b.json"),
                    WriteOutBlock("out.s19"),
                ],
            ),
            "mixed_var",
        )
        await settle(pilot, 2)
        need(flow_panel, "#flow_funnel_detect", Button).press()
        await settle(pilot, 3)
        assert "MIXED_VAR" not in dict(flow_panel._funnel), (
            f"Mixed defaulted+bare var was silently auto-added: {flow_panel._funnel}"
        )
        assert name_inp.value == "MIXED_VAR", name_inp.value

        # 3) >64 missing/unreadable block refs stop at scan cap with visible notice
        many_blocks = [SourceBlock("base.s19")] + [
            PatchBlock(f"missing_{i:03d}.json") for i in range(70)
        ]
        flow_panel.set_blocks(Flow(name="many_missing", blocks=many_blocks), "many_missing")
        await settle(pilot, 2)
        need(flow_panel, "#flow_funnel_detect", Button).press()
        await settle(pilot, 3)
        cap_notice = _plain(flow_panel.query_one("#flow_wiring_notice", Static))
        assert "64" in cap_notice or "cap" in cap_notice.lower() or "limit" in cap_notice.lower(), (
            f"Expected scan-cap notice on 70 refs, got: {cap_notice!r}"
        )

    _drive(tmp_path, body, size=WIDE_SIZE, screen="flow", project_dir=project)

