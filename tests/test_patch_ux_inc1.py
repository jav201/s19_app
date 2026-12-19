"""Patch Editor UX and Funnel — Increment 1 blind verification suite (Group G1 + black-box ATs).

Requirements: ``.dev-flow/2026-12-19-patch-editor-ux/inc-1/01-requirements.md`` (R-PUX1-001 .. R-PUX1-015).
Cases:        ``.dev-flow/2026-12-19-patch-editor-ux/inc-1/02-test-cases-G1.md``.

Drives the real ``S19TuiApp`` under Textual Pilot and the real ``ChangeService`` over a
generated synthetic multi-page A2L (>200 parameters) + S19 image fixture. Expected bytes
are computed via ``s19_app.tui.a2l_definition.encode_definition`` or ``struct.pack`` from
the generated fixture; no positions, lengths, or widths are counted by hand.

New seams (``remove_entry_at``, ``unstage_span``, ``select_by_name``, ``note_unstaged``,
``set_ledger_cursor``, ``action_toggle_staged_only``, ``action_delete_ledger_entry``,
``_jump_to_selected_ledger_entry``, ``_sanitize_status_token``, message classes) are
reached lazily inside each test body so collection succeeds on base and each test fails
RED on its own behavioral assertion.
"""
from __future__ import annotations

import asyncio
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
from textual.widgets import Button, DataTable, Input

from s19_app.tui import a2l_definition as model
from s19_app.tui.app import S19TuiApp
from s19_app.tui.changes.io import FORMAT_ID, FORMAT_VERSION
from s19_app.tui.changes.model import ChangeEntry
from s19_app.tui.services.change_service import ChangeService
from tests.b97_probes import record_statuses
from tests.support.b100_workers import settle_workers
from tests.support.b103_inc8_p import (
    MIN_SIZE,
    click_visible,
    need,
    selected_name,
    settle,
    show_tab,
)
from tests.support.timing import wait_until

WIDE_SIZE = (120, 34)
NARROW_SIZE = MIN_SIZE  # (80, 24)

FILTER_ROW_CONTROLS_8 = (
    "patch_param_filter",
    "patch_param_status",
    "patch_param_page_prev_button",
    "patch_param_page_label",
    "patch_param_page_next_button",
    "patch_param_include_button",
    "patch_param_bulk_button",
    "patch_staged_filter_button",
)

EMPTY_ZERO_STAGED = "No staged parameters yet — edit a row or press Alt+G to show all."
EMPTY_FILTERED_STAGED = "No staged parameters match the current filter — clear filter or press Alt+G."
NO_A2L_COPY = "Load an A2L file to edit parameters by definition."

# Addresses of the generated synthetic fixture (computed consistently in S19 + A2L)
ADDR_SCALAR_A = 0x1000
ADDR_SCALAR_B = 0x1010
ADDR_SCALAR_C = 0x1020
ADDR_BLK_BENCH = 0x1050
ADDR_SPAN_OUTER = 0x1100
ADDR_SPAN_INNER = 0x1104
ADDR_SPAN_TARGET = 0x1200
ADDR_FILL_BASE = 0x1400
ADDR_BOOST_LIMIT = 0x2000
ADDR_VIN_OFFPAGE = 0x2010
ADDR_UNMATCHED = 0x90001000

FILLER_COUNT = 205  # 8 early A_* + 205 B_FILL_* + 2 K_* = 215 > 200 (PAGE_SIZE)


# --------------------------------------------------------------------------- #
# Synthetic multi-page A2L + S19 fixture builder
# --------------------------------------------------------------------------- #


def _s2_record(addr: int, data: list[int]) -> str:
    payload = [3 + len(data) + 1] + list(addr.to_bytes(3, "big")) + list(data)
    csum = (~(payload[0] + sum(payload[1:]))) & 0xFF
    return "S2" + f"{payload[0]:02X}" + "".join(f"{b:02X}" for b in payload[1:]) + f"{csum:02X}"


def _build_pux1_fixture(workdir: Path) -> dict:
    """Create a deterministic multi-page (>200 params) A2L + S19 fixture on disk."""
    workdir.mkdir(parents=True, exist_ok=True)

    mem: dict[int, int] = {0x1000 + i: 0 for i in range(0x1100)}
    seed_words: list[tuple[int, bytes]] = [
        (ADDR_SCALAR_A, struct.pack("<H", 1000)),  # CM_LIN_05 -> 500.0
        (ADDR_SCALAR_B, struct.pack("<H", 200)),   # CM_LIN_05 -> 100.0
        (ADDR_SCALAR_C, struct.pack("<H", 300)),   # CM_LIN_05 -> 150.0
        (ADDR_BLK_BENCH, struct.pack("<4H", 100, 200, 300, 400)),
        (ADDR_SPAN_OUTER, struct.pack("<8H", 10, 20, 30, 40, 50, 60, 70, 80)),
        (ADDR_SPAN_TARGET, struct.pack("<4H", 1, 2, 3, 4)),
        (ADDR_BOOST_LIMIT, struct.pack("<H", 500)),  # CM_LIN_05 -> 250.0
        (ADDR_VIN_OFFPAGE, struct.pack("<H", 600)),  # CM_LIN_05 -> 300.0
    ]
    for i in range(FILLER_COUNT):
        seed_words.append((ADDR_FILL_BASE + 2 * i, struct.pack("<H", i + 1)))
    for addr, raw in seed_words:
        for off, b in enumerate(raw):
            mem[addr + off] = b

    s19_lines = ["S0030000FC"]
    for off in range(0, 0x1100, 16):
        base = 0x1000 + off
        s19_lines.append(_s2_record(base, [mem[base + j] for j in range(16)]))
    s19_lines.append("S804000000FB")
    s19_path = workdir / "pux1_fixture.s19"
    s19_path.write_text("\n".join(s19_lines) + "\n", encoding="ascii")

    # Note A2L declaration order for R-PUX1-012 tie-break:
    # A_SPAN_OUTER (16B) declared BEFORE A_SPAN_INNER_B (2B), which is declared
    # BEFORE A_SPAN_INNER_A (2B). That ensures smallest-span + ascending-name
    # tie-break cannot pass accidentally by taking first-declared match.
    a2l_lines = [
        "ASAP2_VERSION 1 71",
        '/begin PROJECT PUX1_PROJ ""',
        '  /begin MODULE ECU_PUX1 ""',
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
        '    /begin COMPU_METHOD CM_IDENT_CNT ""',
        '      IDENTICAL "%6.0" "cnt"',
        "    /end COMPU_METHOD",
        '    /begin CHARACTERISTIC A_CAL_SCALAR_A "Scalar A"',
        f"      VALUE 0x{ADDR_SCALAR_A:X} RL_U16 0 CM_LIN_05 0 10000",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_SCALAR_B "Scalar B"',
        f"      VALUE 0x{ADDR_SCALAR_B:X} RL_U16 0 CM_LIN_05 0 10000",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_SCALAR_C "Scalar C"',
        f"      VALUE 0x{ADDR_SCALAR_C:X} RL_U16 0 CM_LIN_05 0 10000",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_CAL_BLK_BENCH "Bench 4-word block"',
        f"      VAL_BLK 0x{ADDR_BLK_BENCH:X} RL_U16 0 CM_IDENT_CNT 0 65535",
        "      MATRIX_DIM 4 1 1",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_SPAN_OUTER "Outer 16-byte span"',
        f"      VAL_BLK 0x{ADDR_SPAN_OUTER:X} RL_U16 0 CM_IDENT_CNT 0 65535",
        "      MATRIX_DIM 8 1 1",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_SPAN_INNER_B "Inner 2-byte span B"',
        f"      VALUE 0x{ADDR_SPAN_INNER:X} RL_U16 0 CM_IDENT_CNT 0 65535",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_SPAN_INNER_A "Inner 2-byte span A"',
        f"      VALUE 0x{ADDR_SPAN_INNER:X} RL_U16 0 CM_IDENT_CNT 0 65535",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC A_SPAN_TARGET "Unstage target 8-byte span"',
        f"      VAL_BLK 0x{ADDR_SPAN_TARGET:X} RL_U16 0 CM_IDENT_CNT 0 65535",
        "      MATRIX_DIM 4 1 1",
        "    /end CHARACTERISTIC",
    ]
    for i in range(FILLER_COUNT):
        a2l_lines += [
            f'    /begin CHARACTERISTIC B_FILL_{i:04d} "Filler {i}"',
            f"      VALUE 0x{ADDR_FILL_BASE + 2 * i:X} RL_U16 0 CM_IDENT_CNT 0 65535",
            "    /end CHARACTERISTIC",
        ]
    a2l_lines += [
        '    /begin CHARACTERISTIC K_BoostLimit "Off-page boost limit"',
        f"      VALUE 0x{ADDR_BOOST_LIMIT:X} RL_U16 0 CM_LIN_05 0 10000",
        "    /end CHARACTERISTIC",
        '    /begin CHARACTERISTIC K_VinOffPage "Off-page VIN scalar"',
        f"      VALUE 0x{ADDR_VIN_OFFPAGE:X} RL_U16 0 CM_LIN_05 0 10000",
        "    /end CHARACTERISTIC",
        "  /end MODULE",
        "/end PROJECT",
        "",
    ]
    a2l_path = workdir / "pux1_fixture.a2l"
    a2l_path.write_text("\n".join(a2l_lines), encoding="utf-8")
    return {"s19": s19_path, "a2l": a2l_path, "mem": mem}


@pytest.fixture(scope="module")
def pux1_fixture(tmp_path_factory) -> dict:
    return _build_pux1_fixture(tmp_path_factory.mktemp("pux1_fixture"))


# --------------------------------------------------------------------------- #
# Shared Pilot & assertion helpers
# --------------------------------------------------------------------------- #


def _label_text(widget) -> str:
    lbl = widget.label
    return lbl.plain if hasattr(lbl, "plain") else str(lbl)


def _plain(widget) -> str:
    rendered = widget.render()
    return rendered.plain if hasattr(rendered, "plain") else str(rendered)


def _sheet_row_names(sheet) -> list[str]:
    return [row.name for row in sheet.rows]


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


async def _wait_bench_ready(pilot, sheet, name: str) -> None:
    def _ready() -> bool:
        st = sheet.states.get(name)
        return st is not None and st.values is not None and st.job is None

    await _wait_for(pilot, _ready, f"bench decode ready for {name}")


async def _select_sheet_row(pilot, sheet, name: str) -> None:
    names = _sheet_row_names(sheet)
    assert name in names, f"{name!r} not in current sheet rows (len={len(names)}, head={names[:12]})"
    sheet.query_one("#patch_sheet_body").focus()
    await settle(pilot, 2)
    idx = names.index(name)
    sheet._select(idx)
    await settle(pilot, 3)
    assert selected_name(sheet) == name, f"expected {name!r} selected, got {selected_name(sheet)!r}"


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


async def _stage_bench_via_ui(pilot, app, sheet, name: str, cell_text: str) -> None:
    await _select_sheet_row(pilot, sheet, name)
    await _wait_bench_ready(pilot, sheet, name)
    await pilot.press("enter")
    await settle(pilot, 2)
    await pilot.press(*list(cell_text), "enter")
    await settle(pilot, 3)
    assert sheet.states[name].edit, f"precondition: bench edit did not commit for {name}"
    before_count = len(app._change_service.document.entries)
    await pilot.press("alt+s")
    await _wait_for(
        pilot,
        lambda: sheet.states[name].edit == {} and len(app._change_service.document.entries) >= before_count + 1,
        f"bench alt+s stage for {name}",
    )
    await settle(pilot, 3)
    # Return from bench focus to row focus cleanly
    if sheet.states[name].focus:
        await pilot.press("escape")
        await settle(pilot, 2)


def _install_stub_check_run(service: ChangeService) -> None:
    """Run a deterministic check stub so check_run_is_current() starts True."""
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
    assert service.check_run_is_current() is True, "precondition: check run must be current before mutation"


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


def _doc_json(entries: list[dict]) -> str:
    return json.dumps(
        {
            "format": FORMAT_ID,
            "version": FORMAT_VERSION,
            "kind": "change",
            "encoding": "utf-8",
            "value_mode": "text",
            "entries": entries,
        }
    )


def _assert_no_control_or_ansi(text: str) -> None:
    assert "\x1b" not in text, f"ESC leaked into status: {text!r}"
    assert "[31m" not in text, f"ANSI CSI fragment leaked into status: {text!r}"
    assert "\x07" not in text, f"BEL leaked into status: {text!r}"
    assert "\x00" not in text, f"NUL leaked into status: {text!r}"
    bad = [ch for ch in text if ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F]
    assert not bad, f"control characters leaked into status: {bad!r} in {text!r}"


# --------------------------------------------------------------------------- #
# R-PUX1-001 — Staged-only filter toggle button live count & 80x24 fit
# --------------------------------------------------------------------------- #


def test_pux1_001_staged_filter_button_live_counts_and_text_filter_independence(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-001/1: Staged-only button shows live total counts 0 -> 1 -> 3 at 120x34,
    independent of active text filter hiding 2 of 3 staged parameters."""

    async def body(app, pilot, panel, sheet):
        btn = need(panel, "#patch_staged_filter_button", Button)
        flt = need(panel, "#patch_param_filter", Input)

        lbl_0 = _label_text(btn).strip()
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_A", "600")
        lbl_1 = _label_text(btn).strip()

        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_B", "220")
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_C", "330")
        lbl_3 = _label_text(btn).strip()

        # Filter to only A_CAL_SCALAR_A (hides B and C) -> total staged count stays 3!
        flt.focus()
        await settle(pilot, 2)
        flt.value = "SCALAR_A"
        await _wait_for(
            pilot,
            lambda: _sheet_row_names(sheet) == ["A_CAL_SCALAR_A"],
            "filter narrows sheet to A_CAL_SCALAR_A",
        )
        lbl_3_filtered = _label_text(btn).strip()
        return lbl_0, lbl_1, lbl_3, lbl_3_filtered

    lbl_0, lbl_1, lbl_3, lbl_3_filtered = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert lbl_0 == "Staged (0)", lbl_0
    assert lbl_1 == "Staged (1)", lbl_1
    assert lbl_3 == "Staged (3)", lbl_3
    assert lbl_3_filtered == "Staged (3)", lbl_3_filtered


def test_pux1_001_staged_filter_button_fits_80x24_with_compact_label(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-001/2: At 80x24 with loaded A2L, #patch_staged_filter_button and all 8
    #patch_filter_row controls fit inside the panel with area > 0, zero horizontal
    overflow, and compact narrow-mode label Stg(N) updating across 0 -> 1 -> 3."""

    async def body(app, pilot, panel, sheet):
        row = need(panel, "#patch_filter_row")
        btn = need(panel, "#patch_staged_filter_button", Button)
        assert row in btn.ancestors, "#patch_staged_filter_button must sit inside #patch_filter_row"

        geoms = {}
        for cid in FILTER_ROW_CONTROLS_8:
            w = need(panel, f"#{cid}")
            geoms[cid] = (w.region, row.region, panel.region)

        lbl_0 = _label_text(btn).strip()
        for addr, sym in (
            (ADDR_SCALAR_A, "A_CAL_SCALAR_A"),
            (ADDR_SCALAR_B, "A_CAL_SCALAR_B"),
            (ADDR_SCALAR_C, "A_CAL_SCALAR_C"),
        ):
            app._change_service.document.entries.append(ChangeEntry("bytes", addr, (0x11, 0x22), symbol=sym))
            app._refresh_patch_history_view()
            await settle(pilot, 2)
            if len(app._change_service.document.entries) == 1:
                lbl_1 = _label_text(btn).strip()
        lbl_3 = _label_text(btn).strip()
        geoms_3 = {cid: (need(panel, f"#{cid}").region, row.region, panel.region) for cid in FILTER_ROW_CONTROLS_8}
        btn.press()
        await settle(pilot, 3)
        lbl_3_active = _label_text(btn).strip()
        geoms_3_active = {
            cid: (need(panel, f"#{cid}").region, row.region, panel.region) for cid in FILTER_ROW_CONTROLS_8
        }
        return geoms, geoms_3, geoms_3_active, lbl_0, lbl_1, lbl_3, lbl_3_active

    geoms, geoms_3, geoms_3_active, lbl_0, lbl_1, lbl_3, lbl_3_active = _drive(
        tmp_path, body, size=NARROW_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    for tag, gmap in (("Stg(0)", geoms), ("Stg(3)", geoms_3), ("●Stg(3)", geoms_3_active)):
        for cid, (w_reg, row_reg, panel_reg) in gmap.items():
            assert w_reg.area > 0, f"80x24 ({tag}): #{cid} has zero area: {w_reg}"
            assert row_reg.y <= w_reg.y < row_reg.y + row_reg.height, (
                f"80x24 ({tag}): #{cid} {w_reg} outside row {row_reg}"
            )
            assert panel_reg.x <= w_reg.x and w_reg.right <= panel_reg.right, (
                f"80x24 ({tag}): #{cid} overflows panel horizontally: {w_reg} vs {panel_reg}"
            )
    # Narrow-mode compact label (kills mutant omitting narrow-mode label)
    for n, lbl in ((0, lbl_0), (1, lbl_1), (3, lbl_3)):
        assert "Staged" not in lbl, f"80x24 must use narrow compact label, got {lbl!r}"
        assert lbl.startswith("Stg") and f"({n})" in lbl, f"expected compact Stg({n}), got {lbl!r}"
    assert "Staged" not in lbl_3_active and "●" in lbl_3_active and "(3)" in lbl_3_active, lbl_3_active


# --------------------------------------------------------------------------- #
# R-PUX1-002 — Staged-only filter across pages, text filter kept, survives ops
# --------------------------------------------------------------------------- #


def test_pux1_002_change_service_rows_carry_symbol() -> None:
    """R-PUX1-002/1: ChangeService.rows() carries entry.symbol on symbol-bearing rows
    and None on address-only rows."""
    service = ChangeService()
    service.document.entries.append(ChangeEntry("bytes", ADDR_BOOST_LIMIT, (0x01, 0x02), symbol="K_BoostLimit"))
    service.document.entries.append(ChangeEntry("bytes", ADDR_VIN_OFFPAGE, (0x03, 0x04), symbol=None))

    rows = service.rows([(ADDR_BOOST_LIMIT, ADDR_VIN_OFFPAGE + 2)])
    assert len(rows) == 2
    assert hasattr(rows[0], "symbol"), "ChangeEntryRow must expose additive symbol field"
    assert rows[0].symbol == "K_BoostLimit"
    assert rows[1].symbol is None


def test_pux1_002_staged_only_filter_surfaces_multipage_symbol_and_address_matches(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-002/2: Enabling staged-only via button or Alt+G surfaces staged parameters
    from page 1 and page 2 (both symbol match and address-only overlap match) while hiding
    unstaged rows and capping results to 200 rows."""

    async def body(app, pilot, panel, sheet):
        # Precondition: page 1 does NOT contain K_BoostLimit or K_VinOffPage (index >= 210)
        page1 = _sheet_row_names(sheet)
        assert "A_CAL_SCALAR_A" in page1 and "A_CAL_SCALAR_B" in page1
        assert "K_BoostLimit" not in page1, "precondition: K_BoostLimit must be off page 1"
        assert "K_VinOffPage" not in page1, "precondition: K_VinOffPage must be off page 1"

        # Seed 3 staged entries: page-1 symbol, page-2 symbol, page-2 address-only (symbol=None)
        app._change_service.document.entries.extend(
            [
                ChangeEntry("bytes", ADDR_SCALAR_A, struct.pack("<H", 1200), symbol="A_CAL_SCALAR_A"),
                ChangeEntry("bytes", ADDR_BOOST_LIMIT, struct.pack("<H", 700), symbol="K_BoostLimit"),
                ChangeEntry("bytes", ADDR_VIN_OFFPAGE, struct.pack("<H", 800), symbol=None),
            ]
        )
        app._refresh_patch_history_view()
        await settle(pilot, 3)

        # Toggle ON via #patch_staged_filter_button
        need(panel, "#patch_staged_filter_button", Button).press()
        await settle(pilot, 4)
        after_btn_on = _sheet_row_names(sheet)
        btn_label_on = _label_text(need(panel, "#patch_staged_filter_button", Button)).strip()

        # Toggle OFF via Alt+G, then ON via Alt+G
        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("alt+g")
        await settle(pilot, 4)
        after_alt_off = _sheet_row_names(sheet)
        await pilot.press("alt+g")
        await settle(pilot, 4)
        after_alt_on = _sheet_row_names(sheet)

        # Cap check: stage 205 filler entries (> PAGE_SIZE=200) -> sheet rows capped at <= 200
        app._change_service.document.entries = [
            ChangeEntry("bytes", ADDR_FILL_BASE + 2 * i, struct.pack("<H", i + 10), symbol=f"B_FILL_{i:04d}")
            for i in range(FILLER_COUNT)
        ]
        app._refresh_patch_history_view()
        await settle(pilot, 4)
        capped_count = len(sheet.rows)
        return after_btn_on, btn_label_on, after_alt_off, after_alt_on, capped_count

    after_btn_on, btn_label_on, after_alt_off, after_alt_on, capped_count = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    want = ["A_CAL_SCALAR_A", "K_BoostLimit", "K_VinOffPage"]
    assert after_btn_on == want, after_btn_on
    assert "●" in btn_label_on and "Staged (3)" in btn_label_on, btn_label_on
    assert "A_CAL_SCALAR_B" in after_alt_off and "K_BoostLimit" not in after_alt_off
    assert after_alt_on == want, after_alt_on
    assert 0 < capped_count <= 200, f"staged-only view must cap at PAGE_SIZE=200, got {capped_count}"


def test_pux1_002_staged_only_preserves_text_filter_across_picker_view_changed(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-002/3: Active text filter is preserved and narrows staged-only rows even
    when picker ViewChanged fires from subsequent filter keystrokes."""

    async def body(app, pilot, panel, sheet):
        app._change_service.document.entries.extend(
            [
                ChangeEntry("bytes", ADDR_SCALAR_A, struct.pack("<H", 1200), symbol="A_CAL_SCALAR_A"),
                ChangeEntry("bytes", ADDR_BOOST_LIMIT, struct.pack("<H", 700), symbol="K_BoostLimit"),
            ]
        )
        app._refresh_patch_history_view()
        await settle(pilot, 3)

        # Turn staged-only ON first
        need(panel, "#patch_staged_filter_button", Button).press()
        await settle(pilot, 4)
        assert _sheet_row_names(sheet) == ["A_CAL_SCALAR_A", "K_BoostLimit"]

        # Type "Boost" into #patch_param_filter -> picker ViewChanged fires
        flt = need(panel, "#patch_param_filter", Input)
        flt.focus()
        await settle(pilot, 2)
        await pilot.press(*list("Boost"))
        await _wait_for(
            pilot,
            lambda: _sheet_row_names(sheet) == ["K_BoostLimit"],
            "picker ViewChanged narrows staged-only view to K_BoostLimit",
        )
        rows_filtered = _sheet_row_names(sheet)
        still_staged_only_1 = bool(panel._staged_only)

        # Clear text filter -> picker ViewChanged fires again, must stay in staged-only mode!
        flt.value = ""
        await _wait_for(
            pilot,
            lambda: _sheet_row_names(sheet) == ["A_CAL_SCALAR_A", "K_BoostLimit"],
            "clearing filter restores staged-only rows only (not 200 unstaged rows)",
        )
        rows_cleared = _sheet_row_names(sheet)
        still_staged_only_2 = bool(panel._staged_only)
        return rows_filtered, still_staged_only_1, rows_cleared, still_staged_only_2

    rows_filtered, still_1, rows_cleared, still_2 = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert rows_filtered == ["K_BoostLimit"]
    assert still_1 is True
    assert rows_cleared == ["A_CAL_SCALAR_A", "K_BoostLimit"]
    assert still_2 is True


def test_pux1_002_staged_only_survives_unstage_delete_undo_redo_and_reload(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-002/4: Staged-only mode stays active across sheet unstage, ledger delete,
    Ctrl+Z undo, Ctrl+Y redo, and document reload (parse_paste)."""

    async def body(app, pilot, panel, sheet):
        # Stage two entries via real service/UI so Undo history is populated
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_A", "600")
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_B", "220")
        assert len(app._change_service.document.entries) == 2

        # Enable staged-only
        need(panel, "#patch_staged_filter_button", Button).press()
        await settle(pilot, 4)
        assert _sheet_row_names(sheet) == ["A_CAL_SCALAR_A", "A_CAL_SCALAR_B"]

        # 1. Unstage A_CAL_SCALAR_A from sheet -> only A_CAL_SCALAR_B remains, still staged-only
        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_A")
        need(panel, "#v2_btn_revert", Button).press()
        await _wait_for(
            pilot,
            lambda: len(app._change_service.document.entries) == 1,
            "sheet unstage removes A_CAL_SCALAR_A",
        )
        await settle(pilot, 3)
        after_unstage = (_sheet_row_names(sheet), bool(panel._staged_only))

        # 2. Undo (Ctrl+Z) -> both return, still staged-only
        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("ctrl+z")
        await _wait_for(
            pilot,
            lambda: len(app._change_service.document.entries) == 2,
            "undo restores A_CAL_SCALAR_A",
        )
        await settle(pilot, 3)
        after_undo = (_sheet_row_names(sheet), bool(panel._staged_only))

        # 3. Redo (Ctrl+Y) -> back to A_CAL_SCALAR_B only, still staged-only
        await pilot.press("ctrl+y")
        await _wait_for(
            pilot,
            lambda: len(app._change_service.document.entries) == 1,
            "redo removes A_CAL_SCALAR_A again",
        )
        await settle(pilot, 3)
        after_redo = (_sheet_row_names(sheet), bool(panel._staged_only))

        # 4. Ledger delete remaining entry -> 0 rows, still staged-only
        table = need(panel, "#patch_doc_entries_table", DataTable)
        table.focus()
        await settle(pilot, 2)
        need(panel, "#patch_ledger_delete_button", Button).press()
        await _wait_for(
            pilot,
            lambda: len(app._change_service.document.entries) == 0,
            "ledger delete empties document",
        )
        await settle(pilot, 3)
        after_ledger_del = (_sheet_row_names(sheet), bool(panel._staged_only))

        # 5. Document reload via parse_paste with K_BoostLimit -> shows K_BoostLimit only, still staged-only
        reloaded_json = _doc_json(
            [{"type": "bytes", "address": f"0x{ADDR_BOOST_LIMIT:X}", "bytes": "BC 02", "symbol": "K_BoostLimit"}]
        )
        panel.post_message(panel.ActionRequested("parse_paste", "", "", "", paste_text=reloaded_json))
        await _wait_for(
            pilot,
            lambda: _sheet_row_names(sheet) == ["K_BoostLimit"],
            "document reload updates staged-only sheet to K_BoostLimit",
        )
        after_reload = (_sheet_row_names(sheet), bool(panel._staged_only))
        return after_unstage, after_undo, after_redo, after_ledger_del, after_reload

    after_unstage, after_undo, after_redo, after_ledger_del, after_reload = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert after_unstage == (["A_CAL_SCALAR_B"], True), after_unstage
    assert after_undo == (["A_CAL_SCALAR_A", "A_CAL_SCALAR_B"], True), after_undo
    assert after_redo == (["A_CAL_SCALAR_B"], True), after_redo
    assert after_ledger_del == ([], True), after_ledger_del
    assert after_reload == (["K_BoostLimit"], True), after_reload


# --------------------------------------------------------------------------- #
# R-PUX1-003 — Disabling staged-only restores filtered page, keeps text filter
# --------------------------------------------------------------------------- #


def test_pux1_003_disabling_staged_only_restores_filtered_page_and_keeps_text_filter(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-003/1: Two full toggle cycles (button and Alt+G) disable staged-only and
    restore the full filtered A2L parameter page without altering #patch_param_filter."""

    async def body(app, pilot, panel, sheet):
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_A", "600")
        flt = need(panel, "#patch_param_filter", Input)
        flt.focus()
        await settle(pilot, 2)
        flt.value = "A_CAL_SCALAR"
        want_full = ["A_CAL_SCALAR_A", "A_CAL_SCALAR_B", "A_CAL_SCALAR_C"]
        await _wait_for(pilot, lambda: _sheet_row_names(sheet) == want_full, "initial filtered page")

        # Cycle 1: button ON -> OFF
        btn = need(panel, "#patch_staged_filter_button", Button)
        btn.press()
        await settle(pilot, 4)
        c1_on = (_sheet_row_names(sheet), flt.value)
        btn.press()
        await settle(pilot, 4)
        c1_off = (_sheet_row_names(sheet), flt.value)

        # Cycle 2: Alt+G ON -> OFF
        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("alt+g")
        await settle(pilot, 4)
        c2_on = (_sheet_row_names(sheet), flt.value)
        await pilot.press("alt+g")
        await settle(pilot, 4)
        c2_off = (_sheet_row_names(sheet), flt.value)
        return want_full, c1_on, c1_off, c2_on, c2_off

    want_full, c1_on, c1_off, c2_on, c2_off = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert c1_on == (["A_CAL_SCALAR_A"], "A_CAL_SCALAR"), c1_on
    assert c1_off == (want_full, "A_CAL_SCALAR"), c1_off
    assert c2_on == (["A_CAL_SCALAR_A"], "A_CAL_SCALAR"), c2_on
    assert c2_off == (want_full, "A_CAL_SCALAR"), c2_off


# --------------------------------------------------------------------------- #
# R-PUX1-004 — Empty staged-only states & _NO_A2L precedence
# --------------------------------------------------------------------------- #


def test_pux1_004_staged_only_empty_copy_zero_staged_and_filtered_out(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-004/1, R-PUX1-004/2: Loaded A2L with 0 staged entries paints the zero-staged
    message; loaded A2L with staged entries excluded by text filter paints the filter-mismatch
    staged-only message (never the generic no-page message)."""

    async def body(app, pilot, panel, sheet):
        # State 1: 0 staged entries, toggle staged-only ON
        need(panel, "#patch_staged_filter_button", Button).press()
        await settle(pilot, 4)
        zero_rows = _sheet_row_names(sheet)
        zero_body = " ".join(_plain(need(panel, "#patch_sheet_body")).split())

        # State 2: stage A_CAL_SCALAR_A, then filter by "K_Boost" so staged entry is filtered out
        app._change_service.document.entries.append(
            ChangeEntry("bytes", ADDR_SCALAR_A, struct.pack("<H", 1200), symbol="A_CAL_SCALAR_A")
        )
        app._refresh_patch_history_view()
        await settle(pilot, 3)
        assert _sheet_row_names(sheet) == ["A_CAL_SCALAR_A"]

        flt = need(panel, "#patch_param_filter", Input)
        flt.focus()
        await settle(pilot, 2)
        flt.value = "K_Boost"
        await _wait_for(
            pilot,
            lambda: _sheet_row_names(sheet) == []
            and EMPTY_FILTERED_STAGED in " ".join(_plain(need(panel, "#patch_sheet_body")).split()),
            "filtered-out staged-only empty hint",
        )
        filtered_rows = _sheet_row_names(sheet)
        filtered_body = " ".join(_plain(need(panel, "#patch_sheet_body")).split())
        return zero_rows, zero_body, filtered_rows, filtered_body

    zero_rows, zero_body, filtered_rows, filtered_body = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert zero_rows == []
    assert EMPTY_ZERO_STAGED in zero_body, zero_body
    assert "No parameters on this page" not in zero_body, zero_body
    assert filtered_rows == []
    assert EMPTY_FILTERED_STAGED in filtered_body, filtered_body
    assert "No parameters on this page" not in filtered_body, filtered_body


def test_pux1_004_no_a2l_precedence_over_staged_only_empty_hint(tmp_path: Path) -> None:
    """R-PUX1-004/3: When no A2L is loaded, _NO_A2L takes precedence even when staged-only
    empty hint is toggled ON."""

    async def body(app, pilot, panel, sheet):
        need(panel, "#patch_staged_filter_button", Button).press()
        await settle(pilot, 4)
        after_toggle = " ".join(_plain(need(panel, "#patch_sheet_body")).split())
        sheet.set_staged_only_empty_hint(True, EMPTY_ZERO_STAGED)
        sheet._paint()
        await settle(pilot, 2)
        after_direct = " ".join(_plain(need(panel, "#patch_sheet_body")).split())
        return after_toggle, after_direct

    after_toggle, after_direct = _drive(tmp_path, body, size=WIDE_SIZE, a2l=None, image=None)
    for text in (after_toggle, after_direct):
        assert NO_A2L_COPY in text, text
        assert "No staged parameters" not in text, text


# --------------------------------------------------------------------------- #
# R-PUX1-005 — #v2_btn_revert labeled "Unstage" on staged rows, "Revert" on unstaged
# --------------------------------------------------------------------------- #


def test_pux1_005_revert_button_labeled_unstage_for_staged_scalar_bench_and_noop_bytes(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-005/1, R-PUX1-005/2, R-PUX1-005/3: #v2_btn_revert is labeled 'Unstage' on
    staged scalar, staged bench, and staged no-op-bytes entries (bytes equal to loaded image),
    and 'Revert' on unstaged rows."""

    async def body(app, pilot, panel, sheet):
        rev_btn = need(panel, "#v2_btn_revert", Button)

        # Unstaged baseline -> Revert
        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_A")
        lbl_unstaged = _label_text(rev_btn).strip()

        # 1. Staged scalar (changed value) -> Unstage
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_A", "600")
        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_A")
        lbl_staged_scalar = _label_text(rev_btn).strip()

        # 2. Staged bench (VAL_BLK) -> Unstage
        await _stage_bench_via_ui(pilot, app, sheet, "A_CAL_BLK_BENCH", "555")
        await _select_sheet_row(pilot, sheet, "A_CAL_BLK_BENCH")
        await _wait_bench_ready(pilot, sheet, "A_CAL_BLK_BENCH")
        await settle(pilot, 3)
        lbl_staged_bench = _label_text(rev_btn).strip()

        # 3. Staged no-op-bytes entry on A_CAL_SCALAR_B (exact same bytes as loaded image!)
        same_bytes = tuple(app.current_file.mem_map[ADDR_SCALAR_B + i] for i in range(2))
        app._change_service.document.entries.append(
            ChangeEntry("bytes", ADDR_SCALAR_B, same_bytes, symbol="A_CAL_SCALAR_B")
        )
        app._refresh_patch_history_view()
        await settle(pilot, 3)
        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_B")
        lbl_staged_noop = _label_text(rev_btn).strip()

        # 4. Unstaged neighbor A_CAL_SCALAR_C -> Revert
        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_C")
        lbl_unstaged_c = _label_text(rev_btn).strip()

        # 5. Ineligible overlap guards (E5 F-13):
        #    (a) A_SPAN_INNER_A staged (conflicting symbol) must NOT label A_SPAN_OUTER 'Unstage'
        #    (b) Non-contained symbol=None entry (0x1204..0x120C) must NOT label A_SPAN_TARGET 'Unstage'
        #    (c) Contained symbol=None entry (0x1200..0x1204) MUST label A_SPAN_TARGET 'Unstage'
        app._change_service.document.entries.extend(
            [
                ChangeEntry("bytes", ADDR_SPAN_INNER, (0x12, 0x34), symbol="A_SPAN_INNER_A"),
                ChangeEntry("bytes", ADDR_SPAN_TARGET + 4, (0xAA,) * 8, symbol=None),
            ]
        )
        app._refresh_patch_history_view()
        await settle(pilot, 3)
        await _select_sheet_row(pilot, sheet, "A_SPAN_OUTER")
        lbl_outer_conflict = _label_text(rev_btn).strip()
        await _select_sheet_row(pilot, sheet, "A_SPAN_INNER_A")
        lbl_inner_match = _label_text(rev_btn).strip()
        await _select_sheet_row(pilot, sheet, "A_SPAN_TARGET")
        lbl_target_partial = _label_text(rev_btn).strip()

        app._change_service.document.entries.append(
            ChangeEntry("bytes", ADDR_SPAN_TARGET, (0xBB,) * 4, symbol=None)
        )
        app._refresh_patch_history_view()
        await settle(pilot, 3)
        await _select_sheet_row(pilot, sheet, "A_SPAN_TARGET")
        lbl_target_contained = _label_text(rev_btn).strip()
        return (
            lbl_unstaged,
            lbl_staged_scalar,
            lbl_staged_bench,
            lbl_staged_noop,
            lbl_unstaged_c,
            lbl_outer_conflict,
            lbl_inner_match,
            lbl_target_partial,
            lbl_target_contained,
        )

    (
        lbl_unstaged,
        lbl_scalar,
        lbl_bench,
        lbl_noop,
        lbl_c,
        lbl_outer_conflict,
        lbl_inner_match,
        lbl_target_partial,
        lbl_target_contained,
    ) = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert lbl_unstaged == "Revert", lbl_unstaged
    assert lbl_scalar == "Unstage", lbl_scalar
    assert lbl_bench == "Unstage", lbl_bench
    assert lbl_noop == "Unstage", lbl_noop
    assert lbl_c == "Revert", lbl_c
    assert lbl_outer_conflict == "Revert", f"conflicting inner symbol must not mark outer Unstage: {lbl_outer_conflict!r}"
    assert lbl_inner_match == "Unstage", lbl_inner_match
    assert lbl_target_partial == "Revert", f"non-contained symbol=None must not mark target Unstage: {lbl_target_partial!r}"
    assert lbl_target_contained == "Unstage", lbl_target_contained


# --------------------------------------------------------------------------- #
# R-PUX1-006 — #v2_btn_revert labeled "Discard" on local unsaved drafts
# --------------------------------------------------------------------------- #


def test_pux1_006_revert_button_labeled_discard_for_scalar_bench_and_inline_drafts(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-006/1, R-PUX1-006/2, R-PUX1-006/3: #v2_btn_revert is labeled 'Discard' on
    scalar pending draft, bench cell edit, and active bench inline typing — even when the
    row already has a staged entry."""

    async def body(app, pilot, panel, sheet):
        rev_btn = need(panel, "#v2_btn_revert", Button)

        # 1. Scalar pending draft on an already-staged row
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_A", "600")
        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_A")
        before_scalar_draft = _label_text(rev_btn).strip()
        inp = need(panel, "#patch_sheet_input", Input)
        inp.focus()
        await settle(pilot, 2)
        inp.value = "777"
        await settle(pilot, 3)
        lbl_scalar_draft = _label_text(rev_btn).strip()
        await pilot.press("escape")
        await settle(pilot, 2)

        # 2. Bench cell edit (state.edit) on an already-staged bench row
        await _stage_bench_via_ui(pilot, app, sheet, "A_CAL_BLK_BENCH", "555")
        await _select_sheet_row(pilot, sheet, "A_CAL_BLK_BENCH")
        await _wait_bench_ready(pilot, sheet, "A_CAL_BLK_BENCH")
        before_bench_draft = _label_text(rev_btn).strip()
        if not sheet.states["A_CAL_BLK_BENCH"].focus:
            await pilot.press("enter")
            await settle(pilot, 2)
        await pilot.press("8", "8", "8", "enter")
        await settle(pilot, 3)
        assert sheet.states["A_CAL_BLK_BENCH"].edit, "precondition: bench cell edit committed"
        lbl_bench_cell_draft = _label_text(rev_btn).strip()

        # Discard local bench edit -> back to Unstage, then trigger inline typing
        rev_btn.press()
        await settle(pilot, 3)
        after_discard_bench = _label_text(rev_btn).strip()

        # 3. Bench inline typing (_inline_editing / _bench_input_dirty) before Enter commits
        await _select_sheet_row(pilot, sheet, "A_CAL_BLK_BENCH")
        if not sheet.states["A_CAL_BLK_BENCH"].focus:
            await pilot.press("enter")
            await settle(pilot, 2)
        assert sheet.states["A_CAL_BLK_BENCH"].focus is True
        await pilot.press("9")
        await settle(pilot, 3)
        assert sheet._inline_editing is True, "precondition: inline bench typing must be active"
        lbl_bench_inline = _label_text(rev_btn).strip()
        return (
            before_scalar_draft,
            lbl_scalar_draft,
            before_bench_draft,
            lbl_bench_cell_draft,
            after_discard_bench,
            lbl_bench_inline,
        )

    b_sc, l_sc, b_bn, l_bn_cell, a_disc, l_bn_inl = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert b_sc == "Unstage", b_sc
    assert l_sc == "Discard", l_sc
    assert b_bn == "Unstage", b_bn
    assert l_bn_cell == "Discard", l_bn_cell
    assert a_disc == "Unstage", a_disc
    assert l_bn_inl == "Discard", l_bn_inl


# --------------------------------------------------------------------------- #
# R-PUX1-007 — Unstage via button or Delete (scalar, bench, neighbor safety)
# --------------------------------------------------------------------------- #


def test_pux1_007_unstage_scalar_via_button_and_bench_via_delete_key(
    tmp_path: Path, pux1_fixture: dict, monkeypatch
) -> None:
    """R-PUX1-007/1, R-PUX1-007/2: Activating Unstage on a staged scalar row and pressing
    Delete on a focused staged bench row removes the entry, pushes 1 Undo snapshot, marks
    panel dirty, invalidates active check run, reports removed count in status, and
    refreshes both ledger and sheet."""
    statuses = record_statuses(monkeypatch)

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        table = need(panel, "#patch_doc_entries_table", DataTable)
        rev_btn = need(panel, "#v2_btn_revert", Button)

        # Seed staged scalar & staged bench cleanly (panel starts clean: is_dirty == False)
        sc_enc = _encode(app, "A_CAL_SCALAR_A", "600")
        svc.document.entries.extend(
            [
                ChangeEntry("bytes", sc_enc.address, tuple(sc_enc.data), symbol="A_CAL_SCALAR_A"),
                ChangeEntry("bytes", ADDR_BLK_BENCH, struct.pack("<4H", 555, 200, 300, 400), symbol="A_CAL_BLK_BENCH"),
            ]
        )
        app._refresh_patch_history_view()
        await settle(pilot, 4)
        assert table.row_count == 2
        assert panel.is_dirty is False, "precondition: panel starts clean before unstage"

        # 1. Scalar unstage via #v2_btn_revert ("Unstage") + residual draft & busy-refusal check (E5 F-18)
        _install_stub_check_run(svc)
        undo_before_scalar = svc.history_depths()["back"]
        status_idx_scalar = len(statuses)
        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_A")
        assert _label_text(rev_btn).strip() == "Unstage"
        # Seed a residual scalar draft and verify a busy refusal preserves it (F-18)
        sheet.pending["A_CAL_SCALAR_A"] = "777"
        orig_refuse = app._refuse_if_busy
        app._refuse_if_busy = lambda: True  # type: ignore[method-assign]
        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("delete")
        await settle(pilot, 3)
        draft_kept_on_busy = sheet.pending.get("A_CAL_SCALAR_A")
        app._refuse_if_busy = orig_refuse  # type: ignore[method-assign]
        # Clear local draft first so #v2_btn_revert returns to 'Unstage', then activate Unstage button
        sheet.pending.pop("A_CAL_SCALAR_A", None)
        sheet._paint()
        await settle(pilot, 2)
        assert _label_text(rev_btn).strip() == "Unstage"
        rev_btn.press()
        await _wait_for(pilot, lambda: len(svc.document.entries) == 1, "scalar unstage completes")
        await settle(pilot, 3)
        scalar_res = {
            "remaining_syms": [e.symbol for e in svc.document.entries],
            "undo_delta": svc.history_depths()["back"] - undo_before_scalar,
            "is_dirty": panel.is_dirty,
            "check_current": svc.check_run_is_current(),
            "ledger_rows": table.row_count,
            "btn_after": _label_text(rev_btn).strip(),
            "statuses": statuses[status_idx_scalar:],
            "draft_kept_on_busy": draft_kept_on_busy,
            "pending_after": dict(sheet.pending),
        }

        # 2. Bench unstage via Delete key on focused #patch_sheet_body (also clears residual local draft)
        panel._dirty = False  # reset dirty to observe transition on bench unstage
        _install_stub_check_run(svc)
        undo_before_bench = svc.history_depths()["back"]
        status_idx_bench = len(statuses)
        await _select_sheet_row(pilot, sheet, "A_CAL_BLK_BENCH")
        await _wait_bench_ready(pilot, sheet, "A_CAL_BLK_BENCH")
        sheet.pending["A_CAL_BLK_BENCH"] = "999"
        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("delete")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 0, "bench Delete unstage completes")
        await settle(pilot, 3)
        bench_res = {
            "remaining_syms": [e.symbol for e in svc.document.entries],
            "undo_delta": svc.history_depths()["back"] - undo_before_bench,
            "is_dirty": panel.is_dirty,
            "check_current": svc.check_run_is_current(),
            "ledger_rows": table.row_count,
            "btn_after": _label_text(rev_btn).strip(),
            "statuses": statuses[status_idx_bench:],
            "pending_after": dict(sheet.pending),
        }

        # 3. Direct contract of note_unstaged (T-PUX1-007u)
        panel._dirty = False
        panel._applied_in_ram = True
        panel.note_unstaged()
        note_res = (panel.is_dirty, panel._applied_in_ram)
        return scalar_res, bench_res, note_res

    scalar_res, bench_res, note_res = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert scalar_res["remaining_syms"] == ["A_CAL_BLK_BENCH"], scalar_res
    assert scalar_res["undo_delta"] == 1, scalar_res
    assert scalar_res["is_dirty"] is True, scalar_res
    assert scalar_res["check_current"] is False, scalar_res
    assert scalar_res["ledger_rows"] == 1, scalar_res
    assert scalar_res["btn_after"] == "Revert", scalar_res
    assert scalar_res["draft_kept_on_busy"] == "777", scalar_res
    assert "A_CAL_SCALAR_A" not in scalar_res["pending_after"], scalar_res
    assert any("1" in s and "A_CAL_SCALAR_A" in s for s in scalar_res["statuses"]), scalar_res["statuses"]

    assert bench_res["remaining_syms"] == [], bench_res
    assert bench_res["undo_delta"] == 1, bench_res
    assert bench_res["is_dirty"] is True, bench_res
    assert bench_res["check_current"] is False, bench_res
    assert bench_res["ledger_rows"] == 0, bench_res
    assert bench_res["btn_after"] == "Revert", bench_res
    assert "A_CAL_BLK_BENCH" not in bench_res["pending_after"], bench_res
    assert any("1" in s and "A_CAL_BLK_BENCH" in s for s in bench_res["statuses"]), bench_res["statuses"]

    assert note_res == (True, False), note_res


def test_pux1_007_unstage_span_preserves_overlapping_neighbor_and_conflicting_symbol() -> None:
    """R-PUX1-007/3: ChangeService.unstage_span removes symbol-matching overlapping entries
    and non-conflicting contained entries while preserving a neighbouring overlapping entry
    extending outside the span and a contained entry with a conflicting symbol."""
    service = ChangeService()
    target_sym_entry = ChangeEntry("bytes", ADDR_SPAN_TARGET, tuple(range(8)), symbol="A_SPAN_TARGET")
    contained_nosym = ChangeEntry("bytes", ADDR_SPAN_TARGET + 2, (0xAA, 0xBB), symbol=None)
    neighbor_extending = ChangeEntry("bytes", ADDR_SPAN_TARGET + 4, tuple(range(10, 18)), symbol=None)
    conflicting_sym = ChangeEntry("bytes", ADDR_SPAN_TARGET, (0xEE, 0xFF), symbol="OTHER_PARAM")
    service.document.entries.extend([target_sym_entry, contained_nosym, neighbor_extending, conflicting_sym])

    _install_stub_check_run(service)
    undo_before = service.history_depths()["back"]

    removed = service.unstage_span(ADDR_SPAN_TARGET, 8, symbol="a_span_target")

    assert removed == [target_sym_entry, contained_nosym], removed
    assert list(service.document.entries) == [neighbor_extending, conflicting_sym], service.document.entries
    assert service.history_depths()["back"] == undo_before + 1
    assert service.check_run_is_current() is False


# --------------------------------------------------------------------------- #
# R-PUX1-008 — Discard clears ONLY local draft, preserving staged entry
# --------------------------------------------------------------------------- #


def test_pux1_008_discard_clears_only_local_draft_and_preserves_staged_scalar_and_bench(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-008/1, R-PUX1-008/2: Clicking Discard on a staged scalar or staged bench row
    with a local draft clears only the local draft and preserves the staged entry."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        rev_btn = need(panel, "#v2_btn_revert", Button)

        # 1. Scalar: stage 600, type local draft 777 -> Discard -> staged 600 preserved
        sc_enc = await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_A", "600")
        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_A")
        inp = need(panel, "#patch_sheet_input", Input)
        inp.focus()
        await settle(pilot, 2)
        inp.value = "777"
        await settle(pilot, 3)
        assert _label_text(rev_btn).strip() == "Discard"
        rev_btn.press()
        await settle(pilot, 3)
        scalar_after = {
            "pending": dict(sheet.pending),
            "entries": [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries],
            "btn_label": _label_text(rev_btn).strip(),
        }

        # 2. Bench: stage 555, commit local edit 888 -> Discard -> staged bench preserved
        await _stage_bench_via_ui(pilot, app, sheet, "A_CAL_BLK_BENCH", "555")
        bench_entries_before = [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries]
        await _select_sheet_row(pilot, sheet, "A_CAL_BLK_BENCH")
        await _wait_bench_ready(pilot, sheet, "A_CAL_BLK_BENCH")
        if not sheet.states["A_CAL_BLK_BENCH"].focus:
            await pilot.press("enter")
            await settle(pilot, 2)
        await pilot.press("8", "8", "8", "enter")
        await settle(pilot, 3)
        assert sheet.states["A_CAL_BLK_BENCH"].edit
        assert _label_text(rev_btn).strip() == "Discard"
        rev_btn.press()
        await settle(pilot, 3)
        bench_after = {
            "edit": dict(sheet.states["A_CAL_BLK_BENCH"].edit),
            "entries": [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries],
            "btn_label": _label_text(rev_btn).strip(),
        }
        return sc_enc, scalar_after, bench_entries_before, bench_after

    sc_enc, scalar_after, bench_before, bench_after = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert "A_CAL_SCALAR_A" not in scalar_after["pending"]
    assert scalar_after["entries"] == [(sc_enc.address, tuple(sc_enc.data), "A_CAL_SCALAR_A")]
    assert scalar_after["btn_label"] == "Unstage"

    assert bench_after["edit"] == {}
    assert bench_after["entries"] == bench_before
    assert bench_after["btn_label"] == "Unstage"


# --------------------------------------------------------------------------- #
# R-PUX1-009 — Shortcut guards (inputs, bench inline edit, inactive panel)
# --------------------------------------------------------------------------- #


def test_pux1_009_delete_and_alt_g_ignored_in_inputs_inline_bench_and_inactive_panel(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-009/1, R-PUX1-009/2, R-PUX1-009/3, R-PUX1-009/4: Delete is ignored while
    focus is in formula input, filter input, or bench inline edit; Alt+G and Delete are
    ignored while the Patch Editor panel is inactive."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_A", "600")
        await _stage_bench_via_ui(pilot, app, sheet, "A_CAL_BLK_BENCH", "555")
        snapshot_entries = [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries]
        assert len(snapshot_entries) == 2

        # 1. Delete & Alt+G in formula input (#patch_sheet_input) do NOT unstage or toggle staged-only
        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_A")
        inp = need(panel, "#patch_sheet_input", Input)
        inp.focus()
        await settle(pilot, 2)
        inp.value = "123"
        inp.cursor_position = 0
        await pilot.press("delete")
        await pilot.press("alt+g")
        await settle(pilot, 3)
        formula_guard_direct = sheet.action_unstage_selected(from_button=False)
        formula_alt_g_direct = panel.action_toggle_staged_only()
        after_formula_del = (
            inp.value,
            formula_guard_direct,
            formula_alt_g_direct,
            bool(panel._staged_only),
            [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries],
        )
        await pilot.press("escape")
        await settle(pilot, 2)

        # 2. Delete & Alt+G in filter input (#patch_param_filter) do NOT delete or toggle staged-only
        flt = need(panel, "#patch_param_filter", Input)
        flt.focus()
        await settle(pilot, 2)
        flt.value = "CAL"
        flt.cursor_position = 0
        await pilot.press("delete")
        await pilot.press("alt+g")
        await settle(pilot, 3)
        filter_guard_direct = panel.action_delete_ledger_entry(from_button=False)
        filter_alt_g_direct = panel.action_toggle_staged_only()
        after_filter_del = (
            flt.value,
            filter_guard_direct,
            filter_alt_g_direct,
            bool(panel._staged_only),
            [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries],
        )
        flt.value = ""
        await _wait_for(pilot, lambda: "A_CAL_BLK_BENCH" in _sheet_row_names(sheet), "filter reset")

        # 3. Delete & Alt+G during bench inline edit do NOT unstage bench row or toggle staged-only
        await _select_sheet_row(pilot, sheet, "A_CAL_BLK_BENCH")
        await _wait_bench_ready(pilot, sheet, "A_CAL_BLK_BENCH")
        if not sheet.states["A_CAL_BLK_BENCH"].focus:
            await pilot.press("enter")
            await settle(pilot, 2)
        assert sheet.states["A_CAL_BLK_BENCH"].focus is True
        await pilot.press("9")
        await settle(pilot, 3)
        assert sheet._inline_editing is True
        await pilot.press("delete")
        await pilot.press("alt+g")
        await settle(pilot, 3)
        inline_guard_direct = sheet.action_unstage_selected(from_button=False)
        inline_alt_g_direct = panel.action_toggle_staged_only()
        after_inline_del = (
            inline_guard_direct,
            inline_alt_g_direct,
            bool(panel._staged_only),
            [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries],
        )
        await pilot.press("escape")
        await settle(pilot, 2)
        await pilot.press("escape")
        await settle(pilot, 2)

        # 4. Inactive panel guard (switch to Workspace screen): Alt+G & Delete ignored (incl. direct sheet action, E5 F-16)
        staged_before_leave = bool(panel._staged_only)
        app.action_show_screen("workspace")
        await settle(pilot, 4)
        await pilot.press("alt+g")
        await pilot.press("delete")
        await settle(pilot, 3)
        toggle_inactive_ret = panel.action_toggle_staged_only()
        del_inactive_ret = panel.action_delete_ledger_entry(from_button=False)
        sheet_inactive_ret = sheet.action_unstage_selected(from_button=False)
        after_inactive = (
            staged_before_leave,
            bool(panel._staged_only),
            toggle_inactive_ret,
            del_inactive_ret,
            sheet_inactive_ret,
            [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries],
        )
        return snapshot_entries, after_formula_del, after_filter_del, after_inline_del, after_inactive

    snap, f_del, flt_del, inl_del, inact = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert f_del == ("23", False, False, False, snap), f_del
    assert flt_del == ("AL", False, False, False, snap), flt_del
    assert inl_del == (False, False, False, snap), inl_del
    assert inact == (False, False, False, False, False, snap), inact


# --------------------------------------------------------------------------- #
# R-PUX1-010 — Positional ledger delete, cursor clamp, disabled off-tab/empty
# --------------------------------------------------------------------------- #


def test_pux1_010_ledger_positional_delete_duplicate_address_and_dirty_checks(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-010/1: With two duplicate-address entries at 0x1000, clicking
    #patch_ledger_delete_button on row 1 removes ONLY index 1 (keeping index 0), pushes
    1 Undo snapshot, marks panel dirty, invalidates check run, and refreshes ledger/sheet."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        table = need(panel, "#patch_doc_entries_table", DataTable)
        del_btn = need(panel, "#patch_ledger_delete_button", Button)

        svc.document.entries.extend(
            [
                ChangeEntry("bytes", ADDR_SCALAR_A, (0xAA, 0xBB), symbol="A_CAL_SCALAR_A"),
                ChangeEntry("bytes", ADDR_SCALAR_A, (0xCC, 0xDD), symbol="A_CAL_SCALAR_A"),
            ]
        )
        app._refresh_patch_history_view()
        await settle(pilot, 4)
        assert table.row_count == 2
        assert panel.is_dirty is False

        _install_stub_check_run(svc)
        undo_before = svc.history_depths()["back"]

        # Highlight row 1 (second duplicate-address entry) and click ledger Unstage/Delete
        table.focus()
        table.move_cursor(row=1)
        await settle(pilot, 2)
        assert table.cursor_row == 1
        del_btn.press()
        await _wait_for(pilot, lambda: len(svc.document.entries) == 1, "ledger delete removes index 1")
        await settle(pilot, 3)

        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_A")
        sheet_btn_after_first = _label_text(need(panel, "#v2_btn_revert", Button)).strip()
        sheet_entries_after_first = list(sheet._entries)

        return {
            "remaining": [(e.address, tuple(e.encoded_bytes)) for e in svc.document.entries],
            "undo_delta": svc.history_depths()["back"] - undo_before,
            "is_dirty": panel.is_dirty,
            "check_current": svc.check_run_is_current(),
            "ledger_rows": table.row_count,
            "cursor_row": table.cursor_row,
            "sheet_btn": sheet_btn_after_first,
            "sheet_entries": sheet_entries_after_first,
        }

    got = _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"])
    assert got["remaining"] == [(ADDR_SCALAR_A, (0xAA, 0xBB))], (
        f"must remove positional index 1 (CC DD) and keep index 0 (AA BB): {got['remaining']}"
    )
    assert got["undo_delta"] == 1
    assert got["is_dirty"] is True
    assert got["check_current"] is False
    assert got["ledger_rows"] == 1
    assert got["cursor_row"] == 0
    assert got["sheet_btn"] == "Unstage"
    assert got["sheet_entries"] == [(ADDR_SCALAR_A, (0xAA, 0xBB))]


def test_pux1_010_ledger_delete_key_clamps_cursor_and_refreshes_sheet(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-010/2: Pressing Delete on focused ledger row 2 of 3 removes row 2, clamps
    cursor to row 1 (NOT row 0), and refreshes both ledger and Staging Sheet."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        table = need(panel, "#patch_doc_entries_table", DataTable)
        rev_btn = need(panel, "#v2_btn_revert", Button)

        svc.document.entries.extend(
            [
                ChangeEntry("bytes", ADDR_SCALAR_A, (0x11, 0x11), symbol="A_CAL_SCALAR_A"),
                ChangeEntry("bytes", ADDR_SCALAR_B, (0x22, 0x22), symbol="A_CAL_SCALAR_B"),
                ChangeEntry("bytes", ADDR_SCALAR_C, (0x33, 0x33), symbol="A_CAL_SCALAR_C"),
            ]
        )
        app._refresh_patch_history_view()
        await settle(pilot, 4)

        # Select A_CAL_SCALAR_C on sheet first so we also verify sheet refreshes to Revert
        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_C")
        btn_before = _label_text(rev_btn).strip()

        # Focus ledger table, move to row 2 (last row), press real Delete key
        table.focus()
        await settle(pilot, 2)
        table.move_cursor(row=2)
        await settle(pilot, 2)
        assert table.cursor_row == 2
        await pilot.press("delete")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 2, "Delete removes ledger row 2")
        await settle(pilot, 3)

        return {
            "remaining": [e.symbol for e in svc.document.entries],
            "ledger_rows": table.row_count,
            "cursor_row": table.cursor_row,
            "btn_before": btn_before,
            "btn_after": _label_text(rev_btn).strip(),
        }

    got = _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"])
    assert got["remaining"] == ["A_CAL_SCALAR_A", "A_CAL_SCALAR_B"], got
    assert got["ledger_rows"] == 2
    assert got["cursor_row"] == 1, f"deleting row 2 of 3 must clamp cursor to 1 (not 0), got {got['cursor_row']}"
    assert got["btn_before"] == "Unstage"
    assert got["btn_after"] == "Revert"


def test_pux1_010_ledger_action_buttons_in_tabs_disabled_when_empty_or_off_tab(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-010/3: #patch_ledger_jump_button and #patch_ledger_delete_button sit in
    #patch_tabs preserving the four tab-chip labels, and are disabled on empty documents
    and on all non-script tabs (Inspector, JSON, Checks)."""

    async def body(app, pilot, panel, sheet):
        tabs = need(panel, "#patch_tabs")
        jump_btn = need(panel, "#patch_ledger_jump_button", Button)
        del_btn = need(panel, "#patch_ledger_delete_button", Button)
        assert tabs in jump_btn.ancestors and tabs in del_btn.ancestors

        tab_chips = [w for w in tabs.children if "tab-chip" in w.classes]
        chip_labels = [_label_text(c).strip() for c in tab_chips]

        # Empty document -> disabled
        empty_state = (jump_btn.disabled, del_btn.disabled)

        # Add 1 entry -> enabled on Patch script tab
        app._change_service.document.entries.append(
            ChangeEntry("bytes", ADDR_SCALAR_A, (0x11, 0x22), symbol="A_CAL_SCALAR_A")
        )
        app._refresh_patch_history_view()
        await settle(pilot, 3)
        script_state = (jump_btn.disabled, del_btn.disabled)

        # Switch to non-script tabs -> disabled, and off-tab button action refuses
        off_tab_states = {}
        for tab_id in ("patch_tab_inspector", "patch_tab_json", "patch_tab_checks"):
            await show_tab(pilot, tab_id)
            off_tab_states[tab_id] = (
                jump_btn.disabled,
                del_btn.disabled,
                panel.action_delete_ledger_entry(from_button=True),
            )

        # Back to Patch script tab -> re-enabled
        await show_tab(pilot, "patch_tab_script")
        back_script_state = (jump_btn.disabled, del_btn.disabled)
        return chip_labels, empty_state, script_state, off_tab_states, back_script_state

    chip_labels, empty_st, script_st, off_st, back_st = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert chip_labels == ["Patch script", "Inspector", "JSON", "Checks"], chip_labels
    assert empty_st == (True, True), empty_st
    assert script_st == (False, False), script_st
    for tab_id, st in off_st.items():
        assert st == (True, True, False), (tab_id, st)
    assert back_st == (False, False), back_st


# --------------------------------------------------------------------------- #
# R-PUX1-011 — Undo restores unstaged / deleted entries in original order
# --------------------------------------------------------------------------- #


def test_pux1_011_ctrl_z_restores_unstaged_sheet_and_deleted_ledger_entries_in_order(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-011/1, R-PUX1-011/2: Ctrl+Z after Staging Sheet/Bench unstage AND after
    Patch script ledger delete restores removed entries in original document order and
    repaints both ledger and Staging Sheet."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        table = need(panel, "#patch_doc_entries_table", DataTable)
        rev_btn = need(panel, "#v2_btn_revert", Button)

        # Stage 3 entries in known order: scalar A, bench, scalar C
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_A", "600")
        await _stage_bench_via_ui(pilot, app, sheet, "A_CAL_BLK_BENCH", "555")
        await _stage_scalar_via_ui(pilot, app, panel, sheet, "A_CAL_SCALAR_C", "330")
        orig_order = [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries]
        assert [x[2] for x in orig_order] == ["A_CAL_SCALAR_A", "A_CAL_BLK_BENCH", "A_CAL_SCALAR_C"]

        # Path 1a: Unstage scalar entry (A_CAL_SCALAR_A) from Staging Sheet -> Ctrl+Z restores order (E5 F-15)
        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_A")
        assert _label_text(rev_btn).strip() == "Unstage"
        rev_btn.press()
        await _wait_for(pilot, lambda: len(svc.document.entries) == 2, "scalar unstage")
        await settle(pilot, 3)
        assert _label_text(rev_btn).strip() == "Revert"
        assert table.row_count == 2

        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("ctrl+z")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 3, "undo after scalar sheet unstage")
        await settle(pilot, 4)
        after_scalar_sheet_undo = (
            [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries],
            table.row_count,
            _label_text(rev_btn).strip(),
        )

        # Path 1b: Unstage middle bench entry (A_CAL_BLK_BENCH) from Staging Sheet -> Ctrl+Z restores order
        await _select_sheet_row(pilot, sheet, "A_CAL_BLK_BENCH")
        await _wait_bench_ready(pilot, sheet, "A_CAL_BLK_BENCH")
        rev_btn.press()
        await _wait_for(pilot, lambda: len(svc.document.entries) == 2, "bench unstage")
        await settle(pilot, 3)
        assert _label_text(rev_btn).strip() == "Revert"
        assert table.row_count == 2

        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("ctrl+z")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 3, "undo after sheet unstage")
        await settle(pilot, 4)
        after_sheet_undo = (
            [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries],
            table.row_count,
            _label_text(rev_btn).strip(),
        )

        # Path 2: Delete middle entry (index 1) from Patch script ledger -> Ctrl+Z restores order
        table.focus()
        table.move_cursor(row=1)
        await settle(pilot, 2)
        need(panel, "#patch_ledger_delete_button", Button).press()
        await _wait_for(pilot, lambda: len(svc.document.entries) == 2, "ledger delete middle row")
        await settle(pilot, 3)
        assert table.row_count == 2
        assert _label_text(rev_btn).strip() == "Revert"

        table.focus()
        await settle(pilot, 2)
        await pilot.press("ctrl+z")
        await _wait_for(pilot, lambda: len(svc.document.entries) == 3, "undo after ledger delete")
        await settle(pilot, 4)
        after_ledger_undo = (
            [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries],
            table.row_count,
            _label_text(rev_btn).strip(),
        )
        return orig_order, after_scalar_sheet_undo, after_sheet_undo, after_ledger_undo

    orig, after_scalar_undo, after_sheet_undo, after_ledger_undo = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert after_scalar_undo == (orig, 3, "Unstage"), after_scalar_undo
    assert after_sheet_undo == (orig, 3, "Unstage"), after_sheet_undo
    assert after_ledger_undo == (orig, 3, "Unstage"), after_ledger_undo


# --------------------------------------------------------------------------- #
# R-PUX1-012 — Jump from ledger to Staging Sheet across pages & RawTargetPane
# --------------------------------------------------------------------------- #


def test_pux1_012_jump_exits_raw_target_and_selects_offpage_case_insensitive_symbol(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-012/1: Jump on a ledger row with case-insensitive off-page symbol
    'k_boostlimit' exits RawTargetPane, displays and selects 'K_BoostLimit' in Staging
    Sheet across pages, and focuses #patch_sheet_body."""

    async def body(app, pilot, panel, sheet):
        # Precondition: K_BoostLimit is NOT on page 1
        assert "K_BoostLimit" not in _sheet_row_names(sheet)

        # Seed ledger row with mixed-case symbol matching off-page K_BoostLimit
        app._change_service.document.entries.append(
            ChangeEntry("bytes", ADDR_BOOST_LIMIT, struct.pack("<H", 750), symbol="k_boostlimit")
        )
        app._refresh_patch_history_view()
        await settle(pilot, 3)

        # Enter RawTargetPane first via Alt+R
        need(panel, "#patch_sheet_body").focus()
        await settle(pilot, 2)
        await pilot.press("alt+r")
        await settle(pilot, 4)
        switcher = need(panel, "#patch_sheet_switcher")
        mode_before = switcher.current
        assert mode_before == "patch_raw_target_pane", f"precondition: expected RawTargetPane, got {mode_before}"

        # Highlight ledger row 0 and press Jump
        table = need(panel, "#patch_doc_entries_table", DataTable)
        table.move_cursor(row=0)
        await settle(pilot, 2)
        need(panel, "#patch_ledger_jump_button", Button).press()
        await settle(pilot, 5)

        return {
            "mode_after": switcher.current,
            "selected": selected_name(sheet),
            "in_rows": "K_BoostLimit" in _sheet_row_names(sheet),
            "focused_id": getattr(app.focused, "id", None),
        }

    got = _drive(tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"])
    assert got == {
        "mode_after": "patch_sheet",
        "selected": "K_BoostLimit",
        "in_rows": True,
        "focused_id": "patch_sheet_body",
    }, got


def test_pux1_012_jump_prefers_smallest_containing_span_with_ascending_name_tiebreak(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-012/2: Jump on an address-only (symbol=None) ledger row prefers smallest
    containing span and breaks equal-span ties by ascending name (A_SPAN_INNER_A over
    A_SPAN_OUTER and A_SPAN_INNER_B), while an explicit symbol still wins over tie-break."""

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        table = need(panel, "#patch_doc_entries_table", DataTable)
        jump_btn = need(panel, "#patch_ledger_jump_button", Button)

        # Row 0: address-only at 0x1104 (inside A_SPAN_OUTER 16B, A_SPAN_INNER_B 2B, A_SPAN_INNER_A 2B)
        # Row 1: same address 0x1104 but explicit case-insensitive symbol "a_span_inner_b"
        svc.document.entries.extend(
            [
                ChangeEntry("bytes", ADDR_SPAN_INNER, (0x12, 0x34), symbol=None),
                ChangeEntry("bytes", ADDR_SPAN_INNER, (0x56, 0x78), symbol="a_span_inner_b"),
            ]
        )
        app._refresh_patch_history_view()
        await settle(pilot, 3)

        table.move_cursor(row=0)
        await settle(pilot, 2)
        jump_btn.press()
        await settle(pilot, 4)
        span_jump = (selected_name(sheet), getattr(app.focused, "id", None))

        table.move_cursor(row=1)
        await settle(pilot, 2)
        jump_btn.press()
        await settle(pilot, 4)
        sym_jump = (selected_name(sheet), getattr(app.focused, "id", None))
        return span_jump, sym_jump

    span_jump, sym_jump = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert span_jump == ("A_SPAN_INNER_A", "patch_sheet_body"), span_jump
    assert sym_jump == ("A_SPAN_INNER_B", "patch_sheet_body"), sym_jump


def test_pux1_012_jump_selects_offpage_address_match_and_select_by_name_miss_noop(
    tmp_path: Path, pux1_fixture: dict
) -> None:
    """R-PUX1-012/3: Jump on an off-page address-only entry displays and selects
    K_VinOffPage across pages; StagingSheet.select_by_name returns False on absent names
    without changing selection."""

    async def body(app, pilot, panel, sheet):
        assert "K_VinOffPage" not in _sheet_row_names(sheet)
        app._change_service.document.entries.append(
            ChangeEntry("bytes", ADDR_VIN_OFFPAGE, struct.pack("<H", 810), symbol=None)
        )
        app._refresh_patch_history_view()
        await settle(pilot, 3)

        need(panel, "#patch_doc_entries_table", DataTable).move_cursor(row=0)
        await settle(pilot, 2)
        need(panel, "#patch_ledger_jump_button", Button).press()
        await settle(pilot, 5)

        jumped_sel = selected_name(sheet)
        jumped_focus = getattr(app.focused, "id", None)
        miss_ret = sheet.select_by_name("NonExistentParam_XYZ")
        after_miss_sel = selected_name(sheet)
        return jumped_sel, jumped_focus, miss_ret, after_miss_sel

    jumped_sel, jumped_focus, miss_ret, after_miss_sel = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert jumped_sel == "K_VinOffPage"
    assert jumped_focus == "patch_sheet_body"
    assert miss_ret is False
    assert after_miss_sel == "K_VinOffPage"


# --------------------------------------------------------------------------- #
# R-PUX1-013 — Jump miss keeps selection unchanged & reports exact status
# --------------------------------------------------------------------------- #


def test_pux1_013_jump_miss_unmatched_address_and_no_a2l_preserves_selection_and_reports_status(
    tmp_path: Path, pux1_fixture: dict, monkeypatch
) -> None:
    """R-PUX1-013/1, R-PUX1-013/2: Jump on an unmatched address (with A2L loaded) and
    Jump with no A2L loaded keep selection unchanged and report exact status
    'Patch Editor: no matching A2L parameter for <address>.'."""
    statuses = record_statuses(monkeypatch)

    async def body_with_a2l(app, pilot, panel, sheet):
        app._change_service.document.entries.append(
            ChangeEntry("bytes", ADDR_UNMATCHED, (0xDE, 0xAD), symbol=None)
        )
        app._refresh_patch_history_view()
        await settle(pilot, 3)

        await _select_sheet_row(pilot, sheet, "A_CAL_SCALAR_B")
        sel_before = selected_name(sheet)
        idx = len(statuses)

        need(panel, "#patch_doc_entries_table", DataTable).move_cursor(row=0)
        await settle(pilot, 2)
        need(panel, "#patch_ledger_jump_button", Button).press()
        await settle(pilot, 4)

        return sel_before, selected_name(sheet), statuses[idx:]

    sel_before, sel_after, st_with_a2l = _drive(
        tmp_path / "with_a2l", body_with_a2l, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert sel_before == "A_CAL_SCALAR_B"
    assert sel_after == "A_CAL_SCALAR_B", f"Jump miss must keep selection unchanged, got {sel_after!r}"
    assert f"Patch Editor: no matching A2L parameter for 0x{ADDR_UNMATCHED:X}." in st_with_a2l, st_with_a2l

    async def body_no_a2l(app, pilot, panel, sheet):
        app._change_service.document.entries.append(
            ChangeEntry("bytes", ADDR_SCALAR_A, (0xAA, 0xBB), symbol=None)
        )
        app._refresh_patch_history_view()
        await settle(pilot, 3)

        sel_before_na = selected_name(sheet)
        idx = len(statuses)
        need(panel, "#patch_doc_entries_table", DataTable).move_cursor(row=0)
        await settle(pilot, 2)
        need(panel, "#patch_ledger_jump_button", Button).press()
        await settle(pilot, 4)
        return sel_before_na, selected_name(sheet), statuses[idx:]

    sel_b_na, sel_a_na, st_no_a2l = _drive(
        tmp_path / "no_a2l", body_no_a2l, size=WIDE_SIZE, a2l=None, image=pux1_fixture["s19"]
    )
    assert sel_b_na == sel_a_na
    assert f"Patch Editor: no matching A2L parameter for 0x{ADDR_SCALAR_A:X}." in st_no_a2l, st_no_a2l


# --------------------------------------------------------------------------- #
# R-PUX1-014 — Status sanitization (ANSI escapes, C0 controls, <= 256 clip)
# --------------------------------------------------------------------------- #


def test_pux1_014_sanitize_status_token_strips_ansi_controls_and_clips_to_256(tmp_path: Path) -> None:
    """R-PUX1-014/1: PatchMixin._sanitize_status_token strips ANSI CSI/OSC sequences and
    C0/C1 control characters and clips a 300-char token strictly to 256 chars."""
    app = S19TuiApp(base_dir=tmp_path)

    csi_long = "\x1b[31m" + ("A" * 300)
    out_csi = app._sanitize_status_token(csi_long)
    _assert_no_control_or_ansi(out_csi)
    assert len(out_csi) == 256, f"expected strict clip to 256, got len={len(out_csi)}"

    osc_payload = "\x1b]0;pwn\x07SAFE_TOKEN"
    out_osc = app._sanitize_status_token(osc_payload)
    _assert_no_control_or_ansi(out_osc)
    assert "]0;" not in out_osc and "SAFE_TOKEN" in out_osc, out_osc

    ctrl_payload = "TOK\x07\x00\x01\r\nEND"
    out_ctrl = app._sanitize_status_token(ctrl_payload)
    _assert_no_control_or_ansi(out_ctrl)
    assert "TOK" in out_ctrl and "END" in out_ctrl, out_ctrl


def test_pux1_014_unstage_delete_and_jump_routes_sanitize_hostile_tokens(
    tmp_path: Path, pux1_fixture: dict, monkeypatch
) -> None:
    """R-PUX1-014/2: Unstage, ledger delete, and Jump status routes strip ANSI CSI escapes,
    BEL/NUL control characters, and clip 300-char hostile tokens to <= 256 chars."""
    statuses = record_statuses(monkeypatch)

    async def body(app, pilot, panel, sheet):
        svc = app._change_service

        # 1. Unstage route with hostile 300-char ANSI+control symbol
        hostile_unstage = "\x1b[31m\x07\x00" + ("X" * 300)
        svc.document.entries.append(ChangeEntry("bytes", ADDR_SCALAR_A, (0x12, 0x34), symbol=hostile_unstage))
        app._refresh_patch_history_view()
        await settle(pilot, 3)
        idx1 = len(statuses)
        sheet.post_message(sheet.UnstageRequested(hostile_unstage, ADDR_SCALAR_A, 2))
        await _wait_for(pilot, lambda: len(svc.document.entries) == 0, "hostile unstage completes")
        await settle(pilot, 3)
        unstage_msgs = statuses[idx1:]

        # 2. Ledger delete route with hostile 300-char ANSI+control symbol (via real button press!)
        hostile_delete = "\x1b[31m\x07\x00" + ("Y" * 300)
        svc.document.entries.append(ChangeEntry("bytes", ADDR_SCALAR_B, (0x56, 0x78), symbol=hostile_delete))
        app._refresh_patch_history_view()
        await settle(pilot, 3)
        idx2 = len(statuses)
        need(panel, "#patch_doc_entries_table", DataTable).move_cursor(row=0)
        await settle(pilot, 2)
        need(panel, "#patch_ledger_delete_button", Button).press()
        await _wait_for(pilot, lambda: len(svc.document.entries) == 0, "hostile ledger delete completes")
        await settle(pilot, 3)
        delete_msgs = statuses[idx2:]

        # 3. Real Jump route through _jump_to_selected_ledger_entry with hostile address_text (E5 F-14)
        hostile_addr_text = "\x1b[31m\x1b]0;pwn\x07\x00\x9b" + ("Z" * 300)
        svc.document.entries.append(ChangeEntry("bytes", ADDR_UNMATCHED, (0xDE, 0xAD), symbol=None))
        app._refresh_patch_history_view()
        await settle(pilot, 3)
        # Replace ledger snapshot row's address_text with hostile text so _jump_to_selected_ledger_entry
        # exercises panel._sanitize_panel_token AND emits StatusMessageRequested to the app handler.
        from dataclasses import replace as dc_replace

        panel._entry_rows = [dc_replace(panel._entry_rows[0], address_text=hostile_addr_text)]
        idx3 = len(statuses)
        need(panel, "#patch_doc_entries_table", DataTable).move_cursor(row=0)
        await settle(pilot, 2)
        need(panel, "#patch_ledger_jump_button", Button).press()
        await _wait_for(pilot, lambda: len(statuses) > idx3, "hostile jump status arrives")
        await settle(pilot, 2)
        jump_msgs = statuses[idx3:]
        return unstage_msgs, delete_msgs, jump_msgs

    unstage_msgs, delete_msgs, jump_msgs = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert unstage_msgs, "expected unstage status message"
    for msg in unstage_msgs:
        _assert_no_control_or_ansi(msg)
        assert "X" * 20 in msg and "…" in msg, f"clipped unstage token missing: {msg!r}"
        assert "X" * 257 not in msg, f"unstage symbol not clipped to <=256: len={len(msg)}"

    assert delete_msgs, "expected ledger delete status message"
    for msg in delete_msgs:
        _assert_no_control_or_ansi(msg)
        assert "Y" * 20 in msg and "…" in msg, f"clipped delete token missing: {msg!r}"
        assert "Y" * 257 not in msg, f"delete symbol not clipped to <=256: len={len(msg)}"

    assert jump_msgs, "expected jump status message"
    for msg in jump_msgs:
        _assert_no_control_or_ansi(msg)
        assert "Z" * 20 in msg and "…" in msg, f"clipped jump token missing: {msg!r}"
        assert "]0;" not in msg and "pwn" not in msg, f"OSC title leaked into jump status: {msg!r}"
        assert len(msg) <= 256, f"jump status exceeds 256 chars: len={len(msg)}"


# --------------------------------------------------------------------------- #
# R-PUX1-015 — Fail-closed invalid targets (no mutation, no Undo, non-fatal)
# --------------------------------------------------------------------------- #


def test_pux1_015_change_service_rejects_invalid_remove_and_unstage_targets_without_undo() -> None:
    """R-PUX1-015/1, R-PUX1-015/2: ChangeService.remove_entry_at and unstage_span reject
    out-of-range, negative, bool, non-int, stale-row, negative-address, zero-byte-length,
    negative-byte-length, and absent-span targets without modifying the document or Undo stack."""
    service = ChangeService()
    e0 = ChangeEntry("bytes", ADDR_SCALAR_A, (0xAA, 0xBB), symbol="A_CAL_SCALAR_A")
    e1 = ChangeEntry("bytes", ADDR_SCALAR_B, (0xCC, 0xDD), symbol="A_CAL_SCALAR_B")
    service.document.entries.extend([e0, e1])
    before_entries = list(service.document.entries)
    before_undo = service.history_depths()["back"]

    # remove_entry_at invalid indices -> IndexError, no mutation, no Undo push
    for bad_idx in (-1, 2, 99, True, False, "0", 1.5):
        with pytest.raises(IndexError):
            service.remove_entry_at(bad_idx)  # type: ignore[arg-type]
        assert list(service.document.entries) == before_entries, bad_idx
        assert service.history_depths()["back"] == before_undo, bad_idx

    # remove_entry_at stale or malformed expected -> ValueError (never TypeError, E5 F-17), no Undo push
    for stale in (
        (ADDR_SCALAR_A, (0xFF, 0xFF)),
        (ADDR_SCALAR_B, (0xAA, 0xBB)),
        (ADDR_SCALAR_A, 123),
        (ADDR_SCALAR_A, None),
    ):
        with pytest.raises(ValueError):
            service.remove_entry_at(0, expected=stale)  # type: ignore[arg-type]
        assert list(service.document.entries) == before_entries, stale
        assert service.history_depths()["back"] == before_undo, stale

    # unstage_span invalid address, byte_length == 0 (even when entry sits at ADDR_SCALAR_A!),
    # byte_length == -4, booleans, and absent span -> KeyError, no Undo push
    invalid_spans = [
        (-1, 2, None),
        (True, 2, None),
        (ADDR_SCALAR_A, 0, "A_CAL_SCALAR_A"),   # kills mutant coercing 0 -> 1!
        (ADDR_SCALAR_A, -4, "A_CAL_SCALAR_A"),
        (ADDR_SCALAR_A, True, "A_CAL_SCALAR_A"),
        (ADDR_UNMATCHED, 4, "ABSENT_PARAM"),
    ]
    for addr, length, sym in invalid_spans:
        with pytest.raises(KeyError):
            service.unstage_span(addr, length, symbol=sym)  # type: ignore[arg-type]
        assert list(service.document.entries) == before_entries, (addr, length, sym)
        assert service.history_depths()["back"] == before_undo, (addr, length, sym)


def test_pux1_015_app_handlers_reject_invalid_requests_with_nonfatal_status(
    tmp_path: Path, pux1_fixture: dict, monkeypatch
) -> None:
    """R-PUX1-015/3: Invalid UnstageRequested (byte_length=0, absent span) and out-of-range
    or stale EntryDeleteRequested (including real stale-button race) leave document and
    Undo history unchanged and report non-fatal status messages."""
    statuses = record_statuses(monkeypatch)

    async def body(app, pilot, panel, sheet):
        svc = app._change_service
        svc.document.entries.append(ChangeEntry("bytes", ADDR_SCALAR_A, (0xAA, 0xBB), symbol="A_CAL_SCALAR_A"))
        app._refresh_patch_history_view()
        await settle(pilot, 3)

        before_entries = [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries]
        before_undo = svc.history_depths()["back"]

        # 1. Invalid UnstageRequested: byte_length=0 at staged address -> non-fatal status, untouched
        idx1 = len(statuses)
        sheet.post_message(sheet.UnstageRequested("A_CAL_SCALAR_A", ADDR_SCALAR_A, 0))
        await settle(pilot, 4)
        st_zero_len = statuses[idx1:]
        assert [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries] == before_entries
        assert svc.history_depths()["back"] == before_undo

        # 2. Invalid UnstageRequested: absent span -> non-fatal status, untouched
        idx2 = len(statuses)
        sheet.post_message(sheet.UnstageRequested("MISSING", ADDR_UNMATCHED, 4))
        await settle(pilot, 4)
        st_absent = statuses[idx2:]
        assert [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries] == before_entries
        assert svc.history_depths()["back"] == before_undo

        # 3. Out-of-range EntryDeleteRequested -> non-fatal status, untouched
        idx3 = len(statuses)
        panel.post_message(panel.EntryDeleteRequested(99, ADDR_SCALAR_A, (0xAA, 0xBB)))
        await settle(pilot, 4)
        st_oor = statuses[idx3:]
        assert [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries] == before_entries
        assert svc.history_depths()["back"] == before_undo

        # 4. Real stale-row race via ledger button: mutate underlying entry bytes WITHOUT refreshing
        # ledger snapshot, then click #patch_ledger_delete_button -> stale guard refuses safely!
        svc.document.entries[0] = ChangeEntry("bytes", ADDR_SCALAR_A, (0x12, 0x34), symbol="A_CAL_SCALAR_A")
        mutated_entries = [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries]
        idx4 = len(statuses)
        need(panel, "#patch_doc_entries_table", DataTable).move_cursor(row=0)
        await settle(pilot, 2)
        need(panel, "#patch_ledger_delete_button", Button).press()
        await settle(pilot, 4)
        st_stale = statuses[idx4:]
        after_stale_entries = [(e.address, tuple(e.encoded_bytes), e.symbol) for e in svc.document.entries]
        after_stale_undo = svc.history_depths()["back"]
        return st_zero_len, st_absent, st_oor, st_stale, mutated_entries, after_stale_entries, before_undo, after_stale_undo

    st_zero, st_absent, st_oor, st_stale, mut_e, after_e, u_before, u_after = _drive(
        tmp_path, body, size=WIDE_SIZE, a2l=pux1_fixture["a2l"], image=pux1_fixture["s19"]
    )
    assert st_zero, "byte_length=0 must report a non-fatal status message"
    assert st_absent, "absent span must report a non-fatal status message"
    assert st_oor, "out-of-range delete must report a non-fatal status message"
    assert st_stale, "stale ledger delete must report a non-fatal status message"
    assert after_e == mut_e, "stale ledger delete must leave mutated entry intact"
    assert u_after == u_before, "rejected requests must not push any Undo snapshot"
