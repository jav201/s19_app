"""Batch E Inc 2 — Patch Editor Multi-Byte Calibration & V2 Bench Tests (US-BE-2).

Covers R-BE.6a, R-BE.6b, R-BE.7a, R-BE.7b including multi-byte Hex/Dec/UTF-8/Phys
on VAL_BLK/CURVE/MAP, Stage button record staging, Revert clearing bench edits,
sequential edit preservation, 1-D tuple key, untruncated ASCII, row-switch sync,
FLOAT16/FLOAT64/STD_AXIS/COLUMN_DIR, and scrollable #v2_right_pane.
"""
from __future__ import annotations

import ast
import asyncio
import struct
from array import array
from pathlib import Path

import pytest
from textual.app import App, ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Button, Input, Static

from s19_app.tui import definition_bench as db
from s19_app.tui import patch_four_base as pfb
from s19_app.tui.a2l_definition import Definition, Limits, encode_definition
from s19_app.tui.definition_bench import BenchState, BenchValues, bench_grid
from s19_app.tui.definition_sheet import StagedOverlay, build_row
from s19_app.tui.screens_directionb.patch_editor.bench_sheet import ArrayBenchSheet
from s19_app.tui.screens_directionb.patch_editor.sheet import StagingSheet

REPO_ROOT = Path(__file__).resolve().parents[1]


def _mem(addr: int, data: bytes) -> dict[int, int]:
    return {addr + i: b for i, b in enumerate(data)}


def _make_def(**overrides) -> Definition:
    defaults = dict(
        name="VALUE_0001",
        section="CHARACTERISTIC",
        char_type="VALUE",
        kind="number",
        address=0x10,
        byte_length=2,
        datatype="UWORD",
        byte_order="little",
        bit_mask=None,
        bit_mask_text=None,
        conversion_type="IDENTICAL",
        method_name=None,
        display_format=None,
        decimals=None,
        unit="",
        limits=Limits(None, None, "", ""),
        extended_limits=None,
        enum_table=None,
        enum_entries=(),
        default_text=None,
        coeffs_linear=None,
        coeffs=None,
        compu_tab_ref=None,
        shared_with=None,
        refusal=None,
        shape=(),
        element_count=1,
        index_mode=None,
        values_offset=0,
        record_layout=None,
        axes=(),
    )
    defaults.update(overrides)
    return Definition(**defaults)


def _val_blk_ubyte_def(name: str = "CAL_BLK_16", address: int = 0x2000, count: int = 16) -> Definition:
    return _make_def(
        name=name,
        char_type="VAL_BLK",
        kind="array",
        address=address,
        byte_length=count,
        datatype="UBYTE",
        limits=Limits(0.0, 255.0, "0", "255"),
        shape=(count,),
        element_count=count,
    )


def _val_blk_uword_def(name: str = "CAL_W_4", address: int = 0x2100, count: int = 4) -> Definition:
    return _make_def(
        name=name,
        char_type="VAL_BLK",
        kind="array",
        address=address,
        byte_length=count * 2,
        datatype="UWORD",
        limits=Limits(0.0, 65535.0, "0", "65535"),
        shape=(count,),
        element_count=count,
    )


def _map_column_dir_def(name: str = "MAP_COL", address: int = 0x3000) -> Definition:
    return _make_def(
        name=name,
        char_type="MAP",
        kind="map",
        address=address,
        byte_length=12,
        datatype="UWORD",
        limits=Limits(0.0, 65535.0, "0", "65535"),
        shape=(2, 2),
        element_count=4,
        values_offset=4,
        index_mode="COLUMN_DIR",
    )


def _ascii_def(name: str = "CAL_STR_16", address: int = 0x4000, length: int = 16) -> Definition:
    return _make_def(
        name=name,
        char_type="ASCII",
        kind="text",
        address=address,
        byte_length=length,
        datatype="UBYTE",
        element_count=length,
    )


def _scalar_def(name: str, address: int, datatype: str, byte_length: int, byte_order: str = "little") -> Definition:
    return _make_def(
        name=name,
        address=address,
        byte_length=byte_length,
        datatype=datatype,
        byte_order=byte_order,
    )


class _BenchHost(App):
    def __init__(self) -> None:
        super().__init__()
        self.staged_records: list[tuple] = []
        self.staged_scalars: list[tuple] = []

    def compose(self) -> ComposeResult:
        yield ArrayBenchSheet(id="patch_sheet")

    def on_staging_sheet_stage_requested(self, event: StagingSheet.StageRequested) -> None:
        self.staged_scalars.append((event.name, event.text))

    def on_array_bench_sheet_record_stage_requested(self, event: ArrayBenchSheet.RecordStageRequested) -> None:
        self.staged_records.append((event.name, event.count, event.outcome, tuple(event.edit)))
        sheet = self.query_one("#patch_sheet", ArrayBenchSheet)
        sheet.record_staged(event.name, event.edit)
        sheet.record_done(event.name)


def test_r_be_6a_bench_multibyte_decode_hex_dec_utf_phys_and_guards() -> None:
    """R-BE.6a/1: Multi-byte Hex/Dec/UTF-8/Phys decode contiguous bench elements and fail closed on invalid spans."""
    fn = getattr(pfb, "decode_bench_base_input", None)
    assert fn is not None, "decode_bench_base_input missing"

    d_u8 = _val_blk_ubyte_def(count=16)
    img = _mem(0x2000, bytes(range(16)))
    row_u8 = build_row(d_u8, {}, img, StagedOverlay(img, ()))

    # Multi-byte Hex at start_index=0 -> 4 bytes decoded on UBYTE VAL_BLK
    ops, err = fn(row_u8, "AA BB CC DD", "hex", 0, 16)
    assert err is None and ops == ["170", "187", "204", "221"], (ops, err)

    # Multi-element Dec & UTF-8 & Phys
    ops_d, err_d = fn(row_u8, "10 20, 30", "dec", 0, 16)
    assert err_d is None and ops_d == ["10", "20", "30"], (ops_d, err_d)

    ops_u, err_u = fn(row_u8, "TEST", "utf", 0, 16)
    assert err_u is None and ops_u == ["84", "69", "83", "84"], (ops_u, err_u)

    ops_p, err_p = fn(row_u8, "5 6 7", "phys", 0, 16)
    assert err_p is None and ops_p == ["5", "6", "7"], (ops_p, err_p)

    # Non-finite floats in Phys refuse fail-closed (E5 M-1)
    _, err_nan = fn(row_u8, "nan 20", "phys", 0, 16)
    assert err_nan is not None and "Non-finite" in err_nan
    _, err_inf = fn(row_u8, "inf 20", "phys", 0, 16)
    assert err_inf is not None and "Non-finite" in err_inf
    assert pfb._pack_scalar(float("nan"), d_u8) == (None,)
    assert pfb._pack_scalar(float("inf"), d_u8) == (None,)
    assert pfb._pack_scalar(float("nan"), _scalar_def("F32_N", 0x700, "FLOAT32_IEEE", 4)) == (None, None, None, None)

    # Fail-closed at tail boundary: cell 14 of 16 has only 2 B left
    _, err_oob = fn(row_u8, "AA BB CC", "hex", 14, 16)
    assert err_oob is not None and "2 B" in err_oob

    # Fail-closed on odd multi-byte hex digit count ("AA B" must NOT become "0A AB")
    _, err_odd = fn(row_u8, "AA B", "hex", 0, 16)
    assert err_odd is not None

    # Fail-closed on non-multiple UWORD span (3 bytes for 2-byte elements)
    d_u16 = _val_blk_uword_def(count=4)
    row_u16 = build_row(d_u16, {}, _mem(0x2100, bytes(8)), StagedOverlay({}, ()))
    _, err_nm = fn(row_u16, "01 02 03", "hex", 0, 4)
    assert err_nm is not None
    ops_u16, err_u16 = fn(row_u16, "01 00 02 00", "hex", 0, 4)
    assert err_u16 is None and ops_u16 == ["1", "2"]

    # Scalar VALUE UWORD still enforces 2 B bound (R-PE-V2.5)
    d_sc = _scalar_def("SC_U16", 0x100, "UWORD", 2)
    row_sc = build_row(d_sc, {}, _mem(0x100, b"\x01\x00"), StagedOverlay({}, ()))
    _, err_sc = pfb.decode_base_input(row_sc, "01 02 03", "hex")
    assert err_sc is not None and "2 B" in err_sc


def test_r_be_6b_stage_button_stages_bench_record_and_respects_dirty_flag() -> None:
    """R-BE.6b/1: Stage button commits multi-byte bench edits directly without re-applying stale cursor text."""

    async def _drive() -> None:
        app = _BenchHost()
        d_blk = _val_blk_ubyte_def(count=16)
        raw = bytes(range(16))
        img = _mem(0x2000, raw)
        vals = BenchValues(array("d", [float(b) for b in raw]), None, frozenset())

        async with app.run_test(size=(120, 36)) as pilot:
            sheet = app.query_one("#patch_sheet", ArrayBenchSheet)
            sheet.show_page([d_blk.name], {d_blk.name: d_blk}, {}, img)
            sheet.states[d_blk.name] = BenchState(values=vals, staged=vals, focus=True, cursor=(0, 0), anchor=(0, 0), tool="s")
            sheet._paint()
            await pilot.pause()

            # Enter 4-byte hex "AA BB CC DD" into #v2_inp_hex and click Stage directly
            hex_inp = sheet.query_one("#v2_inp_hex", Input)
            hex_inp.focus()
            hex_inp.value = "AA BB CC DD"
            await pilot.pause()

            btn_stage = sheet.query_one("#v2_btn_stage", Button)
            btn_stage.focus()
            await pilot.pause()
            # check_action("stage_record") must allow Alt+S while #v2_btn_stage has focus
            assert sheet.check_action("stage_record", ()) is True

            btn_stage.press()
            for _ in range(40):
                await pilot.pause(0.02)
                if app.staged_records:
                    break
            assert len(app.staged_records) == 1, "Clicking Stage on bench row staged 0 records"
            name, count, _res, edit_items = app.staged_records[0]
            assert name == d_blk.name and count == 4
            assert dict(edit_items) == {(0,): "170", (1,): "187", (2,): "204", (3,): "221"}

            # Verify stale _input.value is NOT re-applied after moving cursor to another cell
            app.staged_records.clear()
            sheet.states[d_blk.name] = BenchState(
                values=vals,
                staged=vals,
                focus=True,
                cursor=(0, 0),
                anchor=(0, 0),
                tool="s",
                edit={(0,): "99"},
            )
            sheet._input.value = "99"  # leftover text typed before cursor move
            await pilot.pause()
            sheet._reveal(d_blk.name, db.move_cursor(sheet.states[d_blk.name], bench_grid(d_blk), 1, 0, False), bench_grid(d_blk))
            await pilot.pause()
            btn_stage.press()
            for _ in range(40):
                await pilot.pause(0.02)
                if app.staged_records:
                    break
            assert len(app.staged_records) == 1
            assert dict(app.staged_records[0][3]) == {(0,): "99"}, (
                f"Stale input corrupted cell 1: {app.staged_records[0][3]!r}"
            )

            # Verify R-PE-BENCH.49/3 preserved: off-bench on #patch_sheet_body disallows stage_record
            sheet.states[d_blk.name] = BenchState(values=vals, staged=vals, focus=False, edit={(0,): "55"})
            sheet.query_one("#patch_sheet_body").focus()
            await pilot.pause()
            assert sheet.check_action("stage_record", ()) is False

    asyncio.run(_drive())


def test_r_be_7a_sequential_edits_1d_tuple_key_and_revert_bench() -> None:
    """R-BE.7a/1: Sequential bench edits persist, 1-D VAL_BLK looks up (idx,), unedited cursor shows edit count, Revert clears."""
    d_blk = _val_blk_ubyte_def(count=16)
    raw = bytes(range(16))
    img = _mem(0x2000, raw)
    grid = bench_grid(d_blk)
    vals = BenchValues(array("d", [float(b) for b in raw]), None, frozenset())

    # Edit cell 0 -> move to cell 1 -> edit cell 1: BOTH must survive in state.edit
    st0 = BenchState(values=vals, staged=vals, focus=True, cursor=(0, 0), anchor=(0, 0), tool="s")
    st1 = db.apply_tool(d_blk, st0, grid, vals, "42")
    assert st1.edit == {(0,): "42"}
    st1_moved = db.move_cursor(st1, grid, 1, 0, False)
    st2 = db.apply_tool(d_blk, st1_moved, grid, vals, "84")
    assert st2.edit == {(0,): "42", (1,): "84"}, f"Sequential edit wiped cell 0: {st2.edit!r}"

    # Bringing cell 1 back to current value (1) pops ONLY cell 1, preserving cell 0
    st3 = db.apply_tool(d_blk, st2, grid, vals, "1")
    assert st3.edit == {(0,): "42"}

    # four_base_for_row on 1-D flat VAL_BLK must find (0,) key (not (0, 0))
    row = build_row(d_blk, {}, img, StagedOverlay(img, ()))
    st_at_0 = BenchState(values=vals, staged=vals, focus=True, cursor=(0, 0), anchor=(0, 0), tool="s", edit={(0,): "42", (1,): "84"})
    pair0 = pfb.four_base_for_row(row, None, st_at_0)
    assert pair0.changed is True and pair0.hex_after == "2A", (pair0.changed, pair0.hex_after)
    assert "2 edited" in pair0.verdict_text

    # Unedited cursor cell (2, 0) keeps changed=False yet still reports 2 edited in verdict
    st_at_2 = BenchState(values=vals, staged=vals, focus=True, cursor=(2, 0), anchor=(2, 0), tool="s", edit={(0,): "42", (1,): "84"})
    pair2 = pfb.four_base_for_row(row, None, st_at_2)
    assert pair2.changed is False and "2 edited" in pair2.verdict_text

    # Revert button on bench row clears state.edit, preview, and runs
    async def _drive_revert() -> None:
        app = _BenchHost()
        async with app.run_test(size=(120, 36)) as pilot:
            sheet = app.query_one("#patch_sheet", ArrayBenchSheet)
            sheet.show_page([d_blk.name], {d_blk.name: d_blk}, {}, img)
            sheet.states[d_blk.name] = st_at_0
            sheet._paint()
            await pilot.pause()

            sheet.query_one("#v2_btn_revert", Button).press()
            await pilot.pause()
            after = sheet.states[d_blk.name]
            assert after.edit == {} and after.runs == () and after.preview is None
            assert sheet.query_one("#v2_inp_hex", Input).value == "00"

    asyncio.run(_drive_revert())


def test_r_be_7b_ascii_untruncated_row_sync_floats_offsets_and_scrollable_pane() -> None:
    """R-BE.7b/1: Full ASCII inputs, row-switch force sync, FLOAT16/FLOAT64/overflow, STD_AXIS/COLUMN_DIR, VerticalScroll."""
    # 1. 16 B NUL-padded ASCII containing " (" — zero truncation in *_input + round-trip hex/dec
    d_asc = _ascii_def(length=16)
    asc_raw = b"Cal (Rev2) 123\x00\x00"
    img_asc = _mem(0x4000, asc_raw)
    row_asc = build_row(d_asc, {}, img_asc, StagedOverlay(img_asc, ()))
    pair_asc = pfb.four_base_for_row(row_asc, None)
    assert len(pair_asc.hex_input.split()) == 16, pair_asc.hex_input
    assert "…" not in pair_asc.dec_input and len(pair_asc.dec_input.split()) == 16
    assert pair_asc.utf_input == "Cal (Rev2) 123"
    # Hex/Dec decode on NUL-padded ASCII must strip trailing NULs and encode cleanly
    txt_from_hex, err_h = pfb.decode_base_input(row_asc, pair_asc.hex_input, "hex")
    assert err_h is None and txt_from_hex == "Cal (Rev2) 123"
    assert not isinstance(encode_definition(d_asc, {}, txt_from_hex, img_asc), pfb.Refusal)
    txt_from_dec, err_d = pfb.decode_base_input(row_asc, pair_asc.dec_input, "dec")
    assert err_d is None and txt_from_dec == "Cal (Rev2) 123"

    # 2. Numeric utf_input stays non-empty (R-E3-7)
    d_u16 = _scalar_def("SC_U16", 0x100, "UWORD", 2)
    row_u16 = build_row(d_u16, {}, _mem(0x100, b"\x9f\x87"), StagedOverlay({}, ()))
    pair_u16 = pfb.four_base_for_row(row_u16, None)
    assert pair_u16.utf_input and len(pair_u16.utf_input) >= 2

    # 3. FLOAT64_IEEE UTF-8 no crash + FLOAT16_IEEE hex/dec/utf + overflow-safe _pack_scalar
    d_f64 = _scalar_def("SC_F64", 0x500, "FLOAT64_IEEE", 8)
    row_f64 = build_row(d_f64, {}, _mem(0x500, struct.pack("<d", 1.5)), StagedOverlay({}, ()))
    f64_str, err_f64 = pfb.decode_base_input(row_f64, "ABCDEFGH", "utf")
    assert err_f64 is None and f64_str != ""

    d_f16 = _scalar_def("SC_F16", 0x600, "FLOAT16_IEEE", 2)
    f16_bytes = struct.pack("<e", 1.5)
    row_f16 = build_row(d_f16, {}, _mem(0x600, f16_bytes), StagedOverlay({}, ()))
    f16_hex = " ".join(f"{b:02X}" for b in f16_bytes)
    f16_val, err_f16 = pfb.decode_base_input(row_f16, f16_hex, "hex")
    assert err_f16 is None and float(f16_val) == pytest.approx(1.5)
    assert pfb._pack_scalar(1.5, d_f16) == tuple(f16_bytes)
    # Overflow > 65504 on FLOAT16 must NOT raise OverflowError
    assert pfb._pack_scalar(70000.0, d_f16) == (None, None)

    # 4. STD_AXIS values_offset + COLUMN_DIR address calculation
    d_map = _map_column_dir_def(address=0x3000)  # values_offset=4, 2x2 UWORD COLUMN_DIR
    vals_map = BenchValues(array("d", [10.0, 20.0, 30.0, 40.0]), None, frozenset())
    row_map = build_row(d_map, {}, _mem(0x3000, bytes(12)), StagedOverlay({}, ()))
    # cursor=(1, 0) in 2x2 COLUMN_DIR -> storage index c*ny + r = 1*2 + 0 = 2 -> offset 4 + 2*2 = 8 -> 0x3008
    st_map = BenchState(values=vals_map, staged=vals_map, focus=True, cursor=(1, 0), anchor=(1, 0), tool="s")
    pair_map = pfb.four_base_for_row(row_map, None, st_map)
    assert pair_map.byte_length == 2 and pair_map.address == 0x3008, (pair_map.byte_length, hex(pair_map.address or 0))

    # 5. Live widget checks: row-switch force sync while #v2_inp_hex focused + VerticalScroll(can_focus=False)
    async def _drive_ui() -> None:
        app = _BenchHost()
        d1 = _scalar_def("ROW_A", 0x100, "UWORD", 2)
        d2 = _scalar_def("ROW_B", 0x102, "UWORD", 2)
        img2 = _mem(0x100, b"\x11\x22\x33\x44")
        async with app.run_test(size=(120, 30)) as pilot:
            sheet = app.query_one("#patch_sheet", ArrayBenchSheet)
            sheet.show_page(["ROW_A", "ROW_B"], {"ROW_A": d1, "ROW_B": d2}, {}, img2)
            await pilot.pause()

            pane = sheet.query_one("#v2_right_pane")
            assert isinstance(pane, VerticalScroll), f"#v2_right_pane must be VerticalScroll, got {type(pane)}"
            assert pane.can_focus is False, "#v2_right_pane must keep can_focus=False (R-E3-8)"

            hex_inp = sheet.query_one("#v2_inp_hex", Input)
            hex_inp.focus()
            await pilot.pause()
            assert hex_inp.value == "11 22"

            # Switch to ROW_B while #v2_inp_hex still has focus -> value MUST update to "33 44"
            sheet._select(1)
            await pilot.pause()
            assert hex_inp.value == "33 44", f"Stale value stuck on row switch: {hex_inp.value!r}"

            # Stage button and S19 MEMORY scroll cleanly into view at 120x30 and 80x24
            mem_w = sheet.query_one("#v2_mem", Static)
            mem_w.scroll_visible(animate=False)
            btn = sheet.query_one("#v2_btn_stage", Button)
            btn.scroll_visible(animate=False)
            await pilot.pause()
            assert mem_w.region.height >= 1 and btn.region.height >= 1

        # Also verify 80x24 scrollability (E5 m-4)
        app80 = _BenchHost()
        async with app80.run_test(size=(80, 24)) as pilot:
            sheet = app80.query_one("#patch_sheet", ArrayBenchSheet)
            sheet.show_page(["ROW_A", "ROW_B"], {"ROW_A": d1, "ROW_B": d2}, {}, img2)
            await pilot.pause()
            btn80 = sheet.query_one("#v2_btn_stage", Button)
            btn80.scroll_visible(animate=False)
            await pilot.pause()
            assert btn80.region.height >= 1

    asyncio.run(_drive_ui())


def test_r_be_inc2_purity_and_py311_ast() -> None:
    """R-BE.6a..R-BE.7b: patch_four_base.py C-7 purity (0 textual, 0 #RRGGBB) & Py3.11 AST on all 4 files."""
    for rel in (
        "s19_app/tui/patch_four_base.py",
        "s19_app/tui/definition_bench.py",
        "s19_app/tui/screens_directionb/patch_editor/sheet.py",
        "s19_app/tui/screens_directionb/patch_editor/bench_sheet.py",
        "tests/test_batch_e_inc2_patch_multibyte.py",
    ):
        src = (REPO_ROOT / rel).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=rel, feature_version=(3, 11))
        assert tree is not None
        if rel == "s19_app/tui/patch_four_base.py":
            import re
            assert re.search(r"#[0-9a-fA-F]{6}\b", src) is None, "Raw #RRGGBB forbidden in patch_four_base.py"
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    assert not any(a.name.startswith("textual") for a in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    assert not node.module.startswith("textual")
