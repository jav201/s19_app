"""Inc 1 tests — Pure 4-base transcoder and adaptive V2 sheet geometry (R-PE-V2.1..R-PE-V2.8).

Lazy module import inside each test so pytest collects all 8 cases on the base
commit and each requirement fails RED individually before implementation.
"""
from __future__ import annotations

import ast
import importlib
import re
import struct
from array import array
from pathlib import Path

import pytest
from rich.text import Text

from s19_app.tui.a2l_definition import (
    Definition,
    Encoded,
    EnumEntry,
    Limits,
    encode_definition,
)
from s19_app.tui.definition_bench import BenchState, BenchValues
from s19_app.tui.definition_sheet import StagedOverlay, build_row, preview


def _mod():
    return importlib.import_module("s19_app.tui.patch_four_base")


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


def _linear_uword_def(
    *,
    name: str = "VALUE_0002",
    address: int = 0x14,
    byte_order: str = "little",
    scale: float = 10.0,
    offset: float = 0.0,
) -> Definition:
    return _make_def(
        name=name,
        address=address,
        byte_length=2,
        datatype="UWORD",
        byte_order=byte_order,
        record_layout="RL_U16",
        conversion_type="LINEAR",
        method_name="CM_LINEAR_10",
        coeffs_linear=(scale, offset),
        unit="units",
        limits=Limits(0.0, 655350.0, "0", "655350"),
        decimals=1,
    )


def _float32_def(address: int = 0x20, byte_order: str = "little") -> Definition:
    return _make_def(
        name="LAMBDA_GAIN",
        address=address,
        byte_length=4,
        datatype="FLOAT32_IEEE",
        byte_order=byte_order,
        record_layout="RL_F32",
        conversion_type="IDENTICAL",
        unit="ratio",
        limits=Limits(0.5, 2.0, "0.5", "2.0"),
        decimals=3,
    )


def _ascii_def(address: int = 0x100, length: int = 16) -> Definition:
    return _make_def(
        name="ASCII_0001",
        char_type="ASCII",
        kind="text",
        address=address,
        byte_length=length,
        datatype="UBYTE",
        byte_order="big",
    )


def _enum_def(address: int = 0x30) -> Definition:
    return _make_def(
        name="FAN_MODE",
        kind="enum",
        address=address,
        byte_length=1,
        datatype="UBYTE",
        byte_order="big",
        conversion_type="TAB_VERB",
        enum_table="ET_FAN_MODE",
        enum_entries=(
            EnumEntry(0.0, None, "OFF"),
            EnumEntry(1.0, None, "ECO"),
            EnumEntry(2.0, None, "SPORT"),
        ),
        limits=Limits(0.0, 2.0, "0", "2"),
    )


def _bitmask_def(address: int = 0x40) -> Definition:
    return _make_def(
        name="STATUS_BITS",
        address=address,
        byte_length=2,
        datatype="UWORD",
        byte_order="big",
        bit_mask=0x0FF0,
        bit_mask_text="0x0FF0",
        conversion_type="IDENTICAL",
        limits=Limits(0.0, 255.0, "0", "255"),
    )


def _map_def(address: int = 0x8000) -> Definition:
    return _make_def(
        name="MAP_0001",
        char_type="MAP",
        kind="map",
        address=address,
        byte_length=128,
        datatype="UWORD",
        byte_order="big",
        record_layout="RL_U16",
        conversion_type="IDENTICAL",
        unit="counts",
        element_count=64,
        shape=(8, 8),
        index_mode="COLUMN_DIR",
        limits=Limits(0.0, 65535.0, "0", "65535"),
    )


def _mem(base: int, data: bytes, lead: bytes = b"\x00\x00", trail: bytes = b"\x00\x00") -> dict[int, int]:
    out: dict[int, int] = {}
    for i, b in enumerate(lead):
        if base - len(lead) + i >= 0:
            out[base - len(lead) + i] = b
    for i, b in enumerate(data):
        out[base + i] = b
    for i, b in enumerate(trail):
        out[base + len(data) + i] = b
    return out


# ---------------------------------------------------------------------------
# R-PE-V2.1 — Scalar, float, enum, bit-mask 4-base Before -> After
# ---------------------------------------------------------------------------


def test_r_pe_v2_1_scalar_enum_and_bitmask_four_base_pair():
    """R-PE-V2.1/1: Synchronized 4-base Before -> After on LINEAR u16le, f32le, enum, bit mask."""
    m = _mod()
    # 1. LINEAR u16 little-endian: raw 34719 (9F 87) -> 35000 (B8 88), phys 347190.0 -> 350000.0
    d = _linear_uword_def()
    img = _mem(0x14, struct.pack("<H", 34719))
    ov = StagedOverlay(img, ())
    row = build_row(d, {}, img, ov)
    pv = preview(d, {}, "350000", ov)

    pair = m.four_base_for_row(row, pv)
    assert pair.changed is True
    assert pair.address == 0x14
    assert pair.byte_length == 2
    assert pair.type_tag == "u16 le"
    assert "347190" in pair.phys_before and "350000" in pair.phys_after
    assert pair.dec_before.startswith("34719") and pair.dec_after.startswith("35000")
    assert pair.hex_before == "9F 87" and pair.hex_after == "B8 88"
    assert "\\xb8\\x88" in pair.utf_after
    assert "in limits" in pair.verdict_text

    # Unchanged view has changed == False
    clean_pair = m.four_base_for_row(row, None)
    assert clean_pair.changed is False
    assert clean_pair.hex_before == "9F 87" and clean_pair.hex_after == "9F 87"

    # 2. FLOAT32_IEEE little-endian: 1.0 -> 1.25
    df = _float32_def()
    img_f = _mem(0x20, struct.pack("<f", 1.0))
    ov_f = StagedOverlay(img_f, ())
    row_f = build_row(df, {}, img_f, ov_f)
    pv_f = preview(df, {}, "1.25", ov_f)
    pf = m.four_base_for_row(row_f, pv_f)
    assert pf.changed is True
    assert pf.hex_before == "00 00 80 3F"
    assert pf.hex_after == "00 00 A0 3F"

    # 3. Enum & bit mask
    de = _enum_def()
    img_e = _mem(0x30, b"\x01")
    ov_e = StagedOverlay(img_e, ())
    row_e = build_row(de, {}, img_e, ov_e)
    pv_e = preview(de, {}, "SPORT", ov_e)
    pe = m.four_base_for_row(row_e, pv_e)
    assert pe.changed is True
    assert pe.hex_before == "01" and pe.hex_after == "02"

    db = _bitmask_def()
    img_b = _mem(0x40, b"\x5A\x3C")
    ov_b = StagedOverlay(img_b, ())
    row_b = build_row(db, {}, img_b, ov_b)
    pv_b = preview(db, {}, "64", ov_b)
    pb = m.four_base_for_row(row_b, pv_b)
    assert pb.changed is True
    assert pb.hex_before == "5A 3C" and pb.hex_after == "54 0C"


# ---------------------------------------------------------------------------
# R-PE-V2.2 — ASCII / UTF-8 text 4-base formatting and NUL padding
# ---------------------------------------------------------------------------


def test_r_pe_v2_2_ascii_text_four_base_and_nul_padding():
    """R-PE-V2.2/1: ASCII row reports dec byte list, uppercase hex, and UTF-8 with +NUL count."""
    m = _mod()
    d = _ascii_def(address=0x100, length=16)
    img = _mem(0x100, b"SERIAL=0000\x00\x00\x00\x00\x00")
    ov = StagedOverlay(img, ())
    row = build_row(d, {}, img, ov)
    pv = preview(d, {}, "SERIAL=B103", ov)

    pair = m.four_base_for_row(row, pv)
    assert pair.changed is True
    assert pair.dec_after.startswith("83 69 82 73 65 76")
    assert pair.hex_after.startswith("53 45 52 49 41 4C 3D 42")
    assert '"SERIAL=B103"' in pair.utf_after
    assert "+5 NUL" in pair.utf_after


# ---------------------------------------------------------------------------
# R-PE-V2.3 — Curve / Map / Array bench active cursor cell + COLUMN_DIR runs
# ---------------------------------------------------------------------------


def test_r_pe_v2_3_bench_curve_and_column_dir_map_cursor_cell():
    """R-PE-V2.3/1: MAP cursor cell resolves exact big-endian bytes and COLUMN_DIR byte offset."""
    m = _mod()
    d = _map_def(address=0x8000)
    vals = [41000 + i * 10 for i in range(64)]
    # Cell at (x=5, y=3) -> row-major index 3*8+5 = 29; COLUMN_DIR offset in runs is 0x56
    vals[29] = 41872  # 0xA390
    raw_img = b"".join(struct.pack(">H", v) for v in vals)
    img = _mem(0x8000, raw_img)
    ov = StagedOverlay(img, ())
    row = build_row(d, {}, img, ov)

    # Simulate COLUMN_DIR contiguous run at offset 0x54 containing y2 (A3 85 -> A5 DD) & y3 (A3 90 -> A5 E8)
    runs = ((0x54, b"\xa3\x85\xa3\x90", b"\xa5\xdd\xa5\xe8"),)
    st = BenchState(
        values=BenchValues(array("d", [float(v) for v in vals]), None, frozenset()),
        cursor=(5, 3),
        anchor=(3, 2),
        tool="d",
        edit={(5, 2): "42461", (5, 3): "42472"},
        preview=Encoded(0x8000, raw_img, ()),
        runs=runs,
    )
    pair = m.four_base_for_row(row, None, st)
    assert pair.changed is True
    assert pair.bench_tool == "d"
    assert pair.address == 0x8000 + 0x56  # exact COLUMN_DIR cell offset, NOT 0x8000 + 29*2!
    assert pair.phys_before == "41872 counts"
    assert pair.phys_after == "42472 counts"
    assert pair.dec_before.startswith("41872")
    assert pair.dec_after.startswith("42472")
    assert pair.hex_before == "A3 90"
    assert pair.hex_after == "A5 E8"


# ---------------------------------------------------------------------------
# R-PE-V2.4 — Bidirectional base transcoding (dec, hex, utf -> phys/text)
# ---------------------------------------------------------------------------


def test_r_pe_v2_4_bidirectional_dec_hex_utf_transcoding():
    """R-PE-V2.4/1: dec, hex (LE & BE), utf, and float32 hex convert to exact canonical text."""
    m = _mod()
    # Little-endian UWORD LINEAR 10*raw
    d_le = _linear_uword_def(byte_order="little")
    img_le = _mem(0x14, struct.pack("<H", 34719))
    row_le = build_row(d_le, {}, img_le, StagedOverlay(img_le, ()))

    phys_from_dec, err = m.decode_base_input(row_le, "35000", "dec")
    assert err is None and phys_from_dec == "350000"

    phys_from_hex_le, err = m.decode_base_input(row_le, "B8 88", "hex")
    assert err is None and phys_from_hex_le == "350000"
    enc = encode_definition(d_le, {}, phys_from_hex_le, img_le)
    assert isinstance(enc, Encoded) and enc.data == b"\xb8\x88"

    # Big-endian UWORD LINEAR 10*raw — same bytes B8 88 mean raw 0xB888 = 47240 -> 472400!
    d_be = _linear_uword_def(byte_order="big")
    row_be = build_row(d_be, {}, img_le, StagedOverlay(img_le, ()))
    phys_from_hex_be, err = m.decode_base_input(row_be, "B8 88", "hex")
    assert err is None and phys_from_hex_be == "472400"

    # FLOAT32_IEEE hex -> 1.25
    df = _float32_def()
    img_f = _mem(0x20, struct.pack("<f", 1.0))
    row_f = build_row(df, {}, img_f, StagedOverlay(img_f, ()))
    phys_f, err = m.decode_base_input(row_f, "00 00 A0 3F", "hex")
    assert err is None and float(phys_f) == pytest.approx(1.25)

    # ASCII hex & dec & utf
    da = _ascii_def(length=8)
    img_a = _mem(0x100, b"TEST0000")
    row_a = build_row(da, {}, img_a, StagedOverlay(img_a, ()))
    txt_hx, err = m.decode_base_input(row_a, "41 42 43", "hex")
    assert err is None and txt_hx == "ABC"
    txt_dc, err = m.decode_base_input(row_a, "65 66 67", "dec")
    assert err is None and txt_dc == "ABC"
    txt_u, err = m.decode_base_input(row_a, "HELLO", "utf")
    assert err is None and txt_u == "HELLO"


# ---------------------------------------------------------------------------
# R-PE-V2.5 — Fail-closed hostile input refusal & C-17 scrubbing
# ---------------------------------------------------------------------------


def test_r_pe_v2_5_fail_closed_hostile_and_out_of_bounds_inputs():
    """R-PE-V2.5/1: Invalid hex/dec/utf refuse fail-closed; control chars & Rich markup stay safe."""
    m = _mod()
    d = _linear_uword_def()
    img = _mem(0x14, struct.pack("<H", 34719))
    row = build_row(d, {}, img, StagedOverlay(img, ()))

    # Malformed hex & over-span hex
    _, err = m.decode_base_input(row, "ZZ GG", "hex")
    assert err is not None and len(err) > 0
    _, err = m.decode_base_input(row, "01 02 03", "hex")
    assert err is not None and "2 B" in err

    # Non-integer & out-of-range raw dec for UWORD (0..65535)
    _, err = m.decode_base_input(row, "notanint", "dec")
    assert err is not None
    _, err = m.decode_base_input(row, "70000", "dec")
    assert err is not None
    _, err = m.decode_base_input(row, "-1", "dec")
    assert err is not None

    # Over-span UTF-8
    _, err = m.decode_base_input(row, "ABCD", "utf")
    assert err is not None

    # Hostile ASCII with C0/C1 control chars + Rich markup injection
    da = _ascii_def(length=24)
    hostile_bytes = b"[bold red]X[/]\x1b\x07\x9b\x00\x00\x00\x00\x00\x00\x00"
    img_h = _mem(0x100, hostile_bytes)
    row_h = build_row(da, {}, img_h, StagedOverlay(img_h, ()))
    pair_h = m.four_base_for_row(row_h, None)
    assert "\x1b" not in pair_h.utf_after
    assert "\x07" not in pair_h.utf_after
    assert "\x9b" not in pair_h.utf_after
    assert "[bold red]X[/]" in pair_h.utf_after

    # Over-span UTF-8 on ASCII text refuses cleanly
    _, err = m.decode_base_input(row_h, "A" * 25, "utf")
    assert err is not None


# ---------------------------------------------------------------------------
# R-PE-V2.6 — S19 surrounding memory context (WAS vs NOW)
# ---------------------------------------------------------------------------


def test_r_pe_v2_6_s19_memory_context_was_vs_now_and_unmapped():
    """R-PE-V2.6/1: render_memory_context shows lead/target/trail, -- for gaps, underline on diffs."""
    m = _mod()
    d = _linear_uword_def(address=0x14)
    # Leave lead byte at 0x12 unmapped; map 0x13=0xAA, 0x14..0x15=9F 87, 0x16..0x17=00 55
    img = {0x13: 0xAA, 0x14: 0x9F, 0x15: 0x87, 0x16: 0x00, 0x17: 0x55}
    ov = StagedOverlay(img, ())
    row = build_row(d, {}, img, ov)
    pv = preview(d, {}, "350000", ov)  # -> B8 88
    pair = m.four_base_for_row(row, pv)

    lines = m.render_memory_context(pair, width=42)
    assert len(lines) == 3
    assert all(isinstance(ln, Text) for ln in lines)
    assert "0x00000014" in lines[0].plain and "(2 B)" in lines[0].plain
    assert "-- AA" in lines[1].plain and "9F 87" in lines[1].plain and "00 55" in lines[1].plain
    assert "B8 88" in lines[2].plain
    # Changed bytes on NOW carry underline emphasis
    now_styles = [str(sp.style) for sp in lines[2].spans]
    assert any("underline" in st for st in now_styles)

    # Unchanged pair has no underline span on NOW
    clean_lines = m.render_memory_context(m.four_base_for_row(row, None), width=42)
    assert not any("underline" in str(sp.style) for sp in clean_lines[2].spans)


# ---------------------------------------------------------------------------
# R-PE-V2.7 — Zero-horizontal-scroll V2 column widths & adaptive Limits track
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("view_w", [52, 64, 76, 88, 104, 130])
def test_r_pe_v2_7_v2_widths_header_rows_details_and_adaptive_limits(view_w):
    """R-PE-V2.7/1: V2 header, rows, detail lines, and Limits track never overflow view_w."""
    m = _mod()
    d = _linear_uword_def()
    img = _mem(0x14, struct.pack("<H", 34719))
    ov = StagedOverlay(img, ())
    row = build_row(d, {}, img, ov)
    pv = preview(d, {}, "350000", ov)

    widths = m.fit_v2_widths(view_w)
    hdr = m.v2_header_line(widths)
    rule = m.v2_header_rule(widths)
    rline = m.v2_row_line(row, widths, selected=True, pending="350000", preview=pv)
    dlines = m.v2_detail_lines(row, pv, view_w)

    assert hdr.cell_len <= view_w
    assert rule.cell_len == hdr.cell_len
    assert rline.cell_len == hdr.cell_len
    assert all(dl.cell_len <= view_w for dl in dlines)

    # Adaptive limits: wide uses precision track ├…┤, narrow uses compact lo…hi
    wide_lim = m.adaptive_limits_cell(row, pv, width=22, tone="bold")
    assert wide_lim.cell_len == 22
    assert "├" in wide_lim.plain and "┤" in wide_lim.plain and "●" in wide_lim.plain

    narrow_lim = m.adaptive_limits_cell(row, pv, width=12, tone="bold")
    assert narrow_lim.cell_len == 12
    assert "…" in narrow_lim.plain

    rng = m.compact_range_cell(0.0, 65535.0)
    assert rng.plain == "0 … 65.5k"


# ---------------------------------------------------------------------------
# R-PE-V2.8 — Pure C-7 isolation and zero raw hex color literals
# ---------------------------------------------------------------------------


def test_r_pe_v2_8_pure_c7_isolation_and_zero_raw_hex_literals():
    """R-PE-V2.8/1: s19_app/tui/patch_four_base.py has 0 textual imports and 0 raw #RRGGBB literals."""
    src_path = Path("s19_app/tui/patch_four_base.py")
    assert src_path.exists(), "patch_four_base.py missing"
    source = src_path.read_text(encoding="utf-8")
    tree = ast.parse(source)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("textual"), f"Forbidden textual import: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert not mod.startswith("textual"), f"Forbidden textual import: {mod}"

    hex_re = re.compile(r"#[0-9a-fA-F]{6}\b")
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert not hex_re.search(node.value), f"Raw hex literal forbidden: {node.value!r}"


# ---------------------------------------------------------------------------
# R-PE-V2.15 .. R-PE-V2.22 — Inc 1 Canonical Transcoding, Live Bench & B4
# ---------------------------------------------------------------------------


def _build_cal_a2l(tmp_path: Path) -> tuple[dict, dict[int, int]]:
    """Build realistic A2L + image fixture covering RAT_FUNC, TAB_INTP, TAB_NOINTP,
    BIT_MASK, FLOAT32+LINEAR, VAL_BLK, and CURVE."""
    from s19_app.tui.a2l_parse import parse_a2l_file

    a2l_text = """ASAP2_VERSION 1 71
/begin PROJECT CAL_INC1 ""
  /begin MODULE ECU_CAL ""
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_F32
      FNC_VALUES 1 FLOAT32_IEEE ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_RAT_01 ""
      RAT_FUNC "%6.1" "rpm"
      COEFFS 0 10 0 0 0 1
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_LIN_025 ""
      LINEAR "%6.2" "Nm"
      COEFFS_LINEAR 0.25 0
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_F32_LIN ""
      LINEAR "%6.2" "kPa"
      COEFFS_LINEAR 2.0 1.0
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_IDENT_CNT ""
      IDENTICAL "%6.0" "cnt"
    /end COMPU_METHOD
    /begin COMPU_TAB CT_LUT ""
      TAB_INTP 3
      0 0
      100 50
      200 150
    /end COMPU_TAB
    /begin COMPU_METHOD CM_TAB_INTP ""
      TAB_INTP "%6.1" "deg"
      COMPU_TAB_REF CT_LUT
    /end COMPU_METHOD
    /begin COMPU_TAB CT_NOINTP ""
      TAB_NOINTP 3
      0 0
      10 50
      20 100
    /end COMPU_TAB
    /begin COMPU_METHOD CM_TAB_NOINTP ""
      TAB_NOINTP "%6.1" "mode"
      COMPU_TAB_REF CT_NOINTP
    /end COMPU_METHOD
    /begin CHARACTERISTIC CAL_RPM_LIM "RPM limit"
      VALUE 0x1000 RL_U16 0 CM_RAT_01 0 6500
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_GAIN_LIN "Gain"
      VALUE 0x1020 RL_U16 0 CM_LIN_025 0 1000
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_FLAGS_BM "Config nibble"
      VALUE 0x1030 RL_U16 0 CM_IDENT_CNT 0 15
      BIT_MASK 0x00F0
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_LUT_INTP "Advance LUT"
      VALUE 0x1040 RL_U16 0 CM_TAB_INTP 0 200
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_LUT_NOINTP "Discrete LUT"
      VALUE 0x1044 RL_U16 0 CM_TAB_NOINTP 0 200
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_F32_LIN "Scaled float"
      VALUE 0x1048 RL_F32 0 CM_F32_LIN 0 500
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_BLK_U16 "4-word block"
      VAL_BLK 0x1050 RL_U16 0 CM_IDENT_CNT 0 65535
      MATRIX_DIM 4 1 1
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    a2l_path = tmp_path / "cal_inc1.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")
    a2l_data = parse_a2l_file(a2l_path)
    mem: dict[int, int] = {0x1000 + i: 0 for i in range(0x80)}
    for addr, bs in (
        (0x1000, struct.pack("<H", 1000)),
        (0x1020, struct.pack("<H", 40)),
        (0x1030, struct.pack("<H", 0x1230)),
        (0x1040, struct.pack("<H", 100)),
        (0x1044, struct.pack("<H", 10)),
        (0x1048, struct.pack("<f", 5.0)),
        (0x1050, struct.pack("<4H", 100, 200, 300, 400)),
    ):
        for off, b in enumerate(bs):
            mem[addr + off] = b
    return a2l_data, mem


def test_r_pe_v2_15_canonical_transcoding_rat_func_tab_bitmask_float_linear(tmp_path: Path):
    """R-PE-V2.15/1: Canonical decode/encode across RAT_FUNC, TAB_INTP, TAB_NOINTP, BIT_MASK, FLOAT32+LINEAR."""
    from s19_app.tui.a2l_definition import describe_definition

    m = _mod()
    a2l_data, mem = _build_cal_a2l(tmp_path)
    ov = StagedOverlay(mem, ())

    # 1. RAT_FUNC (B1): DC 05 (raw 1500) -> 150 rpm -> re-encodes to exact DC 05 (NOT 98 3A!)
    d_rat = describe_definition("CAL_RPM_LIM", a2l_data)
    row_rat = build_row(d_rat, a2l_data, mem, ov)
    phys_rat, err = m.decode_base_input(row_rat, "DC 05", "hex", a2l_data=a2l_data)
    assert err is None and float(phys_rat) == pytest.approx(150.0)
    enc_rat = encode_definition(d_rat, a2l_data, phys_rat, mem)
    assert isinstance(enc_rat, Encoded) and enc_rat.data == b"\xdc\x05"
    assert m._pack_scalar(150.0, d_rat, a2l_data=a2l_data) == (0xDC, 0x05)

    # 2. TAB_INTP (B2a): 64 00 (raw 100) -> phys 50 -> re-encodes to exact 64 00 (NOT 96 00!)
    d_ti = describe_definition("CAL_LUT_INTP", a2l_data)
    row_ti = build_row(d_ti, a2l_data, mem, ov)
    phys_ti, err = m.decode_base_input(row_ti, "64 00", "hex", a2l_data=a2l_data)
    assert err is None and float(phys_ti) == pytest.approx(50.0)
    enc_ti = encode_definition(d_ti, a2l_data, phys_ti, mem)
    assert isinstance(enc_ti, Encoded) and enc_ti.data == b"\x64\x00"
    assert m._pack_scalar(50.0, d_ti, a2l_data=a2l_data) == (0x64, 0x00)

    # 3. TAB_NOINTP (B2a): 14 00 (raw 20) -> phys 100 -> re-encodes to exact 14 00
    d_tni = describe_definition("CAL_LUT_NOINTP", a2l_data)
    row_tni = build_row(d_tni, a2l_data, mem, ov)
    phys_tni, err = m.decode_base_input(row_tni, "14 00", "hex", a2l_data=a2l_data)
    assert err is None and float(phys_tni) == pytest.approx(100.0)
    enc_tni = encode_definition(d_tni, a2l_data, phys_tni, mem)
    assert isinstance(enc_tni, Encoded) and enc_tni.data == b"\x14\x00"

    # 4. BIT_MASK (B2b): 50 12 (word 0x1250, mask 0x00F0) -> field 5; dec "5" -> "5"
    d_bm = describe_definition("CAL_FLAGS_BM", a2l_data)
    row_bm = build_row(d_bm, a2l_data, mem, ov)
    phys_bm, err = m.decode_base_input(row_bm, "50 12", "hex", a2l_data=a2l_data)
    assert err is None and phys_bm == "5"
    enc_bm = encode_definition(d_bm, a2l_data, phys_bm, mem)
    assert isinstance(enc_bm, Encoded) and enc_bm.data == b"\x50\x12"
    phys_bm_dec, err = m.decode_base_input(row_bm, "5", "dec", a2l_data=a2l_data)
    assert err is None and phys_bm_dec == "5"

    # 5. FLOAT32_IEEE + LINEAR (B2c): 00 00 A0 40 (raw 5.0) -> phys 11 -> re-encodes to 00 00 A0 40
    d_fl = describe_definition("CAL_F32_LIN", a2l_data)
    row_fl = build_row(d_fl, a2l_data, mem, ov)
    phys_fl, err = m.decode_base_input(row_fl, "00 00 A0 40", "hex", a2l_data=a2l_data)
    assert err is None and float(phys_fl) == pytest.approx(11.0)
    enc_fl = encode_definition(d_fl, a2l_data, phys_fl, mem)
    assert isinstance(enc_fl, Encoded) and enc_fl.data == b"\x00\x00\xa0\x40"
    assert m._pack_scalar(11.0, d_fl, a2l_data=a2l_data) == (0x00, 0x00, 0xA0, 0x40)

    # 6. FLOAT16_IEEE + LINEAR round-trip and overflow (T-5)
    from dataclasses import replace as _replace
    d_f16 = _replace(d_fl, datatype="FLOAT16_IEEE", byte_length=2)
    packed_f16 = m._pack_scalar(11.0, d_f16, a2l_data=a2l_data)
    assert packed_f16 == tuple(struct.pack("<e", 5.0))
    assert m._pack_scalar(200000.0, d_f16, a2l_data=a2l_data) == (None, None)


def test_r_pe_v2_16_logical_hex_word_vs_wire_bytes_le_and_be(tmp_path: Path):
    """R-PE-V2.16/1: 0x logical word decodes MSB-first in parameter byte order; pair exposes hex_word."""
    from s19_app.tui.a2l_definition import describe_definition

    m = _mod()
    a2l_data, mem = _build_cal_a2l(tmp_path)
    ov = StagedOverlay(mem, ())

    # Little-endian UWORD LINEAR 0.25: 0x0028 -> raw 40 -> phys 10 (wire 28 00), wire "00 28" -> raw 10240 -> phys 2560
    d_le = describe_definition("CAL_GAIN_LIN", a2l_data)
    row_le = build_row(d_le, a2l_data, mem, ov)
    phys_word, err = m.decode_base_input(row_le, "0x0028", "hex", a2l_data=a2l_data)
    assert err is None and float(phys_word) == pytest.approx(10.0)
    phys_wire, err = m.decode_base_input(row_le, "00 28", "hex", a2l_data=a2l_data)
    assert err is None and float(phys_wire) == pytest.approx(2560.0)
    pair_le = m.four_base_for_row(row_le, None, a2l_data=a2l_data)
    assert getattr(pair_le, "hex_word", "") == "0x0028"

    # Big-endian UWORD LINEAR 10*raw: 0x0028 -> raw 40 -> phys 400 (wire 00 28)
    d_be = _linear_uword_def(byte_order="big")
    img_be = _mem(0x14, struct.pack(">H", 0x0028))
    row_be = build_row(d_be, {}, img_be, StagedOverlay(img_be, ()))
    phys_be_word, err = m.decode_base_input(row_be, "0x0028", "hex")
    assert err is None and float(phys_be_word) == pytest.approx(400.0)
    pair_be = m.four_base_for_row(row_be, None)
    assert getattr(pair_be, "hex_word", "") == "0x0028"

    # Bench row 0x logical word: CAL_BLK_U16 UWORD LE "0x01F4" -> ["500"] (not LE-swapped 62465!)
    d_blk = describe_definition("CAL_BLK_U16", a2l_data)
    row_blk = build_row(d_blk, a2l_data, mem, ov)
    ops_blk, err = m.decode_bench_base_input(row_blk, "0x01F4", "hex", 0, 4, a2l_data=a2l_data)
    assert err is None and ops_blk == ["500"]


def test_r_pe_v2_17_snap_candidate_precision_non_integral_and_tab_nointp(tmp_path: Path):
    """R-PE-V2.17/1: snap_candidate_for_refusal resolves non-integral, precision, and nearest-distance TAB_NOINTP."""
    from s19_app.tui.a2l_definition import Refusal, describe_definition

    m = _mod()
    snap_fn = getattr(m, "snap_candidate_for_refusal", None)
    assert snap_fn is not None, "snap_candidate_for_refusal missing"
    a2l_data, mem = _build_cal_a2l(tmp_path)
    ov = StagedOverlay(mem, ())

    # 1. Non-integral LINEAR (CAL_GAIN_LIN 0.25): 10.1 -> 10.00
    d_lin = describe_definition("CAL_GAIN_LIN", a2l_data)
    ref_lin = encode_definition(d_lin, a2l_data, "10.1", mem)
    assert isinstance(ref_lin, Refusal) and ref_lin.code == "A2L-DEF-ENCODE"
    cand_lin = snap_fn(d_lin, ref_lin, a2l_data, mem)
    assert cand_lin is not None and float(cand_lin) == pytest.approx(10.0)
    assert isinstance(encode_definition(d_lin, a2l_data, cand_lin, mem), Encoded)

    # 2. Non-integral RAT_FUNC (CAL_RPM_LIM /10): 100.04 -> 100.0
    d_rat = describe_definition("CAL_RPM_LIM", a2l_data)
    ref_rat = encode_definition(d_rat, a2l_data, "100.04", mem)
    assert isinstance(ref_rat, Refusal)
    cand_rat = snap_fn(d_rat, ref_rat, a2l_data, mem)
    assert cand_rat is not None and float(cand_rat) == pytest.approx(100.0)
    assert isinstance(encode_definition(d_rat, a2l_data, cand_rat, mem), Encoded)

    # 3. A2L-DEF-PRECISION (CAL_LUT_INTP): 75.3 -> 75.0
    d_ti = describe_definition("CAL_LUT_INTP", a2l_data)
    ref_ti = encode_definition(d_ti, a2l_data, "75.3", mem)
    assert isinstance(ref_ti, Refusal) and ref_ti.code == "A2L-DEF-PRECISION"
    cand_ti = snap_fn(d_ti, ref_ti, a2l_data, mem)
    assert cand_ti == "75.0"
    assert isinstance(encode_definition(d_ti, a2l_data, cand_ti, mem), Encoded)

    # 4. TAB_NOINTP nearest distance (NOT ascending first): 40 on {0, 50, 100} -> 50.0 (dist 10 < dist 40)
    d_tni = describe_definition("CAL_LUT_NOINTP", a2l_data)
    ref_tni = encode_definition(d_tni, a2l_data, "40", mem)
    assert isinstance(ref_tni, Refusal) and ref_tni.code == "A2L-DEF-ENCODE"
    cand_tni = snap_fn(d_tni, ref_tni, a2l_data, mem)
    assert cand_tni is not None and float(cand_tni) == pytest.approx(50.0)
    assert isinstance(encode_definition(d_tni, a2l_data, cand_tni, mem), Encoded)

    # 5. Limits refusal returns None (must NOT silently clamp out-of-limits); shared_with returns None
    ref_lim = encode_definition(d_lin, a2l_data, "9999", mem)
    assert isinstance(ref_lim, Refusal) and ref_lim.code == "A2L-DEF-LIMITS"
    assert snap_fn(d_lin, ref_lim, a2l_data, mem) is None
    from dataclasses import replace as _replace
    assert snap_fn(_replace(d_lin, shared_with="OTHER_SYM"), ref_lin, a2l_data, mem) is None

    # 6. FourBasePair exposes snap_candidate for refused scalar preview
    row_lin = build_row(d_lin, a2l_data, mem, ov)
    pv_lin = preview(d_lin, a2l_data, "10.1", ov)
    pair_lin = m.four_base_for_row(row_lin, pv_lin, a2l_data=a2l_data)
    assert getattr(pair_lin, "snap_candidate", None) is not None
    assert float(pair_lin.snap_candidate) == pytest.approx(10.0)


def test_r_pe_v2_18_fail_closed_hostile_inputs_and_bitmask_guard(tmp_path: Path):
    """R-PE-V2.18/1: Hostile 0x syntax/overflow, BIT_MASK non-mask bits, Unicode/long dec, NaN bytes refused."""
    from s19_app.tui.a2l_definition import describe_definition

    m = _mod()
    a2l_data, mem = _build_cal_a2l(tmp_path)
    ov = StagedOverlay(mem, ())

    d_lin = describe_definition("CAL_GAIN_LIN", a2l_data)
    row_lin = build_row(d_lin, a2l_data, mem, ov)
    # Over-width (including leading-zero 0x00001 that fits int.to_bytes), empty, multi-token 0x logical hex
    for bad_hex in ("0x12345", "0x00001", "0x", "0x28 0x00", "0xZZ"):
        _, err = m.decode_base_input(row_lin, bad_hex, "hex", a2l_data=a2l_data)
        assert err is not None, f"expected refusal for {bad_hex!r}"

    # Malformed / refused definitions (datatype=None, bit_mask=0) fail closed without crashing (F-14)
    from dataclasses import replace as _replace
    from s19_app.tui.a2l_definition import Refusal as _Refusal
    d_bad_dt = _replace(d_lin, datatype=None, refusal=_Refusal("A2L-DEF-LAYOUT", "missing FNC_VALUES"))
    row_bad_dt = build_row(d_bad_dt, a2l_data, mem, ov)
    _, err_dt = m.decode_base_input(row_bad_dt, "64 00", "hex", a2l_data=a2l_data)
    assert err_dt is not None
    _, err_bdt = m.decode_bench_base_input(row_bad_dt, "64 00", "hex", 0, 1, a2l_data=a2l_data)
    assert err_bdt is not None
    d_bm0 = _replace(d_lin, bit_mask=0, bit_mask_text="0x0")
    row_bm0 = build_row(d_bm0, a2l_data, mem, ov)
    _, err_bm0 = m.decode_base_input(row_bm0, "5", "dec", a2l_data=a2l_data)
    assert err_bm0 is not None
    assert m.snap_candidate_for_refusal(d_bm0, encode_definition(d_lin, a2l_data, "10.1", mem), a2l_data, mem) is None

    # Unicode digits, underscore separators, and >20-digit bignum decimal
    for bad_dec in ("1_000", "١٢٣", "9" * 40):
        _, err = m.decode_base_input(row_lin, bad_dec, "dec", a2l_data=a2l_data)
        assert err is not None, f"expected refusal for {bad_dec!r}"

    # BIT_MASK: non-fitting decimal & hex modifying non-mask bits (image 30 12 -> 0x1230, mask 0x00F0)
    d_bm = describe_definition("CAL_FLAGS_BM", a2l_data)
    row_bm = build_row(d_bm, a2l_data, mem, ov)
    _, err_bm_dec = m.decode_base_input(row_bm, "16", "dec", a2l_data=a2l_data)
    assert err_bm_dec is not None
    _, err_bm_hex = m.decode_base_input(row_bm, "54 12", "hex", a2l_data=a2l_data)
    assert err_bm_hex is not None and "BIT_MASK" in err_bm_hex

    # Non-finite IEEE754 bytes (NaN)
    d_fl = describe_definition("CAL_F32_LIN", a2l_data)
    row_fl = build_row(d_fl, a2l_data, mem, ov)
    _, err_nan = m.decode_base_input(row_fl, "00 00 C0 7F", "hex", a2l_data=a2l_data)
    assert err_nan is not None

    # Bench over-width 0x logical hex refuses fail-closed
    d_blk = describe_definition("CAL_BLK_U16", a2l_data)
    row_blk = build_row(d_blk, a2l_data, mem, ov)
    _, err_b0x = m.decode_bench_base_input(row_blk, "0x12345", "hex", 0, 4, a2l_data=a2l_data)
    assert err_b0x is not None

    # Control characters & oversized token in error message scrubbed & bounded (C-17)
    da = _ascii_def(length=8)
    row_a = build_row(da, {}, _mem(0x100, b"TEST0000"), StagedOverlay({}, ()))
    _, err_ctrl = m.decode_base_input(row_a, "\x1b[31m" + "A" * 400, "dec")
    assert err_ctrl is not None and "\x1b" not in err_ctrl and len(err_ctrl) <= 320


def test_r_pe_v2_19_bench_live_draft_updates_four_base_before_enter(tmp_path: Path):
    """R-PE-V2.19/1: four_base_for_row with live_draft updates Set, +Delta, and x% previews before Enter."""
    from s19_app.tui.a2l_definition import describe_definition

    m = _mod()
    a2l_data, mem = _build_cal_a2l(tmp_path)
    ov = StagedOverlay(mem, ())
    d_blk = describe_definition("CAL_BLK_U16", a2l_data)
    row_blk = build_row(d_blk, a2l_data, mem, ov)
    vals = BenchValues(array("d", [100.0, 200.0, 300.0, 400.0]), None, frozenset())

    # Set tool live draft "500" -> F4 01, Word 0x01F4, editing verdict
    st_s = BenchState(values=vals, staged=vals, focus=True, cursor=(0, 0), anchor=(0, 0), tool="s")
    pair_s = m.four_base_for_row(row_blk, None, st_s, live_draft="500", a2l_data=a2l_data)
    assert pair_s.changed is True
    assert pair_s.hex_after == "F4 01"
    assert pair_s.after_bytes == (0xF4, 0x01)
    assert pair_s.hex_word == "0x01F4"
    assert "editing" in pair_s.verdict_text.lower()

    # +Delta tool live draft "-20" on orig 100 -> 80 (50 00), NOT refused as negative UWORD!
    st_d = BenchState(values=vals, staged=vals, focus=True, cursor=(0, 0), anchor=(0, 0), tool="d")
    pair_d = m.four_base_for_row(row_blk, None, st_d, live_draft="-20", a2l_data=a2l_data)
    assert pair_d.is_refused is False
    assert pair_d.hex_after == "50 00"

    # x% tool live draft "50" on orig 100 -> 150 (96 00)
    st_p = BenchState(values=vals, staged=vals, focus=True, cursor=(0, 0), anchor=(0, 0), tool="p")
    pair_p = m.four_base_for_row(row_blk, None, st_p, live_draft="50", a2l_data=a2l_data)
    assert pair_p.is_refused is False
    assert pair_p.hex_after == "96 00"


def test_r_pe_v2_20_interpolate_and_smooth_overlay_bench_edits(tmp_path: Path):
    """R-PE-V2.20/1: Interpolate & Smooth use edited bench cells; invalid edit refuses; +Delta keeps image baseline."""
    from s19_app.tui import definition_bench as db
    from s19_app.tui.a2l_definition import describe_definition

    a2l_data, mem = _build_cal_a2l(tmp_path)
    d_blk = describe_definition("CAL_BLK_U16", a2l_data)
    grid = db.bench_grid(d_blk)
    vals = BenchValues(array("d", [100.0, 200.0, 300.0, 400.0]), None, frozenset())

    # Interpolate over edited endpoints [0]=500, [3]=800 -> [1]=600, [2]=700 (fixes B4!)
    st_i = BenchState(
        values=vals,
        staged=vals,
        focus=True,
        cursor=(0, 0),
        anchor=(3, 0),
        tool="i",
        edit={(0,): "500", (3,): "800"},
    )
    after_i = db.apply_tool(d_blk, st_i, grid, vals, "")
    assert after_i.status is None
    assert dict(after_i.edit) == {(0,): "500", (1,): "600", (2,): "700", (3,): "800"}

    # Smooth over edited endpoints [0]=300, [1]=200(orig), [2]=700 -> [1]=400
    st_m = BenchState(
        values=vals,
        staged=vals,
        focus=True,
        cursor=(0, 0),
        anchor=(2, 0),
        tool="m",
        edit={(0,): "300", (2,): "700"},
    )
    after_m = db.apply_tool(d_blk, st_m, grid, vals, "")
    assert after_m.status is None
    assert after_m.edit[(1,)] == "400"

    # Invalid edited text inside selection refuses fail-closed
    st_bad = BenchState(
        values=vals,
        staged=vals,
        focus=True,
        cursor=(0, 0),
        anchor=(3, 0),
        tool="i",
        edit={(0,): "not_a_number", (3,): "800"},
    )
    after_bad = db.apply_tool(d_blk, st_bad, grid, vals, "")
    assert after_bad.status is not None and dict(after_bad.edit) == dict(st_bad.edit)

    # +Delta and x% preserve image-baseline contract (R-PE-BENCH.51/.58): 100 + 50 = 150, 100 * 1.5 = 150
    st_d = BenchState(
        values=vals,
        staged=vals,
        focus=True,
        cursor=(0, 0),
        anchor=(0, 0),
        tool="d",
        edit={(0,): "500"},
    )
    after_d = db.apply_tool(d_blk, st_d, grid, vals, "50")
    assert after_d.edit[(0,)] == "150"
    st_p = BenchState(
        values=vals,
        staged=vals,
        focus=True,
        cursor=(0, 0),
        anchor=(0, 0),
        tool="p",
        edit={(0,): "500"},
    )
    after_p = db.apply_tool(d_blk, st_p, grid, vals, "50")
    assert after_p.edit[(0,)] == "150"

    # 2D map overlay + safe skip of ("X", k) axis keys (future inc-5 compatibility)
    d_map = _map_def(address=0x8000)
    map_grid = db.bench_grid(d_map)
    map_vals = BenchValues(array("d", [float(i * 10) for i in range(64)]), None, frozenset())
    st_map = BenchState(
        values=map_vals,
        staged=map_vals,
        focus=True,
        cursor=(0, 0),
        anchor=(2, 0),
        tool="i",
        edit={(0, 0): "100", (2, 0): "300", ("X", 0): "999"},
    )
    after_map = db.apply_tool(d_map, st_map, map_grid, map_vals, "")
    assert after_map.status is None and after_map.edit[(1, 0)] == "200"


def test_r_pe_v2_22_c7_purity_and_zero_new_raw_hex_literals():
    """R-PE-V2.22/2: patch_four_base has 0 Textual imports/raw hex; definition_bench has 0 Textual/new hex."""
    hex_re = re.compile(r"#[0-9a-fA-F]{6}\b")
    allowed_bench_hex = {"#ffffff", "#101828", "#1c2438", "#91abec"}
    for rel, allowed in (
        ("s19_app/tui/patch_four_base.py", set()),
        ("s19_app/tui/definition_bench.py", allowed_bench_hex),
    ):
        source = Path(rel).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("textual"), f"Forbidden textual import in {rel}"
            elif isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith("textual"), f"Forbidden textual import in {rel}"
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                for lit in hex_re.findall(node.value):
                    assert lit.lower() in allowed, f"Forbidden new raw hex {lit!r} in {rel}"


# ===========================================================================
# Track 3 inc-3 — Pure C-7 Multi-Byte Raw Target Packer (R-PE-V2.30..31)
# ===========================================================================


def test_r_pe_v2_30_pure_raw_packer_kinds_endian_slices_and_purity():
    """R-PE-V2.30/1: All 6 payload kinds in LE and BE produce exact wire bytes, canonical 0x address,
    word_hex, 16-byte WAS/NOW slices, 0 Textual imports, and 0 raw hex colour literals."""
    from s19_app.tui import patch_raw_packer as prp

    # C-7 purity & 0 raw hex literals (including comments!)
    source = Path("s19_app/tui/patch_raw_packer.py").read_text(encoding="utf-8")
    assert not re.search(r"#[0-9a-fA-F]{6}\b", source), "Raw hex literal found in patch_raw_packer.py"
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("textual")
        elif isinstance(node, ast.ImportFrom):
            assert not (node.module or "").startswith("textual")

    mem = {0x1000 + i: i for i in range(32)}

    # 1. raw (spaced & continuous, canonical address from decimal & hex)
    r_raw = prp.pack_raw_target("0x1000", "de ad be ef", "raw", "little", mem)
    assert r_raw.ok and r_raw.address == 0x1000 and r_raw.address_text == "0x1000"
    assert r_raw.packed == (0xDE, 0xAD, 0xBE, 0xEF) and r_raw.bytes_hex == "DE AD BE EF"
    assert r_raw.in_image_count == 4 and r_raw.out_of_range is False
    assert "0x1000" in r_raw.was_slice.plain and "DE AD BE EF" in r_raw.now_slice.plain
    r_dec_addr = prp.pack_raw_target("4096", "0xCAFE", "raw", "little", mem)
    assert r_dec_addr.ok and r_dec_addr.address_text == "0x1000" and r_dec_addr.bytes_hex == "CA FE"

    # 2. u8
    r_u8 = prp.pack_raw_target("0x1000", "255", "u8", "little", mem)
    assert r_u8.ok and r_u8.bytes_hex == "FF" and r_u8.word_hex == ""

    # 3. u16 LE vs BE (decimal and 0x logical word)
    r_u16_le = prp.pack_raw_target("0x1000", "500", "u16", "little", mem)
    r_u16_be = prp.pack_raw_target("0x1000", "500", "u16", "big", mem)
    assert r_u16_le.ok and r_u16_le.bytes_hex == "F4 01" and r_u16_le.word_hex == "0x01F4"
    assert r_u16_be.ok and r_u16_be.bytes_hex == "01 F4" and r_u16_be.word_hex == "0x01F4"
    r_u16_hx = prp.pack_raw_target("0x1000", "0x1F4", "u16", "little", mem)
    assert r_u16_hx.ok and r_u16_hx.bytes_hex == "F4 01"

    # 4. u32 LE vs BE
    r_u32_le = prp.pack_raw_target("0x1000", "0x12345678", "u32", "little", mem)
    r_u32_be = prp.pack_raw_target("0x1000", "0x12345678", "u32", "big", mem)
    assert r_u32_le.ok and r_u32_le.bytes_hex == "78 56 34 12" and r_u32_le.word_hex == "0x12345678"
    assert r_u32_be.ok and r_u32_be.bytes_hex == "12 34 56 78" and r_u32_be.word_hex == "0x12345678"

    # 5. f32 LE vs BE + -0.0 and finite subnormal 0x00000001
    r_f32_le = prp.pack_raw_target("0x1000", "1.5", "f32", "little", mem)
    r_f32_be = prp.pack_raw_target("0x1000", "1.5", "f32", "big", mem)
    assert r_f32_le.ok and r_f32_le.bytes_hex == "00 00 C0 3F" and r_f32_le.word_hex == "0x3FC00000"
    assert r_f32_be.ok and r_f32_be.bytes_hex == "3F C0 00 00" and r_f32_be.word_hex == "0x3FC00000"
    assert prp.pack_raw_target("0x1000", "-0.0", "f32", "little", mem).ok
    assert prp.pack_raw_target("0x1000", "0x00000001", "f32", "little", mem).ok

    # 6. utf8 preserving intentional spaces
    r_utf = prp.pack_raw_target("0x1000", " A1 ", "utf8", "little", mem)
    assert r_utf.ok and r_utf.bytes_hex == "20 41 31 20"

    # Unaligned 16-byte row alignment & 2-row cross-boundary slice (F-13)
    mem_ext = {0x1000 + i: i for i in range(32)}
    r_unaligned = prp.pack_raw_target("0x1005", "AA BB", "raw", "little", mem_ext)
    assert r_unaligned.ok and r_unaligned.was_slice.plain.startswith("0x1000 WAS ")
    assert "0x1000 NOW " in r_unaligned.now_slice.plain and "AA BB" in r_unaligned.now_slice.plain
    r_cross = prp.pack_raw_target("0x100E", "DE AD BE EF", "raw", "little", mem_ext)
    assert r_cross.ok and len(r_cross.was_slice.plain.splitlines()) == 2
    assert "0x1000 WAS " in r_cross.was_slice.plain and "0x1010 WAS " in r_cross.was_slice.plain
    assert "DE AD" in r_cross.now_slice.plain and "BE EF" in r_cross.now_slice.plain

    # Reload helper
    assert prp.format_raw_entry_reload(0x1000, (0xDE, 0xAD, 0xBE, 0xEF)) == ("0x1000", "DE AD BE EF")


def test_r_pe_v2_31_raw_packer_fail_closed_hostile_and_out_of_range():
    """R-PE-V2.31/1: Fail-closed refusal on all 6 hostile classes plus out-of-range flagging."""
    from s19_app.tui import patch_raw_packer as prp

    mem = {0x1000 + i: i for i in range(16)}

    # 1. Invalid / non-ASCII / overflowing addresses & 32-bit span end overflow (F-5)
    for bad_addr in ("", "-1", "0xZZ", "0x100000000", "\uff11\uff10", "0x" + "F" * 40):
        res = prp.pack_raw_target(bad_addr, "AA", "raw", "little", mem)
        assert not res.ok and res.error is not None, (bad_addr, res)
    res_span = prp.pack_raw_target("0xFFFFFFFE", "DE AD BE EF", "raw", "little", mem)
    assert not res_span.ok and res_span.error is not None

    # 2. Malformed / odd-nibble / comma hex in raw
    for bad_raw in ("", "ABC", "DE,AD", "GG", "0x123", "\uff11\uff12"):
        res = prp.pack_raw_target("0x1000", bad_raw, "raw", "little", mem)
        assert not res.ok and res.error is not None, (bad_raw, res)

    # 3. Out-of-range / non-ASCII integers
    for kind, bad_int in (
        ("u8", "256"), ("u8", "-1"), ("u16", "70000"), ("u32", "0x100000000"), ("u16", "\uff11\uff12")
    ):
        res = prp.pack_raw_target("0x1000", bad_int, kind, "little", mem)
        assert not res.ok and res.error is not None, (kind, bad_int, res)

    # 4. Non-finite / overflowing f32 and non-finite 0x IEEE754 patterns (F-5)
    for bad_f32 in ("nan", "inf", "-inf", "1e39", "-1e39", "0x7FC00000", "0x7F800000", "0xFF800000", "\uff11.5"):
        res = prp.pack_raw_target("0x1000", bad_f32, "f32", "little", mem)
        assert not res.ok and res.error is not None, (bad_f32, res)

    # 5. Empty / control-char / DEL / lone surrogate utf8
    for bad_utf in ("", "a\tb", "a\nb", "a\x00b", "a\x7fb", "a\x85b", "bad\ud800"):
        res = prp.pack_raw_target("0x1000", bad_utf, "utf8", "little", mem)
        assert not res.ok and res.error is not None, (bad_utf, res)

    # 6. Payload cap (>256 bytes) & bad kind/endian & C-17 scrubbed error
    res_big = prp.pack_raw_target("0x1000", "AA " * 257, "raw", "little", mem)
    assert not res_big.ok and res_big.error is not None
    res_big_utf = prp.pack_raw_target("0x1000", "A" * 257, "utf8", "little", mem)
    assert not res_big_utf.ok and res_big_utf.error is not None
    res_kind = prp.pack_raw_target("0x1000", "AA", "i64", "little", mem)
    assert not res_kind.ok and res_kind.error is not None
    res_end = prp.pack_raw_target("0x1000", "500", "u16", "middle", mem)
    assert not res_end.ok and res_end.error is not None
    res_mark = prp.pack_raw_target("[red]bad[/red]\x1b[31m", "AA", "raw", "little", mem)
    assert not res_mark.ok and res_mark.error is not None and "\x1b" not in res_mark.error

    # Out-of-range flag on valid address outside loaded image
    res_oor = prp.pack_raw_target("0x9000", "DE AD", "raw", "little", mem)
    assert res_oor.ok and res_oor.out_of_range is True and res_oor.in_image_count == 0
    assert "--" in res_oor.was_slice.plain


# ===========================================================================
# Track 3 inc-4 — Pure 2D Bench Paste Parser (R-PE-V2.36..37)
# ===========================================================================


def test_r_pe_v2_36_parse_and_apply_2d_paste_tsv_csv_hex_and_purity():
    """R-PE-V2.36/1: Pure 2D paste parser supports TSV, CSV, and spaced hex bytes / 0x words across
    VAL_BLK, CURVE, ROW_DIR and COLUMN_DIR MAPs with lossless canonical LINEAR/RAT_FUNC decode,
    selection-bounded placement, max finite delta, atomic single-step undo, C-7 purity, and 0 raw hex."""
    import ast
    import re
    from array import array
    from pathlib import Path
    from s19_app.tui import definition_bench as db
    from s19_app.tui.a2l_definition import Definition, Limits, encode_definition

    # C-7 purity & 0 raw hex check on definition_bench.py
    src_path = Path(db.__file__)
    src_text = src_path.read_text(encoding="utf-8")
    tree = ast.parse(src_text)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("textual"), alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("textual"), node.module
    inc4_src = src_text[src_text.index("Track 3 inc-4"):]
    assert not re.search(r"#[0-9a-fA-F]{6}\b", inc4_src), "New raw hex literal in definition_bench.py"

    def _map_def(index_mode: str = "ROW_DIR", **kw) -> Definition:
        base = dict(
            name="CAL_IGN_MAP",
            section="CHARACTERISTIC",
            char_type="MAP",
            kind="map",
            address=0x1080,
            byte_length=12,
            datatype="UWORD",
            byte_order="little",
            bit_mask=None,
            bit_mask_text=None,
            conversion_type="IDENTICAL",
            method_name=None,
            display_format="%6.0",
            decimals=0,
            unit="cnt",
            limits=Limits(0.0, 65535.0, "0", "65535"),
            extended_limits=None,
            enum_table=None,
            enum_entries=(),
            default_text=None,
            coeffs_linear=None,
            coeffs=None,
            compu_tab_ref=None,
            shared_with=None,
            refusal=None,
            shape=(3, 2),
            element_count=6,
            index_mode=index_mode,
            values_offset=0,
            record_layout="RL_MAP_U16",
            axes=(),
        )
        base.update(kw)
        return Definition(**base)

    # 1. 3x2 TSV paste on ROW_DIR and COLUMN_DIR maps (positions are always (col, row), never transposed!)
    for idx_mode in ("ROW_DIR", "COLUMN_DIR"):
        mdef = _map_def(index_mode=idx_mode)
        grid = db.bench_grid(mdef)
        vals = db.BenchValues(array("d", [10, 20, 30, 40, 50, 60]), None, frozenset())
        st = db.BenchState(cursor=(0, 0), anchor=(0, 0), focus=True, values=vals)
        plan = db.parse_2d_paste("100\t200\t300\n400\t500\t600\n", "phys", mdef, grid, vals, st)
        assert plan.ok and (plan.cols, plan.rows, plan.cell_count) == (3, 2, 6), plan
        assert plan.origin == (0, 0) and plan.max_delta == 540.0, plan
        upd = dict(plan.updates)
        assert upd == {
            (0, 0): "100", (1, 0): "200", (2, 0): "300",
            (0, 1): "400", (1, 1): "500", (2, 1): "600",
        }, (idx_mode, upd)
        applied = db.apply_2d_paste(mdef, st, grid, vals, plan)
        assert dict(applied.edit) == upd
        undone = db.undo(applied)
        assert dict(undone.edit) == {}

    # 2. CSV paste onto reverse-dragged multi-cell selection (origin = top-left (1, 0))
    mdef = _map_def()
    grid = db.bench_grid(mdef)
    vals = db.BenchValues(array("d", [10, 20, 30, 40, 50, 60]), None, frozenset())
    st_sel = db.BenchState(cursor=(1, 1), anchor=(2, 0), focus=True, values=vals)
    plan_csv = db.parse_2d_paste("25, 35\n55, 65", "phys", mdef, grid, vals, st_sel)
    assert plan_csv.ok and plan_csv.target_matches_selection is True and plan_csv.origin == (1, 0)
    assert dict(plan_csv.updates) == {(1, 0): "25", (2, 0): "35", (1, 1): "55", (2, 1): "65"}

    # 3. Spaced hex bytes AND 0x logical words with lossless LINEAR (a=0.03, decimals=1) & RAT_FUNC (F-3)
    lin_def = _map_def(
        conversion_type="LINEAR",
        method_name="NO_COMPU_METHOD",
        coeffs_linear=(0.03, 0.0),
        decimals=1,
        limits=Limits(0.0, 100.0, "0", "100"),
    )
    lin_vals = db.BenchValues(array("d", [0.0] * 6), None, frozenset())
    st_lin = db.BenchState(cursor=(0, 0), anchor=(0, 0), focus=True, values=lin_vals)
    plan_hex_b = db.parse_2d_paste("01 00 03 00\n05 00 0A 00", "hex", lin_def, grid, lin_vals, st_lin)
    assert plan_hex_b.ok and (plan_hex_b.cols, plan_hex_b.rows) == (2, 2), plan_hex_b
    upd_hex = dict(plan_hex_b.updates)
    # Lossless canonical text must round-trip raw 0x0001 and 0x0003 back through encode_definition!
    scalar_d = db._scalar_paste_def(lin_def, 2)
    enc1 = encode_definition(scalar_d, {}, upd_hex[(0, 0)], {0: 0, 1: 0})
    enc3 = encode_definition(scalar_d, {}, upd_hex[(1, 0)], {0: 0, 1: 0})
    assert getattr(enc1, "data", None) == b"\x01\x00", (upd_hex[(0, 0)], enc1)
    assert getattr(enc3, "data", None) == b"\x03\x00", (upd_hex[(1, 0)], enc3)

    # Space-separated 0x logical words in hex mode (F-6)
    plan_hex_w = db.parse_2d_paste("0x0064 0x00C8\n0x012C 0x0190", "hex", mdef, grid, vals, st)
    assert plan_hex_w.ok and dict(plan_hex_w.updates) == {
        (0, 0): "100", (1, 0): "200", (0, 1): "300", (1, 1): "400"
    }

    # RAT_FUNC with method_name="NO_COMPU_METHOD" (F-3)
    rat_def = _map_def(
        conversion_type="RAT_FUNC",
        method_name="NO_COMPU_METHOD",
        coeffs=(0.0, 10.0, 0.0, 0.0, 0.0, 1.0),
        decimals=1,
    )
    plan_rat = db.parse_2d_paste("64 00\tC8 00", "hex", rat_def, grid, vals, st)
    assert plan_rat.ok and dict(plan_rat.updates) == {(0, 0): "10", (1, 0): "20"}, plan_rat

    # 4. VAL_BLK (flat layout), CURVE (chart mode), BE hex, BIT_MASK, TAB_VERB valid hex (F-12), FLOAT64 bit-exact (F-15)
    from s19_app.tui.a2l_definition import EnumEntry
    vb_def = _map_def(char_type="VAL_BLK", kind="array", shape=(4,), element_count=4, byte_length=8, index_mode=None)
    vb_grid = db.bench_grid(vb_def)
    vb_vals = db.BenchValues(array("d", [10, 20, 30, 40]), None, frozenset())
    vb_st = db.BenchState(cursor=(0, 0), anchor=(0, 0), focus=True, values=vb_vals)
    p_vb = db.parse_2d_paste("100\t200\t300\t400", "phys", vb_def, vb_grid, vb_vals, vb_st)
    assert p_vb.ok and dict(p_vb.updates) == {(0,): "100", (1,): "200", (2,): "300", (3,): "400"}, p_vb

    crv_def = _map_def(char_type="CURVE", kind="curve", shape=(4,), element_count=4, byte_length=8, index_mode=None)
    crv_grid = db.bench_grid(crv_def)
    p_crv = db.parse_2d_paste("15\t25\t35\t45", "phys", crv_def, crv_grid, vb_vals, vb_st)
    assert p_crv.ok and dict(p_crv.updates) == {(0,): "15", (1,): "25", (2,): "35", (3,): "45"}, p_crv

    be_def = _map_def(byte_order="big")
    p_be = db.parse_2d_paste("01 02\t00 64", "hex", be_def, grid, vals, st)
    assert p_be.ok and dict(p_be.updates) == {(0, 0): "258", (1, 0): "100"}, p_be

    bm_def = _map_def(datatype="UBYTE", byte_length=6, bit_mask=0xF0, bit_mask_text="0xF0")
    p_bm = db.parse_2d_paste("30\t40", "hex", bm_def, grid, vals, st)
    assert p_bm.ok and dict(p_bm.updates) == {(0, 0): "3", (1, 0): "4"}, p_bm

    enum_def = _map_def(
        datatype="UBYTE",
        byte_length=6,
        conversion_type="TAB_VERB",
        method_name="CM_ENUM",
        enum_entries=(EnumEntry(0, 0, "OFF"), EnumEntry(1, 1, "ON")),
    )
    enum_vals = db.BenchValues(array("d", [float("nan")] * 6), ("OFF",) * 6, frozenset(range(6)))
    p_enum_ok = db.parse_2d_paste("01\t00", "hex", enum_def, grid, enum_vals, st)
    assert p_enum_ok.ok and dict(p_enum_ok.updates) == {(0, 0): "ON", (1, 0): "OFF"}, p_enum_ok

    f64_def = _map_def(datatype="FLOAT64_IEEE", byte_length=48)
    f64_raw = "01 00 00 00 00 00 F0 3F"  # 1.0 + 2^-52
    p_f64 = db.parse_2d_paste(f64_raw, "hex", f64_def, grid, vals, st)
    assert p_f64.ok
    enc_f64 = encode_definition(db._scalar_paste_def(f64_def, 8), {}, dict(p_f64.updates)[(0, 0)], {i: 0 for i in range(8)})
    assert getattr(enc_f64, "data", None) == bytes.fromhex(f64_raw), (p_f64.updates, enc_f64)


def test_r_pe_v2_37_parse_2d_paste_fail_closed_hostile_and_overflow():
    """R-PE-V2.37/1: Fail-closed refusal on all 5+ hostile classes mutating zero cells."""
    from array import array
    from s19_app.tui import definition_bench as db
    from s19_app.tui.a2l_definition import Definition, EnumEntry, Limits

    def _mdef(**kw) -> Definition:
        base = dict(
            name="CAL_IGN_MAP",
            section="CHARACTERISTIC",
            char_type="MAP",
            kind="map",
            address=0x1080,
            byte_length=12,
            datatype="UWORD",
            byte_order="little",
            bit_mask=None,
            bit_mask_text=None,
            conversion_type="IDENTICAL",
            method_name=None,
            display_format="%6.0",
            decimals=0,
            unit="cnt",
            limits=Limits(0.0, 65535.0, "0", "65535"),
            extended_limits=None,
            enum_table=None,
            enum_entries=(),
            default_text=None,
            coeffs_linear=None,
            coeffs=None,
            compu_tab_ref=None,
            shared_with=None,
            refusal=None,
            shape=(3, 2),
            element_count=6,
            index_mode="ROW_DIR",
            values_offset=0,
            record_layout="RL_MAP_U16",
            axes=(),
        )
        base.update(kw)
        return Definition(**base)

    mdef = _mdef()
    grid = db.bench_grid(mdef)
    vals = db.BenchValues(array("d", [10, 20, 30, 40, 50, 60]), None, frozenset())
    st = db.BenchState(cursor=(0, 0), anchor=(0, 0), edit={(0, 0): "11"}, focus=True, values=vals)

    # 1. Empty / oversized >=65536 chars (F-13) / >4096 cells
    for bad in ("", "   \n  ", "1" * 65536, "1 " * 33000):
        p = db.parse_2d_paste(bad, "phys", mdef, grid, vals, st)
        assert not p.ok and p.updates == () and p.error
        after = db.apply_2d_paste(mdef, st, grid, vals, p)
        assert dict(after.edit) == {(0, 0): "11"} and after.status

    big_def = _mdef(shape=(100, 50), element_count=5000, byte_length=10000)
    big_grid = db.bench_grid(big_def)
    big_vals = db.BenchValues(array("d", [0.0] * 5000), None, frozenset())
    big_st = db.BenchState(cursor=(0, 0), anchor=(0, 0), focus=True, values=big_vals)
    row_50 = "\t".join(["1"] * 50)
    p_cells = db.parse_2d_paste("\n".join([row_50] * 82), "phys", big_def, big_grid, big_vals, big_st)
    assert not p_cells.ok and p_cells.updates == () and p_cells.error

    # 2. Ragged rows / internal blank line / empty CSV cell
    for bad in ("1\t2\n3", "1,2\n\n3,4", "1, ,3"):
        p = db.parse_2d_paste(bad, "phys", mdef, grid, vals, st)
        assert not p.ok and p.updates == (), (bad, p)

    # 3. Shape mismatch vs selection & grid overflow from cursor
    st_sel = db.BenchState(cursor=(2, 0), anchor=(0, 0), focus=True, values=vals)
    p_mis = db.parse_2d_paste("1\t2", "phys", mdef, grid, vals, st_sel)
    assert not p_mis.ok and p_mis.updates == ()
    p_ov = db.parse_2d_paste("1\t2\t3\t4\n5\t6\t7\t8", "phys", mdef, grid, vals, st)
    assert not p_ov.ok and p_ov.updates == ()
    st_edge = db.BenchState(cursor=(2, 1), anchor=(2, 1), focus=True, values=vals)
    p_edge = db.parse_2d_paste("1\t2", "phys", mdef, grid, vals, st_edge)
    assert not p_edge.ok and p_edge.updates == ()

    # 4. Malformed / non-finite / non-ASCII / invalid hex width / FLOAT32 NaN / unmatched TAB_VERB
    for bad_p in ("nan\t1", "inf\t1", "abc\t1", "1\u00a02", "\uff11\t2", "1\u20282"):
        p = db.parse_2d_paste(bad_p, "phys", mdef, grid, vals, st)
        assert not p.ok and p.updates == (), (bad_p, p)
    for bad_h in ("AA", "0x12345", "0x0001 AA BB", "ZZ 00"):
        p = db.parse_2d_paste(bad_h, "hex", mdef, grid, vals, st)
        assert not p.ok and p.updates == (), (bad_h, p)

    f32_def = _mdef(datatype="FLOAT32_IEEE", byte_length=24)
    p_nan = db.parse_2d_paste("00 00 C0 7F", "hex", f32_def, grid, vals, st)
    p_inf = db.parse_2d_paste("00 00 80 7F", "hex", f32_def, grid, vals, st)
    assert not p_nan.ok and not p_inf.ok, (p_nan, p_inf)

    f16_def = _mdef(datatype="FLOAT16_IEEE", byte_length=12)
    p_nan16 = db.parse_2d_paste("00 7E", "hex", f16_def, grid, vals, st)
    assert not p_nan16.ok, p_nan16

    f64_def = _mdef(datatype="FLOAT64_IEEE", byte_length=48)
    p_nan64 = db.parse_2d_paste("00 00 00 00 00 00 F8 7F", "hex", f64_def, grid, vals, st)
    p_inf64 = db.parse_2d_paste("00 00 00 00 00 00 F0 FF", "hex", f64_def, grid, vals, st)
    assert not p_nan64.ok and not p_inf64.ok, (p_nan64, p_inf64)

    enum_def = _mdef(
        datatype="UBYTE",
        byte_length=6,
        conversion_type="TAB_VERB",
        method_name="CM_ENUM",
        enum_entries=(EnumEntry(0, 0, "OFF"), EnumEntry(1, 1, "ON")),
    )
    enum_vals = db.BenchValues(array("d", [float("nan")] * 6), ("OFF",) * 6, frozenset(range(6)))
    p_enum = db.parse_2d_paste("09", "hex", enum_def, grid, enum_vals, st)
    assert not p_enum.ok and p_enum.error and "Unmatched enum code" in p_enum.error, p_enum
    # Verify apply_2d_paste mutates zero cells across refused plans from classes 2-5
    for refused_plan in (p_mis, p_ov, p_nan, p_enum):
        assert dict(db.apply_2d_paste(mdef, st, grid, vals, refused_plan).edit) == {(0, 0): "11"}

    # 5. Control / surrogate / bidi / bad base / hostile markup scrubbing
    for bad_c in ("1\x002", "1\x1b[31m2", "1\x7f2", "1\ud8002", "1\u202e2"):
        p = db.parse_2d_paste(bad_c, "phys", mdef, grid, vals, st)
        assert not p.ok and p.updates == (), (bad_c, p)
    p_base = db.parse_2d_paste("1\t2", "oct", mdef, grid, vals, st)
    assert not p_base.ok
    p_mark = db.parse_2d_paste("[red]BAD[/red]", "phys", mdef, grid, vals, st)
    assert not p_mark.ok and p_mark.error and "\x1b" not in p_mark.error



