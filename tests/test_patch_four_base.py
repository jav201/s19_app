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
