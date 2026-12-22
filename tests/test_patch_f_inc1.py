"""Variant F inc-1 tests — INCA 4-base diff matrix, docked actions, narrow table (US-PF1)."""
from __future__ import annotations

import asyncio
import os
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, ".")
import s19_app

print(f"S19_APP_UNDER_TEST={os.path.relpath(s19_app.__file__, os.getcwd())}", flush=True)

import pytest
from rich.cells import cell_len
from textual.widgets import Button, Input, Static

from s19_app.tui.a2l_definition import Definition, Limits
from s19_app.tui.app import S19TuiApp
from s19_app.tui.definition_sheet import StagedOverlay, build_row, preview
from s19_app.tui.patch_four_base import (
    FourBasePair,
    fit_v2_widths,
    v2_header_line,
    v2_header_rule,
    v2_row_line,
)
from s19_app.tui.services.change_service import ChangeEntryRow

S19_FIXTURE = (
    "S00600004844521B\n"
    "S11301000010002000300040DEADBEEF0050006055\n"
    "S11301100102030405060708090A0B0C0D0E0F1053\n"
    "S9030000FC\n"
)

A2L_FIXTURE = """ASAP2_VERSION 1 71
/begin PROJECT DEMO ""
  /begin MODULE M1 ""
    /begin RECORD_LAYOUT RL_UWORD
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_SCALE "" RAT_FUNC "%6.2" "rpm" COEFFS 0 2 0 0 0 1 /end COMPU_METHOD
    /begin CHARACTERISTIC CAL_RPM_LIM "Engine speed limit" VALUE 0x0100 RL_UWORD 0 CM_SCALE 0 5000
      BYTE_ORDER MSB_LAST
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_TORQ_OFF "Torque offset" VALUE 0x0102 RL_UWORD 0 CM_SCALE 0 5000
      BYTE_ORDER MSB_LAST
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""


def _sample_pair(**overrides) -> FourBasePair:
    base = dict(
        target_label="CAL_RPM_LIM",
        address=0x0100,
        byte_length=2,
        type_tag="u16 le",
        formula="RAT_FUNC",
        unit="rpm",
        phys_before="2048.00",
        phys_after="10.25",
        dec_before="4096 (0x1000)",
        dec_after="16 (0x0010)",
        hex_before="00 10",
        hex_after="10 00",
        utf_before='"··" (\\x00\\x10)',
        utf_after='"··" (\\x00\\x10)',
        before_bytes=(0x00, 0x10),
        after_bytes=(0x10, 0x00),
        lead_bytes=(),
        trail_bytes=(),
        delta_note="raw 20.5 not integral",
        verdict_text="✗ refused",
        verdict_style="red",
        changed=True,
        is_refused=True,
        bench_tool="",
        dec_input="16",
        hex_input="10 00",
        utf_input="··",
        hex_word="0x0010",
        snap_candidate="10.0",
    )
    base.update(overrides)
    return FourBasePair(**base)


def _make_def(**overrides) -> Definition:
    defaults = dict(
        name="CAL_RPM_LIM",
        section="CHARACTERISTIC",
        char_type="VALUE",
        kind="number",
        address=0x0100,
        byte_length=2,
        datatype="UWORD",
        byte_order="little",
        bit_mask=None,
        bit_mask_text=None,
        conversion_type="IDENTICAL",
        method_name=None,
        display_format=None,
        decimals=None,
        unit="rpm",
        limits=Limits(0.0, 5000.0, "0", "5000"),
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


def _decode_svg_plain(svg_text: str) -> str:
    by_y: dict[float, list[str]] = {}
    for m in re.finditer(r'y="([0-9.]+)"[^>]*>(.*?)</text>', svg_text):
        y = float(m.group(1))
        s = (
            re.sub(r"<[^>]+>", "", m.group(2))
            .replace("&#160;", " ")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&")
            .replace("&quot;", '"')
        )
        by_y.setdefault(y, []).append(s)
    return "\n".join("".join(by_y[y]) for y in sorted(by_y))


async def _boot_patch_editor(tmp_path: Path, size: tuple[int, int]):
    s19 = tmp_path / "demo.s19"
    a2l = tmp_path / "demo.a2l"
    s19.write_text(S19_FIXTURE, encoding="utf-8")
    a2l.write_text(A2L_FIXTURE, encoding="utf-8")
    app = S19TuiApp(base_dir=tmp_path)
    return app, s19, a2l


async def _load_and_stage(app: S19TuiApp, pilot, s19: Path, a2l: Path):
    app.load_a2l_from_path(a2l)
    for _ in range(80):
        if app._compute_a2l_enriched_tags() and not app._busy.runs:
            break
        await pilot.pause(0.025)
    app.load_from_path(s19)
    for _ in range(80):
        if app.current_file is not None and not app._busy.runs:
            break
        await pilot.pause(0.025)
    await pilot.press("6")
    await pilot.pause(0.15)
    panel = app.query_one("#patch_editor_panel")
    panel.refresh_entries(
        [
            ChangeEntryRow(
                kind_text="bytes",
                address_text="0x0100",
                value_text="10 00",
                status_text="ok",
                linkage_text="CAL_RPM_LIM",
                address=0x0100,
                encoded_bytes=(0x10, 0x00),
            )
        ]
    )
    panel.note_staged("CAL_RPM_LIM", advance=False)
    await pilot.pause(0.08)
    phys_inp = panel.query_one("#patch_sheet_input", Input)
    phys_inp.value = "10.25"
    await pilot.pause(0.15)
    return panel


def test_pf1_001_complete_originals_and_bench_phys_before():
    """R-PF1-001/1: 48-cell originals render complete without ellipsis at wide & narrow widths; bench d/p uses phys_before."""
    from s19_app.tui.patch_four_base import render_diff_matrix

    long_48 = "123456789012345678901234567890123456789012345678"
    pair = _sample_pair(phys_before=long_48, phys_after="99.5", is_refused=False)
    for pw in (64, 44, 32):
        out = render_diff_matrix(pair, pane_width=pw, hex_label="Hex LE")
        lines = out.plain.splitlines()
        assert all(cell_len(ln) <= pw for ln in lines), f"line overflow at pw={pw}: {lines}"
        rejoined = "".join(ln.strip() for ln in lines)
        assert long_48 in rejoined
        assert "4096 (0x1000)" in out.plain
        assert "00 10" in out.plain
        assert "…" not in out.plain

    for tool, lbl in (("d", "+Δ op"), ("p", "×% op")):
        bench = _sample_pair(bench_tool=tool, phys_before="1.0", phys_after="3.0", is_refused=False)
        out_b = render_diff_matrix(bench, pane_width=52, phys_label=lbl, hex_label="Hex LE")
        phys_line = [ln for ln in out_b.plain.splitlines() if ln.startswith(lbl)][0]
        assert "1.0" in phys_line and "3.0" in phys_line and phys_line.count("→") == 1


def test_pf1_001_overflow_continuation_line_no_ellipsis():
    """R-PF1-001/2: long original and pending wrap cleanly onto indented continuation lines with cell_len <= pane_width."""
    from s19_app.tui.patch_four_base import render_diff_matrix

    long_orig = "00 10 20 30 40 50 60 70 80 90 A0 B0"
    long_pend = "AA BB CC DD EE FF 11 22 33 44 55 66"
    pair = _sample_pair(hex_before=long_orig, hex_after=long_pend, is_refused=False)
    out = render_diff_matrix(pair, pane_width=32, hex_label="Hex LE")
    lines = out.plain.splitlines()
    assert all(cell_len(ln) <= 32 for ln in lines), f"line exceeded 32: {lines}"
    assert "…" not in out.plain
    joined = "".join(ln.strip() for ln in lines)
    assert long_orig.replace(" ", "") in joined.replace(" ", "")
    assert long_pend.replace(" ", "") in joined.replace(" ", "")
    assert any(ln.startswith(" " * 7 + "→") for ln in lines)


@pytest.mark.parametrize("width", [44, 52, 68])
def test_pf1_002_wide_three_column_header_and_cjk_alignment(width: int):
    """R-PF1-002/1: wide mode >=44 cells emits >=8-cell labels, cell_len alignment, and wraps orig > orig_col."""
    from s19_app.tui.patch_four_base import render_diff_matrix

    pair = _sample_pair(
        utf_before='"日本語"',
        utf_after='"東京"',
        is_refused=False,
    )
    out = render_diff_matrix(pair, pane_width=width, hex_label="Hex LE")
    lines = out.plain.splitlines()
    assert lines[0].startswith("BASE    ORIGINAL (IMAGE)")
    assert "PENDING" in lines[0]
    assert all(cell_len(ln) <= width for ln in lines)
    arrow_cols = []
    for ln in lines[1:]:
        if "→" in ln and not ln.startswith(" "):
            prefix = ln.split("→", 1)[0]
            arrow_cols.append(cell_len(prefix))
    assert len(arrow_cols) >= 3
    assert len(set(arrow_cols)) == 1, f"misaligned arrow columns at width={width}: {arrow_cols}"

    pair_wide = _sample_pair(utf_before='"' + ("X" * 35) + '"', utf_after='"Y"', is_refused=False)
    out_w = render_diff_matrix(pair_wide, pane_width=52, hex_label="Hex LE")
    inline_arrows = [
        cell_len(ln.split("→", 1)[0])
        for ln in out_w.plain.splitlines()[1:]
        if "→" in ln and not ln.startswith(" ")
    ]
    assert len(set(inline_arrows)) == 1


@pytest.mark.parametrize("width", [24, 30, 35, 43])
def test_pf1_003_compact_header_and_complete_originals(width: int):
    """R-PF1-003/1: compact mode <44 cells emits 7-cell label header <= width and preserves all 4 complete originals."""
    from s19_app.tui.patch_four_base import render_diff_matrix

    pair = _sample_pair()
    out = render_diff_matrix(pair, pane_width=width, hex_label="Hex LE")
    lines = out.plain.splitlines()
    assert lines[0].startswith("BASE   ORIGINAL")
    assert "NEW" in lines[0]
    assert all(cell_len(ln) <= width for ln in lines), f"overflow at width={width}: {lines}"
    hex_lines = [ln for ln in lines if ln.startswith("Hex LE")]
    assert hex_lines and hex_lines[0].startswith("Hex LE "), f"missing gap after 6-cell label: {hex_lines}"
    rejoined = "".join(ln.strip() for ln in lines)
    assert "2048.00" in rejoined
    assert "4096 (0x1000)" in rejoined
    assert "00 10" in rejoined
    assert '"··" (\\x00\\x10)' in rejoined
    assert "…" not in out.plain


def test_pf1_004_marker_precedence_and_error_attribution(tmp_path: Path):
    """R-PF1-004/1: missing (--/-), physical refusal, changed, unchanged, and live sheet secondary base_error attribution."""
    from s19_app.tui.patch_four_base import render_diff_matrix

    missing = _sample_pair(
        phys_before="--",
        phys_after="--",
        dec_before="-",
        dec_after="-",
        hex_before="--",
        hex_after="--",
        utf_before="--",
        utf_after="--",
        changed=False,
        is_refused=False,
    )
    out_m = render_diff_matrix(missing, pane_width=52)
    for ln in out_m.plain.splitlines()[1:]:
        assert "·" in ln and "=" not in ln and "→" not in ln

    refused_phys = _sample_pair(phys_before="2048.00", phys_after="2048.00", is_refused=True)
    out_p = render_diff_matrix(refused_phys, pane_width=52, hex_label="Hex LE")
    p_line = [ln for ln in out_p.plain.splitlines() if ln.startswith("Phys")][0]
    d_line = [ln for ln in out_p.plain.splitlines() if ln.startswith("Dec")][0]
    u_line = [ln for ln in out_p.plain.splitlines() if ln.startswith("UTF-8")][0]
    assert "→" in p_line and "✗" in p_line
    assert "→" in d_line and "✗" not in d_line
    assert "=" in u_line and "✗" not in u_line

    hex_err = _sample_pair(is_refused=False, phys_before="2048.00", phys_after="2048.00")
    out_h = render_diff_matrix(
        hex_err,
        pane_width=52,
        hex_label="Hex LE",
        base_error="Hex expects 0-9 A-F",
        error_base="hex",
    )
    p2 = [ln for ln in out_h.plain.splitlines() if ln.startswith("Phys")][0]
    h2 = [ln for ln in out_h.plain.splitlines() if ln.startswith("Hex LE")][0]
    assert "✗" not in p2 and "=" in p2
    assert "→" in h2 and "✗" in h2

    async def _run_live():
        app, s19, a2l = await _boot_patch_editor(tmp_path, (120, 34))
        async with app.run_test(size=(120, 34)) as pilot:
            panel = await _load_and_stage(app, pilot, s19, a2l)
            sheet = panel.query_one("#patch_sheet")
            phys_inp = panel.query_one("#patch_sheet_input", Input)
            phys_inp.value = "10.0"
            await pilot.pause(0.1)
            hex_inp = panel.query_one("#v2_inp_hex", Input)
            hex_inp.value = "ZZ"
            await pilot.pause(0.1)
            assert sheet._v2_base_error_base == "hex"
            mat_txt = str(panel.query_one("#v2_diff_matrix", Static).render())
            h_live = [ln for ln in mat_txt.splitlines() if ln.startswith("Hex")][0]
            p_live = [ln for ln in mat_txt.splitlines() if ln.startswith("Phys")][0]
            assert "✗" in h_live and "✗" not in p_live
            sheet._v2_base_error = None
            assert sheet._v2_base_error_base is None

    asyncio.run(_run_live())


def test_pf1_005_staging_sheet_mounts_matrix_hides_was_compact_phys(tmp_path: Path):
    """R-PF1-005/1: mounted StagingSheet puts #v2_diff_matrix above inputs, hides .v2-was, and uses compact Phys."""

    async def _run():
        app, s19, a2l = await _boot_patch_editor(tmp_path, (120, 34))
        async with app.run_test(size=(120, 34)) as pilot:
            panel = await _load_and_stage(app, pilot, s19, a2l)
            pane = panel.query_one("#v2_right_pane")
            mat = pane.query_one("#v2_diff_matrix", Static)
            phys = pane.query_one("#patch_sheet_input", Input)
            assert mat.display is True and mat.region.height >= 5
            assert mat.region.bottom <= phys.region.y
            assert phys.compact is True
            for wid in ("#v2_was_phys", "#v2_was_dec", "#v2_was_hex", "#v2_was_utf"):
                w = pane.query_one(wid, Static)
                assert w.display is False
                assert str(w.render()).strip() != ""

    asyncio.run(_run())


@pytest.mark.parametrize("size", [(80, 24), (104, 30), (120, 34), (200, 44)])
def test_pf1_006_four_breakpoints_zero_clip_docked_actions_and_scroll(tmp_path: Path, size: tuple[int, int]):
    """R-PF1-006/1: 1fr left, 46% max 68 right with 1-cell scrollbar, docked buttons zero-clip at all 4 sizes."""

    async def _run():
        app, s19, a2l = await _boot_patch_editor(tmp_path, size)
        async with app.run_test(size=size) as pilot:
            panel = await _load_and_stage(app, pilot, s19, a2l)
            left = panel.query_one("#v2_left_col")
            pane = panel.query_one("#v2_right_pane")
            btns = panel.query_one("#v2_btns")
            mem = panel.query_one("#v2_mem")
            snap_btn = panel.query_one("#v2_btn_snap", Button)
            assert pane.styles.scrollbar_size_vertical == 1
            assert pane.region.width <= 68
            assert mem.styles.margin.bottom >= 1
            assert snap_btn.display is True
            if size[0] >= 200:
                sheet_w = panel.query_one("#patch_sheet").content_region.width
                assert left.region.width > int(sheet_w * 0.58)
            assert btns.styles.dock == "bottom"
            assert btns.region.bottom <= pane.region.bottom
            for b in btns.query(Button):
                if b.display:
                    assert b.region.right <= pane.content_region.right, (
                        f"{size}: {b.id} clipped right {b.region.right} > {pane.content_region.right}"
                    )
            svg = app.export_screenshot(title=f"pf1_{size[0]}x{size[1]}")
            plain = _decode_svg_plain(svg)
            assert "2048.00" in plain
            assert "4096 (u16 le)" in plain
            assert "00 10" in plain

    asyncio.run(_run())


def test_pf1_007_compact_height_single_line_header_and_matrix_class(tmp_path: Path):
    """R-PF1-007/1: viewport height <30 renders 1-line #v2_hdr, removes matrix borders/padding, and updates on resize."""

    async def _run():
        app, s19, a2l = await _boot_patch_editor(tmp_path, (80, 24))
        async with app.run_test(size=(80, 24)) as pilot:
            panel = await _load_and_stage(app, pilot, s19, a2l)
            hdr = panel.query_one("#v2_hdr", Static)
            mat = panel.query_one("#v2_diff_matrix", Static)
            btns = panel.query_one("#v2_btns")
            pane = panel.query_one("#v2_right_pane")
            phys_inp = panel.query_one("#patch_sheet_input", Input)
            assert len(str(hdr.render()).splitlines()) == 1
            assert mat.has_class("-compact-matrix")
            assert mat.styles.border_top[0] in ("", "none") and mat.styles.border_bottom[0] in ("", "none")
            assert mat.outer_size == mat.content_size
            assert phys_inp.region.bottom <= btns.region.y
            assert btns.region.bottom <= pane.region.bottom

            await pilot.resize_terminal(120, 34)
            await pilot.pause(0.15)
            assert len(str(hdr.render()).splitlines()) >= 2
            assert not mat.has_class("-compact-matrix")
            assert mat.styles.border_top[0] == "solid"
            assert mat.outer_size.height == mat.content_size.height + 2
            assert "ORIGINAL (IMAGE)" in str(mat.render())

    asyncio.run(_run())


@pytest.mark.parametrize("view_w", [30, 34, 40, 44, 47, 48, 52, 80, 120])
def test_pf1_008_narrow_fit_v2_widths_scalar_and_bench_aligned(view_w: int):
    """R-PF1-008/1: widths 30..47 drop Kind/Limits with exact header==rule==row <= view_w; >=48 keep all 6 columns."""
    d = _make_def()
    img = {0x0100 + i: b for i, b in enumerate(struct.pack("<H", 4096))}
    ov = StagedOverlay(img, ())
    row = build_row(d, {}, img, ov)
    pv = preview(d, {}, "10.0", ov)

    widths = fit_v2_widths(view_w)
    if view_w < 48:
        assert widths.kind == 0 and widths.limits == 0
    else:
        assert widths.kind > 0 and widths.limits > 0

    hdr = v2_header_line(widths)
    rule = v2_header_rule(widths)
    rline = v2_row_line(row, widths, selected=True, pending="10.0", preview=pv)
    assert hdr.cell_len <= view_w
    assert rule.cell_len == hdr.cell_len
    assert rline.cell_len == hdr.cell_len

    bench_def = _make_def(
        name="CAL_TRQ_CRV",
        char_type="CURVE",
        kind="curve",
        byte_length=4,
        shape=(2,),
        element_count=2,
    )
    bench_img = {0x0100 + i: b for i, b in enumerate(struct.pack("<HH", 100, 200))}
    bench_ov = StagedOverlay(bench_img, ())
    brow = build_row(bench_def, {}, bench_img, bench_ov)
    bline = v2_row_line(brow, widths, selected=False, pending=None, preview=None)
    assert bline.cell_len == hdr.cell_len


def test_pf1_009_hostile_input_scrub_and_cell_bound(tmp_path: Path):
    """R-PF1-009/1: CSI/OSC/DCS, C0/C1, bidi, zero-width, soft-hyphen, and >128-cell text scrubbed safely."""
    from s19_app.tui.patch_four_base import _matrix_scrub, render_diff_matrix

    cleaned = _matrix_scrub("\x1b[31m\x9b1mBAD\x00\x85\u202e\u2028\u200b\u2060\u00ad\ufeff\r\nOK", max_cells=128)
    assert cleaned == "BADOK"
    for tok in ("\x1b", "\x9b", "[31m", "1m", "\x85", "\u202e", "\u2060", "\u00ad"):
        assert tok not in cleaned

    osc_over = _matrix_scrub("\x1b]8;;https://evil\x9c\x1bPsecret\x1b\\" + "A" * 200, max_cells=128)
    assert osc_over == "A" * 128
    assert cell_len(osc_over) == 128

    cjk_over = _matrix_scrub("日" * 100, max_cells=128)
    assert cell_len(cjk_over) <= 128

    hostile_pair = _sample_pair(
        unit="\x1b[31mrpm\u202e",
        phys_before="\x1b[31m2048\u202e\x00",
        phys_after="\x1b]0;x\x07" + "9" * 200,
        utf_before="\u2066HELLO\u2029WORLD",
        is_refused=True,
    )
    out = render_diff_matrix(
        hostile_pair,
        pane_width=200,
        phys_label="\x1b[1mPhys\x00",
        hex_label="Hex\u202eLE",
        base_error="\x1b[2J" + "E" * 500,
        error_base="hex",
    )
    plain = out.plain
    for bad in ("\x1b", "\x9b", "[31m", "[2J", "\x00", "\u202e", "\u2066", "\u2028", "\u2029", "\u200b", "\u2060", "\ufeff"):
        assert bad not in plain
    assert "2048" in plain and "HELLOWORLD" in plain
    phys_row = [ln for ln in plain.splitlines() if ln.startswith("Phys")][0]
    pend_part = phys_row.split("→", 1)[1].strip()
    assert cell_len(pend_part) <= 128

    async def _run_verdict_scrub():
        app, s19, a2l = await _boot_patch_editor(tmp_path, (120, 34))
        async with app.run_test(size=(120, 34)) as pilot:
            panel = await _load_and_stage(app, pilot, s19, a2l)
            sheet = panel.query_one("#patch_sheet")
            sheet._v2_base_error_base = "hex"
            sheet._v2_base_error = "\x1b[31mBAD\u202e" + "Z" * 200
            sheet._paint()
            vtxt = str(panel.query_one("#v2_verdict", Static).render())
            assert "\x1b" not in vtxt and "[31m" not in vtxt and "\u202e" not in vtxt
            assert cell_len(vtxt) <= 132

    asyncio.run(_run_verdict_scrub())
