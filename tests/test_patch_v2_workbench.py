"""Inc 2 tests — Patch Editor V2 Split Calibration Workbench UI (R-PE-V2.9..R-PE-V2.14)."""
from __future__ import annotations

import asyncio
import re
import struct
from array import array
from pathlib import Path

from textual.app import App, ComposeResult
from textual.widgets import Button, Input, Label, Static

from s19_app.tui.a2l_definition import Definition, Limits
from s19_app.tui.app import S19TuiApp
from s19_app.tui.definition_bench import BenchState, BenchValues
from s19_app.tui.screens_directionb.patch_editor.bench_sheet import ArrayBenchSheet
from s19_app.tui.screens_directionb.patch_editor.sheet import StagingSheet
from s19_app.tui.window_help import WINDOW_HELP_SECTIONS


def _make_def(**overrides) -> Definition:
    defaults = dict(
        name="VALUE_0002",
        section="CHARACTERISTIC",
        char_type="VALUE",
        kind="number",
        address=0x14,
        byte_length=2,
        datatype="UWORD",
        byte_order="little",
        bit_mask=None,
        bit_mask_text=None,
        conversion_type="LINEAR",
        method_name="CM_LINEAR_10",
        display_format=None,
        decimals=1,
        unit="units",
        limits=Limits(0.0, 655350.0, "0", "655350"),
        extended_limits=None,
        enum_table=None,
        enum_entries=(),
        default_text=None,
        coeffs_linear=(10.0, 0.0),
        coeffs=None,
        compu_tab_ref=None,
        shared_with=None,
        refusal=None,
        shape=(),
        element_count=1,
        index_mode=None,
        values_offset=0,
        record_layout="RL_U16",
        axes=(),
    )
    defaults.update(overrides)
    return Definition(**defaults)


def _ascii_def(address: int = 0x100, length: int = 16) -> Definition:
    return _make_def(
        name="ASCII_0001",
        char_type="ASCII",
        kind="text",
        address=address,
        byte_length=length,
        datatype="UBYTE",
        byte_order="big",
        conversion_type="IDENTICAL",
        method_name=None,
        decimals=None,
        unit="",
        limits=Limits(None, None, "", ""),
        coeffs_linear=None,
        record_layout=None,
    )


def _map_def(address: int = 0x8000) -> Definition:
    return _make_def(
        name="MAP_0001",
        char_type="MAP",
        kind="map",
        address=address,
        byte_length=8,
        datatype="UWORD",
        byte_order="big",
        conversion_type="IDENTICAL",
        method_name=None,
        decimals=0,
        unit="cnt",
        limits=Limits(0.0, 65535.0, "0", "65535"),
        coeffs_linear=None,
        element_count=4,
        shape=(2, 2),
        index_mode="COLUMN_DIR",
    )


def _mem(base: int, data: bytes, lead: bytes = b"\xaa\xbb", trail: bytes = b"\xcc\xdd") -> dict[int, int]:
    out: dict[int, int] = {}
    for i, b in enumerate(lead):
        if base - len(lead) + i >= 0:
            out[base - len(lead) + i] = b
    for i, b in enumerate(data):
        out[base + i] = b
    for i, b in enumerate(trail):
        out[base + len(data) + i] = b
    return out


class _SheetHost(App):
    def __init__(self, bench: bool = False) -> None:
        super().__init__()
        self._bench = bench
        self.staged: list[tuple[str, str]] = []
        self.applied: list[tuple[str, str]] = []

    def compose(self) -> ComposeResult:
        yield ArrayBenchSheet(id="patch_sheet") if self._bench else StagingSheet(id="patch_sheet")

    def on_staging_sheet_stage_requested(self, event: StagingSheet.StageRequested) -> None:
        self.staged.append((event.name, event.text))

    def on_array_bench_sheet_bench_apply_requested(
        self, event: ArrayBenchSheet.BenchApplyRequested
    ) -> None:
        self.applied.append((event.name, event.text))


def test_r_pe_v2_9_split_workbench_zero_hscroll_and_slimmer_lands_in(tmp_path: Path) -> None:
    """R-PE-V2.9/1: Real S19TuiApp mounts V2 left/right split, zero h-scroll, 6-row LANDS IN."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.press("6")
            await pilot.pause()
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel")
            left = panel.query_one("#v2_left_col")
            right = panel.query_one("#v2_right_pane")
            grid = panel.query_one("#patch_sheet_grid")
            bar = panel.query_one("#patch_sheet_bar")
            insp = panel.query_one("#patch_inspector")
            return (
                left.region,
                right.region,
                grid.show_horizontal_scrollbar,
                bar.display,
                insp.region.height,
                bool(panel.query("#patch_sheet_name")),
                bool(panel.query("#patch_sheet_label")),
                bool(panel.query("#patch_sheet_tail")),
            )

    l_reg, r_reg, hscroll, bar_disp, insp_h, has_name, has_lbl, has_tail = asyncio.run(_drive())
    assert l_reg.width > 0 and r_reg.width > 0
    assert l_reg.right <= r_reg.x, f"left {l_reg} should sit to the left of right {r_reg}"
    assert hscroll is False
    assert bar_disp is False
    assert insp_h == 6
    assert has_name and has_lbl and has_tail


def test_r_pe_v2_10_four_base_fields_was_lines_and_s19_memory_context() -> None:
    """R-PE-V2.10/1: Selecting scalar & ASCII rows populates 4 base inputs, was lines, and S19 memory."""

    async def _drive():
        app = _SheetHost()
        d_num = _make_def()
        d_txt = _ascii_def()
        img = {}
        img.update(_mem(0x14, struct.pack("<H", 34719)))
        img.update(_mem(0x100, b"SERIAL=0000\x00\x00\x00\x00\x00"))
        async with app.run_test(size=(120, 36)) as pilot:
            sheet = app.query_one("#patch_sheet", StagingSheet)
            sheet.show_page(
                ["VALUE_0002", "ASCII_0001"],
                {"VALUE_0002": d_num, "ASCII_0001": d_txt},
                {},
                img,
            )
            await pilot.pause()
            num_snap = {
                "hdr": str(sheet.query_one("#v2_hdr", Static).render()),
                "phys": sheet.query_one("#patch_sheet_input", Input).value,
                "dec": sheet.query_one("#v2_inp_dec", Input).value,
                "hex": sheet.query_one("#v2_inp_hex", Input).value,
                "utf": sheet.query_one("#v2_inp_utf", Input).value,
                "was_hex": str(sheet.query_one("#v2_was_hex", Static).render()),
                "verdict": str(sheet.query_one("#v2_verdict", Static).render()),
                "mem": str(sheet.query_one("#v2_mem", Static).render()),
            }
            sheet.action_move(1)
            await pilot.pause()
            txt_snap = {
                "hdr": str(sheet.query_one("#v2_hdr", Static).render()),
                "phys": sheet.query_one("#patch_sheet_input", Input).value,
                "hex": sheet.query_one("#v2_inp_hex", Input).value,
                "utf": sheet.query_one("#v2_inp_utf", Input).value,
                "was_utf": str(sheet.query_one("#v2_was_utf", Static).render()),
            }
            return num_snap, txt_snap

    num_snap, txt_snap = asyncio.run(_drive())
    assert "VALUE_0002" in num_snap["hdr"] and "0x00000014" in num_snap["hdr"]
    assert num_snap["dec"] == "34719"
    assert num_snap["hex"] == "9F 87"
    assert "9F 87" in num_snap["was_hex"]
    assert "S19 MEMORY" in num_snap["mem"] and "WAS" in num_snap["mem"] and "NOW" in num_snap["mem"]
    assert "AA BB" in num_snap["mem"] and "9F 87" in num_snap["mem"] and "CC DD" in num_snap["mem"]

    assert "ASCII_0001" in txt_snap["hdr"]
    assert txt_snap["phys"] == "SERIAL=0000"
    assert "53 45 52 49" in txt_snap["hex"]
    assert "SERIAL=0000" in txt_snap["utf"]
    assert "+5 NUL" in txt_snap["was_utf"]


def test_r_pe_v2_11_live_bidirectional_hex_dec_utf_sync_and_stage() -> None:
    """R-PE-V2.11/1: Editing Hex syncs Phys, Dec, was ◆, S19 memory NOW bytes, and stages cleanly."""

    async def _drive():
        app = _SheetHost()
        d_num = _make_def()
        img = _mem(0x14, struct.pack("<H", 34719))
        async with app.run_test(size=(120, 36)) as pilot:
            sheet = app.query_one("#patch_sheet", StagingSheet)
            sheet.show_page(["VALUE_0002"], {"VALUE_0002": d_num}, {}, img)
            await pilot.pause()

            hex_inp = sheet.query_one("#v2_inp_hex", Input)
            hex_inp.focus()
            hex_inp.value = "B8 88"
            await pilot.pause()

            phys_val = sheet.query_one("#patch_sheet_input", Input).value
            dec_val = sheet.query_one("#v2_inp_dec", Input).value
            was_hex = str(sheet.query_one("#v2_was_hex", Static).render())
            mem_txt = str(sheet.query_one("#v2_mem", Static).render())
            verdict = str(sheet.query_one("#v2_verdict", Static).render())

            # Click Stage button
            sheet.query_one("#v2_btn_stage", Button).press()
            await pilot.pause()
            return phys_val, dec_val, was_hex, mem_txt, verdict, list(app.staged)

    phys_val, dec_val, was_hex, mem_txt, verdict, staged = asyncio.run(_drive())
    assert phys_val == "350000"
    assert dec_val == "35000"
    assert "◆" in was_hex
    assert "B8 88" in mem_txt
    assert "✓" in verdict
    assert staged == [("VALUE_0002", "350000")]


def test_r_pe_v2_12_fail_closed_invalid_base_input_and_revert_recovery() -> None:
    """R-PE-V2.12/1: Invalid hex refuses staging fail-closed; Revert restores clean values & focus."""

    async def _drive():
        app = _SheetHost()
        d_num = _make_def()
        img = _mem(0x14, struct.pack("<H", 34719))
        async with app.run_test(size=(120, 36)) as pilot:
            sheet = app.query_one("#patch_sheet", StagingSheet)
            sheet.show_page(["VALUE_0002"], {"VALUE_0002": d_num}, {}, img)
            await pilot.pause()

            hex_inp = sheet.query_one("#v2_inp_hex", Input)
            hex_inp.focus()
            hex_inp.value = "ZZ"
            await pilot.pause()

            verdict_bad = str(sheet.query_one("#v2_verdict", Static).render())
            # Try staging via button AND Enter — both must refuse fail-closed
            sheet.query_one("#v2_btn_stage", Button).press()
            await pilot.press("enter")
            await pilot.pause()
            staged_while_bad = list(app.staged)

            # Revert restores baseline and returns focus to sheet body
            sheet.query_one("#v2_btn_revert", Button).press()
            await pilot.pause()
            hex_after = sheet.query_one("#v2_inp_hex", Input).value
            verdict_after = str(sheet.query_one("#v2_verdict", Static).render())
            focused_id = getattr(app.focused, "id", None)
            return verdict_bad, staged_while_bad, hex_after, verdict_after, focused_id

    verdict_bad, staged_while_bad, hex_after, verdict_after, focused_id = asyncio.run(_drive())
    assert "✗" in verdict_bad
    assert staged_while_bad == []
    assert hex_after == "9F 87"
    assert "✗" not in verdict_after
    assert focused_id == "patch_sheet_body"


def test_r_pe_v2_13_bench_cursor_four_base_sync_tool_labels_and_focus() -> None:
    """R-PE-V2.13/1: Bench cursor tracks 4 bases, relabels +Δ/×%, protects focus, applies Set."""

    async def _drive():
        app = _SheetHost(bench=True)
        d_map = _map_def()
        # 2x2 COLUMN_DIR UWORD BE: [100, 200, 300, 400]
        raw = b"".join(struct.pack(">H", v) for v in (100, 200, 300, 400))
        img = _mem(0x8000, raw)
        async with app.run_test(size=(120, 36)) as pilot:
            sheet = app.query_one("#patch_sheet", ArrayBenchSheet)
            sheet.show_page(["MAP_0001"], {"MAP_0001": d_map}, {}, img)
            vals = BenchValues(array("d", [100.0, 200.0, 300.0, 400.0]), None, frozenset())
            # Cursor at (1, 0) -> row-major index 0*2+1 = 1 -> value 200 (0x00C8)
            sheet.states["MAP_0001"] = BenchState(
                values=vals,
                staged=vals,
                focus=True,
                cursor=(1, 0),
                tool="d",
            )
            sheet._paint()
            await pilot.pause()

            lbl_d = str(sheet.query_one("#v2_lbl_phys", Label).render()).strip()
            dec_cur = sheet.query_one("#v2_inp_dec", Input).value
            hex_cur = sheet.query_one("#v2_inp_hex", Input).value

            sheet.states["MAP_0001"] = BenchState(
                values=vals, staged=vals, focus=True, cursor=(1, 0), tool="p"
            )
            sheet._paint()
            await pilot.pause()
            lbl_p = str(sheet.query_one("#v2_lbl_phys", Label).render()).strip()

            # Focus hex input -> _input_has_focus() must be True, typing switches tool to 's'
            hex_inp = sheet.query_one("#v2_inp_hex", Input)
            hex_inp.focus()
            await pilot.pause()
            has_focus = sheet._input_has_focus()
            hex_inp.value = "01 F4"  # 500
            await pilot.pause()
            tool_after = sheet.states["MAP_0001"].tool
            phys_after = sheet.query_one("#patch_sheet_input", Input).value
            return lbl_d, lbl_p, dec_cur, hex_cur, has_focus, tool_after, phys_after

    lbl_d, lbl_p, dec_cur, hex_cur, has_focus, tool_after, phys_after = asyncio.run(_drive())
    assert "+Δ" in lbl_d
    assert "×%" in lbl_p
    assert dec_cur == "300"
    assert hex_cur == "01 2C"
    assert has_focus is True
    assert tool_after == "s"
    assert phys_after == "500"


def test_r_pe_v2_14_window_help_covers_v2_controls_and_zero_raw_hex() -> None:
    """R-PE-V2.14/1: window_help documents V2 workbench controls; sheet/bench stay raw-hex-free."""
    steps = WINDOW_HELP_SECTIONS["patch"]["steps"]
    labels = {
        s.split(" — ", 1)[0].strip()
        for s in steps
        if " — " in s and s.split(" — ", 1)[1].strip()
    }
    for required in ("Phys", "Dec", "Hex", "UTF-8", "Stage", "Revert"):
        assert required in labels, f"missing '{required} — ...' in WINDOW_HELP['patch']"

    hex_re = re.compile(r"#[0-9a-fA-F]{6}\b")
    for rel in (
        "s19_app/tui/screens_directionb/patch_editor/sheet.py",
        "s19_app/tui/screens_directionb/patch_editor/bench_sheet.py",
    ):
        src = Path(rel).read_text(encoding="utf-8")
        assert hex_re.findall(src) == [], f"raw hex literals found in {rel}"


# ---------------------------------------------------------------------------
# R-PE-V2.15 .. R-PE-V2.22 — Inc 1 Live Workbench Pilot Tests
# ---------------------------------------------------------------------------


def _write_inc1_fixture_files(workdir: Path) -> tuple[Path, Path, dict, dict[int, int]]:
    from s19_app.tui.a2l_parse import parse_a2l_file

    def _s2(addr: int, data: list[int]) -> str:
        payload = [3 + len(data) + 1] + list(addr.to_bytes(3, "big")) + list(data)
        csum = (~(payload[0] + sum(payload[1:]))) & 0xFF
        return "S2" + f"{payload[0]:02X}" + "".join(f"{b:02X}" for b in payload[1:]) + f"{csum:02X}"

    mem: dict[int, int] = {0x1000 + i: 0 for i in range(0x80)}
    for addr, bs in (
        (0x1000, struct.pack("<H", 1000)),
        (0x1020, struct.pack("<H", 40)),
        (0x1030, struct.pack("<H", 0x1230)),
        (0x1040, struct.pack("<H", 100)),
        (0x1050, struct.pack("<4H", 100, 200, 300, 400)),
        (0x1060, struct.pack("<H5H5H", 5, 1000, 2000, 3000, 4000, 5000, 200, 240, 280, 320, 360)),
    ):
        for off, b in enumerate(bs):
            mem[addr + off] = b
    lines = ["S0030000FC"]
    for off in range(0, 0x80, 16):
        lines.append(_s2(0x1000 + off, [mem[0x1000 + off + j] for j in range(16)]))
    lines.append("S804000000FB")
    s19_path = workdir / "inc1_demo.s19"
    s19_path.write_text("\n".join(lines) + "\n", encoding="ascii")

    a2l_text = """ASAP2_VERSION 1 71
/begin PROJECT CAL_INC1 ""
  /begin MODULE ECU_CAL ""
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_CRV_STD
      NO_AXIS_PTS_X 1 UWORD
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
      FNC_VALUES 3 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_RAT_01 ""
      RAT_FUNC "%6.1" "rpm"
      COEFFS 0 10 0 0 0 1
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_LIN_025 ""
      LINEAR "%6.2" "Nm"
      COEFFS_LINEAR 0.25 0
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_LIN_05 ""
      LINEAR "%6.1" "Nm"
      COEFFS_LINEAR 0.5 0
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
    /begin CHARACTERISTIC CAL_RPM_LIM "RPM limit"
      VALUE 0x1000 RL_U16 0 CM_RAT_01 0 6500
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_GAIN_LIN "Gain"
      VALUE 0x1020 RL_U16 0 CM_LIN_025 0 1000
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_LUT_INTP "Advance LUT"
      VALUE 0x1040 RL_U16 0 CM_TAB_INTP 0 200
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_BLK_U16 "4-word block"
      VAL_BLK 0x1050 RL_U16 0 CM_IDENT_CNT 0 65535
      MATRIX_DIM 4 1 1
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_TRQ_CRV "Torque curve"
      CURVE 0x1060 RL_CRV_STD 0 CM_LIN_05 0 1000
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_IDENT_CNT 5 0 10000
      /end AXIS_DESCR
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    a2l_path = workdir / "inc1_demo.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")
    return s19_path, a2l_path, parse_a2l_file(a2l_path), mem


def test_r_pe_v2_15_live_rat_func_hex_stages_exact_bytes(tmp_path: Path) -> None:
    """R-PE-V2.15/2: Live RAT_FUNC hex DC 05, TAB_INTP hex C8 00, and bench secondary hex decode canonically."""
    from s19_app.tui.a2l_definition import describe_definition

    _, _, a2l_data, mem = _write_inc1_fixture_files(tmp_path)
    d_rat = describe_definition("CAL_RPM_LIM", a2l_data)
    d_ti = describe_definition("CAL_LUT_INTP", a2l_data)
    d_blk = describe_definition("CAL_BLK_U16", a2l_data)

    async def _drive():
        app = _SheetHost(bench=True)
        async with app.run_test(size=(118, 34)) as pilot:
            sheet = app.query_one("#patch_sheet", ArrayBenchSheet)
            sheet.show_page(
                ["CAL_RPM_LIM", "CAL_LUT_INTP", "CAL_BLK_U16"],
                {"CAL_RPM_LIM": d_rat, "CAL_LUT_INTP": d_ti, "CAL_BLK_U16": d_blk},
                a2l_data,
                mem,
            )
            await pilot.pause()
            hex_inp = sheet.query_one("#v2_inp_hex", Input)
            hex_inp.focus()
            await pilot.pause()
            hex_inp.value = "DC 05"
            await pilot.pause()
            phys_rat = sheet.query_one("#patch_sheet_input", Input).value
            mem_rat = str(sheet.query_one("#v2_mem", Static).render())
            sheet.query_one("#v2_btn_stage", Button).press()
            await pilot.pause()

            # Row 1: TAB_INTP (CAL_LUT_INTP) C8 00 (raw 200) -> phys 150
            sheet.query_one("#patch_sheet_body").focus()
            await pilot.pause()
            sheet.action_move(1)
            await pilot.pause()
            hex_inp.focus()
            await pilot.pause()
            hex_inp.value = "C8 00"
            await pilot.pause()
            phys_ti = sheet.query_one("#patch_sheet_input", Input).value

            # Row 2: Bench row (CAL_BLK_U16) secondary Hex 0x01F4 -> phys 500
            sheet.query_one("#patch_sheet_body").focus()
            await pilot.pause()
            sheet.action_move(1)
            await pilot.pause()
            vals = BenchValues(array("d", [100.0, 200.0, 300.0, 400.0]), None, frozenset())
            sheet.states["CAL_BLK_U16"] = BenchState(values=vals, staged=vals, focus=True, cursor=(0, 0), anchor=(0, 0), tool="s")
            sheet._paint()
            await pilot.pause()
            hex_inp.focus()
            await pilot.pause()
            hex_inp.value = "0x01F4"
            await pilot.pause()
            phys_blk = sheet.query_one("#patch_sheet_input", Input).value
            return phys_rat, mem_rat, phys_ti, phys_blk, list(app.staged)

    phys_rat, mem_rat, phys_ti, phys_blk, staged = asyncio.run(_drive())
    assert float(phys_rat) == 150.0
    assert "DC 05" in mem_rat and "98 3A" not in mem_rat
    assert float(phys_ti) == 150.0
    assert float(phys_blk) == 500.0
    assert staged == [("CAL_RPM_LIM", phys_rat)]


def test_r_pe_v2_16_live_pane_shows_hex_endian_and_word(tmp_path: Path) -> None:
    """R-PE-V2.16/2: Right pane labels Hex LE / Hex BE and renders Word 0x0028 in header."""
    from s19_app.tui.a2l_definition import describe_definition

    _, _, a2l_data, mem = _write_inc1_fixture_files(tmp_path)
    d_le = describe_definition("CAL_GAIN_LIN", a2l_data)
    d_be = _make_def(name="BE_U16", address=0x20, byte_order="big")
    mem_all = dict(mem)
    mem_all.update(_mem(0x20, struct.pack(">H", 0x0028)))

    async def _drive():
        app = _SheetHost()
        async with app.run_test(size=(118, 34)) as pilot:
            sheet = app.query_one("#patch_sheet", StagingSheet)
            sheet.show_page(["CAL_GAIN_LIN", "BE_U16"], {"CAL_GAIN_LIN": d_le, "BE_U16": d_be}, a2l_data, mem_all)
            await pilot.pause()
            lbl_le = str(sheet.query_one("#v2_lbl_hex", Label).render()).strip()
            hdr_le = str(sheet.query_one("#v2_hdr", Static).render())
            sheet.action_move(1)
            await pilot.pause()
            lbl_be = str(sheet.query_one("#v2_lbl_hex", Label).render()).strip()
            hdr_be = str(sheet.query_one("#v2_hdr", Static).render())
            return lbl_le, hdr_le, lbl_be, hdr_be

    lbl_le, hdr_le, lbl_be, hdr_be = asyncio.run(_drive())
    assert lbl_le == "Hex LE"
    assert "Word 0x0028" in hdr_le
    assert lbl_be == "Hex BE"
    assert "Word 0x0028" in hdr_be


def test_r_pe_v2_17_live_alt_n_and_snap_button_scalar_and_bench(tmp_path: Path) -> None:
    """R-PE-V2.17/2: Alt+N and Snap button fix scalar refusal and single bench cursor cell without clobber."""
    from s19_app.tui.a2l_definition import describe_definition

    _, _, a2l_data, mem = _write_inc1_fixture_files(tmp_path)
    d_lin = describe_definition("CAL_GAIN_LIN", a2l_data)
    d_crv = describe_definition("CAL_TRQ_CRV", a2l_data)

    async def _drive():
        app = _SheetHost(bench=True)
        async with app.run_test(size=(118, 34)) as pilot:
            sheet = app.query_one("#patch_sheet", ArrayBenchSheet)
            sheet.show_page(["CAL_GAIN_LIN", "CAL_TRQ_CRV"], {"CAL_GAIN_LIN": d_lin, "CAL_TRQ_CRV": d_crv}, a2l_data, mem)
            await pilot.pause()
            inp = sheet.query_one("#patch_sheet_input", Input)
            inp.focus()
            await pilot.pause()
            inp.value = "10.1"
            await pilot.pause()
            snap_btn = sheet.query_one("#v2_btn_snap", Button)
            vis_before = snap_btn.display
            verdict_before = str(sheet.query_one("#v2_verdict", Static).render())

            # Press real Alt+N to snap scalar
            await pilot.press("alt+n")
            await pilot.pause()
            val_after = inp.value
            verdict_after = str(sheet.query_one("#v2_verdict", Static).render())
            vis_after = snap_btn.display

            # Bench row: return focus to body before moving to CAL_TRQ_CRV
            sheet.query_one("#patch_sheet_body").focus()
            await pilot.pause()
            sheet.action_move(1)
            await pilot.pause()
            vals = BenchValues(array("d", [100.0, 120.0, 140.0, 160.0, 180.0]), None, frozenset())
            from s19_app.tui.a2l_definition import encode_values
            ref_preview = encode_values(d_crv, a2l_data, {(0,): "100.3"}, mem)
            sheet.states["CAL_TRQ_CRV"] = BenchState(
                values=vals,
                staged=vals,
                focus=True,
                cursor=(0, 0),
                anchor=(2, 0),
                tool="s",
                edit={(0,): "100.3"},
                preview=ref_preview,
            )
            sheet._paint()
            await pilot.pause()
            bench_snap_vis = snap_btn.display
            snap_btn.press()
            for _ in range(30):
                if sheet.states["CAL_TRQ_CRV"].job is None:
                    break
                await pilot.pause(0.02)
            await pilot.pause()
            bench_edit = dict(sheet.states["CAL_TRQ_CRV"].edit)
            bench_snap_after = snap_btn.display

            # Also exercise unsaved bench live_draft snap from tool='d' ("0.3" -> 100.3 -> snaps to 100.5 & tool='s')
            sheet.states["CAL_TRQ_CRV"] = BenchState(
                values=vals, staged=vals, focus=True, cursor=(0, 0), anchor=(0, 0), tool="d"
            )
            sheet._paint()
            await pilot.pause()
            inp.focus()
            await pilot.pause()
            inp.value = "0.3"
            await pilot.pause()
            draft_snap_vis = snap_btn.display
            await pilot.press("alt+n")
            await pilot.pause()
            draft_tool_after = sheet.states["CAL_TRQ_CRV"].tool
            draft_val_after = inp.value
            draft_snap_after = snap_btn.display
            return (
                vis_before, verdict_before, val_after, verdict_after, vis_after,
                bench_snap_vis, bench_edit, bench_snap_after,
                draft_snap_vis, draft_tool_after, draft_val_after, draft_snap_after,
            )

    (
        vis_b, verd_b, val_a, verd_a, vis_a,
        b_vis, b_edit, b_vis_after,
        d_vis, d_tool, d_val, d_vis_after,
    ) = asyncio.run(_drive())
    assert vis_b is True and "✗" in verd_b
    assert float(val_a) == 10.0 and "✓" in verd_a and vis_a is False
    assert b_vis is True and b_vis_after is False
    assert list(b_edit.keys()) == [(0,)] and float(b_edit[(0,)]) == 100.5
    assert d_vis is True and d_tool == "s" and float(d_val) == 100.5 and d_vis_after is False


def test_r_pe_v2_18_live_bounded_inputs_and_c17_snap_label(tmp_path: Path) -> None:
    """R-PE-V2.18/2: Secondary inputs cap length, hostile 0x refuses staging fail-closed, and C-17 labels stay literal."""
    from rich.text import Text as _Text
    from s19_app.tui.a2l_definition import describe_definition

    _, _, a2l_data, mem = _write_inc1_fixture_files(tmp_path)
    d_lin = describe_definition("CAL_GAIN_LIN", a2l_data)

    async def _drive():
        app = _SheetHost()
        async with app.run_test(size=(118, 34)) as pilot:
            sheet = app.query_one("#patch_sheet", StagingSheet)
            sheet.show_page(["CAL_GAIN_LIN"], {"CAL_GAIN_LIN": d_lin}, a2l_data, mem)
            await pilot.pause()
            dec_cap = sheet.query_one("#v2_inp_dec", Input).max_length
            hex_cap = sheet.query_one("#v2_inp_hex", Input).max_length
            utf_cap = sheet.query_one("#v2_inp_utf", Input).max_length
            snap_btn = sheet.query_one("#v2_btn_snap", Button)

            # Enter refused scalar (lights up Snap), then hostile hex -> Snap hides (F-16) and Stage refuses
            phys_inp = sheet.query_one("#patch_sheet_input", Input)
            phys_inp.focus()
            phys_inp.value = "10.1"
            await pilot.pause()
            hex_inp = sheet.query_one("#v2_inp_hex", Input)
            hex_inp.focus()
            hex_inp.value = "0x12345"
            await pilot.pause()
            verdict_hostile = str(sheet.query_one("#v2_verdict", Static).render())
            snap_hidden_on_err = not snap_btn.display
            sheet.query_one("#v2_btn_stage", Button).press()
            await pilot.press("enter")
            await pilot.pause()

            # Verify C-17 literal Button.label assignment via Text(...) leaves brackets unparsed
            snap_btn.label = _Text("Snap [red]10[/]")
            label_plain = snap_btn.label.plain
            label_spans = list(snap_btn.label.spans)
            return (
                dec_cap, hex_cap, utf_cap,
                "v2-btn" in snap_btn.classes, snap_btn.compact,
                verdict_hostile, snap_hidden_on_err, list(app.staged),
                label_plain, label_spans,
            )

    (
        dec_cap, hex_cap, utf_cap, has_cls, is_compact,
        verd_h, snap_hidden, staged, lbl_plain, lbl_spans,
    ) = asyncio.run(_drive())
    assert 0 < dec_cap <= 16384
    assert 0 < hex_cap <= 16384
    assert 0 < utf_cap <= 4096
    assert has_cls is True and is_compact is True
    assert "✗" in verd_h and snap_hidden is True and staged == []
    assert lbl_plain == "Snap [red]10[/]" and lbl_spans == []


def test_r_pe_v2_19_live_bench_typing_updates_memory_before_enter(tmp_path: Path) -> None:
    """R-PE-V2.19/2: Live bench typing in Phys (Set & +Delta) and Hex (0x) paints editing verdict and NOW before Enter."""
    from s19_app.tui.a2l_definition import describe_definition

    _, _, a2l_data, mem = _write_inc1_fixture_files(tmp_path)
    d_blk = describe_definition("CAL_BLK_U16", a2l_data)

    async def _drive():
        app = _SheetHost(bench=True)
        async with app.run_test(size=(118, 34)) as pilot:
            sheet = app.query_one("#patch_sheet", ArrayBenchSheet)
            sheet.show_page(["CAL_BLK_U16"], {"CAL_BLK_U16": d_blk}, a2l_data, mem)
            vals = BenchValues(array("d", [100.0, 200.0, 300.0, 400.0]), None, frozenset())
            sheet.states["CAL_BLK_U16"] = BenchState(values=vals, staged=vals, focus=True, cursor=(0, 0), anchor=(0, 0), tool="s")
            sheet._paint()
            await pilot.pause()
            inp = sheet.query_one("#patch_sheet_input", Input)
            inp.focus()
            await pilot.pause()
            inp.action_select_all()
            await pilot.press("5", "0", "0")
            await pilot.pause()
            verdict_s = str(sheet.query_one("#v2_verdict", Static).render())
            mem_s = str(sheet.query_one("#v2_mem", Static).render())
            hex_s = sheet.query_one("#v2_inp_hex", Input).value

            # Live secondary Hex 0x012C (300 -> 2C 01) before Enter
            hex_inp = sheet.query_one("#v2_inp_hex", Input)
            hex_inp.focus()
            await pilot.pause()
            hex_inp.value = "0x012C"
            await pilot.pause()
            phys_h = inp.value
            mem_h = str(sheet.query_one("#v2_mem", Static).render())

            # Live +Delta tool ("-20" on 100 -> 80 -> 50 00) before Enter
            sheet.states["CAL_BLK_U16"] = BenchState(values=vals, staged=vals, focus=True, cursor=(0, 0), anchor=(0, 0), tool="d")
            sheet._paint()
            await pilot.pause()
            inp.focus()
            await pilot.pause()
            inp.value = "-20"
            await pilot.pause()
            hex_d = hex_inp.value
            verd_d = str(sheet.query_one("#v2_verdict", Static).render())
            return verdict_s, mem_s, hex_s, phys_h, mem_h, hex_d, verd_d

    verdict_s, mem_s, hex_s, phys_h, mem_h, hex_d, verd_d = asyncio.run(_drive())
    assert "editing" in verdict_s.lower() and "F4 01" in mem_s and hex_s == "F4 01"
    assert phys_h == "300" and "2C 01" in mem_h
    assert hex_d == "50 00" and "editing" in verd_d.lower()


def test_r_pe_v2_21_base_jump_hotkeys_and_select_after_overwrite(tmp_path: Path) -> None:
    """R-PE-V2.21/1: Alt+P/D/X/U focus+select inputs; select_after selects next row text for overwrite."""
    from s19_app.tui.a2l_definition import describe_definition

    _, _, a2l_data, mem = _write_inc1_fixture_files(tmp_path)
    d1 = describe_definition("CAL_RPM_LIM", a2l_data)
    d2 = describe_definition("CAL_GAIN_LIN", a2l_data)

    async def _drive():
        app = _SheetHost()
        async with app.run_test(size=(118, 34)) as pilot:
            sheet = app.query_one("#patch_sheet", StagingSheet)
            sheet.show_page(["CAL_RPM_LIM", "CAL_GAIN_LIN"], {"CAL_RPM_LIM": d1, "CAL_GAIN_LIN": d2}, a2l_data, mem)
            sheet.query_one("#patch_sheet_body").focus()
            await pilot.pause()

            # Seed pending text on row 0 so Phys has selectable non-empty value for Alt+P
            sheet.pending["CAL_RPM_LIM"] = "120.0"
            sheet._fill_input()
            sheet._paint()
            sheet.query_one("#patch_sheet_body").focus()
            await pilot.pause()

            seen = {}
            for key, expected_id in (
                ("alt+d", "v2_inp_dec"),
                ("alt+x", "v2_inp_hex"),
                ("alt+u", "v2_inp_utf"),
                ("alt+p", "patch_sheet_input"),
            ):
                await pilot.press(key)
                await pilot.pause()
                foc = app.focused
                seen[key] = (
                    getattr(foc, "id", None),
                    foc.selection.start != foc.selection.end if isinstance(foc, Input) else False,
                )

            # Focus Hex on row 0, TYPE "DC 05" (collapsing selection to end-of-input),
            # then advance via select_after -> row 1 Hex text MUST be re-selected for overwrite
            await pilot.press("alt+x")
            await pilot.pause()
            await pilot.press("D", "C", "space", "0", "5")
            await pilot.pause()
            hex_inp = sheet.query_one("#v2_inp_hex", Input)
            assert hex_inp.selection.start == hex_inp.selection.end, "typing must collapse selection"
            sheet.select_after("CAL_RPM_LIM")
            await pilot.pause()
            sel_after = hex_inp.selection.start != hex_inp.selection.end
            await pilot.press("3", "2", "space", "0", "0")
            await pilot.pause()
            return seen, sel_after, hex_inp.value, sheet.selected_name

    seen, sel_after, typed_hex, sel_name = asyncio.run(_drive())
    assert seen["alt+d"] == ("v2_inp_dec", True)
    assert seen["alt+x"] == ("v2_inp_hex", True)
    assert seen["alt+u"] == ("v2_inp_utf", True)
    assert seen["alt+p"] == ("patch_sheet_input", True)
    assert sel_name == "CAL_GAIN_LIN"
    assert sel_after is True
    assert typed_hex == "32 00"


def test_r_pe_v2_22_inline_was_zero_clip_at_118x34(tmp_path: Path) -> None:
    """R-PE-V2.22/1: Real S19TuiApp has 0 clipped rows at 118x34 (clean & edited bench refusal) and usable inputs at 80x24."""
    s19_path, a2l_path, _, _ = _write_inc1_fixture_files(tmp_path)

    async def _drive(size: tuple[int, int]):
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            app.load_a2l_from_path(a2l_path)
            for _ in range(80):
                if app._compute_a2l_enriched_tags() and not app._busy.runs:
                    break
                await pilot.pause(0.025)
            app.load_from_path(s19_path)
            for _ in range(80):
                if app.current_file is not None and not app._busy.runs:
                    break
                await pilot.pause(0.025)
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            panel = app.query_one("#patch_editor_panel")
            pane = panel.query_one("#v2_right_pane")
            sheet = panel.query_one("#patch_sheet", ArrayBenchSheet)
            phys_inp = panel.query_one("#patch_sheet_input", Input)
            was_phys = panel.query_one("#v2_was_phys", Static)
            diff_mat = panel.query_one("#v2_diff_matrix", Static)
            btns = panel.query_one("#v2_btns")
            clean_metrics = (
                pane.styles.scrollbar_size_vertical,
                diff_mat.display,
                diff_mat.region.height,
                phys_inp.region.width,
                was_phys.display,
                btns.region.bottom <= pane.region.bottom,
                min(panel.query_one(wid, Input).region.width for wid in ("#patch_sheet_input", "#v2_inp_dec", "#v2_inp_hex", "#v2_inp_utf")),
                all(panel.query_one(wid, Input).region.height == 1 for wid in ("#patch_sheet_input", "#v2_inp_dec", "#v2_inp_hex", "#v2_inp_utf")),
            )
            # Also check worst-case edited-bench live refusal on CAL_TRQ_CRV at 118x34
            bench_refusal = None
            if size == (118, 34):
                sheet.query_one("#patch_sheet_body").focus()
                names = [r.name for r in sheet.rows]
                idx = names.index("CAL_TRQ_CRV")
                sheet._select(idx)
                for _ in range(60):
                    st = sheet.states.get("CAL_TRQ_CRV")
                    if st is not None and st.values is not None and st.job is None:
                        break
                    await pilot.pause(0.025)
                st = sheet.states["CAL_TRQ_CRV"]
                sheet.states["CAL_TRQ_CRV"] = BenchState(
                    values=st.values, staged=st.staged, focus=True, cursor=(0, 0), anchor=(0, 0),
                    tool="s", edit={(1,): "125"},
                )
                sheet._paint()
                phys_inp.focus()
                phys_inp.value = "100.3"
                await pilot.pause()
                await pilot.pause()
                snap_btn = panel.query_one("#v2_btn_snap", Button)
                bench_refusal = (
                    pane.styles.scrollbar_size_vertical,
                    snap_btn.display,
                    snap_btn.region.bottom <= pane.region.bottom,
                    snap_btn.region.right <= pane.content_region.right,
                )
            return clean_metrics, bench_refusal

    (sb_v, mat_disp, mat_h, inp_w, was_disp, btns_in_vp, min_w_118, all_h1_118), bench_ref = asyncio.run(_drive((118, 34)))
    assert sb_v == 1 and btns_in_vp is True and all_h1_118 is True, f"Right pane scroll/dock broken at 118x34: sb_v={sb_v}, btns={btns_in_vp}"
    assert mat_disp is True and mat_h >= 5, f"Expected #v2_diff_matrix visible at 118x34: disp={mat_disp}, h={mat_h}"
    assert inp_w >= 14 and min_w_118 >= 14, f"Base input too narrow at 118x34: {inp_w}/{min_w_118}"
    assert was_disp is False, f"Variant F hides superseded inline .v2-was stubs, got display={was_disp}"
    assert bench_ref is not None
    b_sb_v, b_snap, b_in_vert, b_in_horiz = bench_ref
    assert b_sb_v == 1 and b_snap is True and b_in_vert is True and b_in_horiz is True, (
        f"Edited-bench live refusal clipped at 118x34: {bench_ref}"
    )

    # Narrow floor 80x24: hidden inline stubs + full-width inputs (>= 12 cols) + docked buttons
    (_, mat_disp_80, mat_h_80, _, was_disp_80, btns_in_80, min_w_80, all_h1_80), _ = asyncio.run(_drive((80, 24)))
    assert mat_disp_80 is True and mat_h_80 >= 5 and btns_in_80 is True and all_h1_80 is True
    assert was_disp_80 is False and min_w_80 >= 12, f"80x24 inputs collapsed: was_disp={was_disp_80}, min_w={min_w_80}"


# ===========================================================================
# Track 3 inc-2 — Direct Focus Landing, Commit Pipeline Bar & 4-Stage Stepper
# (R-PE-V2.23 .. R-PE-V2.29)
# ===========================================================================


async def _load_inc2_session(app: S19TuiApp, pilot, s19_path: Path, a2l_path: Path | None) -> None:
    """Wait deterministically for S19 and optional A2L load in Pilot."""
    if a2l_path is not None:
        app.load_a2l_from_path(a2l_path)
        for _ in range(100):
            if app._compute_a2l_enriched_tags() and not app._busy.runs:
                break
            await pilot.pause(0.025)
    app.load_from_path(s19_path)
    for _ in range(100):
        if app.current_file is not None and not app._busy.runs:
            break
        await pilot.pause(0.025)
    for _ in range(6):
        await pilot.pause(0.02)


def test_r_pe_v2_23_direct_focus_landing_and_post_load_rehome(tmp_path: Path) -> None:
    """R-PE-V2.23: 6 lands on #patch_sheet_body with A2L rows, falls back to panel when empty,
    rehomes from fallback after A2L load, and honors Alt+R raw override on screen switch."""
    s19_path, a2l_path, _, _ = _write_inc1_fixture_files(tmp_path)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 34)) as pilot:
            await pilot.pause()
            # Arm B: empty startup -> 6 falls back to #patch_editor_panel
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            empty_focus = getattr(app.focused, "id", None)
            # Single-key '1' still works (not eaten by an Input)
            await pilot.press("1")
            for _ in range(6):
                await pilot.pause(0.02)
            back_to_ws = app._active_screen_key

            # Arm C: stay on empty Patch screen, then load A2L -> post-load rehome lands on #patch_sheet_body
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            app.load_a2l_from_path(a2l_path)
            for _ in range(120):
                panel = app.query_one("#patch_editor_panel")
                if (
                    panel._sheet.rows
                    and getattr(app.focused, "id", None) == "patch_sheet_body"
                    and not app._busy.runs
                ):
                    break
                await pilot.pause(0.025)
            post_load_focus = getattr(app.focused, "id", None)

            # Arm A: switch away to Workspace, load S19, press 6 -> direct landing on #patch_sheet_body
            await pilot.press("1")
            for _ in range(6):
                await pilot.pause(0.02)
            app.load_from_path(s19_path)
            for _ in range(100):
                if app.current_file is not None and not app._busy.runs:
                    break
                await pilot.pause(0.025)
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            direct_focus = getattr(app.focused, "id", None)
            fallback_after_direct = app._focus_landing_fallback
            sheet = app.query_one("#patch_sheet", ArrayBenchSheet)
            row0 = sheet.selected
            await pilot.press("down")
            await pilot.pause(0.02)
            row1 = sheet.selected

            # Arm D (F-6, reconciled under R-PUX3-002): with an A2L loaded and an editable symbol
            # selected, Alt+R activates Whole-Bytes Type-Over mode (hiding #patch_raw_addr_row and
            # focusing #patch_raw_value_input), and switching 1 -> 6 preserves that focus target.
            await pilot.press("alt+r")
            for _ in range(6):
                await pilot.pause(0.02)
            after_alt_r = getattr(app.focused, "id", None)
            app.action_show_screen("workspace")
            for _ in range(6):
                await pilot.pause(0.02)
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            raw_override_focus = getattr(app.focused, "id", None)
            return (
                empty_focus,
                back_to_ws,
                post_load_focus,
                direct_focus,
                fallback_after_direct,
                row0,
                row1,
                after_alt_r,
                raw_override_focus,
            )

    (
        empty_focus,
        back_to_ws,
        post_load_focus,
        direct_focus,
        fallback_after_direct,
        row0,
        row1,
        after_alt_r,
        raw_override_focus,
    ) = asyncio.run(_drive())
    assert empty_focus == "patch_editor_panel", empty_focus
    assert back_to_ws == "workspace", back_to_ws
    assert post_load_focus == "patch_sheet_body", f"Post-A2L rehome failed: {post_load_focus}"
    assert direct_focus == "patch_sheet_body", f"Direct landing failed: {direct_focus}"
    assert fallback_after_direct is None, fallback_after_direct
    assert row1 == row0 + 1, (row0, row1)
    # R-PUX3-002: Alt+R with an editable A2L symbol selected enters Whole-Bytes Type-Over
    # mode, focusing #patch_raw_value_input (hiding #patch_raw_addr_row).
    assert after_alt_r == "patch_raw_value_input", after_alt_r
    assert raw_override_focus == "patch_raw_value_input", raw_override_focus


def test_r_pe_v2_24_panel_local_pipeline_shortcuts_and_hints(tmp_path: Path) -> None:
    """R-PE-V2.24: Alt+V/A/W/J/R are strictly panel-local, show hints unclipped beside shipped labels,
    preserve user tab on non-toggle refresh, and stay inert while Patch Editor is hidden or behind a modal."""
    from tests.b97_probes import painted_rows
    from s19_app.tui.window_help import WindowHelpScreen

    s19_path, a2l_path, _, _ = _write_inc1_fixture_files(tmp_path)

    # Global S19TuiApp.BINDINGS must remain free of new panel-local Alt shortcuts
    app_binding_keys = {b.key if hasattr(b, "key") else b[0] for b in S19TuiApp.BINDINGS}
    for k in ("alt+v", "alt+a", "alt+w", "alt+j", "alt+r"):
        assert k not in app_binding_keys, f"Global S19TuiApp.BINDINGS polluted with {k}"

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 34)) as pilot:
            await _load_inc2_session(app, pilot, s19_path, a2l_path)
            # Hidden-panel negative control (F-1 / F-16): both keypresses AND direct action calls must stay inert
            panel = app.query_one("#patch_editor_panel")
            ws_val_before = sum(1 for ln in app.log_lines if ln.startswith(("Validate:", "Apply:", "Saved")))
            for k in ("alt+v", "alt+a", "alt+w", "alt+j", "alt+r"):
                await pilot.press(k)
                await pilot.pause(0.02)
            panel.action_pipeline_validate()
            panel.action_toggle_raw_target()
            await pilot.pause(0.02)
            ws_val_after = sum(1 for ln in app.log_lines if ln.startswith(("Validate:", "Apply:", "Saved")))
            ws_patch_logs = [] if ws_val_after == ws_val_before else list(app.log_lines)[-3:]
            ws_raw_override = panel._raw_target_override
            ws_panel_active = panel._is_panel_active()

            # Activate Patch Editor
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)

            # Modal-stacked negative control (F-14): behind WindowHelpScreen, _is_panel_active() must be False
            app.push_screen(WindowHelpScreen("patch"))
            await pilot.pause(0.04)
            modal_panel_active = panel._is_panel_active()
            panel.action_toggle_raw_target()
            await pilot.pause(0.02)
            modal_raw_override = panel._raw_target_override
            app.pop_screen()
            await pilot.pause(0.04)

            # Shipped button labels preserved (F-2) + painted hints unclipped (F-16)
            btn_labels = {
                bid: str(panel.query_one(f"#{bid}", Button).label)
                for bid in (
                    "patch_doc_validate_button",
                    "patch_doc_apply_button",
                    "patch_doc_save_button",
                    "patch_saveback_confirm_button",
                )
            }
            hints_painted = painted_rows(app, panel.query_one("#patch_pipeline_hints", Static))[0].strip()

            # Stage one scalar row so Validate / Apply / Write / Save have a real entry
            await pilot.press("alt+p", "2", "5", "enter")
            for _ in range(8):
                await pilot.pause(0.02)

            # Alt+V -> Validate
            val_before = sum(1 for ln in app.log_lines if ln.startswith("Validate:"))
            await pilot.press("alt+v")
            for _ in range(6):
                await pilot.pause(0.02)
            val_logs = [ln for ln in app.log_lines if ln.startswith("Validate:")]
            if len(val_logs) <= val_before:
                val_logs = []

            # Alt+J -> Save JSON
            await pilot.press("alt+j")
            for _ in range(8):
                await pilot.pause(0.02)
            saved_jsons = list((app.workarea / "patches").glob("*.json"))

            # Alt+R -> opens Whole-Bytes Type-Over mode prefilled from the selected A2L symbol
            # and focuses #patch_raw_value_input (R-PUX3-002); switching to JSON tab + Alt+V keeps JSON tab (F-6)
            await pilot.press("alt+r")
            for _ in range(6):
                await pilot.pause(0.02)
            raw_focused = getattr(app.focused, "id", None)
            panel.query_one("#patch_tab_json", Button).press()
            for _ in range(4):
                await pilot.pause(0.02)
            await pilot.press("alt+v")
            for _ in range(6):
                await pilot.pause(0.02)
            tab_after_val = panel.query_one("#patch_tab_switcher").current

            # Alt+A -> Apply reveals save-back prompt without yanking JSON tab
            await pilot.press("alt+a")
            for _ in range(8):
                await pilot.pause(0.02)
            saveback_shown = not panel.query_one("#patch_saveback_row").has_class("hidden")
            tab_after_apply = panel.query_one("#patch_tab_switcher").current

            # Alt+W (5th live shortcut, F-16) -> real keypress confirms Write file on disk
            await pilot.press("alt+w")
            for _ in range(10):
                await pilot.pause(0.02)
            alt_w_saved = (
                app._change_service.last_summary is not None
                and app._change_service.last_summary.saved_path is not None
                and Path(app._change_service.last_summary.saved_path).exists()
            )
            return (
                ws_patch_logs,
                ws_raw_override,
                ws_panel_active,
                modal_panel_active,
                modal_raw_override,
                btn_labels,
                hints_painted,
                val_logs,
                len(saved_jsons),
                raw_focused,
                tab_after_val,
                tab_after_apply,
                saveback_shown,
                alt_w_saved,
            )

    (
        ws_patch_logs,
        ws_raw_override,
        ws_panel_active,
        modal_panel_active,
        modal_raw_override,
        btn_labels,
        hints_painted,
        val_logs,
        saved_count,
        raw_focused,
        tab_after_val,
        tab_after_apply,
        saveback_shown,
        alt_w_saved,
    ) = asyncio.run(_drive())
    assert ws_patch_logs == [] and ws_raw_override is False and ws_panel_active is False, (
        ws_patch_logs, ws_raw_override, ws_panel_active
    )
    assert modal_panel_active is False and modal_raw_override is False, (modal_panel_active, modal_raw_override)
    assert btn_labels == {
        "patch_doc_validate_button": "Validate",
        "patch_doc_apply_button": "Apply loaded changes",
        "patch_doc_save_button": "Save",
        "patch_saveback_confirm_button": "Write file",
    }, btn_labels
    assert "…" not in hints_painted, f"Pipeline hints clipped: {hints_painted!r}"
    for tok in ("Alt+V", "Alt+A", "Alt+W", "Alt+J", "Alt+R"):
        assert tok in hints_painted, f"Missing {tok} in painted pipeline hints: {hints_painted!r}"
    assert val_logs, "Alt+V did not dispatch Validate"
    assert saved_count >= 1, "Alt+J did not save JSON"
    # R-PUX3-002: Alt+R with an editable A2L symbol selected enters Whole-Bytes Type-Over
    # mode, focusing #patch_raw_value_input instead of detached #patch_raw_addr_input.
    assert raw_focused == "patch_raw_value_input", raw_focused
    assert tab_after_val == "patch_win_json", f"Alt+V yanked tab: {tab_after_val}"
    assert tab_after_apply == "patch_win_json", f"Alt+A yanked tab: {tab_after_apply}"
    assert saveback_shown is True
    assert alt_w_saved is True, "Real pilot.press('alt+w') did not write patched file"


def test_r_pe_v2_25_apply_autofocus_write_and_fail_closed_alt_w(tmp_path: Path) -> None:
    """R-PE-V2.25: Apply auto-focuses Write file on active panel only (never when hidden or behind modal),
    rejects premature Alt+W with warning, deduplicates bursts, and recovers after busy refusal (F-1, F-7, F-13, F-14)."""
    from types import SimpleNamespace
    from s19_app.tui.window_help import WindowHelpScreen

    s19_path, a2l_path, _, _ = _write_inc1_fixture_files(tmp_path)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 34)) as pilot:
            await _load_inc2_session(app, pilot, s19_path, a2l_path)
            panel = app.query_one("#patch_editor_panel")

            # Hidden-panel focus-steal guard (F-1): show_save_prompt while on Workspace must not steal focus
            ws_focus_before = getattr(app.focused, "id", None)
            panel.show_save_prompt("hidden-test.s19", output_format="s19", apply_line="Apply: 1 applied")
            await pilot.pause(0.02)
            ws_focus_after = getattr(app.focused, "id", None)
            panel.hide_save_prompt()
            await pilot.pause(0.02)

            # Switch to Patch Editor and verify behind-modal non-steal (F-14)
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            app.push_screen(WindowHelpScreen("patch"))
            await pilot.pause(0.04)
            default_focus_before_modal = getattr(app.default_screen.focused, "id", None)
            panel.show_save_prompt("modal-test.s19", output_format="s19", apply_line="Apply: 1 applied")
            await pilot.pause(0.02)
            default_focus_after_modal = getattr(app.default_screen.focused, "id", None)
            panel.hide_save_prompt()
            app.pop_screen()
            await pilot.pause(0.04)

            # Premature Alt+W before Apply -> 0 decisions, 0 disk writes, explicit warning notify
            decisions: list[object] = []
            orig_post = panel.post_message

            def _spy_post(msg):
                if isinstance(msg, panel.SaveBackDecision):
                    decisions.append(msg.filename)
                return orig_post(msg)

            panel.post_message = _spy_post
            notifies: list[tuple[str, str]] = []
            orig_notify = panel.notify

            def _spy_notify(message, **kwargs):
                notifies.append((str(message), str(kwargs.get("severity", ""))))
                return orig_notify(message, **kwargs)

            panel.notify = _spy_notify
            patched_before = list(tmp_path.rglob("*-patched.s19")) + list(app.workarea.rglob("*-patched.s19"))
            await pilot.press("alt+w")
            for _ in range(6):
                await pilot.pause(0.02)
            premature_decisions = list(decisions)
            premature_notifies = list(notifies)
            patched_after_premature = list(tmp_path.rglob("*-patched.s19")) + list(app.workarea.rglob("*-patched.s19"))

            # Stage 1 edit and Apply -> Write file auto-focused
            await pilot.press("alt+p", "2", "5", "enter")
            for _ in range(8):
                await pilot.pause(0.02)
            await pilot.press("alt+a")
            for _ in range(8):
                await pilot.pause(0.02)
            focused_after_apply = getattr(app.focused, "id", None)

            # Busy-refusal recovery (F-13): first Alt+W refused while busy -> prompt stays open,
            # _saveback_submitted re-arms after refresh, retry succeeds cleanly!
            decisions.clear()
            orig_running = app._running_session_action
            app._running_session_action = lambda: SimpleNamespace(label="Testing busy")
            await pilot.press("alt+w")
            for _ in range(6):
                await pilot.pause(0.02)
            busy_prompt_still_open = not panel.query_one("#patch_saveback_row").has_class("hidden")
            busy_rearmed = panel._saveback_submitted is False
            app._running_session_action = orig_running

            # Rapid burst on retry (F-7): must post at most ONE SaveBackDecision and write file
            decisions.clear()
            panel.action_pipeline_write()
            panel.action_pipeline_write()
            for _ in range(10):
                await pilot.pause(0.02)
            write_decisions = list(decisions)
            written_files = list(app.workarea.rglob("*-patched.s19")) + list(tmp_path.rglob("*-patched.s19"))
            return (
                ws_focus_before,
                ws_focus_after,
                default_focus_before_modal,
                default_focus_after_modal,
                premature_decisions,
                premature_notifies,
                len(patched_before),
                len(patched_after_premature),
                focused_after_apply,
                busy_prompt_still_open,
                busy_rearmed,
                write_decisions,
                len(written_files),
            )

    (
        ws_before,
        ws_after,
        modal_before,
        modal_after,
        premature,
        premature_notifies,
        before_cnt,
        after_premature_cnt,
        focused_after_apply,
        busy_open,
        busy_rearmed,
        write_decisions,
        written_cnt,
    ) = asyncio.run(_drive())
    assert ws_after != "patch_saveback_confirm_button" and ws_after == ws_before, (ws_before, ws_after)
    assert modal_after != "patch_saveback_confirm_button" and modal_after == modal_before, (modal_before, modal_after)
    assert premature == [] and after_premature_cnt == before_cnt, (premature, before_cnt, after_premature_cnt)
    assert any("Alt+A" in msg and sev == "warning" for msg, sev in premature_notifies), premature_notifies
    assert focused_after_apply == "patch_saveback_confirm_button", focused_after_apply
    assert busy_open is True and busy_rearmed is True, (busy_open, busy_rearmed)
    assert len(write_decisions) == 1, f"Duplicate SaveBackDecision fired: {write_decisions}"
    assert written_cnt >= 1, "Patched file was not written on disk"


def test_r_pe_v2_26_j_scalar_real_key_budget_phys_and_hex(tmp_path: Path) -> None:
    """R-PE-V2.26: Real-key J-Scalar (no .focus(), 0 Tabs) completes in <= 9 keys (Phys at 118x34 & 80x24)
    and <= 11 keys (Hex at 118x34) with verified patched S19 bytes written to disk."""
    from s19_app.core import S19File

    async def _run_path(sub: Path, size: tuple[int, int], keys: list[str]) -> tuple[int, int, bytes]:
        sub.mkdir(parents=True, exist_ok=True)
        s19_path, a2l_path, _, _ = _write_inc1_fixture_files(sub)
        app = S19TuiApp(base_dir=sub)
        async with app.run_test(size=size) as pilot:
            await _load_inc2_session(app, pilot, s19_path, a2l_path)
            tab_count = sum(1 for k in keys if k == "tab")
            for k in keys:
                await pilot.press(k)
                await pilot.pause(0.03)
            for _ in range(15):
                if app._change_service.last_summary and app._change_service.last_summary.saved_path:
                    break
                await pilot.pause(0.03)
            saved = app._change_service.last_summary.saved_path
            assert saved is not None and Path(saved).exists(), "Patched S19 was not saved"
            parsed = S19File(str(saved))
            mm = parsed.get_memory_map()
            got_bytes = bytes([mm[0x1000], mm[0x1001]])
            return len(keys), tab_count, got_bytes

    # Row 0 is CAL_RPM_LIM (UWORD LE at 0x1000, RAT_FUNC /10): physical 25 -> raw 250 (0x00FA -> FA 00)
    phys_keys = ["6", "alt+p", "2", "5", "enter", "alt+a", "enter"]
    n_phys, tabs_phys, bytes_phys = asyncio.run(_run_path(tmp_path / "phys118", (118, 34), phys_keys))
    assert n_phys <= 9 and tabs_phys == 0, (n_phys, tabs_phys)
    assert bytes_phys == b"\xfa\x00", bytes_phys.hex()

    # Same physical path at narrow 80x24 floor
    n_phys_80, tabs_phys_80, bytes_phys_80 = asyncio.run(_run_path(tmp_path / "phys80", (80, 24), phys_keys))
    assert n_phys_80 <= 9 and tabs_phys_80 == 0, (n_phys_80, tabs_phys_80)
    assert bytes_phys_80 == b"\xfa\x00", bytes_phys_80.hex()

    # Hex path on CAL_RPM_LIM: DC 05 -> 150.0 (10 keys total, 0 Tabs)
    hex_keys = ["6", "alt+x", "D", "C", " ", "0", "5", "enter", "alt+a", "enter"]
    n_hex, tabs_hex, bytes_hex = asyncio.run(_run_path(tmp_path / "hex118", (118, 34), hex_keys))
    assert n_hex <= 11 and tabs_hex == 0, (n_hex, tabs_hex)
    assert bytes_hex == b"\xdc\x05", bytes_hex.hex()


def test_r_pe_v2_27_inspector_and_saveback_enter_submit(tmp_path: Path) -> None:
    """R-PE-V2.27: Enter advances Inspector address -> bytes, submits bytes & string entries,
    and confirms visible save-back name input once."""
    s19_path, _, _, _ = _write_inc1_fixture_files(tmp_path)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 34)) as pilot:
            await _load_inc2_session(app, pilot, s19_path, None)
            await pilot.press("6")
            for _ in range(6):
                await pilot.pause(0.02)
            panel = app.query_one("#patch_editor_panel")
            # Open Inspector tab directly and focus Inspector address input (inc-3 F-4)
            panel.query_one("#patch_tab_inspector", Button).press()
            for _ in range(4):
                await pilot.pause(0.02)
            panel.query_one("#patch_entry_address_input", Input).focus()
            await pilot.pause(0.02)
            # 1) Enter in address advances focus to bytes
            await pilot.press(*list("0x1000"), "enter")
            await pilot.pause(0.03)
            after_addr_enter = getattr(app.focused, "id", None)
            # 2) Enter in bytes submits add_entry
            await pilot.press(*list("AA BB"), "enter")
            for _ in range(8):
                await pilot.pause(0.02)
            count_after_bytes = len(app._change_service.document.entries)
            # 3) Enter in string input submits add_entry
            panel.query_one("#patch_entry_address_input", Input).value = "0x1040"
            panel.query_one("#patch_entry_bytes_input", Input).value = ""
            str_inp = panel.query_one("#patch_entry_value_input", Input)
            str_inp.focus()
            await pilot.pause(0.02)
            await pilot.press(*list("HI"), "enter")
            for _ in range(8):
                await pilot.pause(0.02)
            count_after_str = len(app._change_service.document.entries)
            # 4) Apply, focus save-back name input, press Enter -> writes file once
            decisions: list[object] = []
            orig_post = panel.post_message

            def _spy_post(msg):
                if isinstance(msg, panel.SaveBackDecision):
                    decisions.append(msg.filename)
                return orig_post(msg)

            panel.post_message = _spy_post
            await pilot.press("alt+a")
            for _ in range(8):
                await pilot.pause(0.02)
            name_inp = panel.query_one("#patch_saveback_name_input", Input)
            name_inp.focus()
            await pilot.pause(0.02)
            await pilot.press("enter")
            await pilot.press("enter")
            for _ in range(10):
                await pilot.pause(0.02)
            saved = app._change_service.last_summary.saved_path if app._change_service.last_summary else None
            return after_addr_enter, count_after_bytes, count_after_str, decisions, saved is not None and Path(saved).exists()

    after_addr, cnt_bytes, cnt_str, decisions, saved_ok = asyncio.run(_drive())
    assert after_addr == "patch_entry_bytes_input", after_addr
    assert cnt_bytes == 1, cnt_bytes
    assert cnt_str == 2, cnt_str
    assert len(decisions) == 1, decisions
    assert saved_ok is True


def test_r_pe_v2_28_lifecycle_stepper_state_machine_and_zero_hex(tmp_path: Path) -> None:
    """R-PE-V2.28: 4-stage lifecycle stepper transitions deterministically across all 4 stages,
    survives post-apply refresh_entries and Validate, drops on decline/edit/note_staged/unload,
    uses non-colour-dependent narrow glyphs, works on __new__, and adds 0 raw hex literals."""
    import re
    from s19_app.tui.screens_directionb.patch_editor.panel import PatchEditorPanel

    # __new__ safety (F-9)
    bare = PatchEditorPanel.__new__(PatchEditorPanel)
    assert bare._lifecycle_stage() == 1

    # Zero new raw hex literals in inc-2 Python sources & styles.tcss tail (F-8)
    repo_root = Path(__file__).resolve().parents[1]
    for rel in (
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        "s19_app/tui/screens_directionb/patch_editor/actions.py",
    ):
        src = (repo_root / rel).read_text(encoding="utf-8")
        assert not re.search(r"#[0-9a-fA-F]{6}\b", src), f"Raw hex literal found in {rel}"
    tcss = (repo_root / "s19_app/tui/styles.tcss").read_text(encoding="utf-8")
    anchor = "#patch_editor_panel #patch_top_bar"
    assert anchor in tcss, "inc-2 CSS section missing from styles.tcss"
    tail = tcss[tcss.index(anchor):]
    assert not re.search(r"#[0-9a-fA-F]{6}\b", tail), "Raw hex literal in styles.tcss inc-2 tail"
    assert not re.search(r"light", tail, re.IGNORECASE), "Forbidden 'light' substring in styles.tcss tail (F-8)"

    s19_path, a2l_path, _, _ = _write_inc1_fixture_files(tmp_path)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 34)) as pilot:
            await _load_inc2_session(app, pilot, s19_path, a2l_path)
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            stepper = panel.query_one("#patch_lifecycle_stepper", Static)

            def _snap():
                return panel._lifecycle_stage(), str(stepper.render())

            s1 = _snap()
            # Stage 1 scalar -> Stage 2
            await pilot.press("alt+p", "2", "5", "enter")
            for _ in range(8):
                await pilot.pause(0.02)
            s2 = _snap()
            # Apply -> Stage 3 (must survive patch.py:344 refresh_entries!)
            await pilot.press("alt+a")
            for _ in range(8):
                await pilot.pause(0.02)
            s3 = _snap()
            # Validate while Stage 3 -> must stay Stage 3 (F-3)
            await pilot.press("alt+v")
            for _ in range(6):
                await pilot.pause(0.02)
            s3_after_val = _snap()
            # Failed Inspector add_entry while Stage 3 -> must stay Stage 3 & keep prompt open (F-15)
            panel.query_one("#patch_entry_address_input", Input).value = "NOT_AN_ADDR"
            panel.query_one("#patch_entry_bytes_input", Input).value = "ZZ"
            panel.request_action("add_entry")
            for _ in range(6):
                await pilot.pause(0.02)
            s3_after_bad_add = _snap()
            prompt_still_open_bad_add = not panel.query_one("#patch_saveback_row").has_class("hidden")
            # Decline Don't save -> drops back to Stage 2 (NC-3)
            panel.query_one("#patch_saveback_decline_button", Button).press()
            for _ in range(6):
                await pilot.pause(0.02)
            s2_after_decline = _snap()
            # Re-apply then Enter -> Stage 4 Written (disk)
            await pilot.press("alt+a")
            for _ in range(8):
                await pilot.pause(0.02)
            await pilot.press("enter")
            for _ in range(10):
                await pilot.pause(0.02)
            s4 = _snap()
            # Stage another edit (note_staged) -> drops back to Stage 2 and closes any open prompt (F-3)
            await pilot.press("alt+p", "3", "0", "enter")
            for _ in range(8):
                await pilot.pause(0.02)
            s2_after_restage = _snap()
            # Re-apply, then note_staged directly closes open save-back prompt (bench record path, F-3)
            await pilot.press("alt+a")
            for _ in range(8):
                await pilot.pause(0.02)
            panel.note_staged("CAL_GAIN_LIN", advance=False)
            await pilot.pause(0.02)
            prompt_closed_by_note_staged = panel.query_one("#patch_saveback_row").has_class("hidden")
            s2_after_note_staged = _snap()
            # Simulate _apply_entry_json_edit (changed bytes through refresh_entries while Stage 4) -> clears Stage 4
            panel.show_before_after_prompt()
            await pilot.pause(0.02)
            assert panel._lifecycle_stage() == 4
            app._change_service.add_entry("0x1040", "", "CC DD")
            panel.refresh_entries(app._change_service.rows(app.current_file.ranges if app.current_file else None))
            await pilot.pause(0.02)
            s2_after_json_edit = _snap()
            # Unload image (set_image_mem_map(None)) clears Stage 3 AND Stage 4 and hides prompts
            panel.show_save_prompt("u.s19", output_format="s19", apply_line="Apply: 1 applied")
            panel.show_before_after_prompt()
            panel.set_image_mem_map(None)
            await pilot.pause(0.02)
            s_after_unload = _snap()
            sb_hidden = panel.query_one("#patch_saveback_row").has_class("hidden")
            ba_hidden = panel.query_one("#patch_before_after_row").has_class("hidden")
            return (
                s1, s2, s3, s3_after_val, s3_after_bad_add, prompt_still_open_bad_add,
                s2_after_decline, s4, s2_after_restage, prompt_closed_by_note_staged,
                s2_after_note_staged, s2_after_json_edit, s_after_unload, sb_hidden, ba_hidden,
            )

    (
        s1, s2, s3, s3_after_val, s3_after_bad_add, prompt_still_open_bad_add,
        s2_after_decline, s4, s2_after_restage, prompt_closed,
        s2_after_note_staged, s2_after_json_edit, s_after_unload, sb_hidden, ba_hidden,
    ) = asyncio.run(_drive())
    assert s1[0] == 1 and "● Draft" in s1[1] and "○ Staged" in s1[1], s1
    assert s2[0] == 2 and "✓ Draft" in s2[1] and "● Staged" in s2[1], s2
    assert s3[0] == 3 and "● Applied (RAM)" in s3[1] and "○ Written (disk)" in s3[1], s3
    assert s3_after_val[0] == 3, s3_after_val
    assert s3_after_bad_add[0] == 3 and prompt_still_open_bad_add is True, (s3_after_bad_add, prompt_still_open_bad_add)
    assert s2_after_decline[0] == 2 and "○ Written (disk)" in s2_after_decline[1], s2_after_decline
    assert s4[0] == 4 and "● Written (disk)" in s4[1] and "✓ Applied (RAM)" in s4[1], s4
    assert s2_after_restage[0] == 2, s2_after_restage
    assert prompt_closed is True and s2_after_note_staged[0] == 2, (prompt_closed, s2_after_note_staged)
    assert s2_after_json_edit[0] == 2, s2_after_json_edit
    assert s_after_unload[0] == 2 and sb_hidden is True and ba_hidden is True, (s_after_unload, sb_hidden, ba_hidden)
    # Plain-text non-colour-dependent distinction across all 4 stages (NO_COLOR parity, F-10 / F-16)
    assert len({s1[1], s2[1], s3[1], s4[1]}) == 4, (s1[1], s2[1], s3[1], s4[1])

    # Compact <92-col stepper form at 80x24 (RAM / Disk labels, F-16)
    async def _drive_compact():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            stepper = app.query_one("#patch_lifecycle_stepper", Static)
            return str(stepper.render())

    compact_stepper = asyncio.run(_drive_compact())
    assert "RAM" in compact_stepper and "Disk" in compact_stepper and "Applied (RAM)" not in compact_stepper, compact_stepper


def test_r_pe_v2_29_responsive_dock_80x24_and_ribbon_reflow(tmp_path: Path) -> None:
    """R-PE-V2.29: Commit Pipeline Bar stays visible at scroll 0 at 80x24 and 118x34, export dock
    replaces bottom dock cleanly on Apply at 80x24 with 0 overlap, and ribbon tail-clip survives stepper reflow."""
    from tests.b97_probes import painted_rows

    s19_path, a2l_path, _, _ = _write_inc1_fixture_files(tmp_path)

    async def _drive(size: tuple[int, int]):
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await _load_inc2_session(app, pilot, s19_path, a2l_path)
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            panel = app.query_one("#patch_editor_panel")
            controls = panel.query_one("#patch_doc_controls")
            hints = panel.query_one("#patch_pipeline_hints", Static)
            btns = [
                panel.query_one(f"#{bid}", Button)
                for bid in ("patch_doc_validate_button", "patch_doc_apply_button", "patch_doc_save_button")
            ]
            pre_apply_visible = all(
                panel.content_region.contains_region(b.region) and b.region.height == 1
                for b in btns
            )
            hints_painted = painted_rows(app, hints)[0].strip()
            hints_visible = (
                panel.content_region.contains_region(hints.region)
                and hints.region.height == 1
                and hints.region.right <= controls.content_region.right
                and "…" not in hints_painted
            )
            top_bar_h = panel.query_one("#patch_top_bar").region.height
            sheet_h = panel.query_one("#patch_sheet_win").region.height

            # Stage and Apply
            await pilot.press("alt+p", "2", "5", "enter")
            for _ in range(8):
                await pilot.pause(0.02)
            await pilot.press("alt+a")
            for _ in range(8):
                await pilot.pause(0.02)
            confirm = panel.query_one("#patch_saveback_confirm_button", Button)
            decline = panel.query_one("#patch_saveback_decline_button", Button)
            dock = panel.query_one("#patch_export_dock")
            post_apply_visible = (
                panel.content_region.contains_region(confirm.region)
                and panel.content_region.contains_region(decline.region)
                and confirm.region.height == 1
                and decline.region.height == 1
            )
            no_dock_overlap = not controls.region.overlaps(dock.region)

            # Long filename tail-clip check after stepper reflow (F-4)
            long_name = "calib_" + "_".join(f"segment{i:02d}" for i in range(11)) + "_TAIL_MARK.json"
            panel._identity = (long_name, "change")
            panel._refresh_ribbon()
            await pilot.pause(0.02)
            await pilot.pause(0.02)
            ribbon_w = panel.query_one("#patch_identity_ribbon")
            ribbon_painted = painted_rows(app, ribbon_w)[0].rstrip()
            return (
                pre_apply_visible,
                hints_visible,
                hints_painted,
                top_bar_h,
                sheet_h,
                post_apply_visible,
                no_dock_overlap,
                ribbon_painted,
                panel.scroll_offset.y,
            )

    pre80, hints80, hp80, top80, sheet80, post80, no_ov80, rib80, sc80 = asyncio.run(_drive((80, 24)))
    assert pre80 is True and hints80 is True, (pre80, hints80, hp80)
    assert "Alt+V/A/W/J" in hp80 and "Alt+R Raw" in hp80, hp80
    assert top80 == 1 and sheet80 >= 12, (top80, sheet80)
    assert post80 is True and no_ov80 is True, (post80, no_ov80)
    assert sc80 == 0, sc80
    assert rib80.endswith("_TAIL_MARK.json · change"), rib80

    pre118, hints118, hp118, top118, sheet118, post118, no_ov118, rib118, sc118 = asyncio.run(_drive((118, 34)))
    assert pre118 is True and hints118 is True, (pre118, hints118, hp118)
    assert "Alt+V Val" in hp118 and "Alt+A Apply" in hp118 and "Alt+R Raw" in hp118, hp118
    # R-PF3-001: hiding #patch_cdfx_bar reclaims exactly 1 vertical row for #patch_sheet_win (18 -> 19).
    assert top118 == 1 and sheet118 == 19, (top118, sheet118)
    assert post118 is True and no_ov118 is True, (post118, no_ov118)
    assert sc118 == 0, sc118
    assert rib118.endswith("_TAIL_MARK.json · change"), rib118


# ===========================================================================
# Track 3 inc-3 — Adaptive Top Target Raw / Multi-Byte Packer (R-PE-V2.32..35)
# ===========================================================================


def test_r_pe_v2_32_adaptive_top_target_activation_and_alt_t_e_r(tmp_path: Path) -> None:
    """R-PE-V2.32/1: Adaptive Top Target activates automatically on S19-only load (0% dead sheet),
    supports Alt+T kind cycling and Alt+E LE/BE toggling, keeps StagingSheet on empty startup
    and zero-match A2L filter, toggles via Alt+R, and returns to StagingSheet on fresh A2L attach."""
    s19_path, a2l_path, _, _ = _write_inc1_fixture_files(tmp_path)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 34)) as pilot:
            # 1. Empty startup (a2l=False, image=False) -> StagingSheet stays active
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            panel = app.query_one("#patch_editor_panel")
            sw = panel.query_one("#patch_sheet_switcher")
            empty_mode = sw.current
            empty_title = panel.query_one("#patch_sheet_win").border_title

            # 2. Load S19 only on Workspace then switch 6 -> RawTargetPane active (0% dead sheet)
            await pilot.press("1")
            await pilot.pause(0.03)
            await _load_inc2_session(app, pilot, s19_path, None)
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            s19_only_mode = sw.current
            s19_only_title = panel.query_one("#patch_sheet_win").border_title
            s19_only_sub = panel.query_one("#patch_sheet_win").border_subtitle or ""
            s19_only_buttons = list(panel.query_one("#patch_raw_target_pane").query(Button))

            # Alt+T cycles all 6 kinds and wraps raw -> u8 -> u16 -> u32 -> f32 -> utf8 -> raw
            pane = panel.query_one("#patch_raw_target_pane")
            kind_cycle = [pane._kind]
            for _ in range(6):
                await pilot.press("alt+t")
                await pilot.pause(0.01)
                kind_cycle.append(pane._kind)

            # Alt+T to u16; Alt+E toggles LE -> BE with live byte flip
            await pilot.press(*list("0x1000"), "enter", *list("500"))
            await pilot.pause(0.03)
            await pilot.press("alt+t")  # u8
            await pilot.press("alt+t")  # u16 LE
            await pilot.pause(0.03)
            verdict_u16_le = str(panel.query_one("#patch_raw_verdict", Static).render())
            await pilot.press("alt+e")  # u16 BE
            await pilot.pause(0.03)
            verdict_u16_be = str(panel.query_one("#patch_raw_verdict", Static).render())

            # Alt+R toggles back to StagingSheet even with S19-only (F-3), and Alt+R toggles back to Raw
            await pilot.press("alt+r")
            for _ in range(6):
                await pilot.pause(0.02)
            after_toggle_off = sw.current
            # F-11: Unloading image resets manual override so fresh S19 re-activates RawTargetPane
            panel.set_image_mem_map(None)
            await pilot.pause(0.02)
            panel.set_image_mem_map(app.current_file.mem_map)
            await pilot.pause(0.02)
            after_unload_reload = sw.current
            # Re-focus raw address input before attaching A2L to test F-9 focus preservation
            panel.query_one("#patch_raw_addr_input", Input).focus()
            await pilot.pause(0.02)

            # 3. Fresh A2L attach automatically transitions back to StagingSheet & rehomes focus (F-9)
            app.load_a2l_from_path(a2l_path)
            for _ in range(100):
                if panel._sheet.rows and not app._busy.runs:
                    break
                await pilot.pause(0.025)
            for _ in range(6):
                await pilot.pause(0.02)
            after_a2l_mode = sw.current
            focus_after_a2l = getattr(app.focused, "id", None)

            # Alt+R from A2L-loaded state toggles to Raw and back to Sheet
            await pilot.press("alt+r")
            for _ in range(4):
                await pilot.pause(0.02)
            a2l_alt_r_on = sw.current
            await pilot.press("alt+r")
            for _ in range(4):
                await pilot.pause(0.02)
            a2l_alt_r_off = sw.current

            # Zero-match A2L filter keeps StagingSheet active (NOT RawTargetPane)
            filt = panel.query_one("#patch_param_filter", Input)
            filt.value = "__NO_MATCH_ZZZ__"
            for _ in range(8):
                await pilot.pause(0.02)
            zero_match_mode = sw.current
            return (
                empty_mode,
                empty_title,
                s19_only_mode,
                s19_only_title,
                s19_only_sub,
                len(s19_only_buttons),
                kind_cycle,
                verdict_u16_le,
                verdict_u16_be,
                after_toggle_off,
                after_unload_reload,
                after_a2l_mode,
                focus_after_a2l,
                a2l_alt_r_on,
                a2l_alt_r_off,
                zero_match_mode,
            )

    (
        empty_mode,
        empty_title,
        s19_only_mode,
        s19_only_title,
        s19_only_sub,
        raw_btn_cnt,
        kind_cycle,
        v_le,
        v_be,
        off_mode,
        reload_mode,
        a2l_mode,
        foc_a2l,
        a2l_r_on,
        a2l_r_off,
        zero_mode,
    ) = asyncio.run(_drive())
    assert empty_mode == "patch_sheet" and empty_title == "STAGING SHEET", (empty_mode, empty_title)
    assert s19_only_mode == "patch_raw_target_pane" and s19_only_title == "RAW TARGET PACKER", (s19_only_mode, s19_only_title)
    assert "●" not in s19_only_sub, s19_only_sub
    assert raw_btn_cnt == 0, raw_btn_cnt
    assert kind_cycle == ["raw", "u8", "u16", "u32", "f32", "utf8", "raw"], kind_cycle
    assert "F4 01" in v_le and "01 F4" in v_be, (v_le, v_be)
    assert off_mode == "patch_sheet" and reload_mode == "patch_raw_target_pane", (off_mode, reload_mode)
    assert a2l_mode == "patch_sheet" and foc_a2l == "patch_sheet_body", (a2l_mode, foc_a2l)
    assert a2l_r_on == "patch_raw_target_pane" and a2l_r_off == "patch_sheet", (a2l_r_on, a2l_r_off)
    assert zero_mode == "patch_sheet", zero_mode


def test_r_pe_v2_33_j_raw_real_key_budget_118x34_and_80x24(tmp_path: Path) -> None:
    """R-PE-V2.33/1: Real-key Pilot J-Raw (no .focus(), <= 23 keys, <= 2 Tabs) patches 4 bytes
    end-to-end on disk at both 118x34 and 80x24 with 0% dead sheet."""
    from s19_app.core import S19File

    async def _run_raw(sub: Path, size: tuple[int, int]) -> tuple[int, int, str, bytes]:
        sub.mkdir(parents=True, exist_ok=True)
        s19_path, _, _, _ = _write_inc1_fixture_files(sub)
        app = S19TuiApp(base_dir=sub)
        async with app.run_test(size=size) as pilot:
            await _load_inc2_session(app, pilot, s19_path, None)
            keys = ["6", *list("0x1000"), "tab", *list("DE AD BE EF"), "enter", "alt+a", "enter"]
            tab_cnt = sum(1 for k in keys if k == "tab")
            first_focus = ""
            for idx, k in enumerate(keys):
                await pilot.press(k)
                await pilot.pause(0.03)
                if idx == 0:
                    for _ in range(6):
                        await pilot.pause(0.02)
                    first_focus = getattr(app.focused, "id", "") or ""
            for _ in range(15):
                if app._change_service.last_summary and app._change_service.last_summary.saved_path:
                    break
                await pilot.pause(0.03)
            saved = app._change_service.last_summary.saved_path
            assert saved is not None and Path(saved).exists(), f"J-Raw did not write patched S19 at {size}"
            mm = S19File(str(saved)).get_memory_map()
            got = bytes([mm[0x1000 + i] for i in range(4)])
            return len(keys), tab_cnt, first_focus, got

    for label, size in (("118x34", (118, 34)), ("80x24", (80, 24))):
        n_keys, n_tabs, focused_6, got_bytes = asyncio.run(_run_raw(tmp_path / label, size))
        assert focused_6 == "patch_raw_addr_input", (label, focused_6)
        assert n_keys <= 23 and n_tabs <= 2, (label, n_keys, n_tabs)
        assert got_bytes == b"\xde\xad\xbe\xef", (label, got_bytes.hex())


def test_r_pe_v2_34_raw_enter_submit_and_ledger_row_reload_edit(tmp_path: Path) -> None:
    """R-PE-V2.34/1: Enter advances address -> value, refuses invalid raw payload with 0 staged entries,
    stages valid bytes, and Enter on a ledger row reloads into visible RawTargetPane and replaces bytes
    in place via edit_entry without duplicate-address refusal (F-2, F-6)."""
    s19_path, a2l_path, _, _ = _write_inc1_fixture_files(tmp_path)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 34)) as pilot:
            await _load_inc2_session(app, pilot, s19_path, a2l_path)
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            panel = app.query_one("#patch_editor_panel")
            # R-PUX3-002 / R-PUX3-011: when an editable A2L symbol is selected, Alt+R opens
            # Whole-Bytes Type-Over mode (hiding #patch_raw_addr_row). Filter out all symbols so
            # no symbol is selected, exercising detached RawTargetPane entry via Alt+R (R-PUX3-011).
            filt = panel.query_one("#patch_param_filter", Input)
            filt.value = "__NO_MATCH_ZZZ__"
            for _ in range(40):
                if panel._sheet._row() is None:
                    break
                await pilot.pause(0.02)
            # Toggle into detached RawTargetPane via Alt+R
            await pilot.press("alt+r")
            for _ in range(6):
                await pilot.pause(0.02)
            # 0. Hostile markup in address input renders literally with 0 staged entries (R-PE-V2.31 UI arm)
            await pilot.press(*list("[red]PWN[/red][/nope]"))
            await pilot.pause(0.03)
            hostile_verdict = str(panel.query_one("#patch_raw_verdict", Static).render())
            await pilot.press("enter", "enter")
            await pilot.pause(0.03)
            cnt_hostile = len(app._change_service.document.entries)
            await pilot.press("shift+tab", "ctrl+a", "delete")
            await pilot.pause(0.02)
            # 1. Enter in address advances to value
            await pilot.press(*list("0x1000"), "enter")
            await pilot.pause(0.03)
            after_addr_enter = getattr(app.focused, "id", None)
            # 2. Invalid raw payload stages 0 entries
            await pilot.press(*list("ZZ"), "enter")
            for _ in range(6):
                await pilot.pause(0.02)
            cnt_invalid = len(app._change_service.document.entries)
            # 3. Valid raw payload stages 1 entry
            await pilot.press("ctrl+a", "delete", *list("DE AD BE EF"), "enter")
            for _ in range(8):
                await pilot.pause(0.02)
            cnt_after_add = len(app._change_service.document.entries)
            first_bytes = tuple(app._change_service.document.entries[0].encoded_bytes)
            # Seed stale string value in Inspector to verify ledger row reload clears it
            panel.query_one("#patch_entry_value_input", Input).value = "stale"
            # Toggle back to A2L sheet and restore A2L rows so RawTargetPane is hidden (F-6 check!)
            await pilot.press("alt+r")
            for _ in range(6):
                await pilot.pause(0.02)
            filt.value = ""
            for _ in range(40):
                if panel._sheet.rows:
                    break
                await pilot.pause(0.02)
            assert panel.query_one("#patch_sheet_switcher").current == "patch_sheet"
            # 4. Press Enter on ledger row 0 -> switches to visible RawTargetPane & focuses value input
            table = panel.query_one("#patch_doc_entries_table")
            table.focus()
            await pilot.pause(0.03)
            await pilot.press("enter")
            for _ in range(6):
                await pilot.pause(0.02)
            mode_after_row_enter = panel.query_one("#patch_sheet_switcher").current
            focused_after_row_enter = getattr(app.focused, "id", None)
            reloaded_addr = panel.query_one("#patch_raw_addr_input", Input).value
            reloaded_val = panel.query_one("#patch_raw_value_input", Input).value
            insp_addr = panel.query_one("#patch_entry_address_input", Input).value
            insp_val = panel.query_one("#patch_entry_value_input", Input).value
            insp_bytes = panel.query_one("#patch_entry_bytes_input", Input).value
            # 5. Overwrite reloaded bytes and press Enter -> updates entry in place via edit_entry (F-2)!
            await pilot.press(*list("CA FE BA BE"), "enter")
            for _ in range(8):
                await pilot.pause(0.02)
            cnt_after_edit = len(app._change_service.document.entries)
            edited_bytes = tuple(app._change_service.document.entries[0].encoded_bytes)
            # 6. Duplicate-address refusal (F-12): two rows sharing 0x1000 refuse overwrite cleanly
            import json
            from s19_app.tui.changes.io import FORMAT_ID, FORMAT_VERSION
            dup_doc = json.dumps({
                "format": FORMAT_ID,
                "version": FORMAT_VERSION,
                "kind": "change",
                "encoding": "utf-8",
                "value_mode": "text",
                "entries": [
                    {"type": "bytes", "address": "0x1000", "bytes": "AA BB"},
                    {"type": "bytes", "address": "0x1000", "bytes": "CC DD"},
                ],
            })
            panel.post_message(panel.ActionRequested("parse_paste", "", "", "", paste_text=dup_doc))
            for _ in range(8):
                await pilot.pause(0.02)
            table.focus()
            await pilot.press("down", "enter")
            for _ in range(6):
                await pilot.pause(0.02)
            await pilot.press(*list("EE FF"), "enter")
            for _ in range(6):
                await pilot.pause(0.02)
            dup_entries = [tuple(e.encoded_bytes) for e in app._change_service.document.entries]
            return (
                hostile_verdict,
                cnt_hostile,
                after_addr_enter,
                cnt_invalid,
                cnt_after_add,
                first_bytes,
                mode_after_row_enter,
                focused_after_row_enter,
                reloaded_addr,
                reloaded_val,
                insp_addr,
                insp_val,
                insp_bytes,
                cnt_after_edit,
                edited_bytes,
                dup_entries,
            )

    (
        hostile_v,
        cnt_hostile,
        after_addr,
        cnt_invalid,
        cnt_add,
        first_b,
        mode_row,
        foc_row,
        r_addr,
        r_val,
        i_addr,
        i_val,
        i_bytes,
        cnt_edit,
        edit_b,
        dup_entries,
    ) = asyncio.run(_drive())
    assert "[red]PWN[/red]" in hostile_v and cnt_hostile == 0, (hostile_v, cnt_hostile)
    assert after_addr == "patch_raw_value_input", after_addr
    assert cnt_invalid == 0, cnt_invalid
    assert cnt_add == 1 and first_b == (0xDE, 0xAD, 0xBE, 0xEF), (cnt_add, first_b)
    assert mode_row == "patch_raw_target_pane" and foc_row == "patch_raw_value_input", (mode_row, foc_row)
    assert (r_addr, r_val, i_addr, i_val, i_bytes) == ("0x1000", "DE AD BE EF", "0x1000", "", "DE AD BE EF")
    assert cnt_edit == 1 and edit_b == (0xCA, 0xFE, 0xBA, 0xBE), (cnt_edit, edit_b)
    assert dup_entries == [(0xAA, 0xBB), (0xCC, 0xDD)], dup_entries


def test_r_pe_v2_35_raw_pane_fit_80x24_and_background_load_focus(tmp_path: Path) -> None:
    """R-PE-V2.35/1: RawTargetPane fits unclipped with 0 overlap inside #patch_sheet_win at 80x24
    and 118x34, and background image load onto open empty Patch Editor activates RawTargetPane
    while keeping focus on #patch_editor_panel so single-key 'p' opens Load Project."""
    from tests.b97_probes import painted_rows

    s19_path, _, _, _ = _write_inc1_fixture_files(tmp_path)

    async def _check_fit(size: tuple[int, int]):
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await _load_inc2_session(app, pilot, s19_path, None)
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            await pilot.press(*list("0x100E"), "tab", *list("DE AD BE EF"))
            for _ in range(4):
                await pilot.pause(0.02)
            panel = app.query_one("#patch_editor_panel")
            win = panel.query_one("#patch_sheet_win")
            pane = panel.query_one("#patch_raw_target_pane")
            from textual.widgets import Label
            kids = [
                pane.query_one("#patch_raw_mode_bar"),
                *list(pane.query(Label)),
                pane.query_one("#patch_raw_addr_input"),
                pane.query_one("#patch_raw_value_input"),
                pane.query_one("#patch_raw_verdict"),
                pane.query_one("#patch_raw_mem_preview"),
            ]
            all_inside = all(
                win.content_region.contains_region(k.region) and k.region.height >= 1
                for k in kids
            )
            overlaps = [
                (a.id, b.id)
                for i, a in enumerate(kids)
                for b in kids[i + 1:]
                if a.region.overlaps(b.region)
            ]
            mem_painted = "\n".join(painted_rows(app, pane.query_one("#patch_raw_mem_preview")))
            # Also verify hide_save_prompt returns focus to #patch_editor_panel (not an Input)
            panel.show_save_prompt("x.s19", output_format="s19", apply_line="Apply: 1")
            await pilot.pause(0.02)
            panel.hide_save_prompt()
            await pilot.pause(0.02)
            post_hide_focus = getattr(app.focused, "id", None)
            return all_inside, overlaps, pane.max_scroll_y, mem_painted, post_hide_focus

    for size in ((80, 24), (118, 34)):
        ok_in, ovs, max_sy, mem_txt, post_hide = asyncio.run(_check_fit(size))
        assert ok_in is True and ovs == [] and max_sy == 0, (size, ok_in, ovs, max_sy)
        assert "0x1000 WAS" in mem_txt and "0x1010 WAS" in mem_txt and "DE AD" in mem_txt and "BE EF" in mem_txt, (size, mem_txt)
        assert post_hide == "patch_editor_panel", (size, post_hide)

    # Background S19 load onto already-open empty Patch Editor (test_b100_focus.py parity, F-1)
    async def _check_bg_load():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 34)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            for _ in range(8):
                await pilot.pause(0.02)
            app.load_from_path(s19_path)
            for _ in range(100):
                if app.current_file is not None and not app._busy.runs:
                    break
                await pilot.pause(0.025)
            for _ in range(12):
                await pilot.pause(0.02)
            panel = app.query_one("#patch_editor_panel")
            mode = panel.query_one("#patch_sheet_switcher").current
            fid = getattr(app.focused, "id", None)
            # Single-key 'p' opens Load Project because focus stayed on #patch_editor_panel
            screens_before_p = len(app.screen_stack)
            await pilot.press("p")
            for _ in range(6):
                await pilot.pause(0.02)
            screens_after_p = len(app.screen_stack)
            if screens_after_p > screens_before_p:
                await pilot.press("escape")
                for _ in range(6):
                    await pilot.pause(0.02)
            # Switch away to Workspace and back via 6 -> now lands directly on #patch_raw_addr_input (F-1)
            await pilot.press("1")
            for _ in range(6):
                await pilot.pause(0.02)
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)
            fid_after_switch = getattr(app.focused, "id", None)
            return mode, fid, screens_after_p > screens_before_p, fid_after_switch

    bg_mode, bg_focus, p_opened_modal, switch_focus = asyncio.run(_check_bg_load())
    assert bg_mode == "patch_raw_target_pane", bg_mode
    assert bg_focus == "patch_editor_panel" and p_opened_modal is True, (bg_focus, p_opened_modal)
    assert switch_focus == "patch_raw_addr_input", f"1->6 switch did not focus raw addr: {switch_focus}"


# ===========================================================================
# Track 3 inc-4 — Spreadsheet Bench UX & 2D Bulk Paste Modal (R-PE-V2.38..41)
# ===========================================================================


def _write_inc4_map_fixture_files(workdir: Path) -> tuple[Path, Path]:
    def _s2(addr: int, data: list[int]) -> str:
        payload = [3 + len(data) + 1] + list(addr.to_bytes(3, "big")) + list(data)
        csum = (~(payload[0] + sum(payload[1:]))) & 0xFF
        return "S2" + f"{payload[0]:02X}" + "".join(f"{b:02X}" for b in payload[1:]) + f"{csum:02X}"

    mem: dict[int, int] = {0x1000 + i: 0 for i in range(0xA0)}
    for addr, bs in (
        (0x1050, struct.pack("<4H", 100, 200, 300, 400)),
        (0x1080, struct.pack("<6H", 10, 20, 30, 40, 50, 60)),
    ):
        for off, b in enumerate(bs):
            mem[addr + off] = b
    lines = ["S0030000FC"]
    for off in range(0, 0xA0, 16):
        lines.append(_s2(0x1000 + off, [mem[0x1000 + off + j] for j in range(16)]))
    lines.append("S804000000FB")
    s19_path = workdir / "inc4_demo.s19"
    s19_path.write_text("\n".join(lines) + "\n", encoding="ascii")

    a2l_text = """ASAP2_VERSION 1 71
/begin PROJECT CAL_INC4 ""
  /begin MODULE ECU_CAL ""
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_MAP_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_IDENT_CNT ""
      IDENTICAL "%6.0" "cnt"
    /end COMPU_METHOD
    /begin CHARACTERISTIC CAL_BLK_U16 "4-word block"
      VAL_BLK 0x1050 RL_U16 0 CM_IDENT_CNT 0 65535
      MATRIX_DIM 4 1 1
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_IGN_MAP "Ignition map 3x2"
      MAP 0x1080 RL_MAP_U16 0 CM_IDENT_CNT 0 65535
      /begin AXIS_DESCR
        FIX_AXIS NO_INPUT_QUANTITY CM_IDENT_CNT 3 0 3000
        FIX_AXIS_PAR 1000 10 3
      /end AXIS_DESCR
      /begin AXIS_DESCR
        FIX_AXIS NO_INPUT_QUANTITY CM_IDENT_CNT 2 0 100
        FIX_AXIS_PAR 20 5 2
      /end AXIS_DESCR
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    a2l_path = workdir / "inc4_demo.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")
    return s19_path, a2l_path


def test_r_pe_v2_38_direct_spreadsheet_typing_arrow_commit_and_inline_lifecycle(tmp_path: Path) -> None:
    """R-PE-V2.38/1: Direct digit/sign/decimal typing in bench focus preserves first digit ('500'),
    arrow and shift-arrow commit & step/extend, invalid '-' refused fail-closed, Enter returns to body,
    Escape cancels clearing inline text, blur resets inline state, explicit Enter retains R-PE-BENCH.51,
    and off-bench digit keys still switch screens."""
    s19_path, a2l_path = _write_inc4_map_fixture_files(tmp_path)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 34)) as pilot:
            await _load_inc2_session(app, pilot, s19_path, a2l_path)
            await pilot.press("6")
            for _ in range(10):
                await pilot.pause(0.03)
            panel = app.query_one("#patch_editor_panel")
            sheet = panel.query_one("#patch_sheet", ArrayBenchSheet)
            for _ in range(60):
                st0 = sheet.states.get("CAL_BLK_U16")
                if st0 is not None and st0.values is not None and st0.job is None:
                    break
                await pilot.pause(0.02)

            # Off-bench focus: pressing '1' switches to Workspace (window-switch digits untouched)
            await pilot.press("1")
            await pilot.pause(0.04)
            off_bench_ws = "workspace" if not app.query_one("#screen_workspace").has_class("hidden") else "other"
            await pilot.press("6")
            for _ in range(8):
                await pilot.pause(0.02)

            # Enter #1 activates bench focus on CAL_BLK_U16
            await pilot.press("enter")
            await pilot.pause(0.03)

            # 1. Direct typing '5','0','0' + Right commits '500' (not '00'!) and steps to [1]
            await pilot.press("5", "0", "0", "right")
            await pilot.pause(0.04)
            edit_after_right = dict(sheet.states["CAL_BLK_U16"].edit)
            cursor_after_right = sheet.states["CAL_BLK_U16"].cursor
            foc_after_right = getattr(app.focused, "id", None)

            # 2. Invalid inline '-' + Right, trailing comma '500,' + Right/Enter (F-14), empty + Enter refuse fail-closed
            await pilot.press("-", "right")
            await pilot.pause(0.04)
            edit_after_minus = dict(sheet.states["CAL_BLK_U16"].edit)
            foc_after_minus = getattr(app.focused, "id", None)
            # Escape cancels inline edit and clears inline text
            await pilot.press("escape")
            await pilot.pause(0.04)
            foc_after_esc = getattr(app.focused, "id", None)
            inp_after_esc = panel.query_one("#patch_sheet_input", Input).value

            # Trailing comma '500,' refused on both Right and Enter (F-14)
            await pilot.press("5", "0", "0", ",", "right")
            await pilot.pause(0.03)
            edit_after_comma_r = dict(sheet.states["CAL_BLK_U16"].edit)
            foc_after_comma_r = getattr(app.focused, "id", None)
            await pilot.press("enter")
            await pilot.pause(0.03)
            edit_after_comma_e = dict(sheet.states["CAL_BLK_U16"].edit)
            # Backspace to empty + Enter refused fail-closed
            await pilot.press("ctrl+a", "delete", "enter")
            await pilot.pause(0.03)
            foc_after_empty = getattr(app.focused, "id", None)
            await pilot.press("escape")
            await pilot.pause(0.03)

            # 3. Direct typing '.' and '+' and '650' + Enter commits and returns focus to body
            await pilot.press(".", "5", "enter")
            await pilot.pause(0.03)
            dot_val = sheet.states["CAL_BLK_U16"].edit.get((1,))
            await pilot.press("+", "6", "5", "0", "enter")
            await pilot.pause(0.04)
            edit_after_enter = dict(sheet.states["CAL_BLK_U16"].edit)
            foc_after_enter = getattr(app.focused, "id", None)

            # 4. Direct typing + Shift+Right commits & extends selection
            await pilot.press("right")
            await pilot.pause(0.02)
            await pilot.press("7", "0", "0", "shift+right")
            await pilot.pause(0.04)
            edit_after_shift = dict(sheet.states["CAL_BLK_U16"].edit)
            sel_after_shift = (sheet.states["CAL_BLK_U16"].anchor, sheet.states["CAL_BLK_U16"].cursor)

            # 5. Blur and Revert reset inline state & restore select_on_focus=True
            await pilot.press("9")
            await pilot.pause(0.02)
            inline_active_during = sheet._inline_editing
            await pilot.press("tab")
            await pilot.pause(0.03)
            inline_after_blur = sheet._inline_editing
            sof_after_blur = sheet._input.select_on_focus

            # 6. Explicit Enter #2 preserves R-PE-BENCH.51 (focus stays on Enter) & R-PE-BENCH.47 (Esc keeps operand)
            panel.query_one("#patch_sheet_body").focus()
            await pilot.pause(0.02)
            await pilot.press("enter")
            await pilot.pause(0.03)
            sheet._input.value = "111"
            await pilot.press("enter")
            await pilot.pause(0.03)
            foc_explicit_enter = getattr(app.focused, "id", None)
            await pilot.press("escape")
            await pilot.pause(0.03)
            explicit_esc_kept = panel.query_one("#patch_sheet_input", Input).value

            return (
                off_bench_ws,
                edit_after_right,
                cursor_after_right,
                foc_after_right,
                edit_after_minus,
                foc_after_minus,
                foc_after_esc,
                inp_after_esc,
                edit_after_comma_r,
                foc_after_comma_r,
                edit_after_comma_e,
                foc_after_empty,
                dot_val,
                edit_after_enter,
                foc_after_enter,
                edit_after_shift,
                sel_after_shift,
                inline_active_during,
                inline_after_blur,
                sof_after_blur,
                foc_explicit_enter,
                explicit_esc_kept,
            )

    (
        off_ws,
        ed_r,
        cur_r,
        foc_r,
        ed_m,
        foc_m,
        foc_e,
        inp_e,
        ed_cr,
        foc_cr,
        ed_ce,
        foc_emp,
        dot_v,
        ed_ent,
        foc_ent,
        ed_sh,
        sel_sh,
        in_dur,
        in_blur,
        sof_blur,
        foc_exp,
        exp_esc,
    ) = asyncio.run(_drive())
    assert off_ws == "workspace", off_ws
    assert ed_r == {(0,): "500"} and cur_r == (1, 0) and foc_r == "patch_sheet_body", (ed_r, cur_r, foc_r)
    assert ed_m == {(0,): "500"} and foc_m == "patch_sheet_input", (ed_m, foc_m)
    assert foc_e == "patch_sheet_body" and inp_e == "", (foc_e, inp_e)
    assert ed_cr == {(0,): "500"} and foc_cr == "patch_sheet_input" and ed_ce == {(0,): "500"}
    assert foc_emp == "patch_sheet_input", foc_emp
    assert dot_v == ".5", dot_v
    assert ed_ent == {(0,): "500", (1,): "+650"} and foc_ent == "patch_sheet_body", (ed_ent, foc_ent)
    assert ed_sh[(2,)] == "700" and sel_sh == ((2, 0), (3, 0)), (ed_sh, sel_sh)
    assert in_dur is True and in_blur is False and sof_blur is True, (in_dur, in_blur, sof_blur)
    assert foc_exp == "patch_sheet_input" and exp_esc == "111", (foc_exp, exp_esc)


def test_r_pe_v2_39_one_key_interpolate_and_smooth_over_edited_cells(tmp_path: Path) -> None:
    """R-PE-V2.39/1: Single-key i and m execute immediately over edited cells with 1-step undo,
    undersized selection preserves tool='i'/'m' with refusal status, and 0 app actions run."""
    s19_path, a2l_path = _write_inc4_map_fixture_files(tmp_path)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 34)) as pilot:
            await _load_inc2_session(app, pilot, s19_path, a2l_path)
            await pilot.press("6")
            for _ in range(10):
                await pilot.pause(0.03)
            panel = app.query_one("#patch_editor_panel")
            sheet = panel.query_one("#patch_sheet", ArrayBenchSheet)
            for _ in range(60):
                st0 = sheet.states.get("CAL_BLK_U16")
                if st0 is not None and st0.values is not None and st0.job is None:
                    break
                await pilot.pause(0.02)

            await pilot.press("enter")
            await pilot.pause(0.02)
            # Undersized 1-col selection: i selects tool='i', does not edit, reports status
            await pilot.press("i")
            await pilot.pause(0.03)
            one_col_tool = sheet.states["CAL_BLK_U16"].tool
            one_col_edit = dict(sheet.states["CAL_BLK_U16"].edit)
            one_col_status = sheet.states["CAL_BLK_U16"].status

            # Undersized 2-col selection: m selects tool='m', refuses (<3 cols), 0 edit
            await pilot.press("shift+right", "m")
            await pilot.pause(0.03)
            two_col_m_tool = sheet.states["CAL_BLK_U16"].tool
            two_col_m_status = sheet.states["CAL_BLK_U16"].status
            await pilot.press("left")
            await pilot.pause(0.02)

            # Decoding guard (F-10): i while job=='decode' preserves tool='i' and refuses without editing
            from dataclasses import replace as dc_replace
            prev_st = sheet.states["CAL_BLK_U16"]
            sheet.states["CAL_BLK_U16"] = dc_replace(prev_st, job="decode", anchor=(0, 0), cursor=(3, 0))
            await pilot.press("i")
            await pilot.pause(0.02)
            dec_tool = sheet.states["CAL_BLK_U16"].tool
            dec_edit = dict(sheet.states["CAL_BLK_U16"].edit)
            dec_status = sheet.states["CAL_BLK_U16"].status
            sheet.states["CAL_BLK_U16"] = dc_replace(prev_st, anchor=(0, 0), cursor=(0, 0))

            # Edit [0]=500 and [3]=800, select [0..3], press single key 'i'
            await pilot.press("5", "0", "0", "right", "right", "right", "8", "0", "0", "shift+left", "shift+left", "shift+left")
            await pilot.pause(0.03)
            await pilot.press("i")
            await pilot.pause(0.04)
            after_i = dict(sheet.states["CAL_BLK_U16"].edit)

            # Single key 'u' undoes interpolation back to endpoints only
            await pilot.press("u")
            await pilot.pause(0.03)
            after_undo_i = dict(sheet.states["CAL_BLK_U16"].edit)

            # Edit [1]=900 so [0]=500, [1]=900, [2]=300, [3]=800 -> select [0..3], press single key 'm' -> 'u' undo
            await pilot.press("right", "9", "0", "0", "enter")
            await pilot.pause(0.03)
            await pilot.press("left", "shift+right", "shift+right", "shift+right")
            await pilot.pause(0.03)
            await pilot.press("m")
            await pilot.pause(0.04)
            after_m = dict(sheet.states["CAL_BLK_U16"].edit)
            await pilot.press("u")
            await pilot.pause(0.03)
            after_undo_m = dict(sheet.states["CAL_BLK_U16"].edit)
            no_app_fallthrough = len(app.screen_stack) == 1 and not app.query_one("#screen_patch").has_class("hidden")
            return (
                one_col_tool, one_col_edit, one_col_status,
                two_col_m_tool, two_col_m_status,
                dec_tool, dec_edit, dec_status,
                after_i, after_undo_i, after_m, after_undo_m, no_app_fallthrough,
            )

    tool1, ed1, st1, tm2, sm2, d_t, d_e, d_s, ed_i, ed_u, ed_m, ed_um, no_fall = asyncio.run(_drive())
    assert tool1 == "i" and ed1 == {} and st1 and "2 columns" in st1, (tool1, ed1, st1)
    assert tm2 == "m" and sm2 and "3 columns" in sm2, (tm2, sm2)
    assert d_t == "i" and d_e == {} and d_s and "still decoding" in d_s, (d_t, d_e, d_s)
    assert ed_i == {(0,): "500", (1,): "600", (2,): "700", (3,): "800"}, ed_i
    assert ed_u == {(0,): "500", (3,): "800"}, ed_u
    # Smooth averages (500+900+300)/3=567 and (900+300+800)/3=667; 'u' restores pre-smooth edits
    assert ed_m[(1,)] == "567" and ed_m[(2,)] == "667", ed_m
    assert ed_um == {(0,): "500", (1,): "900", (3,): "800"}, ed_um
    assert no_fall is True


def test_r_pe_v2_40_j_bench_real_key_budget_stage_and_apply(tmp_path: Path) -> None:
    """R-PE-V2.40/1: Real-key Pilot J-Bench on CAL_BLK_U16 stages [0]=500, [1]=600, [2]=700, [3]=800
    in <= 17 keypresses (0 Tabs) and applies loaded changes to RAM in <= 18 keypresses (0 Tabs)."""
    s19_path, a2l_path = _write_inc4_map_fixture_files(tmp_path)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 34)) as pilot:
            await _load_inc2_session(app, pilot, s19_path, a2l_path)
            keys_stage = [
                "6", "enter",
                "5", "0", "0", "right",
                "right", "right",
                "8", "0", "0", "shift+left", "shift+left", "shift+left",
                "i", "alt+s",
            ]
            assert len(keys_stage) <= 17 and "tab" not in keys_stage
            panel = app.query_one("#patch_editor_panel")
            sheet = panel.query_one("#patch_sheet", ArrayBenchSheet)
            for idx, k in enumerate(keys_stage):
                await pilot.press(k)
                await pilot.pause(0.03)
                if idx == 0:
                    for _ in range(60):
                        st0 = sheet.states.get("CAL_BLK_U16")
                        if st0 is not None and st0.values is not None and st0.job is None:
                            break
                        await pilot.pause(0.02)
            for _ in range(40):
                if len(app._change_service.document.entries) == 1:
                    break
                await pilot.pause(0.03)
            staged_bytes = bytes(app._change_service.document.entries[0].encoded_bytes)

            # +1 key: Alt+A applies to RAM
            await pilot.press("alt+a")
            for _ in range(25):
                if panel._applied_in_ram:
                    break
                await pilot.pause(0.03)
            ram_bytes = bytes(app.current_file.mem_map[0x1050 + i] for i in range(8))
            return len(keys_stage), len(keys_stage) + 1, staged_bytes, ram_bytes, panel._applied_in_ram

    n_stage, n_apply, staged_b, ram_b, applied = asyncio.run(_drive())
    want = struct.pack("<4H", 500, 600, 700, 800)
    assert n_stage <= 17 and n_apply <= 18, (n_stage, n_apply)
    assert staged_b == want, (staged_b.hex(), want.hex())
    assert applied is True and ram_b == want, (applied, ram_b.hex(), want.hex())


def test_r_pe_v2_41_bulk_paste_modal_alt_b_ctrl_v_cancel_undo_and_fit(tmp_path: Path) -> None:
    """R-PE-V2.41/1: Alt+B, multi-line Ctrl+V, and bracketed paste from body/input/hex open
    CappedTextArea BenchPasteModal unclipped at 80x24 and 118x34, refuse >65536 chars and stale
    dismissal, insert atomically on Alt+I undoable via u, cancel cleanly on Escape, and add 0 hex/light."""
    from textual import events
    from s19_app.tui.capped_text_area import CappedTextArea
    from s19_app.tui.screens_directionb.patch_editor.bench_paste_modal import BenchPasteModal

    # Verify styles.tcss has zero raw hex and zero forbidden 'light' substring in Track 3 inc-4 block
    css_text = Path("s19_app/tui/styles.tcss").read_text(encoding="utf-8")
    assert "#bench_paste_dialog" in css_text
    inc4_css = css_text[css_text.index("#bench_paste_dialog"):]
    assert not re.search(r"#[0-9a-fA-F]{6}\b", inc4_css), "Raw hex literal in inc-4 CSS"
    assert "light" not in inc4_css.lower(), "Forbidden 'light' substring in inc-4 CSS"
    modal_src = Path("s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py").read_text(encoding="utf-8")
    assert not re.search(r"#[0-9a-fA-F]{6}\b", modal_src), "Raw hex literal in bench_paste_modal.py"
    import ast
    modal_tree = ast.parse(modal_src)
    imported_names = {
        alias.name
        for node in ast.walk(modal_tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    }
    assert "safe_text" not in imported_names, "bench_paste_modal.py must not import safe_text (F-5)"

    s19_path, a2l_path = _write_inc4_map_fixture_files(tmp_path)

    async def _drive(size: tuple[int, int]):
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await _load_inc2_session(app, pilot, s19_path, a2l_path)
            await pilot.press("6")
            for _ in range(10):
                await pilot.pause(0.03)
            panel = app.query_one("#patch_editor_panel")
            sheet = panel.query_one("#patch_sheet", ArrayBenchSheet)
            # Select CAL_IGN_MAP (row 1)
            await pilot.press("down")
            for _ in range(60):
                st0 = sheet.states.get("CAL_IGN_MAP")
                if st0 is not None and st0.values is not None and st0.job is None:
                    break
                await pilot.pause(0.02)
            await pilot.press("enter")
            await pilot.pause(0.03)

            # 1. Alt+B opens BenchPasteModal -> check CappedTextArea, 80x24/118x34 fit, Escape cancel = 0 mutations
            await pilot.press("alt+b")
            await pilot.pause(0.05)
            assert isinstance(app.screen, BenchPasteModal)
            modal = app.screen
            ta = modal.query_one("#bench_paste_textarea")
            assert isinstance(ta, CappedTextArea)
            dlg = modal.query_one("#bench_paste_dialog")
            w, h = size
            kids = [
                modal.query_one("#bench_paste_title"),
                modal.query_one("#bench_paste_mode"),
                ta,
                modal.query_one("#bench_paste_summary"),
                modal.query_one("#bench_paste_insert"),
                modal.query_one("#bench_paste_cancel"),
            ]
            all_inside = all(
                dlg.region.contains_region(k.region) and k.region.height >= 1
                and k.region.right <= w and k.region.bottom <= h
                for k in kids
            )
            # Seed 3x2 TSV then press Escape -> 0 mutations!
            ta.text = "100\t200\t300\n400\t500\t600"
            await pilot.pause(0.03)
            await pilot.press("escape")
            await pilot.pause(0.04)
            after_cancel = dict(sheet.states["CAL_IGN_MAP"].edit)

            # 2. Multi-line Paste on body -> Alt+I inserts all 6 cells -> 'u' undoes atomically
            sheet.post_message(events.Paste("100\t200\t300\n400\t500\t600"))
            await pilot.pause(0.05)
            assert isinstance(app.screen, BenchPasteModal)
            summary_ok = str(app.screen.query_one("#bench_paste_summary", Static).render())
            await pilot.press("alt+i")
            await pilot.pause(0.05)
            after_insert = dict(sheet.states["CAL_IGN_MAP"].edit)
            await pilot.press("u")
            await pilot.pause(0.04)
            after_undo = dict(sheet.states["CAL_IGN_MAP"].edit)

            # 3. Ctrl+V on #patch_sheet_body, #patch_sheet_input, and #v2_inp_hex + Alt+T + hostile markup + REAL Ctrl+V 65541-char refusal (F-13)
            app.copy_to_clipboard("11\t22\n33\t44")
            await pilot.press("ctrl+v")
            await pilot.pause(0.06)
            assert isinstance(app.screen, BenchPasteModal) and app.screen._base == "phys"
            # Alt+T toggles base phys -> hex -> phys inside modal
            await pilot.press("alt+t")
            await pilot.pause(0.03)
            alt_t_base = app.screen._base
            await pilot.press("alt+t")
            await pilot.pause(0.03)
            # Hostile markup renders literally in summary with Insert disabled
            app.screen.query_one("#bench_paste_textarea", CappedTextArea).text = "[red]PWN[/red][/nope]"
            await pilot.pause(0.03)
            hostile_sum = str(app.screen.query_one("#bench_paste_summary", Static).render())
            await pilot.press("escape")
            await pilot.pause(0.04)

            # Ctrl+V from #patch_sheet_input opens phys modal
            await pilot.press("alt+p")
            await pilot.pause(0.02)
            await pilot.press("ctrl+v")
            await pilot.pause(0.06)
            assert isinstance(app.screen, BenchPasteModal) and app.screen._base == "phys"
            await pilot.press("escape")
            await pilot.pause(0.04)

            # Ctrl+V from #v2_inp_hex opens modal in 'hex' mode; REAL Ctrl+V of 65541 chars refused fail-closed (F-13)
            app.copy_to_clipboard("64 00\tC8 00\n2C 01\t90 01")
            await pilot.press("alt+x")
            await pilot.pause(0.03)
            await pilot.press("ctrl+v")
            await pilot.pause(0.06)
            assert isinstance(app.screen, BenchPasteModal)
            hex_mode_opened = app.screen._base
            # REAL Ctrl+V oversized payload (65541 chars -> CappedTextArea caps to 65536 > 65535 -> refused!)
            ta_m = app.screen.query_one("#bench_paste_textarea", CappedTextArea)
            ta_m.text = ""
            app.copy_to_clipboard("100\t200\n" + (" " * 65530) + "999")
            await pilot.press("ctrl+v")
            await pilot.pause(0.06)
            oversize_disabled = app.screen.query_one("#bench_paste_insert", Button).disabled
            # Test stale dismissal (F-9): bump generation before confirming valid text -> 0 mutations!
            ta_m.text = "64 00\tC8 00\n2C 01\t90 01"
            await pilot.pause(0.03)
            sheet.generation += 1
            await pilot.press("alt+i")
            await pilot.pause(0.05)
            after_stale = dict(sheet.states["CAL_IGN_MAP"].edit)
            return all_inside, after_cancel, summary_ok, after_insert, after_undo, alt_t_base, hostile_sum, hex_mode_opened, oversize_disabled, after_stale

    for size in ((80, 24), (118, 34)):
        ok_fit, ed_can, sum_ok, ed_ins, ed_u, t_base, h_sum, hex_b, ov_dis, ed_stale = asyncio.run(_drive(size))
        assert ok_fit is True, (size, ok_fit)
        assert ed_can == {}, (size, ed_can)
        assert "3×2" in sum_ok or "3x2" in sum_ok, (size, sum_ok)
        assert ed_ins == {
            (0, 0): "100", (1, 0): "200", (2, 0): "300",
            (0, 1): "400", (1, 1): "500", (2, 1): "600",
        }, (size, ed_ins)
        assert ed_u == {}, (size, ed_u)
        assert t_base == "hex" and "[red]PWN[/red]" in h_sum, (size, t_base, h_sum)
        assert hex_b == "hex", (size, hex_b)
        assert ov_dis is True, (size, ov_dis)
        assert ed_stale == {}, (size, ed_stale)


# ---------------------------------------------------------------------------
# Track 3 inc-5 (R-PE-V2.42 .. R-PE-V2.45): Inline STD_AXIS editing
# ---------------------------------------------------------------------------


def _write_inc5_axis_fixture(workdir: Path) -> tuple[Path, Path, dict, dict[int, int]]:
    """Fixture with dual-STD_AXIS MAP, COM_AXIS/FIX_AXIS/TAB_VERB curves, and partial STD_AXIS."""
    import struct
    from s19_app.tui.a2l import parse_a2l_file

    def _s2(addr: int, data: list[int]) -> str:
        payload = [3 + len(data) + 1] + list(addr.to_bytes(3, "big")) + list(data)
        csum = (~(payload[0] + sum(payload[1:]))) & 0xFF
        return "S2" + f"{payload[0]:02X}" + "".join(f"{b:02X}" for b in payload[1:]) + f"{csum:02X}"

    mem: dict[int, int] = {0x2000 + i: 0 for i in range(0x100)}
    for addr, bs in (
        # Dual STD_AXIS MAP 3x2: no_x=3, no_y=2, x=[100,200,300], y=[10,20], vals=[1..6]
        (0x2000, struct.pack("<HH3H2H6H", 3, 2, 100, 200, 300, 10, 20, 10, 20, 30, 40, 50, 60)),
        # COM_AXIS axis_pts @ 0x2040 (3 pts: 100, 200, 300) + curve vals @ 0x2050
        (0x2040, struct.pack("<3H", 100, 200, 300)),
        (0x2050, struct.pack("<3H", 10, 20, 30)),
        # FIX_AXIS curve vals @ 0x2060
        (0x2060, struct.pack("<3H", 10, 20, 30)),
        # TAB_VERB curve with STD_AXIS X @ 0x2070: no_x=3, x=[100,200,300], vals=[0,1,0]
        (0x2070, struct.pack("<H3H3B", 3, 100, 200, 300, 0, 1, 0)),
        # Partial STD_AXIS curve @ 0x2090: no_x=2 (< max 5!), x=[100,200,0,0,0], vals=[10,20,0,0,0]
        (0x2090, struct.pack("<H5H5H", 2, 100, 200, 0, 0, 0, 10, 20, 0, 0, 0)),
    ):
        for off, b in enumerate(bs):
            mem[addr + off] = b
    lines = ["S0030000FC"]
    for off in range(0, 0x100, 16):
        lines.append(_s2(0x2000 + off, [mem[0x2000 + off + j] for j in range(16)]))
    lines.append("S804000000FB")
    workdir.mkdir(parents=True, exist_ok=True)
    s19_path = workdir / "inc5_axis.s19"
    s19_path.write_text("\n".join(lines) + "\n", encoding="ascii")

    a2l_text = """ASAP2_VERSION 1 71
/begin PROJECT CAL_INC5 ""
  /begin MODULE ECU_CAL ""
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON
    /begin RECORD_LAYOUT RL_MAP_STD_XY
      NO_AXIS_PTS_X 1 UWORD
      NO_AXIS_PTS_Y 2 UWORD
      AXIS_PTS_X 3 UWORD INDEX_INCR DIRECT
      AXIS_PTS_Y 4 UWORD INDEX_INCR DIRECT
      FNC_VALUES 5 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_COM_PTS
      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_CRV_VERB_STD
      NO_AXIS_PTS_X 1 UWORD
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
      FNC_VALUES 3 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_CRV_STD5
      NO_AXIS_PTS_X 1 UWORD
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
      FNC_VALUES 3 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_ID_RPM ""
      IDENTICAL "%6.0" "rpm"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_ID_LOAD ""
      IDENTICAL "%6.0" "%"
    /end COMPU_METHOD
    /begin COMPU_VTAB VT_ONOFF ""
      TAB_VERB 2
      0 "OFF"
      1 "ON"
    /end COMPU_VTAB
    /begin COMPU_METHOD CM_VERB ""
      TAB_VERB "%s" ""
      COMPU_TAB_REF VT_ONOFF
    /end COMPU_METHOD
    /begin AXIS_PTS AX_COM_X "" 0x2040 NO_INPUT_QUANTITY RL_COM_PTS 0 CM_ID_RPM 3 0 1000
    /end AXIS_PTS
    /begin CHARACTERISTIC MAP_STD_XY "Dual STD_AXIS map"
      MAP 0x2000 RL_MAP_STD_XY 0 CM_ID_RPM 0 1000
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_ID_RPM 3 0 5000
      /end AXIS_DESCR
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_ID_LOAD 2 0 100
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CRV_COM_X "COM axis curve"
      CURVE 0x2050 RL_U16 0 CM_ID_RPM 0 1000
      /begin AXIS_DESCR
        COM_AXIS NO_INPUT_QUANTITY CM_ID_RPM 3 0 5000
        AXIS_PTS_REF AX_COM_X
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CRV_FIX_X "FIX axis curve"
      CURVE 0x2060 RL_U16 0 CM_ID_RPM 0 1000
      /begin AXIS_DESCR
        FIX_AXIS NO_INPUT_QUANTITY CM_ID_RPM 3 0 5000
        FIX_AXIS_PAR_DIST 10 10 3
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CRV_VERB_STD "Enum curve with STD_AXIS"
      CURVE 0x2070 RL_CRV_VERB_STD 0 CM_VERB 0 1
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_ID_RPM 3 0 5000
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CRV_PARTIAL_STD "Partial STD_AXIS curve"
      CURVE 0x2090 RL_CRV_STD5 0 CM_ID_RPM 0 1000
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_ID_RPM 5 0 5000
      /end AXIS_DESCR
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    a2l_path = workdir / "inc5_axis.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")
    return s19_path, a2l_path, parse_a2l_file(a2l_path), mem


def test_r_pe_v2_42_std_axis_view_helpers_canvas_bounds_purity(tmp_path: Path) -> None:
    """R-PE-V2.42/1: Pure STD_AXIS view helpers, grid/chart overlays, room=3 & width=60 bounds, C-17 & C-7 purity."""
    import ast
    import dataclasses
    import re
    from s19_app.tui import definition_bench as db
    from s19_app.tui import definition_bench_view as dv
    from s19_app.tui.a2l_definition import (
        Decoded,
        DecodedAxis,
        Refusal,
        decode_values,
        describe_definition,
    )
    from s19_app.tui.definition_sheet import StagedOverlay, build_row
    from s19_app.tui.patch_four_base import fit_v2_widths

    assert hasattr(dv, "AxisBenchState"), "AxisBenchState must be defined in definition_bench_view"
    assert hasattr(dv, "editable_std_axes"), "editable_std_axes must be defined in definition_bench_view"
    assert hasattr(dv, "axis_bench_cells"), "axis_bench_cells must be defined in definition_bench_view"
    assert hasattr(dv, "axis_bench_mark"), "axis_bench_mark must be defined in definition_bench_view"

    (tmp_path / "inc1").mkdir(parents=True, exist_ok=True)
    _, _, a2l1, mem1 = _write_inc1_fixture_files(tmp_path / "inc1")
    _, _, a2l5, mem5 = _write_inc5_axis_fixture(tmp_path / "inc5")
    d_crv = describe_definition("CAL_TRQ_CRV", a2l1)
    d_blk = describe_definition("CAL_BLK_U16", a2l1)
    d_map = describe_definition("MAP_STD_XY", a2l5)
    d_com = describe_definition("CRV_COM_X", a2l5)
    d_fix = describe_definition("CRV_FIX_X", a2l5)

    # editable_std_axes: curve X, map X+Y vs FIX/COM/VAL_BLK
    assert [a.letter for a in dv.editable_std_axes(d_crv)] == ["X"]
    assert [a.letter for a in dv.editable_std_axes(d_map)] == ["X", "Y"]
    assert dv.editable_std_axes(d_com) == ()
    assert dv.editable_std_axes(d_fix) == ()
    assert dv.editable_std_axes(d_blk) == ()

    # Build decoded curve and map states
    dec_crv = decode_values(d_crv, a2l1, mem1)
    vals_crv = db.BenchValues.from_decoded(dec_crv)
    grid_crv = db.bench_grid(d_crv)
    lo_c, hi_c = db.finite_range(vals_crv.numbers, vals_crv.missing)
    labels_crv = dv.axis_labels(d_crv, dec_crv.axes, grid_crv)
    row_crv = build_row(d_crv, a2l1, mem1, StagedOverlay(mem1, ()))
    widths = fit_v2_widths(80)

    # axis_bench_cells & axis_bench_mark
    st_empty = dv.AxisBenchState(values=vals_crv, axes=dec_crv.axes, lo=lo_c, hi=hi_c, labels=labels_crv)
    assert dv.axis_bench_cells(row_crv, st_empty, widths) == db.bench_cells(row_crv, st_empty, widths)
    assert dv.axis_bench_mark(row_crv, st_empty) == " "

    st_ax1 = dataclasses.replace(st_empty, axis_edit={("X", 2): "3200"})
    cells_ax1 = dv.axis_bench_cells(row_crv, st_ax1, widths)
    assert cells_ax1[2].plain == "1 axis"
    assert cells_ax1[4].plain == "1 axis"
    assert dv.axis_bench_mark(row_crv, st_ax1) == "◆"

    st_ax2 = dataclasses.replace(st_empty, axis_edit={("X", 1): "2100", ("X", 2): "3200"})
    cells_ax2 = dv.axis_bench_cells(row_crv, st_ax2, widths)
    assert cells_ax2[2].plain == "2 axes" and "axiss" not in cells_ax2[2].plain

    st_both = dataclasses.replace(st_empty, edit={(2,): "150"}, axis_edit={("X", 2): "3200"})
    cells_both = dv.axis_bench_cells(row_crv, st_both, widths)
    assert "1 pt" in cells_both[2].plain and "+1 ax" in cells_both[2].plain

    st_ref = dataclasses.replace(st_ax1, preview=Refusal("A2L-DEF-MONOTONY", "breaks order"))
    assert dv.axis_bench_cells(row_crv, st_ref, widths)[4].plain == "✗ refused"

    # tool_row: default unchanged; has_std_axis adds a Axis before shift+arrows select
    tr_def = dv.tool_row("s")
    assert " a  Axis" not in tr_def.plain and tr_def.plain.rstrip().endswith("shift+arrows select")
    tr_ax = dv.tool_row("s", has_std_axis=True, axis_active=True)
    assert " a  Axis" in tr_ax.plain and tr_ax.plain.rstrip().endswith("shift+arrows select")
    # Reversed style on " a  Axis", not on " s  Set"
    def _style_at(text, needle):
        idx = text.plain.index(needle)
        return next((sp.style for sp in text.spans if sp.start <= idx < sp.end), "")
    assert "reverse" in str(_style_at(tr_ax, "Axis"))
    assert "reverse" not in str(_style_at(tr_ax, "Set"))

    # op_line with axis_cursor and scrubbed hostile axis unit
    hostile_axis = dataclasses.replace(
        d_crv.axes[0],
        points=dataclasses.replace(d_crv.axes[0].points, unit="rpm[b]\x1b[2J"),
    )
    d_hostile = dataclasses.replace(d_crv, axes=(hostile_axis,))
    row_hostile = build_row(d_hostile, a2l1, mem1, StagedOverlay(mem1, ()))
    st_op = dataclasses.replace(st_ref, focus=True, axis_cursor=("X", 2))
    op_name, op_tail = dv.op_line(row_hostile, st_op, 90)
    assert op_name.endswith("[X2]"), op_name
    assert "Axis X[2]" in op_tail.plain and "rpm[b]\ufffd[2J" in op_tail.plain
    assert "\x1b" not in op_tail.plain and "✗ breaks order" in op_tail.plain

    # chart_canvas on STD_AXIS curve: normal, room=3 edited, staged_axes with Refusal, C-17 scrub, 16-pt width=60
    st_ch = dataclasses.replace(st_empty, focus=True, axis_cursor=("X", 2), axis_edit={("X", 2): "3200"})
    ch_20 = dv.chart_canvas(d_crv, grid_crv, vals_crv, None, st_ch, 80, 20)
    assert any("X axis" in ln.plain and "▸3200*" in ln.plain for ln in ch_20), [l.plain for l in ch_20]
    assert all(ln.cell_len <= 80 for ln in ch_20)

    # room == 3 with edited value cells MUST still include X axis strip within 3 rows and width
    st_ch_r3 = dataclasses.replace(st_ch, edit={(1,): "130"})
    ch_3 = dv.chart_canvas(d_crv, grid_crv, vals_crv, None, st_ch_r3, 60, 3)
    assert len(ch_3) <= 3 and all(ln.cell_len <= 60 for ln in ch_3)
    assert any("X axis" in ln.plain and "▸3200*" in ln.plain for ln in ch_3), [l.plain for l in ch_3]

    # staged_axes containing Refusal does not raise, and edited staged point highlights with *
    staged_ax = (DecodedAxis("X", (Refusal("A2L-DEF-BYTES", "x"), Decoded(0, 2000, "2000"), Decoded(0, 3200, "3200"), Decoded(0, 4000, "4000"), Decoded(0, 5000, "5000"))),)
    st_staged = dataclasses.replace(st_empty, staged_axes=staged_ax)
    ch_st = dv.chart_canvas(d_crv, grid_crv, vals_crv, None, st_staged, 80, 12)
    assert any("3200*" in ln.plain for ln in ch_st), [l.plain for l in ch_st]

    # 16-pt wide STD_AXIS curve at width=60 with cursor on X[15]: ▸ must remain visible inside <=60 cells!
    d_wide = dataclasses.replace(
        d_crv,
        shape=(16,),
        element_count=16,
        axes=(dataclasses.replace(d_crv.axes[0], point_count=16),),
    )
    grid_w = db.bench_grid(d_wide)
    vals_w = db.BenchValues.from_decoded(
        type(dec_crv)(
            values=tuple(Decoded(i, float(i * 10), str(i * 10)) for i in range(16)),
            axes=(DecodedAxis("X", tuple(Decoded(i, float(1000 + i * 100), str(1000 + i * 100)) for i in range(16))),),
        )
    )
    st_w = dv.AxisBenchState(
        focus=True,
        axis_cursor=("X", 15),
        values=vals_w,
        lo=0.0,
        hi=150.0,
        labels=([str(1000 + i * 100) for i in range(16)], []),
    )
    ch_w = dv.chart_canvas(d_wide, grid_w, vals_w, None, st_w, 60, 10)
    assert all(ln.cell_len <= 60 for ln in ch_w)
    assert any("▸2500" in ln.plain for ln in ch_w), [l.plain for l in ch_w]

    # bench_detail renders a Axis hint on STD_AXIS curve and omits it on COM_AXIS curve (F-12, SM-1)
    det_crv = dv.bench_detail(row_crv, None, 90, st_ch, 16)
    assert any(" a  Axis" in ln.plain for ln in det_crv) and all(ln.cell_len <= 90 for ln in det_crv)
    assert any("X axis" in ln.plain and "▸3200*" in ln.plain for ln in det_crv)
    # _chart_axis_row returns empty Text at width=0 (F-13)
    assert dv._chart_axis_row(labels_crv[0], 0, 5, st_ch, 0).cell_len == 0

    # chart_canvas C-17 scrub & EDIT style span on edited axis point (F-12)
    st_ch_hostile = dataclasses.replace(st_ch, axis_edit={("X", 2): "32[b]\x1b[2J"})
    ch_h = dv.chart_canvas(d_crv, grid_crv, vals_crv, None, st_ch_hostile, 80, 12)
    ax_ln = next(ln for ln in ch_h if "X axis" in ln.plain)
    assert "32[b]\ufffd[2J*" in ax_ln.plain and "\x1b" not in ax_ln.plain
    assert not any(getattr(sp.style, "link", None) for sp in ax_ln.spans)
    ax_ln_ed = next(ln for ln in ch_20 if "X axis" in ln.plain)
    idx_ed = ax_ln_ed.plain.index("▸3200*")
    assert any(sp.start <= idx_ed < sp.end and dv.EDIT in str(sp.style) for sp in ax_ln_ed.spans)

    # COM_AXIS curve render stays byte-identical between plain BenchState and AxisBenchState
    dec_com = decode_values(d_com, a2l5, mem5)
    vals_com = db.BenchValues.from_decoded(dec_com)
    grid_com = db.bench_grid(d_com)
    lo_cm, hi_cm = db.finite_range(vals_com.numbers, vals_com.missing)
    lbl_com = dv.axis_labels(d_com, dec_com.axes, grid_com)
    row_com = build_row(d_com, a2l5, mem5, StagedOverlay(mem5, ()))
    st_plain_com = db.BenchState(values=vals_com, axes=dec_com.axes, lo=lo_cm, hi=hi_cm, labels=lbl_com)
    st_ax_com = dv.AxisBenchState(values=vals_com, axes=dec_com.axes, lo=lo_cm, hi=hi_cm, labels=lbl_com)
    assert not any(" a  Axis" in ln.plain for ln in dv.bench_detail(row_com, None, 90, st_ax_com, 16))
    assert [l.plain for l in dv.chart_canvas(d_com, grid_com, vals_com, None, st_ax_com, 80, 12)] == [
        l.plain for l in dv.chart_canvas(d_com, grid_com, vals_com, None, st_plain_com, 80, 12)
    ]
    assert not any("X axis" in l.plain for l in dv.chart_canvas(d_com, grid_com, vals_com, None, st_ax_com, 80, 12))

    # grid_canvas on dual-STD_AXIS MAP: X header and Y gutter overlay + EDIT style + Y axis_cursor + C-17 scrub (F-12)
    dec_map = decode_values(d_map, a2l5, mem5)
    vals_map = db.BenchValues.from_decoded(dec_map)
    grid_map = db.bench_grid(d_map)
    lo_m, hi_m = db.finite_range(vals_map.numbers, vals_map.missing)
    lbl_map = dv.axis_labels(d_map, dec_map.axes, grid_map)
    st_map_x = dv.AxisBenchState(
        focus=True,
        cursor=(0, 0),
        anchor=(0, 0),
        axis_cursor=("X", 1),
        axis_edit={("X", 1): "220", ("Y", 1): "25"},
        values=vals_map,
        axes=dec_map.axes,
        lo=lo_m,
        hi=hi_m,
        labels=lbl_map,
    )
    gm = dv.grid_canvas(d_map, grid_map, vals_map, None, st_map_x, 80, 12)
    assert "▸220*" in gm[0].plain, gm[0].plain
    idx_hdr = gm[0].plain.index("▸220*")
    assert any(sp.start <= idx_hdr < sp.end and dv.EDIT in str(sp.style) for sp in gm[0].spans)
    assert any("25*" in ln.plain for ln in gm[1:]), [l.plain for l in gm]
    assert all("▸" not in ln.plain for ln in gm[1:]), "value cells must omit ▸ during axis focus"
    st_map_y = dataclasses.replace(st_map_x, axis_cursor=("Y", 1))
    gm_y = dv.grid_canvas(d_map, grid_map, vals_map, None, st_map_y, 80, 12)
    assert "▸" not in gm_y[0].plain and any("▸25*" in ln.plain for ln in gm_y[1:]), [l.plain for l in gm_y]
    st_map_hostile = dataclasses.replace(st_map_x, axis_edit={("X", 1): "A\x1b[2J"})
    gm_h = dv.grid_canvas(d_map, grid_map, vals_map, None, st_map_hostile, 80, 12)
    assert "\x1b" not in gm_h[0].plain and "\ufffd" in gm_h[0].plain

    # C-7 purity & 0 new raw hex literals & 0 safe_text imports in definition_bench_view.py
    view_src = Path(dv.__file__).read_text(encoding="utf-8")
    tree = ast.parse(view_src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("textual")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert not mod.startswith("textual")
            assert all(alias.name != "safe_text" for alias in node.names)
    hex_found = sorted(set(re.findall(r"#[0-9a-fA-F]{6}\b", view_src)))
    assert hex_found == ["#91abec", "#f5c26b"], f"new raw hex literal added: {hex_found}"


def test_r_pe_v2_43_inline_std_axis_toggle_navigation_typing_undo_and_guards(tmp_path: Path) -> None:
    """R-PE-V2.43/1: Real-key Pilot axis toggle, X/Y nav, direct typing, arrow step, hostile refusal, Esc, undo, guards."""
    from s19_app.tui.a2l_definition import describe_definition
    from s19_app.tui.definition_bench import BenchState
    from s19_app.tui.screens_directionb.patch_editor.bench_paste_modal import BenchPasteModal

    (tmp_path / "inc1").mkdir(parents=True, exist_ok=True)
    _, _, a2l1, mem1 = _write_inc1_fixture_files(tmp_path / "inc1")
    _, _, a2l5, mem5 = _write_inc5_axis_fixture(tmp_path / "inc5")
    d_crv = describe_definition("CAL_TRQ_CRV", a2l1)
    d_map = describe_definition("MAP_STD_XY", a2l5)
    d_verb = describe_definition("CRV_VERB_STD", a2l5)

    async def _drive():
        app = _SheetHost(bench=True)
        statuses: list[str] = []
        app.set_status = statuses.append  # type: ignore[attr-defined]
        async with app.run_test(size=(118, 34)) as pilot:
            sheet = app.query_one("#patch_sheet", ArrayBenchSheet)
            sheet.show_page(["CAL_TRQ_CRV"], {"CAL_TRQ_CRV": d_crv}, a2l1, mem1)
            for _ in range(30):
                await pilot.pause(0.03)
                st = sheet.states.get("CAL_TRQ_CRV")
                if st is not None and st.values is not None and st.job is None:
                    break
            # F-3: seed plain BenchState (simulating existing tests) with a pre-existing value edit,
            # plus F-10 stale _v2_base_error -> pressing a upgrades safely and clears _v2_base_error!
            cur = sheet.states["CAL_TRQ_CRV"]
            sheet.states["CAL_TRQ_CRV"] = BenchState(
                cursor=(2, 0),
                anchor=(2, 0),
                focus=True,
                edit={(2,): "150"},
                undo=({},),
                values=cur.values,
                axes=cur.axes,
                lo=cur.lo,
                hi=cur.hi,
                strip=cur.strip,
                labels=cur.labels,
            )
            sheet._v2_base_error = "Hex expects 0-9 A-F bytes"
            sheet.query_one("#patch_sheet_body").focus()
            await pilot.pause(0.03)
            await pilot.press("a")
            await pilot.pause(0.04)
            st1 = sheet.states["CAL_TRQ_CRV"]
            assert st1.axis_cursor == ("X", 2), st1
            assert sheet._v2_base_error is None, "F-10: entering axis mode must clear stale secondary-base error"
            # Right-pane label and placeholder reflect Axis X (F-9)
            lbl_axis = str(sheet.query_one("#v2_lbl_phys", Static).render())
            assert lbl_axis == "Axis X", lbl_axis
            assert "X[2]" in sheet.query_one("#patch_sheet_input", Input).placeholder
            # Boundary clamping at X[0] and X[4] (F-12)
            for _ in range(4):
                await pilot.press("left")
            await pilot.pause(0.02)
            assert sheet.states["CAL_TRQ_CRV"].axis_cursor == ("X", 0)
            for _ in range(7):
                await pilot.press("right")
            await pilot.pause(0.02)
            assert sheet.states["CAL_TRQ_CRV"].axis_cursor == ("X", 4)
            await pilot.press("left", "left")
            await pilot.pause(0.02)
            assert sheet.states["CAL_TRQ_CRV"].axis_cursor == ("X", 2)
            # Orthogonal arrow (down) is swallowed on X axis
            await pilot.press("down")
            await pilot.pause(0.02)
            assert sheet.states["CAL_TRQ_CRV"].axis_cursor == ("X", 2)
            # Shift+right & pagedown do not mutate value anchor
            anchor_before = sheet.states["CAL_TRQ_CRV"].anchor
            await pilot.press("shift+right")
            await pilot.press("pagedown")
            await pilot.pause(0.02)
            assert sheet.states["CAL_TRQ_CRV"].anchor == anchor_before
            # Direct typing 3200 + right commits X[2]=3200 and steps to X[3]; _live_bench_draft is None!
            await pilot.press("3")
            await pilot.pause(0.02)
            assert sheet._live_bench_draft(sheet._row()) is None
            await pilot.press("2", "0", "0", "right")
            await pilot.pause(0.05)
            st2 = sheet.states["CAL_TRQ_CRV"]
            assert st2.axis_edit == {("X", 2): "3200"}, st2.axis_edit
            assert st2.axis_cursor == ("X", 3), st2.axis_cursor
            # Non-applicable tools i/m/d/p, Alt+X, Alt+N, Alt+B, secondary base input, and paste hooks refuse with status (F-12)
            for key in ("i", "m", "d", "p", "alt+x", "alt+n", "alt+b"):
                statuses.clear()
                await pilot.press(key)
                await pilot.pause(0.02)
                assert statuses and "axis mode" in statuses[-1].lower(), (key, statuses)
            statuses.clear()
            sheet._on_secondary_base_input(sheet._row(), "00 01", "hex")
            assert statuses and "axis mode" in statuses[-1].lower()
            statuses.clear()
            assert sheet._make_input_paste_hook("phys")("10\t20\n30\t40") is True
            assert statuses and "axis mode" in statuses[-1].lower()
            assert sheet.states["CAL_TRQ_CRV"].edit == {(2,): "150"}
            assert not isinstance(app.screen, BenchPasteModal)
            # Refused arrow commit-and-step stays on X[3] and input (F-12)
            await pilot.press("-")
            await pilot.pause(0.02)
            await pilot.press("right")
            await pilot.pause(0.03)
            assert sheet.states["CAL_TRQ_CRV"].axis_cursor == ("X", 3)
            assert sheet._input_has_focus()
            await pilot.press("escape")
            await pilot.pause(0.03)
            # Hostile / non-ASCII / multi-token axis input refused fail-closed via Enter (F-6)
            await pilot.press("enter")
            await pilot.pause(0.02)
            inp = sheet.query_one("#patch_sheet_input", Input)
            for bad in ("\x853500", "\xa03500", "abc", "3100, 3200"):
                inp.value = bad
                await pilot.press("enter")
                await pilot.pause(0.03)
                assert ("X", 3) not in sheet.states["CAL_TRQ_CRV"].axis_edit, bad
            # Escape in input returns to body keeping axis_cursor
            await pilot.press("escape")
            await pilot.pause(0.03)
            assert sheet.states["CAL_TRQ_CRV"].axis_cursor == ("X", 3)
            # Bounded 32-step axis_undo cap (F-12, SM-5) + non-crossing undo (preserves state.edit!)
            for step_i in range(35):
                sheet._apply_axis_input(sheet._row(), sheet.states["CAL_TRQ_CRV"], str(3500 + step_i))
            assert len(sheet.states["CAL_TRQ_CRV"].axis_undo) == 32
            await pilot.press("u")
            await pilot.pause(0.03)
            assert len(sheet.states["CAL_TRQ_CRV"].axis_undo) == 31
            assert sheet.states["CAL_TRQ_CRV"].edit == {(2,): "150"}, "axis undo must never touch value edit"
            # show_page resets axis_cursor=None on retained rows (F-12); focus stays True so `a` enters axis mode directly
            sheet.show_page(["CAL_TRQ_CRV"], {"CAL_TRQ_CRV": d_crv}, a2l1, mem1)
            await pilot.pause(0.04)
            assert sheet.states["CAL_TRQ_CRV"].axis_cursor is None
            sheet.query_one("#patch_sheet_body").focus()
            await pilot.press("a")
            await pilot.pause(0.03)
            assert sheet.states["CAL_TRQ_CRV"].axis_cursor is not None
            await pilot.press("escape")
            await pilot.pause(0.03)
            assert sheet.states["CAL_TRQ_CRV"].axis_cursor is None and sheet.states["CAL_TRQ_CRV"].focus is True
            await pilot.press("escape")
            await pilot.pause(0.03)
            assert sheet.states["CAL_TRQ_CRV"].focus is False

            # Dual-STD_AXIS MAP cycles None -> X -> Y -> None, and TAB_VERB STD_AXIS allows direct numeric typing
            sheet.show_page(["MAP_STD_XY", "CRV_VERB_STD"], {"MAP_STD_XY": d_map, "CRV_VERB_STD": d_verb}, a2l5, mem5)
            for _ in range(30):
                await pilot.pause(0.03)
                st = sheet.states.get("MAP_STD_XY")
                if st is not None and st.values is not None and st.job is None:
                    break
            sheet.query_one("#patch_sheet_body").focus()
            await pilot.press("enter")
            await pilot.pause(0.02)
            await pilot.press("a")
            await pilot.pause(0.02)
            c_x = sheet.states["MAP_STD_XY"].axis_cursor
            await pilot.press("a")
            await pilot.pause(0.02)
            c_y = sheet.states["MAP_STD_XY"].axis_cursor
            await pilot.press("down")
            await pilot.pause(0.02)
            c_y1 = sheet.states["MAP_STD_XY"].axis_cursor
            await pilot.press("right")  # swallowed on Y
            await pilot.pause(0.02)
            c_y_stay = sheet.states["MAP_STD_XY"].axis_cursor
            await pilot.press("a")
            await pilot.pause(0.02)
            c_off = sheet.states["MAP_STD_XY"].axis_cursor

            # TAB_VERB curve with STD_AXIS still permits numeric typing in axis mode
            await pilot.press("escape")
            await pilot.press("down")
            for _ in range(30):
                await pilot.pause(0.03)
                st = sheet.states.get("CRV_VERB_STD")
                if st is not None and st.values is not None and st.job is None:
                    break
            await pilot.press("enter", "a", "1", "2", "0", "enter")
            await pilot.pause(0.05)
            verb_ax = dict(sheet.states["CRV_VERB_STD"].axis_edit)
            return c_x, c_y, c_y1, c_y_stay, c_off, verb_ax

    c_x, c_y, c_y1, c_y_stay, c_off, verb_ax = asyncio.run(_drive())
    assert c_x == ("X", 0) and c_y == ("Y", 0) and c_y1 == ("Y", 1) and c_y_stay == ("Y", 1) and c_off is None
    assert verb_ax == {("X", 0): "120"}, verb_ax


def test_r_pe_v2_44_atomic_std_axis_and_value_stage_roundtrip_and_staged_axes(tmp_path: Path) -> None:
    """R-PE-V2.44/1: Full S19TuiApp real-key CAL_TRQ_CRV atomic axis+value stage, exact bytes, staged_axes, Revert, 80x24 & 118x34 fit."""
    from s19_app.tui.a2l_definition import Encoded
    from s19_app.tui.app import S19TuiApp

    s19_path, a2l_path, _, _ = _write_inc1_fixture_files(tmp_path)

    async def _drive(size: tuple[int, int]):
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.06)
            await _load_inc2_session(app, pilot, s19_path, a2l_path)
            await pilot.press("6")
            await pilot.pause(0.08)
            panel = app.query_one("#patch_editor_panel")
            sheet = app.query_one("#patch_sheet", ArrayBenchSheet)
            # Navigate down to CAL_TRQ_CRV (row index 4)
            target_idx = next(i for i, r in enumerate(sheet.rows) if r.name == "CAL_TRQ_CRV")
            for _ in range(target_idx):
                await pilot.press("down")
                await pilot.pause(0.02)
            for _ in range(40):
                await pilot.pause(0.03)
                st = sheet.states.get("CAL_TRQ_CRV")
                if st is not None and st.values is not None and st.job is None:
                    break
            assert sheet.selected_name == "CAL_TRQ_CRV"
            # Enter bench, move to cell [2] (140.0 -> 150), enter axis mode (X[2] 3000 -> 3200)
            await pilot.press("enter", "right", "right", "1", "5", "0", "enter")
            await pilot.pause(0.06)
            await pilot.press("a", "3", "2", "0", "0", "enter")
            for _ in range(40):
                await pilot.pause(0.03)
                st = sheet.states["CAL_TRQ_CRV"]
                if isinstance(st.preview, Encoded) and st.job is None:
                    break
            st_pre = sheet.states["CAL_TRQ_CRV"]
            assert isinstance(st_pre.preview, Encoded), st_pre.preview
            assert st_pre.edit == {(2,): "150"} and st_pre.axis_edit == {("X", 2): "3200"}
            # Check zero horizontal OOB clipping and docked chrome visibility inside #patch_editor_panel
            pr = panel.region
            oob = []
            for qid in (
                "#patch_lifecycle_stepper",
                "#patch_sheet_win",
                "#patch_sheet",
                "#patch_sheet_body",
                "#patch_doc_validate_button",
                "#patch_doc_apply_button",
            ):
                w = panel.query_one(qid)
                wr = w.region
                if (
                    not w.display
                    or wr.width <= 0
                    or wr.height <= 0
                    or wr.x < pr.x
                    or wr.y < pr.y
                    or wr.right > pr.right
                    or wr.bottom > pr.bottom
                ):
                    oob.append((qid, wr, pr))
            # Stage atomically with Alt+S
            await pilot.press("alt+s")
            for _ in range(40):
                await pilot.pause(0.04)
                st = sheet.states["CAL_TRQ_CRV"]
                if st.edit == {} and st.axis_edit == {} and app._change_service.document.entries:
                    break
            doc_entries = list(app._change_service.document.entries)
            assert len(doc_entries) == 1, doc_entries
            entry = doc_entries[0]
            raw = bytes(entry.encoded_bytes)
            assert entry.address == 0x1060 and len(raw) == 22
            assert raw[0:2] == b"\x05\x00", raw[0:2].hex(" ")
            assert raw[6:8] == b"\x80\x0c", raw[6:8].hex(" ")
            assert raw[16:18] == b"\x2c\x01", raw[16:18].hex(" ")
            # Wait for staged_axes refresh after staging
            for _ in range(40):
                await pilot.pause(0.03)
                st = sheet.states["CAL_TRQ_CRV"]
                if st.staged_axes and st.staged_axes[0].points and st.staged_axes[0].points[2].text == "3200":
                    break
            staged_x2 = sheet.states["CAL_TRQ_CRV"].staged_axes[0].points[2].text
            # Undo staged entry (^z) -> _staged_differs triggers refresh clearing staged_axes back to base
            await pilot.press("ctrl+z")
            for _ in range(40):
                await pilot.pause(0.04)
                st = sheet.states["CAL_TRQ_CRV"]
                if not st.staged_axes or (st.staged_axes[0].points and st.staged_axes[0].points[2].text == "3000"):
                    break
            after_undo_staged = (
                None if not sheet.states["CAL_TRQ_CRV"].staged_axes
                else sheet.states["CAL_TRQ_CRV"].staged_axes[0].points[2].text
            )
            # Non-vacuous Revert check (F-11, SM-2): commit real axis_edit + edit BEFORE clicking Revert!
            await pilot.press("3", "1", "5", "0", "enter")
            await pilot.pause(0.03)
            assert sheet.states["CAL_TRQ_CRV"].axis_edit == {("X", 2): "3150"}
            sheet._revert_button_pressed()
            await pilot.pause(0.03)
            after_revert = (dict(sheet.states["CAL_TRQ_CRV"].axis_edit), sheet.states["CAL_TRQ_CRV"].axis_cursor)
            # Exercise [Stage] button (_stage_button_pressed) with dirty inline axis input (F-11, SM-3)
            # Also verify F-10: stale secondary-base error cleared on entering axis mode so [Stage] succeeds!
            sheet._v2_base_error = "Hex expects 0-9 A-F bytes"
            await pilot.press("a", "3", "1", "0", "0")
            await pilot.pause(0.03)
            sheet.query_one("#v2_btn_stage", Button).press()
            for _ in range(40):
                await pilot.pause(0.04)
                if app._change_service.document.entries:
                    break
            dirty_flush_bytes = bytes(app._change_service.document.entries[0].encoded_bytes)[6:8]
            # Large-row eviction clears staged_axes and axis_cursor (F-11, SM-4)
            import dataclasses as _dc
            from s19_app.tui.a2l_definition import Decoded, DecodedAxis
            from s19_app.tui.screens_directionb.patch_editor.bench_sheet import BENCH_LARGE
            crv_idx = next(i for i, r in enumerate(sheet.rows) if r.name == "CAL_TRQ_CRV")
            orig_row = sheet.rows[crv_idx]
            sheet.rows[crv_idx] = _dc.replace(
                orig_row,
                definition=_dc.replace(orig_row.definition, element_count=BENCH_LARGE + 1),
            )
            sheet.states["CAL_TRQ_CRV"] = _dc.replace(
                sheet._state_for("CAL_TRQ_CRV"),
                axis_cursor=("X", 2),
                staged_axes=(DecodedAxis("X", (Decoded(0, 3100, "3100"),)),),
            )
            sheet._select(0)
            await pilot.pause(0.04)
            evicted = (
                sheet.states["CAL_TRQ_CRV"].staged_axes,
                sheet.states["CAL_TRQ_CRV"].axis_cursor,
            )
            return oob, staged_x2, after_undo_staged, after_revert, dirty_flush_bytes, evicted

    for sz in ((118, 34), (80, 24)):
        oob, st_x2, after_u, after_rev, dirty_b, ev = asyncio.run(_drive(sz))
        assert oob == [], (sz, oob)
        assert st_x2 == "3200", (sz, st_x2)
        assert after_u in (None, "3000"), (sz, after_u)
        assert after_rev == ({}, None), (sz, after_rev)
        assert dirty_b == b"\x1c\x0c", (sz, dirty_b.hex(" "))  # 3100 LE = 0x0C1C
        assert ev == ((), None), (sz, ev)


def test_r_pe_v2_45_std_axis_refusals_non_editable_partial_and_monotony(tmp_path: Path) -> None:
    """R-PE-V2.45/1: Non-editable axes, partial STD_AXIS decode refusal, and monotony/limit refusals stage 0 bytes."""
    from s19_app.tui.a2l_definition import Refusal
    from s19_app.tui.app import S19TuiApp

    (tmp_path / "inc1").mkdir(parents=True, exist_ok=True)
    s19_1, a2l_1, _, _ = _write_inc1_fixture_files(tmp_path / "inc1")
    s19_5, a2l_5, _, _ = _write_inc5_axis_fixture(tmp_path / "inc5")

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        statuses: list[str] = []
        orig_status = app.set_status

        def _cap(msg: str) -> None:
            statuses.append(msg)
            orig_status(msg)

        app.set_status = _cap  # type: ignore[method-assign]
        async with app.run_test(size=(118, 34)) as pilot:
            await pilot.pause(0.06)
            # 1) Non-editable COM_AXIS, FIX_AXIS, and A2L-DEF-AXIS-PARTIAL decode refusal
            await _load_inc2_session(app, pilot, s19_5, a2l_5)
            await pilot.press("6")
            await pilot.pause(0.08)
            sheet = app.query_one("#patch_sheet", ArrayBenchSheet)

            non_edit_results = {}
            for name in ("CRV_COM_X", "CRV_FIX_X", "CRV_PARTIAL_STD"):
                idx = next(i for i, r in enumerate(sheet.rows) if r.name == name)
                sheet._select(idx)
                for _ in range(40):
                    await pilot.pause(0.03)
                    st = sheet.states.get(name)
                    if st is not None and st.job is None and (st.values is not None or st.refusal is not None):
                        break
                sheet.query_one("#patch_sheet_body").focus()
                await pilot.press("enter")
                await pilot.pause(0.02)
                statuses.clear()
                await pilot.press("a")
                await pilot.pause(0.03)
                non_edit_results[name] = (sheet.states[name].axis_cursor, " | ".join(statuses))
                await pilot.press("escape")
                await pilot.pause(0.02)

            # 2) CAL_BLK_U16 (VAL_BLK) non-editable + CAL_TRQ_CRV monotony refusal (X[2]=4500) & limit refusal (X[4]=20000)
            await _load_inc2_session(app, pilot, s19_1, a2l_1)
            await pilot.press("6")
            await pilot.pause(0.06)
            blk_idx = next(i for i, r in enumerate(sheet.rows) if r.name == "CAL_BLK_U16")
            sheet._select(blk_idx)
            for _ in range(40):
                await pilot.pause(0.03)
                st = sheet.states.get("CAL_BLK_U16")
                if st is not None and st.values is not None and st.job is None:
                    break
            sheet.query_one("#patch_sheet_body").focus()
            await pilot.press("enter")
            statuses.clear()
            await pilot.press("a")
            await pilot.pause(0.03)
            blk_res = (sheet.states["CAL_BLK_U16"].axis_cursor, " | ".join(statuses))
            await pilot.press("escape")

            crv_idx = next(i for i, r in enumerate(sheet.rows) if r.name == "CAL_TRQ_CRV")
            sheet._select(crv_idx)
            for _ in range(40):
                await pilot.pause(0.03)
                st = sheet.states.get("CAL_TRQ_CRV")
                if st is not None and st.values is not None and st.job is None:
                    break
            sheet.query_one("#patch_sheet_body").focus()
            await pilot.press("enter", "a", "right", "right", "4", "5", "0", "0", "enter")
            for _ in range(40):
                await pilot.pause(0.03)
                st = sheet.states["CAL_TRQ_CRV"]
                if isinstance(st.preview, Refusal) and st.job is None:
                    break
            mono_preview = sheet.states["CAL_TRQ_CRV"].preview
            await pilot.press("alt+s")
            await pilot.pause(0.15)
            entries_after_mono = len(app._change_service.document.entries)

            # Limit refusal: revert, move to X[4], type 20000 (> max 10000)
            sheet._revert_button_pressed()
            await pilot.pause(0.03)
            await pilot.press("a", "right", "right", "right", "right", "2", "0", "0", "0", "0", "enter")
            for _ in range(40):
                await pilot.pause(0.03)
                st = sheet.states["CAL_TRQ_CRV"]
                if isinstance(st.preview, Refusal) and st.job is None:
                    break
            lim_preview = sheet.states["CAL_TRQ_CRV"].preview
            await pilot.press("alt+s")
            await pilot.pause(0.15)
            entries_after_lim = len(app._change_service.document.entries)
            # Still-decoding refusal class (F-12, SM-6): job=="decode" refuses `a` with "still decoding"
            import dataclasses as _dc
            sheet._revert_button_pressed()
            await pilot.pause(0.02)
            sheet.states["CAL_TRQ_CRV"] = _dc.replace(
                sheet._state_for("CAL_TRQ_CRV"), focus=True, values=None, job="decode", axis_cursor=None
            )
            statuses.clear()
            await pilot.press("a")
            await pilot.pause(0.03)
            dec_refusal = (sheet.states["CAL_TRQ_CRV"].axis_cursor, " | ".join(statuses))
            return non_edit_results, blk_res, mono_preview, entries_after_mono, lim_preview, entries_after_lim, dec_refusal

    non_edit, blk_res, mono_p, n_mono, lim_p, n_lim, dec_ref = asyncio.run(_drive())
    assert non_edit["CRV_COM_X"][0] is None and "STD_AXIS" in non_edit["CRV_COM_X"][1]
    assert non_edit["CRV_FIX_X"][0] is None and "STD_AXIS" in non_edit["CRV_FIX_X"][1]
    assert non_edit["CRV_PARTIAL_STD"][0] is None and "still decoding" not in non_edit["CRV_PARTIAL_STD"][1].lower()
    assert "fewer points" in non_edit["CRV_PARTIAL_STD"][1].lower() or "refused" in non_edit["CRV_PARTIAL_STD"][1].lower()
    assert blk_res[0] is None and "axis" in blk_res[1].lower()
    assert isinstance(mono_p, Refusal) and mono_p.code == "A2L-DEF-MONOTONY", mono_p
    assert n_mono == 0, f"monotony refusal must stage 0 entries, got {n_mono}"
    assert isinstance(lim_p, Refusal), lim_p
    assert n_lim == 0, f"limit refusal must stage 0 entries, got {n_lim}"
    assert dec_ref[0] is None and "still decoding" in dec_ref[1].lower(), dec_ref





