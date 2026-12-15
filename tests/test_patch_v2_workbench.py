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
            clean_metrics = (
                pane.virtual_size.height,
                pane.content_size.height,
                phys_inp.region.width,
                phys_inp.region.y,
                was_phys.region.y,
                was_phys.display,
                min(panel.query_one(wid, Input).region.width for wid in ("#patch_sheet_input", "#v2_inp_dec", "#v2_inp_hex", "#v2_inp_utf")),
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
                    pane.virtual_size.height,
                    pane.content_size.height,
                    snap_btn.display,
                    snap_btn.region.bottom <= pane.region.bottom,
                    snap_btn.region.right <= pane.content_region.right,
                )
            return clean_metrics, bench_refusal

    (virt_h, cont_h, inp_w, inp_y, was_y, was_disp, min_w_118), bench_ref = asyncio.run(_drive((118, 34)))
    assert virt_h <= cont_h, f"Right pane clipped at 118x34: virtual={virt_h} > content={cont_h}"
    assert inp_w >= 14 and min_w_118 >= 14, f"Base input too narrow at 118x34: {inp_w}/{min_w_118}"
    assert was_disp is True and inp_y == was_y, f"Expected inline was on same row: inp_y={inp_y}, was_y={was_y}"
    assert bench_ref is not None
    b_virt, b_cont, b_snap, b_in_vert, b_in_horiz = bench_ref
    assert b_virt <= b_cont and b_snap is True and b_in_vert is True and b_in_horiz is True, (
        f"Edited-bench live refusal clipped at 118x34: {bench_ref}"
    )

    # Narrow floor 80x24: inline was hides so all 4 base inputs stay usable (>= 12 cols, F-11)
    (_, _, _, _, _, was_disp_80, min_w_80), _ = asyncio.run(_drive((80, 24)))
    assert was_disp_80 is False and min_w_80 >= 12, f"80x24 inputs collapsed: was_disp={was_disp_80}, min_w={min_w_80}"

