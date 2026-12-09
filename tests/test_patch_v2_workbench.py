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
