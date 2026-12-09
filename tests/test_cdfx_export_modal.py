"""Inc 3 tests — Option E2 Dedicated 2-Column Export Patch JSON Modal
(R-CDFX-EXP.13..R-CDFX-EXP.18)."""
from __future__ import annotations

import ast
import asyncio
import json
import re
import struct
from pathlib import Path
from typing import List

import pytest
from textual.widgets import Button, DataTable, Select, Static

from s19_app.core import S19File
from s19_app.tui.a2l import parse_a2l_file
from s19_app.tui.app import S19TuiApp, deps as app_deps
from s19_app.tui.changes.io import parse_change_document
from s19_app.tui.os_clipboard_input import OsClipboardInput
from s19_app.tui.services.flow_model import substitute_funnel
from s19_app.tui.services.load_service import build_loaded_s19

REPO_ROOT = Path(__file__).resolve().parents[1]


def _s3(addr: int, data: bytes) -> str:
    body = bytes([len(data) + 5]) + struct.pack(">I", addr) + data
    return "S3" + body.hex().upper() + f"{(~sum(body)) & 0xFF:02X}"


def _write_vcdm_fixture(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Create a self-contained A2L + S19 + vCDM CDFX fixture yielding:
    4 ready, 1 warning (soft limit > 7000 + LOCKED), 1 blocked (absent from A2L),
    2 unchanged (matches S19 baseline)."""
    a2l_text = """ASAP2_VERSION 1 71
/begin PROJECT VCDM_MODAL_TEST "Test"
  /begin MODULE ECU_CAL "Cal"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_FIRST
      ALIGNMENT_BYTE 1
      ALIGNMENT_WORD 2
      ALIGNMENT_LONG 4
    /end MOD_COMMON
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_UBYTE
      FNC_VALUES 1 UBYTE ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_TORQUE "Torque Nm"
      LINEAR "%6.1" "Nm"
      COEFFS_LINEAR 0.5 0.0
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_RPM "RPM"
      LINEAR "%6.0" "rpm"
      COEFFS_LINEAR 10.0 0.0
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_IDENT "Identical"
      IDENTICAL "%6.0" "cnt"
    /end COMPU_METHOD

    /begin CHARACTERISTIC TRQ_MAX_LIM "Torque Limit"
      VALUE 0x00800000 RL_U16 0 CM_TORQUE 0.0 500.0
      EXTENDED_LIMITS 0.0 600.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC BOOST_GAIN "Boost Gain"
      VALUE 0x00800010 RL_U16 0 CM_IDENT 0.0 1000.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC IDLE_RPM_TGT "Idle RPM"
      VALUE 0x00800020 RL_U16 0 CM_RPM 600.0 1500.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC FAN_ON_THRESH "Fan Threshold"
      VALUE 0x00800024 RL_U16 0 CM_IDENT 0.0 200.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC FUEL_CUT_RPM "Fuel Cut RPM"
      VALUE 0x00800030 RL_U16 0 CM_RPM 4000.0 7000.0
      EXTENDED_LIMITS 3500.0 7500.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_VARIANT_ID "Variant"
      ASCII 0x00800060 RL_UBYTE 0 NO_COMPU_METHOD 0 255
      NUMBER 16
    /end CHARACTERISTIC

    /begin CHARACTERISTIC IGN_BASE_TBL "Ignition Block"
      VAL_BLK 0x008000A0 RL_U16 0 CM_IDENT 0.0 1000.0
      NUMBER 4
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    a2l_path = tmp_path / "ecu_modal.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")

    s19_lines = [
        "S00600004844521B",
        _s3(0x00800000, struct.pack(">H", 640)),        # 320.0 Nm -> CDFX 385.0 Nm (ready)
        _s3(0x00800010, struct.pack(">H", 500)),        # 500 -> CDFX 845 (ready)
        _s3(0x00800020, struct.pack(">H", 85)),         # 850 rpm -> CDFX 850 rpm (unchanged)
        _s3(0x00800024, struct.pack(">H", 95)),         # 95 -> CDFX 95 (unchanged)
        _s3(0x00800030, struct.pack(">H", 620)),        # 6200 rpm -> CDFX 7200 rpm (warning)
        _s3(0x00800060, b"EU6_BASE_01\x00\x00\x00\x00\x00"),  # -> EU6_STAGE2_V3 (ready)
        _s3(0x008000A0, struct.pack(">4H", 100, 120, 140, 160)),  # -> 110,130,150,170 (ready)
        "S705008000007A",
    ]
    s19_path = tmp_path / "ecu_modal.s19"
    s19_path.write_text("\n".join(s19_lines) + "\n", encoding="utf-8")

    cdfx_text = """<?xml version="1.0" encoding="UTF-8"?>
<MSRSW>
  <SHORT-NAME>vcdm_eu6_delta</SHORT-NAME>
  <CATEGORY>CDF21</CATEGORY>
  <SW-SYSTEMS><SW-SYSTEM><SHORT-NAME>ECU_CAL</SHORT-NAME><SW-INSTANCE-SPEC><SW-INSTANCE-TREE>
    <SW-INSTANCE><SHORT-NAME>TRQ_MAX_LIM</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><SW-VALUES-PHYS><V>385.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>BOOST_GAIN</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><SW-VALUES-PHYS><V>845</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>CAL_VARIANT_ID</SHORT-NAME><CATEGORY>ASCII</CATEGORY>
      <SW-VALUE-CONT><SW-VALUES-PHYS><VT>EU6_STAGE2_V3</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>IGN_BASE_TBL</SHORT-NAME><CATEGORY>VAL_BLK</CATEGORY>
      <SW-VALUE-CONT><SW-VALUES-PHYS><V>110</V><V>130</V><V>150</V><V>170</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>FUEL_CUT_RPM</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><SW-VALUES-PHYS><V>7200</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>IDLE_RPM_TGT</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><SW-VALUES-PHYS><V>850</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>FAN_ON_THRESH</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><SW-VALUES-PHYS><V>95</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>OBSOLETE_CAL_X9</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><SW-VALUES-PHYS><V>42</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
  </SW-INSTANCE-TREE></SW-INSTANCE-SPEC></SW-SYSTEM></SW-SYSTEMS>
</MSRSW>
"""
    cdfx_path = tmp_path / "vcdm_eu6_delta.cdfx"
    cdfx_path.write_text(cdfx_text, encoding="utf-8")
    return a2l_path, s19_path, cdfx_path


def _plain(widget: Static) -> str:
    rendered = widget.render()
    return rendered.plain if hasattr(rendered, "plain") else str(rendered)


def _seed_app_context(app: S19TuiApp, a2l_path: Path, s19_path: Path) -> None:
    app.current_a2l_data = parse_a2l_file(a2l_path)
    app.current_a2l_path = a2l_path
    loaded = build_loaded_s19(s19_path, S19File(str(s19_path)), None, app.current_a2l_data)
    app.loaded_files = [loaded]
    app.current_file = loaded
    app.active_file_index = 0


def _has_click_span(renderable: object) -> bool:
    spans = getattr(renderable, "spans", None)
    if not spans:
        return False
    for sp in spans:
        if "@click" in str(sp.style):
            return True
        meta = getattr(sp.style, "meta", None)
        if meta and "@click" in str(meta):
            return True
    return False


def test_r_cdfx_exp_13_export_json_button_and_modal_launch(tmp_path: Path) -> None:
    """R-CDFX-EXP.13: Export JSON… button warns when unloaded and pushes
    CdfxExportPatchScreen when a CDFX plan is loaded."""
    a2l_path, s19_path, cdfx_path = _write_vcdm_fixture(tmp_path)

    async def _drive() -> None:
        from s19_app.tui.screens_directionb.cdfx_export_modal import CdfxExportPatchScreen
        from s19_app.tui.screens_directionb.cdfx_import import CdfxImportPanel

        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 42)) as pilot:
            await pilot.pause()
            app.action_open_cdfx_import()
            await pilot.pause(0.05)

            panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)
            # Clicking before loading a plan warns without pushing a modal
            await pilot.click("#cdfx_imp_export_json_button")
            await pilot.pause(0.05)
            assert not isinstance(app.screen, CdfxExportPatchScreen)
            assert "load" in _plain(panel.query_one("#cdfx_imp_status", Static)).lower()

            # Load A2L + S19 + CDFX plan, then click Export JSON…
            _seed_app_context(app, a2l_path, s19_path)
            panel.query_one("#cdfx_imp_path", OsClipboardInput).value = str(cdfx_path)
            await pilot.click("#cdfx_imp_load_button")
            await pilot.pause(0.1)

            await pilot.click("#cdfx_imp_export_json_button")
            await pilot.pause(0.1)
            assert isinstance(app.screen, CdfxExportPatchScreen)

    asyncio.run(_drive())


def test_r_cdfx_exp_14_live_a2l_gate_and_option_toggles(tmp_path: Path) -> None:
    """R-CDFX-EXP.14: Option E2 modal displays live A2L gate counts and toggling
    Strict A2L / Changed only / Addressing updates counts and JSON preview in place."""
    a2l_path, s19_path, cdfx_path = _write_vcdm_fixture(tmp_path)

    async def _drive() -> None:
        from s19_app.tui.screens_directionb.cdfx_export_modal import CdfxExportPatchScreen
        from s19_app.tui.screens_directionb.cdfx_import import CdfxImportPanel

        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 42)) as pilot:
            await pilot.pause()
            _seed_app_context(app, a2l_path, s19_path)
            app.action_open_cdfx_import()
            await pilot.pause(0.05)
            panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)
            panel.query_one("#cdfx_imp_path", OsClipboardInput).value = str(cdfx_path)
            await pilot.click("#cdfx_imp_load_button")
            await pilot.pause(0.1)
            await pilot.click("#cdfx_imp_export_json_button")
            await pilot.pause(0.1)

            modal = app.screen
            assert isinstance(modal, CdfxExportPatchScreen)

            gate_0 = _plain(modal.query_one("#cdfx_exp_gate_bar", Static))
            js_0 = _plain(modal.query_one("#cdfx_exp_json_preview", Static))
            assert "4" in gate_0 and "1" in gate_0 and "2" in gate_0
            parsed_0 = json.loads(js_0)
            assert len(parsed_0["entries"]) == 4
            assert all("symbol" in e for e in parsed_0["entries"])

            # Toggle Strict A2L off -> includes warning FUEL_CUT_RPM (4 -> 5)
            await pilot.click("#cdfx_exp_opt_strict")
            await pilot.pause(0.05)
            parsed_1 = json.loads(_plain(modal.query_one("#cdfx_exp_json_preview", Static)))
            assert len(parsed_1["entries"]) == 5

            # Toggle Changed only off -> includes 2 unchanged items (5 -> 7; blocked stays excluded)
            await pilot.click("#cdfx_exp_opt_changed")
            await pilot.pause(0.05)
            parsed_2 = json.loads(_plain(modal.query_one("#cdfx_exp_json_preview", Static)))
            assert len(parsed_2["entries"]) == 7

            # Toggle Addressing to Address only -> omits "symbol" from every entry
            await pilot.click("#cdfx_exp_opt_addr")
            await pilot.pause(0.05)
            parsed_3 = json.loads(_plain(modal.query_one("#cdfx_exp_json_preview", Static)))
            assert len(parsed_3["entries"]) == 7
            assert all("symbol" not in e for e in parsed_3["entries"])

    asyncio.run(_drive())


def test_r_cdfx_exp_15_funnel_binding_validation_and_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-CDFX-EXP.15: Funnel ${VAR} toggle, custom var validation disabling Write,
    companion snippet preview, and Copy Funnel clipboard routing."""
    a2l_path, s19_path, cdfx_path = _write_vcdm_fixture(tmp_path)
    copied: List[str] = []

    async def _fake_copy(_app: object, text: str) -> None:
        copied.append(text)

    monkeypatch.setattr(app_deps, "_mirror_and_write_os_clipboard", _fake_copy)

    async def _drive() -> None:
        from s19_app.tui.screens_directionb.cdfx_export_modal import CdfxExportPatchScreen
        from s19_app.tui.screens_directionb.cdfx_import import CdfxImportPanel

        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 42)) as pilot:
            await pilot.pause()
            _seed_app_context(app, a2l_path, s19_path)
            app.action_open_cdfx_import()
            await pilot.pause(0.05)
            panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)
            panel.query_one("#cdfx_imp_path", OsClipboardInput).value = str(cdfx_path)
            await pilot.click("#cdfx_imp_load_button")
            await pilot.pause(0.1)
            await pilot.click("#cdfx_imp_export_json_button")
            await pilot.pause(0.1)

            modal = app.screen
            assert isinstance(modal, CdfxExportPatchScreen)

            # Toggle Funnel binding on highlighted row 0 (TRQ_MAX_LIM)
            await pilot.click("#cdfx_exp_toggle_var")
            await pilot.pause(0.05)
            js_txt = _plain(modal.query_one("#cdfx_exp_json_preview", Static))
            funnel_txt = _plain(modal.query_one("#cdfx_exp_funnel_preview", Static))
            assert "${TRQ_MAX_LIM_BYTES}" in js_txt
            assert "TRQ_MAX_LIM_BYTES" in funnel_txt
            assert "03 02" in funnel_txt
            assert not modal.query_one("#cdfx_exp_write_btn", Button).disabled

            # Copy Funnel routes companion snippet through OS clipboard
            await pilot.click("#cdfx_exp_copy_funnel")
            await pilot.pause(0.05)
            assert copied and "TRQ_MAX_LIM_BYTES=03 02" in copied[-1]

            # Invalid Funnel var name disables Write Patch JSON and shows diagnostic
            modal.query_one("#cdfx_exp_var_input", OsClipboardInput).value = "bad-var!"
            await pilot.click("#cdfx_exp_set_var")
            await pilot.pause(0.05)
            assert modal.query_one("#cdfx_exp_write_btn", Button).disabled is True
            status_txt = _plain(modal.query_one("#cdfx_exp_status", Static))
            assert "invalid" in status_txt.lower() or "refused" in status_txt.lower()

            # Valid custom Funnel var submitted via Enter restores ready state
            var_inp = modal.query_one("#cdfx_exp_var_input", OsClipboardInput)
            var_inp.focus()
            var_inp.value = "TRQ_LIM_V2"
            await pilot.press("enter")
            await pilot.pause(0.05)
            assert modal.query_one("#cdfx_exp_write_btn", Button).disabled is False
            assert "${TRQ_LIM_V2}" in _plain(modal.query_one("#cdfx_exp_json_preview", Static))

    asyncio.run(_drive())


def test_r_cdfx_exp_16_atomic_write_refresh_and_cancel_safety(tmp_path: Path) -> None:
    """R-CDFX-EXP.16: Cancel writes 0 files; Write Patch JSON writes atomically
    into patches/, refreshes Patch Editor dropdown immediately, and round-trips."""
    a2l_path, s19_path, cdfx_path = _write_vcdm_fixture(tmp_path)

    async def _drive() -> None:
        from s19_app.tui.screens_directionb.cdfx_export_modal import CdfxExportPatchScreen
        from s19_app.tui.screens_directionb.cdfx_import import CdfxImportPanel

        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 42)) as pilot:
            await pilot.pause()
            _seed_app_context(app, a2l_path, s19_path)
            app.action_open_cdfx_import()
            await pilot.pause(0.05)
            panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)
            panel.query_one("#cdfx_imp_path", OsClipboardInput).value = str(cdfx_path)
            await pilot.click("#cdfx_imp_load_button")
            await pilot.pause(0.1)

            # (a) Open then Cancel -> 0 files written
            await pilot.click("#cdfx_imp_export_json_button")
            await pilot.pause(0.1)
            assert isinstance(app.screen, CdfxExportPatchScreen)
            await pilot.click("#cdfx_exp_cancel_btn")
            await pilot.pause(0.1)
            assert not isinstance(app.screen, CdfxExportPatchScreen)
            patches_dir = app.workarea / "patches"
            existing = list(patches_dir.glob("*.json")) if patches_dir.exists() else []
            assert existing == []

            # (b) Re-open, bind Funnel var, write custom filename -> file on disk & in Patch dropdown
            await pilot.click("#cdfx_imp_export_json_button")
            await pilot.pause(0.1)
            modal = app.screen
            assert isinstance(modal, CdfxExportPatchScreen)
            await pilot.click("#cdfx_exp_toggle_var")
            await pilot.pause(0.05)
            modal.query_one("#cdfx_exp_file_input", OsClipboardInput).value = "vcdm_eu6_delta.json"
            await pilot.click("#cdfx_exp_write_btn")
            await pilot.pause(0.1)

            assert not isinstance(app.screen, CdfxExportPatchScreen)
            written = patches_dir / "vcdm_eu6_delta.json"
            assert written.exists()
            raw = written.read_text(encoding="utf-8")
            assert "${TRQ_MAX_LIM_BYTES}" in raw

            # Round-trip substitution + parse_change_document passes cleanly
            substituted, missing = substitute_funnel(raw, [("TRQ_MAX_LIM_BYTES", "03 02")])
            assert missing == []
            doc = parse_change_document(substituted, a2l_context=app.current_a2l_data)
            assert not doc.has_errors and len(doc.entries) == 4

            # Status reports written filename and Patch Editor dropdown immediately includes it
            status_txt = _plain(panel.query_one("#cdfx_imp_status", Static))
            assert "vcdm_eu6_delta.json" in status_txt
            assert "vcdm_eu6_delta.json" in app._scan_patch_change_files()
            change_select = app.query_one("#patch_doc_file_select", Select)
            opt_values = [val for _lbl, val in getattr(change_select, "_options", [])]
            assert "vcdm_eu6_delta.json" in opt_values

    asyncio.run(_drive())


def test_r_cdfx_exp_17_hostile_markup_neutralized(tmp_path: Path) -> None:
    """R-CDFX-EXP.17: Hostile Rich markup and C0 control chars in CDFX filenames/warnings
    render literally with markup=False on every Static inside CdfxExportPatchScreen."""
    a2l_path, s19_path, _ = _write_vcdm_fixture(tmp_path)
    hostile_cdfx = tmp_path / "cal_[bold red]pwn.cdfx"
    hostile_cdfx.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<MSRSW><SHORT-NAME>Hostile</SHORT-NAME><CATEGORY>CDF21</CATEGORY>
<SW-SYSTEMS><SW-SYSTEM><SHORT-NAME>ECU_CAL</SHORT-NAME><SW-INSTANCE-SPEC><SW-INSTANCE-TREE>
  <SW-INSTANCE><SHORT-NAME>TRQ_MAX_LIM</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
    <SW-VALUE-CONT><UNIT-DISPLAY-NAME>[bold red]BAD[/][@click=app.quit()]</UNIT-DISPLAY-NAME>
    <SW-VALUES-PHYS><V>385.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
  </SW-INSTANCE>
</SW-INSTANCE-TREE></SW-INSTANCE-SPEC></SW-SYSTEM></SW-SYSTEMS></MSRSW>
""",
        encoding="utf-8",
    )

    async def _drive() -> None:
        from s19_app.tui.screens_directionb.cdfx_export_modal import CdfxExportPatchScreen
        from s19_app.tui.screens_directionb.cdfx_import import CdfxImportPanel

        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 42)) as pilot:
            await pilot.pause()
            _seed_app_context(app, a2l_path, s19_path)
            app.action_open_cdfx_import()
            await pilot.pause(0.05)
            panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)
            panel.query_one("#cdfx_imp_path", OsClipboardInput).value = str(hostile_cdfx)
            await pilot.click("#cdfx_imp_load_button")
            await pilot.pause(0.1)
            await pilot.click("#cdfx_imp_export_json_button")
            await pilot.pause(0.1)

            modal = app.screen
            assert isinstance(modal, CdfxExportPatchScreen)
            statics = list(modal.query(Static))
            assert statics
            for st in statics:
                if type(st) is Static:
                    assert getattr(st, "_render_markup", False) is False, f"{st.id} must set markup=False"
                assert not _has_click_span(st.render()), f"{st.id} leaked @click span"
            table = modal.query_one("#cdfx_exp_table", DataTable)
            for r in range(table.row_count):
                for cell in table.get_row_at(r):
                    assert not _has_click_span(cell)

    asyncio.run(_drive())


def test_r_cdfx_exp_18_c7_purity_and_zero_raw_hex_in_modal() -> None:
    """R-CDFX-EXP.18: cdfx_export_modal.py and cdfx_import.py stay C-7 pure, and
    cdfx_export_modal.py contains zero raw #RRGGBB hex literals."""
    forbidden = (
        "s19_app.tui.services",
        "cdfx_import_service",
        "cdfx_reader",
        "s19_app.tui.a2l",
        "s19_app.tui.changes",
    )
    modal_path = REPO_ROOT / "s19_app" / "tui" / "screens_directionb" / "cdfx_export_modal.py"
    import_path = REPO_ROOT / "s19_app" / "tui" / "screens_directionb" / "cdfx_import.py"

    for path in (modal_path, import_path):
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    for bad in forbidden:
                        assert bad not in alias.name, f"{path.name}: forbidden import {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                for bad in forbidden:
                    assert bad not in mod, f"{path.name}: forbidden from-import {mod}"

    modal_src = modal_path.read_text(encoding="utf-8")
    hex_hits = re.findall(r"#[0-9a-fA-F]{6}\b", modal_src)
    assert hex_hits == [], f"Raw hex literals forbidden in cdfx_export_modal.py: {hex_hits}"
