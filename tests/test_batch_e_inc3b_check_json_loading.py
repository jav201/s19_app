"""Batch E Increment 3b — Check Editor Load/Refresh UI, inline refusals, valid v2 JSON tab & symbol round-trip (R-BE.8b, R-BE.8c, R-BE.9)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest
from textual.widgets import Button, Input, Label, Select, Static

from s19_app.tui.a2l import parse_a2l_file
from s19_app.tui.app import S19TuiApp
from s19_app.tui.changes.io import parse_change_document
from s19_app.tui.models import LoadedFile
from s19_app.tui.screens_directionb import CheckEditorPanel
from s19_app.tui.window_help import WINDOW_HELP_SECTIONS


def _write_json(path: Path, payload: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _make_check_payload(entries: list[dict], *, kind: str = "check") -> dict:
    return {
        "format": "s19app-changeset",
        "version": "2.0",
        "kind": kind,
        "encoding": "utf-8",
        "value_mode": "text",
        "entries": entries,
    }


def _make_project(workarea: Path, name: str = "proj_chk") -> Path:
    proj = workarea / name
    proj.mkdir(parents=True, exist_ok=True)
    (proj / "project.json").write_text(
        json.dumps({"schema_version": 1, "active_variant": None, "files": {}}, indent=2),
        encoding="utf-8",
    )
    return proj


def _write_mini_a2l(path: Path, addr_p1: int = 0x8000) -> Path:
    content = f"""ASAP2_VERSION 1 71
/begin PROJECT Demo ""
  /begin MODULE M ""
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC P_CAL "Cal parameter"
      VALUE 0x{addr_p1:08X} RL_U16 0 NO_COMPU_METHOD 0 65535
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    path.write_text(content, encoding="utf-8")
    return path


def _safe_symlink(target: Path, link_path: Path) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(target, link_path)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink creation unavailable on this platform: {exc}")


def test_r_be_8b_inline_refusals_reset_dropdown_and_c17_scrub(tmp_path: Path) -> None:
    """R-BE.8b/1: Check Editor refusals (wrong kind, malformed JSON, unresolved symbol, out-of-home) paint C-17-scrubbed inline reasons on #check_status and reset #check_spec_file_select to Select.NULL; valid load paints loaded count and syncs #check_spec_path_input."""

    async def _run() -> None:
        base_dir = tmp_path / "base"
        base_dir.mkdir()
        app = S19TuiApp(base_dir=base_dir)
        proj = _make_project(app.workarea, "proj_8b")

        _write_json(
            proj / "checks" / "patch_not_check.json",
            _make_check_payload(
                [{"type": "bytes", "address": "0x8000", "bytes": "AA"}],
                kind="change",
            ),
        )
        bad_json = proj / "checks" / "broken.chk.json"
        bad_json.parent.mkdir(parents=True, exist_ok=True)
        bad_json.write_text("{not valid json", encoding="utf-8")
        _write_json(
            proj / "checks" / "sym_spec.chk.json",
            _make_check_payload(
                [
                    {
                        "type": "bytes",
                        "address": "0x8000",
                        "symbol": "P_CAL",
                        "bytes": "12 34",
                    }
                ],
                kind="check",
            ),
        )
        _write_json(
            proj / "checks" / "valid.chk.json",
            _make_check_payload(
                [{"type": "bytes", "address": "0x8000", "bytes": "12 34"}],
                kind="check",
            ),
        )

        async with app.run_test(size=(118, 54)) as pilot:
            app.current_project = "proj_8b"
            app.action_show_screen("check_editor")
            await pilot.pause()

            panel = app.query_one("#check_editor_panel", CheckEditorPanel)
            select = panel.query_one("#check_spec_file_select", Select)
            status = panel.query_one("#check_status", Label)

            # 1. Wrong kind refusal -> inline status + dropdown reset to Select.NULL
            select.value = "checks/patch_not_check.json"
            await pilot.pause()
            st_text = str(status.render())
            assert "change" in st_text.lower() or "not a check" in st_text.lower(), st_text
            assert select.value is Select.NULL

            # 2. Malformed JSON refusal -> inline status + dropdown reset
            select.value = "checks/broken.chk.json"
            await pilot.pause()
            st_text = str(status.render())
            assert "not loaded" in st_text.lower() or "mf-json-parse" in st_text.lower(), st_text
            assert select.value is Select.NULL

            # 3. Unresolved symbol (no A2L loaded) -> inline status + dropdown reset
            select.value = "checks/sym_spec.chk.json"
            await pilot.pause()
            st_text = str(status.render())
            assert "chg-symbol-unresolved" in st_text.lower() or "a2l" in st_text.lower(), st_text
            assert select.value is Select.NULL

            # 4. Out-of-home pick -> inline status + dropdown reset
            panel.post_message(CheckEditorPanel.SpecFileSelected("../outside.chk.json"))
            await pilot.pause()
            st_text = str(status.render())
            assert "outside" in st_text.lower() or "not loaded" in st_text.lower(), st_text
            assert select.value is Select.NULL

            # 5. Valid pick -> inline loaded count + #check_spec_path_input synced
            select.value = "checks/valid.chk.json"
            await pilot.pause()
            st_text = str(status.render())
            assert "loaded" in st_text.lower() and "1" in st_text, st_text
            path_inp = panel.query_one("#check_spec_path_input", Input)
            assert path_inp.value == "checks/valid.chk.json"

            # 6. C-17 control/newline scrubbing on #check_status
            panel.show_status_line("bad\x1b[31m\nsecond-line")
            await pilot.pause()
            scrubbed = str(status.render())
            assert "\x1b" not in scrubbed and "\n" not in scrubbed, repr(scrubbed)

    asyncio.run(_run())


def test_r_be_8c_spec_path_load_refresh_layout_and_help(tmp_path: Path) -> None:
    """R-BE.8c/1: #check_spec_load_row (Spec path + Load + Refresh) fits 1 row with zero overflow, loads patches/ and external .chk.json, refuses empty/dir/symlink paths inline, refreshes dropdown, and has window_help coverage."""

    async def _run() -> None:
        base_dir = tmp_path / "base"
        outside = tmp_path / "outside"
        base_dir.mkdir()
        outside.mkdir()
        app = S19TuiApp(base_dir=base_dir)
        proj = _make_project(app.workarea, "proj_8c")

        _write_json(
            proj / "patches" / "placed_in_patches.chk.json",
            _make_check_payload(
                [{"type": "bytes", "address": "0x8100", "bytes": "DE AD"}],
                kind="check",
            ),
        )
        ext_spec = _write_json(
            outside / "ext_spec.chk.json",
            _make_check_payload(
                [{"type": "bytes", "address": "0x8200", "bytes": "BE EF"}],
                kind="check",
            ),
        )
        _safe_symlink(ext_spec, proj / "patches" / "evil.chk.json")
        (proj / "patches" / "subdir").mkdir(parents=True, exist_ok=True)

        async with app.run_test(size=(118, 54)) as pilot:
            app.current_project = "proj_8c"
            app.action_show_screen("check_editor")
            await pilot.pause()

            panel = app.query_one("#check_editor_panel", CheckEditorPanel)
            load_row = panel.query_one("#check_spec_load_row")
            path_inp = panel.query_one("#check_spec_path_input", Input)
            load_btn = panel.query_one("#check_spec_load_button", Button)
            refresh_btn = panel.query_one("#check_spec_refresh_button", Button)
            select = panel.query_one("#check_spec_file_select", Select)
            status = panel.query_one("#check_status", Label)

            # Geometry & prompt checks
            assert select.prompt == "Specs (checks/ · lib/)"
            assert load_row.region.height == 1
            assert refresh_btn.region.right <= panel.region.right
            assert path_inp.region.width >= 10

            # 1. Typed patches/<name>.chk.json via Enter
            path_inp.value = "patches/placed_in_patches.chk.json"
            path_inp.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert len(panel._memory_rows) == 1
            assert panel._memory_rows[0][0] == 0x8100
            assert "loaded" in str(status.render()).lower()

            # 2. External path via Load button
            path_inp.value = str(ext_spec)
            load_btn.press()
            await pilot.pause()
            assert len(panel._memory_rows) == 1
            assert panel._memory_rows[0][0] == 0x8200

            # 3. Empty path, directory path, and symlinked home path fail closed inline
            path_inp.value = "   "
            load_btn.press()
            await pilot.pause()
            assert "enter a check-spec path" in str(status.render()).lower(), str(status.render())
            assert panel._memory_rows[0][0] == 0x8200

            for bad_input, expected_tok in (
                (str(outside), "directory"),
                ("patches/evil.chk.json", "not loaded"),
                ("patches/subdir", "not loaded"),
            ):
                path_inp.value = bad_input
                load_btn.press()
                await pilot.pause()
                st_text = str(status.render()).lower()
                assert expected_tok in st_text, (bad_input, st_text)
                # Previous loaded spec (0x8200) stays intact on refusal
                assert panel._memory_rows[0][0] == 0x8200, bad_input

            # 4. Refresh discovers a newly added check spec on disk
            _write_json(
                proj / "checks" / "fresh_after_open.chk.json",
                _make_check_payload(
                    [{"type": "bytes", "address": "0x8300", "bytes": "01"}],
                    kind="check",
                ),
            )
            refresh_btn.press()
            await pilot.pause()
            option_vals = [val for _lbl, val in select._options]
            assert "checks/fresh_after_open.chk.json" in option_vals, option_vals
            assert "refreshed" in str(status.render()).lower()

    asyncio.run(_run())

    # Help census strings present in WINDOW_HELP_SECTIONS["check_editor"]
    steps_text = "\n".join(WINDOW_HELP_SECTIONS["check_editor"]["steps"])
    for token in ("Spec path —", "Load —", "Refresh —"):
        assert token in steps_text, token


def test_r_be_9_valid_v2_json_tab_and_symbol_roundtrip_lifecycle(tmp_path: Path) -> None:
    """R-BE.9/1: JSON tab emits valid s19app-changeset v2.0 JSON parseable by parse_change_document (handling None size/address safely); symbol-bearing specs preserve symbol on round-trip write while address-only/freshly-picked/demoted specs omit symbol."""

    async def _run() -> None:
        base_dir = tmp_path / "base"
        base_dir.mkdir()
        a2l_v1 = _write_mini_a2l(tmp_path / "demo_v1.a2l", addr_p1=0x8000)
        a2l_v2 = _write_mini_a2l(tmp_path / "demo_v2.a2l", addr_p1=0x9000)
        a2l_data_v1 = parse_a2l_file(a2l_v1)
        a2l_data_v2 = parse_a2l_file(a2l_v2)

        app = S19TuiApp(base_dir=base_dir)
        proj = _make_project(app.workarea, "proj_9")
        sym_spec = _write_json(
            proj / "checks" / "sym.chk.json",
            _make_check_payload(
                [
                    {
                        "type": "bytes",
                        "address": "0x8000",
                        "symbol": "P_CAL",
                        "bytes": "12 34",
                    }
                ],
                kind="check",
            ),
        )
        addr_spec = _write_json(
            proj / "checks" / "addr.chk.json",
            _make_check_payload(
                [{"type": "bytes", "address": "0x8000", "bytes": "56 78"}],
                kind="check",
            ),
        )

        async with app.run_test(size=(118, 54)) as pilot:
            app.current_project = "proj_9"
            app.current_file = LoadedFile(
                path=tmp_path / "img.s19",
                file_type="s19",
                mem_map={0x8000: 0xAB, 0x8001: 0xCD, 0x8020: 0xEF},
                row_bases=[0x8000, 0x8020],
                ranges=[(0x8000, 0x8002), (0x8020, 0x8021)],
                range_validity=[True, True],
                errors=[],
                a2l_path=a2l_v1,
                a2l_data=a2l_data_v1,
            )
            app.current_a2l_data = a2l_data_v1
            app.current_a2l_path = a2l_v1
            app.action_show_screen("check_editor")
            await pilot.pause()

            panel = app.query_one("#check_editor_panel", CheckEditorPanel)
            # Supply parameters including a size=None parameter and an unaddressed parameter
            panel.set_a2l_parameters(
                [
                    {"name": "P_CAL", "address": 0x8000, "length": 2, "datatype": "UWORD"},
                    {"name": "P_CURVE_UNMEASURED", "address": 0x8010, "length": None, "datatype": "CURVE"},
                    {"name": "P_NO_ADDR", "address": None, "length": 2, "datatype": "UWORD"},
                ],
                signature=("sig-1",),
            )
            panel._picker.include_names(["P_CAL", "P_CURVE_UNMEASURED"])
            panel._memory_rows.append((0x8020, "Flag", 1, None))
            panel._rebuild_memory_table()
            panel._refresh_preview()
            await pilot.pause()

            # 1. JSON tab text is valid s19app-changeset v2.0 JSON parseable with 0 errors
            preview_text = str(panel.query_one("#check_preview", Static).render())
            raw_obj = json.loads(preview_text)
            assert raw_obj["apply"] is False
            assert raw_obj["encoding"] == "utf-8"
            assert raw_obj["value_mode"] == "text"
            assert all(e["type"] == "bytes" and e["bytes"] for e in raw_obj["entries"])
            # Freshly-picked P_CAL has bytes from mem_map ("AB CD") and NO unrequested symbol
            assert raw_obj["entries"][0]["bytes"] == "AB CD"
            assert "symbol" not in raw_obj["entries"][0]
            parsed = parse_change_document(preview_text, a2l_context=None)
            assert not parsed.has_errors, parsed.issues
            assert parsed.kind == "check"
            assert len(parsed.entries) == 3

            # 2. Load symbol-bearing spec -> preserves 3-tuple _spec_bytes & 4-tuple _memory_rows,
            #    and round-trip Write retains "symbol" in the saved JSON!
            panel.query_one("#check_spec_path_input", Input).value = str(sym_spec)
            panel.query_one("#check_spec_load_button", Button).press()
            await pilot.pause()
            assert len(panel._spec_bytes["P_CAL"]) == 3
            assert all(len(row) == 4 for row in panel._memory_rows)

            panel.query_one("#check_file_name_input", Input).value = "roundtrip_sym.chk.json"
            panel.query_one("#check_write_button", Button).press()
            await pilot.pause()
            rt_sym = json.loads(
                (proj / "checks" / "roundtrip_sym.chk.json").read_text(encoding="utf-8")
            )
            assert rt_sym["entries"][0].get("symbol") == "P_CAL", rt_sym

            # 3. Demote P_CAL via A2L address move -> stale symbol is dropped on write
            app.current_a2l_data = a2l_data_v2
            app.current_a2l_path = a2l_v2
            panel.set_a2l_parameters(
                [{"name": "P_CAL", "address": 0x9000, "length": 2, "datatype": "UWORD"}],
                signature=("sig-2",),
            )
            await pilot.pause()
            assert "P_CAL" not in panel._spec_symbols
            panel.query_one("#check_file_name_input", Input).value = "demoted.chk.json"
            panel.query_one("#check_write_button", Button).press()
            await pilot.pause()
            rt_demoted = json.loads(
                (proj / "checks" / "demoted.chk.json").read_text(encoding="utf-8")
            )
            assert "symbol" not in rt_demoted["entries"][0], rt_demoted

            # 4. Address-only spec round-trip omits "symbol"
            app.current_a2l_data = a2l_data_v1
            panel.set_a2l_parameters(
                [{"name": "P_CAL", "address": 0x8000, "length": 2, "datatype": "UWORD"}],
                signature=("sig-3",),
            )
            panel.query_one("#check_spec_path_input", Input).value = str(addr_spec)
            panel.query_one("#check_spec_load_button", Button).press()
            await pilot.pause()
            panel.query_one("#check_file_name_input", Input).value = "roundtrip_addr.chk.json"
            panel.query_one("#check_write_button", Button).press()
            await pilot.pause()
            rt_addr = json.loads(
                (proj / "checks" / "roundtrip_addr.chk.json").read_text(encoding="utf-8")
            )
            assert "symbol" not in rt_addr["entries"][0], rt_addr

    asyncio.run(_run())
