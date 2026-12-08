"""Pilot integration, C-17, clipboard, geometry, and C-7 purity tests for CDFX Import C2 TUI Panel."""
from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path
from typing import List

import pytest
from textual.widgets import DataTable, Static

from s19_app.tui.a2l import parse_a2l_file
from s19_app.tui.app import S19TuiApp, deps as app_deps
from s19_app.tui.os_clipboard_input import OsClipboardInput

REPO_ROOT = Path(__file__).resolve().parents[1]

_SYNTHETIC_A2L = """ASAP2_VERSION 1 71
/begin PROJECT CdfxTestProj "Synthetic CDFX TUI test A2L"
  /begin MODULE CdfxTestMod "Test module"
    /begin MOD_COMMON ""
      DEPOSIT ABSOLUTE
      BYTE_ORDER MSB_LAST
      ALIGNMENT_BYTE 1
      ALIGNMENT_WORD 2
      ALIGNMENT_LONG 4
    /end MOD_COMMON
    /begin COMPU_METHOD CM_IDENT "Identity conversion"
      IDENTICAL "%6.2" "rpm"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_NONE "Unitless identity"
      IDENTICAL "%6.0" ""
    /end COMPU_METHOD
    /begin RECORD_LAYOUT RL_UBYTE
      FNC_VALUES 1 UBYTE ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_UWORD
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin CHARACTERISTIC CAL_SCALAR_GAIN "Scalar gain"
      VALUE
      0x810000
      RL_UWORD
      0
      CM_IDENT
      0
      1000
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_TORQUE_CURVE "Torque limit curve"
      CURVE
      0x810100
      RL_UWORD
      0
      CM_IDENT
      0
      1000
      /begin AXIS_DESCR
        FIX_AXIS
        NO_INPUT_QUANTITY
        CM_IDENT
        4
        0 100
        FIX_AXIS_PAR_DIST 0 10 4
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_FUEL_MAP "Fuel target map"
      MAP
      0x810200
      RL_UWORD
      0
      CM_IDENT
      0
      1000
      /begin AXIS_DESCR
        FIX_AXIS
        NO_INPUT_QUANTITY
        CM_IDENT
        2
        0 100
        FIX_AXIS_PAR_DIST 0 10 2
      /end AXIS_DESCR
      /begin AXIS_DESCR
        FIX_AXIS
        NO_INPUT_QUANTITY
        CM_IDENT
        2
        0 100
        FIX_AXIS_PAR_DIST 0 10 2
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_GAIN_BLOCK "Gain block array"
      VAL_BLK
      0x810300
      RL_UWORD
      0
      CM_NONE
      0
      65535
      MATRIX_DIM 4
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_ECU_LABEL "ECU label string"
      ASCII
      0x810400
      RL_UBYTE
      0
      CM_NONE
      0
      255
      NUMBER 8
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""

_MULTI_CATEGORY_CDFX = """<?xml version="1.0" encoding="UTF-8"?>
<MSRSW>
  <SHORT-NAME>MultiCatCal</SHORT-NAME>
  <CATEGORY>CDF20</CATEGORY>
  <SW-SYSTEMS>
    <SW-SYSTEM>
      <SHORT-NAME>ECU_System</SHORT-NAME>
      <SW-INSTANCE-SPEC>
        <SW-INSTANCE-TREE>
          <SHORT-NAME>CalTree</SHORT-NAME>
          <CATEGORY>VCD</CATEGORY>
          <SW-INSTANCE-TREE-ORIGIN>
            <SYMBOLIC-FILE>C:\\cal\\cal_fixture.a2l</SYMBOLIC-FILE>
            <DATA-FILE>C:\\cal\\cal_fixture.s19</DATA-FILE>
          </SW-INSTANCE-TREE-ORIGIN>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_GAIN</SHORT-NAME>
            <LONG-NAME>Scalar gain</LONG-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-FEATURE-REF>FEAT_CORE</SW-FEATURE-REF>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <V>42</V>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_TORQUE_CURVE</SHORT-NAME>
            <LONG-NAME>Torque limit curve</LONG-NAME>
            <CATEGORY>CURVE</CATEGORY>
            <SW-FEATURE-REF>FEAT_TORQUE</SW-FEATURE-REF>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <V>10</V>
                <V>25</V>
                <V>40</V>
                <V>55</V>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-AXIS-CONTS>
              <SW-AXIS-CONT>
                <CATEGORY>FIX_AXIS</CATEGORY>
                <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
                <SW-VALUES-PHYS>
                  <V>0</V>
                  <V>10</V>
                  <V>20</V>
                  <V>30</V>
                </SW-VALUES-PHYS>
              </SW-AXIS-CONT>
            </SW-AXIS-CONTS>
            <SW-CS-FLAGS>
              <FLAG>LOCKED</FLAG>
            </SW-CS-FLAGS>
            <SW-CS-HISTORY>
              <CS-ENTRY>
                <STATE>RELEASED</STATE>
                <DATE>2026-12-07T10:00:00Z</DATE>
                <CSUS>cal_eng</CSUS>
                <REMARK><P>Dyno torque sweep</P></REMARK>
              </CS-ENTRY>
            </SW-CS-HISTORY>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_FUEL_MAP</SHORT-NAME>
            <LONG-NAME>Fuel target map</LONG-NAME>
            <CATEGORY>MAP</CATEGORY>
            <SW-FEATURE-REF>FEAT_FUEL</SW-FEATURE-REF>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <VG><V>10</V><V>20</V></VG>
                <VG><V>30</V><V>40</V></VG>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-AXIS-CONTS>
              <SW-AXIS-CONT>
                <CATEGORY>FIX_AXIS</CATEGORY>
                <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
                <SW-VALUES-PHYS>
                  <V>0</V>
                  <V>10</V>
                </SW-VALUES-PHYS>
              </SW-AXIS-CONT>
              <SW-AXIS-CONT>
                <CATEGORY>FIX_AXIS</CATEGORY>
                <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
                <SW-VALUES-PHYS>
                  <V>0</V>
                  <V>10</V>
                </SW-VALUES-PHYS>
              </SW-AXIS-CONT>
            </SW-AXIS-CONTS>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_GAIN_BLOCK</SHORT-NAME>
            <LONG-NAME>Gain block array</LONG-NAME>
            <CATEGORY>VAL_BLK</CATEGORY>
            <SW-FEATURE-REF>FEAT_CORE</SW-FEATURE-REF>
            <SW-VALUE-CONT>
              <SW-VALUES-PHYS>
                <V>1</V>
                <V>2</V>
                <V>3</V>
                <V>4</V>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_ECU_LABEL</SHORT-NAME>
            <LONG-NAME>ECU label string</LONG-NAME>
            <CATEGORY>ASCII</CATEGORY>
            <SW-FEATURE-REF>FEAT_ID</SW-FEATURE-REF>
            <SW-VALUE-CONT>
              <SW-VALUES-PHYS>
                <VT>VER1</VT>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>MISSING_SYM</SHORT-NAME>
            <LONG-NAME>Symbol absent from A2L</LONG-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-FEATURE-REF>FEAT_ORPHAN</SW-FEATURE-REF>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <V>99</V>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
        </SW-INSTANCE-TREE>
      </SW-INSTANCE-SPEC>
    </SW-SYSTEM>
  </SW-SYSTEMS>
</MSRSW>
"""

_XXE_CDFX = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<MSRSW>
  <SHORT-NAME>&xxe;</SHORT-NAME>
</MSRSW>
"""

_HOSTILE_MARKUP_CDFX = """<?xml version="1.0" encoding="UTF-8"?>
<MSRSW>
  <SHORT-NAME>HostileCal</SHORT-NAME>
  <CATEGORY>CDF20</CATEGORY>
  <SW-SYSTEMS>
    <SW-SYSTEM>
      <SHORT-NAME>ECU_System</SHORT-NAME>
      <SW-INSTANCE-SPEC>
        <SW-INSTANCE-TREE>
          <SHORT-NAME>HostileTree</SHORT-NAME>
          <CATEGORY>VCD</CATEGORY>
          <SW-INSTANCE-TREE-ORIGIN>
            <SYMBOLIC-FILE>safe.a2l</SYMBOLIC-FILE>
          </SW-INSTANCE-TREE-ORIGIN>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_GAIN</SHORT-NAME>
            <LONG-NAME>Hostile markup scalar</LONG-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-FEATURE-REF>[bold red]FEAT[@click=app.quit][/]</SW-FEATURE-REF>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <V>123</V>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-CS-FLAGS>
              <FLAG>LOCKED</FLAG>
            </SW-CS-FLAGS>
            <SW-CS-HISTORY>
              <CS-ENTRY>
                <STATE>RELEASED</STATE>
                <DATE>2026-12-07T12:00:00Z</DATE>
                <CSUS>tester</CSUS>
                <REMARK><P>[bold red]PWNED[/] [@click=app.quit]x[/]</P></REMARK>
              </CS-ENTRY>
            </SW-CS-HISTORY>
          </SW-INSTANCE>
        </SW-INSTANCE-TREE>
      </SW-INSTANCE-SPEC>
    </SW-SYSTEM>
  </SW-SYSTEMS>
</MSRSW>
"""


def _visual_plain(widget: Static) -> str:
    rendered = widget.render()
    return rendered.plain if hasattr(rendered, "plain") else str(rendered)


def _cell_plain(cell: object) -> str:
    return cell.plain if hasattr(cell, "plain") else str(cell)


def _table_rows_plain(table: DataTable) -> List[str]:
    return [
        " ".join(_cell_plain(c) for c in table.get_row_at(i))
        for i in range(table.row_count)
    ]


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


def test_r_cdfx_17_18_19_20_21_c2_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-CDFX.17..21: End-to-end C2 CDFX Import workbench (launch, filter/preview, targets, export/copy, refusals)."""
    a2l_path = tmp_path / "cal_fixture.a2l"
    a2l_path.write_text(_SYNTHETIC_A2L, encoding="utf-8")

    cdfx_path = tmp_path / "cal_fixture.cdfx"
    cdfx_path.write_text(_MULTI_CATEGORY_CDFX, encoding="utf-8")

    xxe_path = tmp_path / "xxe_attack.cdfx"
    xxe_path.write_text(_XXE_CDFX, encoding="utf-8")

    export_dir = tmp_path / "out_reports"
    export_dir.mkdir()

    copied_payloads: List[str] = []

    async def _fake_copy(_app: object, text: str) -> None:
        copied_payloads.append(text)

    monkeypatch.setattr(app_deps, "_mirror_and_write_os_clipboard", _fake_copy)

    async def _drive() -> dict:
        from s19_app.tui.screens_directionb.cdfx_import import CdfxImportPanel

        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()

            palette_has_entry = ("Import CDFX...", "open_cdfx_import") in app.EXTRA_PALETTE_ENTRIES

            # R-CDFX.17: Initial Patch screen state -> button opens C2 panel -> Close restores Patch Editor
            app.action_show_screen("patch")
            await pilot.pause(0.05)

            panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)
            patch_editor = app.query_one("#patch_editor_panel")
            init_cdfx_hidden = panel.has_class("hidden")
            init_patch_visible = not patch_editor.has_class("hidden")

            await pilot.click("#patch_import_cdfx_button")
            await pilot.pause(0.05)
            after_btn_cdfx_visible = not panel.has_class("hidden")
            after_btn_patch_hidden = patch_editor.has_class("hidden")

            await pilot.click("#cdfx_imp_close_button")
            await pilot.pause(0.05)
            after_close_patch_visible = not patch_editor.has_class("hidden")
            after_close_cdfx_hidden = panel.has_class("hidden")

            # R-CDFX.17: Palette action from another screen activates #screen_patch and shows #cdfx_import_panel
            app.action_show_screen("workspace")
            await pilot.pause(0.05)
            app.action_open_cdfx_import()
            await pilot.pause(0.05)
            after_palette_screen_patch_active = not app.query_one("#screen_patch").has_class("hidden")
            after_palette_cdfx_visible = not panel.has_class("hidden")
            after_palette_patch_hidden = patch_editor.has_class("hidden")

            status_widget = app.query_one("#cdfx_imp_status", Static)
            table = app.query_one("#cdfx_imp_table", DataTable)
            preview_widget = app.query_one("#cdfx_imp_preview", Static)
            prov_widget = app.query_one("#cdfx_imp_provenance", Static)
            path_input = app.query_one("#cdfx_imp_path", OsClipboardInput)

            # R-CDFX.21 (part 1): Loading without an A2L refuses cleanly without crashing
            app.current_a2l_data = None
            app.current_a2l_path = None
            pre_no_a2l_status = _visual_plain(status_widget)
            path_input.value = str(cdfx_path)
            await pilot.click("#cdfx_imp_load_button")
            await pilot.pause(0.05)
            no_a2l_status = _visual_plain(status_widget)
            has_plan_without_a2l = panel.has_plan()

            # R-CDFX.18: Load valid multi-category CDFX against loaded A2L
            a2l_data = parse_a2l_file(a2l_path)
            assert isinstance(a2l_data, dict)
            assert not a2l_data.get("errors"), f"Synthetic A2L parse errors: {a2l_data.get('errors')}"
            app.current_a2l_data = a2l_data
            app.current_a2l_path = a2l_path

            path_input.value = str(cdfx_path)
            await pilot.click("#cdfx_imp_load_button")
            await pilot.pause(0.1)

            has_plan_loaded = panel.has_plan()
            loaded_row_count = table.row_count
            loaded_rows_text = _table_rows_plain(table)

            # Narrow to MAP first so we have a distinct non-CURVE preview/provenance baseline
            await pilot.click("#cdfx_imp_cat_map")
            await pilot.pause(0.05)
            map_row_count = table.row_count
            map_preview = _visual_plain(preview_widget)
            map_prov = _visual_plain(prov_widget)

            # Narrow to CURVE -> 1 row + curve visual preview & provenance (origin, remark, flags, feature)
            await pilot.click("#cdfx_imp_cat_curve")
            await pilot.pause(0.05)
            curve_row_count = table.row_count
            curve_rows_text = _table_rows_plain(table)
            curve_preview = _visual_plain(preview_widget)
            curve_prov = _visual_plain(prov_widget)

            # Restore ALL -> 6 rows, and drive DataTable row highlight via down key
            await pilot.click("#cdfx_imp_cat_all")
            await pilot.pause(0.05)
            restored_all_count = table.row_count
            preview_row0 = _visual_plain(preview_widget)
            table.focus()
            await pilot.press("down")
            await pilot.pause(0.05)
            preview_row1 = _visual_plain(preview_widget)
            assert preview_row1 != preview_row0, (
                "Pressing down on #cdfx_imp_table did not update #cdfx_imp_preview"
            )

            # Search filter -> narrows cleanly, then clear restores 6 rows
            search_input = app.query_one("#cdfx_imp_search", OsClipboardInput)
            search_input.focus()
            await pilot.pause(0.02)
            search_input.value = "CAL_FUEL_MAP"
            await pilot.pause(0.05)
            search_row_count = table.row_count
            search_rows_text = _table_rows_plain(table)

            search_input.value = ""
            await pilot.pause(0.05)
            post_search_count = table.row_count

            # R-CDFX.19: Apply to Patch, Check, and Watchlist targets
            await pilot.click("#cdfx_imp_apply_patch")
            await pilot.pause(0.1)
            patch_doc = app._change_service.document
            patch_doc_present = patch_doc is not None
            patch_doc_kind = getattr(patch_doc, "kind", None) if patch_doc is not None else None
            patch_entries_reprs = (
                [repr(e) for e in patch_doc.entries] if patch_doc is not None else []
            )
            patch_apply_status = _visual_plain(status_widget)

            await pilot.click("#cdfx_imp_apply_check")
            await pilot.pause(0.1)
            check_home = app._check_home()
            chk_files = sorted(check_home.glob("*.chk.json")) if check_home.exists() else []
            chk_raw_text = chk_files[-1].read_text(encoding="utf-8") if chk_files else ""
            chk_parsed = json.loads(chk_raw_text) if chk_raw_text else {}
            check_apply_status = _visual_plain(status_widget)

            await pilot.click("#cdfx_imp_apply_watchlist")
            await pilot.pause(0.1)
            watchlist_filter_text = app.a2l_tags_filter_text
            watchlist_apply_status = _visual_plain(status_widget)

            # R-CDFX.20: Copy highlighted row (TSV via OS clipboard seam) + export MD & HTML reports
            await pilot.click("#cdfx_imp_copy_button")
            await pilot.pause(0.05)

            app.query_one("#cdfx_imp_report_dest", OsClipboardInput).value = str(export_dir)
            await pilot.click("#cdfx_imp_report_button")
            await pilot.pause(0.1)
            report_status = _visual_plain(status_widget)

            # R-CDFX.21 (part 2): Hostile XXE CDFX refuses cleanly & preserves prior valid plan
            path_input.value = str(xxe_path)
            await pilot.click("#cdfx_imp_load_button")
            await pilot.pause(0.1)
            xxe_status = _visual_plain(status_widget)
            retained_rows = table.row_count
            has_plan_after_xxe = panel.has_plan()

            return {
                "palette_has_entry": palette_has_entry,
                "init_cdfx_hidden": init_cdfx_hidden,
                "init_patch_visible": init_patch_visible,
                "after_btn_cdfx_visible": after_btn_cdfx_visible,
                "after_btn_patch_hidden": after_btn_patch_hidden,
                "after_close_patch_visible": after_close_patch_visible,
                "after_close_cdfx_hidden": after_close_cdfx_hidden,
                "after_palette_screen_patch_active": after_palette_screen_patch_active,
                "after_palette_cdfx_visible": after_palette_cdfx_visible,
                "after_palette_patch_hidden": after_palette_patch_hidden,
                "pre_no_a2l_status": pre_no_a2l_status,
                "no_a2l_status": no_a2l_status,
                "has_plan_without_a2l": has_plan_without_a2l,
                "has_plan_loaded": has_plan_loaded,
                "loaded_row_count": loaded_row_count,
                "loaded_rows_text": loaded_rows_text,
                "map_row_count": map_row_count,
                "map_preview": map_preview,
                "map_prov": map_prov,
                "curve_row_count": curve_row_count,
                "curve_rows_text": curve_rows_text,
                "curve_preview": curve_preview,
                "curve_prov": curve_prov,
                "restored_all_count": restored_all_count,
                "search_row_count": search_row_count,
                "search_rows_text": search_rows_text,
                "post_search_count": post_search_count,
                "patch_doc_present": patch_doc_present,
                "patch_doc_kind": patch_doc_kind,
                "patch_entries_reprs": patch_entries_reprs,
                "patch_apply_status": patch_apply_status,
                "chk_files_count": len(chk_files),
                "chk_raw_text": chk_raw_text,
                "chk_parsed": chk_parsed,
                "check_apply_status": check_apply_status,
                "watchlist_filter_text": watchlist_filter_text,
                "watchlist_apply_status": watchlist_apply_status,
                "report_status": report_status,
                "xxe_status": xxe_status,
                "retained_rows": retained_rows,
                "has_plan_after_xxe": has_plan_after_xxe,
            }

    out = asyncio.run(_drive())

    # R-CDFX.17 assertions
    assert out["palette_has_entry"] is True, "Missing ('Import CDFX...', 'open_cdfx_import') in EXTRA_PALETTE_ENTRIES"
    assert out["init_cdfx_hidden"] is True and out["init_patch_visible"] is True
    assert out["after_btn_cdfx_visible"] is True and out["after_btn_patch_hidden"] is True
    assert out["after_close_patch_visible"] is True and out["after_close_cdfx_hidden"] is True
    assert out["after_palette_screen_patch_active"] is True
    assert out["after_palette_cdfx_visible"] is True and out["after_palette_patch_hidden"] is True

    # R-CDFX.21 (no A2L refusal)
    assert out["no_a2l_status"] != out["pre_no_a2l_status"], "Status must update on no-A2L refusal"
    assert "a2l" in out["no_a2l_status"].lower() or "refused" in out["no_a2l_status"].lower(), (
        f"Expected no-A2L refusal in status, got: {out['no_a2l_status']!r}"
    )
    assert out["has_plan_without_a2l"] is False

    # R-CDFX.18 (load, category filter, visual preview, provenance, search)
    assert out["has_plan_loaded"] is True
    assert out["loaded_row_count"] == 6, f"Expected 6 CDFX items, got {out['loaded_row_count']}"
    joined_rows = "\n".join(out["loaded_rows_text"])
    for expected_sym in (
        "CAL_SCALAR_GAIN",
        "CAL_TORQUE_CURVE",
        "CAL_FUEL_MAP",
        "CAL_GAIN_BLOCK",
        "CAL_ECU_LABEL",
        "MISSING_SYM",
    ):
        assert expected_sym in joined_rows, f"Missing {expected_sym} in loaded table rows: {out['loaded_rows_text']}"

    assert out["map_row_count"] == 1, f"Expected 1 MAP row, got {out['map_row_count']}"
    assert out["curve_row_count"] == 1, f"Expected 1 CURVE row, got {out['curve_row_count']}"
    assert "CAL_TORQUE_CURVE" in out["curve_rows_text"][0]

    assert out["curve_preview"].strip() != "", "Visual preview must be non-empty for CURVE"
    assert out["curve_prov"].strip() != "", "Provenance card must be non-empty for CURVE"
    assert out["curve_preview"] != out["map_preview"], "Visual preview did not update between MAP and CURVE"
    assert out["curve_prov"] != out["map_prov"], "Provenance card did not update between MAP and CURVE"
    curve_detail = f"{out['curve_preview']}\n{out['curve_prov']}"
    assert "CAL_TORQUE_CURVE" in curve_detail, f"Curve name missing from preview/provenance: {curve_detail!r}"
    assert "LOCKED" in out["curve_prov"], f"LOCKED flag missing from provenance: {out['curve_prov']!r}"
    assert "Dyno torque sweep" in out["curve_prov"], f"History remark missing from provenance: {out['curve_prov']!r}"
    assert "cal_fixture.a2l" in out["curve_prov"], f"Origin A2L missing from provenance: {out['curve_prov']!r}"
    assert "FEAT_TORQUE" in out["curve_prov"], f"Feature ref missing from provenance: {out['curve_prov']!r}"

    assert out["restored_all_count"] == 6, f"ALL chip should restore 6 rows, got {out['restored_all_count']}"
    assert out["search_row_count"] == 1, f"Search for CAL_FUEL_MAP expected 1 row, got {out['search_row_count']}"
    assert "CAL_FUEL_MAP" in out["search_rows_text"][0]
    assert out["post_search_count"] == 6, f"Clearing search should restore 6 rows, got {out['post_search_count']}"

    # R-CDFX.19 (patch, check, watchlist)
    assert out["patch_doc_present"] is True, "Patch target did not stage a ChangeDocument"
    assert out["patch_doc_kind"] == "change", f"Expected kind='change', got {out['patch_doc_kind']!r}"
    assert len(out["patch_entries_reprs"]) >= 4, (
        f"Expected >= 4 staged patch entries, got {len(out['patch_entries_reprs'])}"
    )
    assert all("MISSING_SYM" not in r for r in out["patch_entries_reprs"]), (
        f"Blocked MISSING_SYM must be excluded from patch document: {out['patch_entries_reprs']}"
    )
    assert out["patch_apply_status"].strip() != ""

    assert out["chk_files_count"] >= 1, "Check target did not write a .chk.json file in app._check_home()"
    assert out["chk_parsed"].get("kind") == "check", (
        f"Expected check document kind='check', got {out['chk_parsed'].get('kind')!r}"
    )
    assert len(out["chk_parsed"].get("entries", [])) >= 4, (
        f"Expected >= 4 check entries, got {len(out['chk_parsed'].get('entries', []))}"
    )
    assert "MISSING_SYM" not in out["chk_raw_text"], "Blocked MISSING_SYM must be excluded from check document"
    assert out["check_apply_status"].strip() != ""

    for present_sym in (
        "CAL_SCALAR_GAIN",
        "CAL_TORQUE_CURVE",
        "CAL_FUEL_MAP",
        "CAL_GAIN_BLOCK",
        "CAL_ECU_LABEL",
    ):
        assert present_sym in out["watchlist_filter_text"], (
            f"Watchlist target missing A2L-present symbol {present_sym}: {out['watchlist_filter_text']!r}"
        )
    assert "MISSING_SYM" not in out["watchlist_filter_text"], (
        f"Watchlist target must exclude MISSING_SYM: {out['watchlist_filter_text']!r}"
    )
    assert out["watchlist_apply_status"].strip() != ""

    # R-CDFX.20 (copy row + MD & HTML report export)
    assert len(copied_payloads) == 1, f"Expected 1 clipboard copy payload, got {len(copied_payloads)}"
    assert "\t" in copied_payloads[0], f"Expected tab-separated payload, got {copied_payloads[0]!r}"

    md_files = list(export_dir.glob("*-cdfx-import-report.md"))
    html_files = list(export_dir.glob("*-cdfx-import-report.html"))
    assert len(md_files) == 1 and md_files[0].stat().st_size > 0, f"Missing/empty MD report in {export_dir}"
    assert len(html_files) == 1 and html_files[0].stat().st_size > 0, f"Missing/empty HTML report in {export_dir}"
    assert md_files[0].name in out["report_status"], (
        f"Status did not confirm MD report path: {out['report_status']!r}"
    )
    assert html_files[0].name in out["report_status"], (
        f"Status did not confirm HTML report path: {out['report_status']!r}"
    )

    # R-CDFX.21 (XXE refusal preserves prior valid plan)
    assert out["xxe_status"] != out["report_status"], "Status stayed stale after XXE refusal"
    assert any(tok in out["xxe_status"].lower() for tok in ("refused", "doctype", "entity", "xxe")), (
        f"Expected XXE refusal diagnostic in status, got: {out['xxe_status']!r}"
    )
    assert out["retained_rows"] == 6, f"Prior valid plan rows were cleared on XXE refusal: {out['retained_rows']}"
    assert out["has_plan_after_xxe"] is True, "Prior valid plan was lost on XXE refusal"


def test_r_cdfx_22_c17_geometry_and_c7_purity(tmp_path: Path) -> None:
    """R-CDFX.22: Hostile Rich markup stays literal (C-17), non-zero geometry at 80x24 & 120x34, C-7 purity & OsClipboardInput."""
    a2l_path = tmp_path / "safe.a2l"
    a2l_path.write_text(_SYNTHETIC_A2L, encoding="utf-8")

    hostile_cdfx = tmp_path / "[red]evil[@click=app.quit].cdfx"
    hostile_cdfx.write_text(_HOSTILE_MARKUP_CDFX, encoding="utf-8")

    a2l_data = parse_a2l_file(a2l_path)
    assert isinstance(a2l_data, dict)
    assert not a2l_data.get("errors"), f"Synthetic A2L parse errors: {a2l_data.get('errors')}"

    for w, h in ((80, 24), (120, 34)):
        async def _drive(size_wh: tuple[int, int]) -> tuple[bool, int, int, int, int, int, int]:
            from s19_app.tui.screens_directionb.cdfx_import import CdfxImportPanel

            app = S19TuiApp(base_dir=tmp_path)
            async with app.run_test(size=size_wh) as pilot:
                await pilot.pause()
                app.current_a2l_data = a2l_data
                app.current_a2l_path = a2l_path

                app.action_open_cdfx_import()
                await pilot.pause(0.05)

                app.query_one("#cdfx_imp_path", OsClipboardInput).value = str(hostile_cdfx)
                await pilot.click("#cdfx_imp_load_button")
                await pilot.pause(0.1)

                panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)
                list_pane = app.query_one("#cdfx_imp_list_pane")
                detail_pane = app.query_one("#cdfx_imp_detail_pane")
                table = app.query_one("#cdfx_imp_table", DataTable)
                preview = app.query_one("#cdfx_imp_preview", Static)
                provenance = app.query_one("#cdfx_imp_provenance", Static)
                status = app.query_one("#cdfx_imp_status", Static)

                # C-17: border titles & border_subtitle (hostile filename) must never inject @click spans
                list_title = list_pane._border_title
                list_subtitle = list_pane._border_subtitle
                detail_title = detail_pane._border_title
                assert list_title is not None, f"Missing border_title on #cdfx_imp_list_pane at {size_wh}"
                assert list_subtitle is not None, f"Missing border_subtitle on #cdfx_imp_list_pane at {size_wh}"
                assert detail_title is not None, f"Missing border_title on #cdfx_imp_detail_pane at {size_wh}"
                assert not _has_click_span(list_title), (
                    f"@click span injected into #cdfx_imp_list_pane border_title at {size_wh}: {list_title!r}"
                )
                assert not _has_click_span(list_subtitle), (
                    f"@click span injected into #cdfx_imp_list_pane border_subtitle at {size_wh}: {list_subtitle!r}"
                )
                assert "[red]evil[@click=app.quit]" in (
                    list_subtitle.plain if hasattr(list_subtitle, "plain") else str(list_subtitle)
                ), f"Hostile filename missing in border_subtitle at {size_wh}: {list_subtitle!r}"
                assert not _has_click_span(detail_title), (
                    f"@click span injected into #cdfx_imp_detail_pane border_title at {size_wh}: {detail_title!r}"
                )
                for cell in table.get_row_at(0):
                    assert not _has_click_span(cell), (
                        f"@click span injected into #cdfx_imp_table cell at {size_wh}: {cell!r}"
                    )

                # C-17: hostile feature ref & history remark must render literally in #cdfx_imp_provenance with 0 @click spans
                prov_rendered = provenance.render()
                prov_plain = prov_rendered.plain if hasattr(prov_rendered, "plain") else str(prov_rendered)
                assert "[bold red]PWNED[/]" in prov_plain, (
                    f"Hostile remark markup was interpreted or dropped at {size_wh}: {prov_plain!r}"
                )
                assert "[bold red]FEAT[@click=app.quit][/]" in prov_plain, (
                    f"Hostile feature ref markup was interpreted or dropped at {size_wh}: {prov_plain!r}"
                )
                assert not _has_click_span(prov_rendered), (
                    f"@click span injected into #cdfx_imp_provenance at {size_wh}: {prov_rendered!r}"
                )

                preview_rendered = preview.render()
                assert not _has_click_span(preview_rendered), (
                    f"@click span injected into #cdfx_imp_preview at {size_wh}: {preview_rendered!r}"
                )

                status_rendered = status.render()
                assert not _has_click_span(status_rendered), (
                    f"@click span injected into #cdfx_imp_status at {size_wh}: {status_rendered!r}"
                )

                # Hostile filename must remain literal wherever surfaced (border titles / provenance / status)
                list_title_plain = list_title.plain if hasattr(list_title, "plain") else str(list_title)
                detail_title_plain = detail_title.plain if hasattr(detail_title, "plain") else str(detail_title)
                status_plain = status_rendered.plain if hasattr(status_rendered, "plain") else str(status_rendered)
                surfaced_text = "\n".join((list_title_plain, detail_title_plain, prov_plain, status_plain))
                assert "[red]evil[@click=app.quit]" in surfaced_text, (
                    f"Hostile filename not rendered literally at {size_wh}: {surfaced_text!r}"
                )

                return (
                    panel.has_class("cdfx-imp-narrow"),
                    table.region.width,
                    table.region.height,
                    preview.region.width,
                    preview.region.height,
                    provenance.region.width,
                    provenance.region.height,
                )

        is_narrow, tw, th, pw, ph, prw, prh = asyncio.run(_drive((w, h)))
        assert is_narrow is (w < 85), f"Narrow class mismatch at {w}x{h}: {is_narrow}"
        assert tw > 0 and th > 0, f"#cdfx_imp_table collapsed at {w}x{h}: ({tw}, {th})"
        assert pw > 0 and ph > 0, f"#cdfx_imp_preview collapsed at {w}x{h}: ({pw}, {ph})"
        assert prw > 0 and prh > 0, f"#cdfx_imp_provenance collapsed at {w}x{h}: ({prw}, {prh})"

    # C-7 purity + OsClipboardInput census via AST
    panel_path = REPO_ROOT / "s19_app" / "tui" / "screens_directionb" / "cdfx_import.py"
    assert panel_path.is_file(), f"Missing panel module: {panel_path}"

    tree = ast.parse(panel_path.read_text(encoding="utf-8"), filename=str(panel_path))

    def _is_forbidden_part(part: str) -> bool:
        return (
            part
            in {
                "services",
                "cdfx_reader",
                "cdfx_import_service",
                "artifact_diff_report_service",
                "a2l",
                "a2l_definition",
                "changes",
                "parse_cdfx_file",
                "reconcile_cdfx_with_a2l",
                "build_patch_change_document",
                "build_check_change_document",
                "build_watchlist_symbols",
                "generate_cdfx_import_report",
                "generate_cdfx_import_report_html",
            }
            or part.endswith("_service")
        )

    forbidden_imports: List[str] = []
    stock_input_aliases = {"Input"}
    os_clipboard_aliases = {"OsClipboardInput", "ListFilterInput"}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = [p for p in alias.name.split(".") if p]
                if any(_is_forbidden_part(p) for p in parts):
                    forbidden_imports.append(f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            mod_parts = [p for p in mod.split(".") if p]
            for alias in node.names:
                name_parts = [p for p in alias.name.split(".") if p]
                if any(_is_forbidden_part(p) for p in mod_parts + name_parts):
                    forbidden_imports.append(f"from {mod} import {alias.name}")
                if alias.name == "Input" and "textual" in mod_parts:
                    stock_input_aliases.add(alias.asname or alias.name)
                if alias.name in ("OsClipboardInput", "ListFilterInput"):
                    os_clipboard_aliases.add(alias.asname or alias.name)

    stock_input_calls: List[int] = []
    os_clipboard_input_calls = 0

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            if func.id in stock_input_aliases:
                stock_input_calls.append(node.lineno)
            elif func.id in os_clipboard_aliases:
                os_clipboard_input_calls += 1
        elif isinstance(func, ast.Attribute):
            if func.attr == "Input":
                stock_input_calls.append(node.lineno)
            elif func.attr in ("OsClipboardInput", "ListFilterInput"):
                os_clipboard_input_calls += 1

    assert forbidden_imports == [], f"C-7 violation — forbidden service/parser imports: {forbidden_imports}"
    assert stock_input_calls == [], f"Stock Input() calls found on lines {stock_input_calls}; use OsClipboardInput"
    assert os_clipboard_input_calls >= 3, (
        f"Expected >= 3 OsClipboardInput() calls (path, search, report_dest), got {os_clipboard_input_calls}"
    )
