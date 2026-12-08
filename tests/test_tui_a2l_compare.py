"""Pilot integration, C-17, clipboard, geometry, and C-7 purity tests for A2L Compare A3 TUI Panel."""
from __future__ import annotations

import ast
import asyncio
from pathlib import Path
from typing import List

import pytest
from textual.widgets import DataTable, Static

from s19_app.tui.app import S19TuiApp, deps as app_deps
from s19_app.tui.os_clipboard_input import OsClipboardInput
from s19_app.tui.screens_directionb.mac_compare import DiffHubHeader

REPO_ROOT = Path(__file__).resolve().parents[1]
V161_A2L = REPO_ROOT / "examples" / "case_00_public" / "ASAP2_Demo_V161.a2l"
V171_A2L = REPO_ROOT / "examples" / "case_00_public" / "ASAP2_Demo_V171.a2l"

_MINIMAL_A2L_TEMPLATE = """ASAP2_VERSION 1 61
/begin PROJECT TestProj "Test project"
  /begin MODULE TestMod "Test module"
    /begin RECORD_LAYOUT RL_UBYTE
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_IDENT "Identity"
      IDENTICAL "%6.2" "unit"
    /end COMPU_METHOD
    /begin CHARACTERISTIC {sym_name} "{desc}"
      VALUE
      {addr}
      RL_UBYTE
      0
      CM_IDENT
      0
      255
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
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


def _write_a2l(
    path: Path,
    *,
    desc: str,
    addr: str,
    sym_name: str = "[red]H[@click=app.quit]",
) -> Path:
    path.write_text(
        _MINIMAL_A2L_TEMPLATE.format(sym_name=sym_name, desc=desc, addr=addr),
        encoding="utf-8",
    )
    return path


def test_r_a2l_cmp_12_13_14_15_16_a3_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-A2L-CMP.12, R-A2L-CMP.13, R-A2L-CMP.14, R-A2L-CMP.15, R-A2L-CMP.16: End-to-end A3 A2L Compare panel in Compare Hub."""
    assert V161_A2L.is_file() and V171_A2L.is_file()
    export_dir = tmp_path / "out_reports"
    export_dir.mkdir()

    copied_payloads: List[str] = []

    async def _fake_copy(_app: object, text: str) -> None:
        copied_payloads.append(text)

    monkeypatch.setattr(app_deps, "_mirror_and_write_os_clipboard", _fake_copy)

    async def _drive() -> dict:
        from s19_app.tui.screens_directionb.a2l_compare import A2lComparePanel

        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            app.current_a2l_path = V161_A2L
            app.action_show_screen("diff")
            await pilot.pause(0.05)

            # R-A2L-CMP.12: Select A2L mode chip -> 1-row header, exclusive visibility, & A2L A prefill
            await pilot.click("#diff_mode_a2l")
            await pilot.pause(0.05)

            prefilled_a = app.query_one("#a2l_cmp_path_a", OsClipboardInput).value
            hdr = app.query_one("#diff_hub_header", DiffHubHeader)
            hdr_height = hdr.region.height
            panel = app.query_one("#a2l_compare_panel", A2lComparePanel)
            a2l_visible = not panel.has_class("hidden")
            ab_hidden = app.query_one("#ab_diff_panel").has_class("hidden")
            mac_hidden = app.query_one("#mac_compare_panel").has_class("hidden")

            # R-A2L-CMP.13: Compare real V161 vs V171 -> map, picker, dual mirrors
            app.query_one("#a2l_cmp_path_b", OsClipboardInput).value = str(V171_A2L)
            await pilot.click("#a2l_cmp_run_button")
            await pilot.pause(0.1)

            map_widget = app.query_one("#a2l_cmp_map", Static)
            table = app.query_one("#a2l_cmp_table", DataTable)
            mirror_a = app.query_one("#a2l_cmp_mirror_a", Static)
            mirror_b = app.query_one("#a2l_cmp_mirror_b", Static)

            map_plain = _visual_plain(map_widget)
            all_rows = table.row_count
            init_mirror_a = _visual_plain(mirror_a)
            init_mirror_b = _visual_plain(mirror_b)

            # R-A2L-CMP.14: Filter chips (Breaking, Limits, Removed) + search query + mirror sync
            await pilot.click("#a2l_cmp_f_breaking")
            await pilot.pause(0.05)
            breaking_rows = table.row_count

            await pilot.click("#a2l_cmp_f_limits")
            await pilot.pause(0.05)
            limits_rows = table.row_count

            await pilot.click("#a2l_cmp_f_removed")
            await pilot.pause(0.05)
            removed_rows = table.row_count
            removed_mirrors = (_visual_plain(mirror_a), _visual_plain(mirror_b))

            await pilot.click("#a2l_cmp_f_all")
            await pilot.pause(0.05)
            search_input = app.query_one("#a2l_cmp_search", OsClipboardInput)
            search_input.focus()
            await pilot.pause(0.02)
            search_input.value = "CURVE.STD_AXIS"
            await pilot.pause(0.05)
            search_rows = table.row_count
            search_rows_text = _table_rows_plain(table)
            search_mirrors = (_visual_plain(mirror_a), _visual_plain(mirror_b))

            # Clear search -> restore full picker
            search_input.value = ""
            await pilot.pause(0.05)
            restored_rows = table.row_count

            # R-A2L-CMP.15: Copy highlighted row -> OS clipboard seam (TSV)
            await pilot.click("#a2l_cmp_copy_button")
            await pilot.pause(0.05)

            # R-A2L-CMP.15: Export MD + HTML reports into explicit directory
            app.query_one("#a2l_cmp_report_dest", OsClipboardInput).value = str(export_dir)
            await pilot.click("#a2l_cmp_report_button")
            await pilot.pause(0.1)
            report_status = _visual_plain(app.query_one("#a2l_cmp_status", Static))

            # R-A2L-CMP.16: Same-file refusal reports in status & preserves prior comparison
            app.query_one("#a2l_cmp_path_b", OsClipboardInput).value = str(V161_A2L)
            await pilot.click("#a2l_cmp_run_button")
            await pilot.pause(0.05)
            refusal_status = _visual_plain(app.query_one("#a2l_cmp_status", Static))
            retained_rows = table.row_count
            has_cmp_after = panel.has_comparison()

            return {
                "prefilled_a": prefilled_a,
                "hdr_height": hdr_height,
                "a2l_visible": a2l_visible,
                "ab_hidden": ab_hidden,
                "mac_hidden": mac_hidden,
                "map_plain": map_plain,
                "all_rows": all_rows,
                "init_mirror_a": init_mirror_a,
                "init_mirror_b": init_mirror_b,
                "breaking_rows": breaking_rows,
                "limits_rows": limits_rows,
                "removed_rows": removed_rows,
                "removed_mirrors": removed_mirrors,
                "search_rows": search_rows,
                "search_rows_text": search_rows_text,
                "search_mirrors": search_mirrors,
                "restored_rows": restored_rows,
                "report_status": report_status,
                "refusal_status": refusal_status,
                "retained_rows": retained_rows,
                "has_cmp_after": has_cmp_after,
            }

    out = asyncio.run(_drive())

    # R-A2L-CMP.12
    assert out["prefilled_a"] == str(V161_A2L), (
        f"Opening A2L mode with active A2L must prefill Baseline A: {out['prefilled_a']!r}"
    )
    assert out["hdr_height"] == 1, f"Compare Hub header must stay 1 row tall, got {out['hdr_height']}"
    assert out["a2l_visible"] is True
    assert out["ab_hidden"] is True and out["mac_hidden"] is True

    # R-A2L-CMP.13
    assert out["map_plain"].strip() != "", "Address-space shift map must be non-empty"
    assert out["all_rows"] == 124, f"Expected 124 V161/V171 symbols, got {out['all_rows']}"
    assert out["init_mirror_a"].strip() != "", "Baseline A mirror must be non-empty"
    assert out["init_mirror_b"].strip() != "", "Candidate B mirror must be non-empty"
    assert "Select a symbol" not in out["init_mirror_a"], f"Baseline A mirror stayed placeholder: {out['init_mirror_a']!r}"
    assert "Select a symbol" not in out["init_mirror_b"], f"Candidate B mirror stayed placeholder: {out['init_mirror_b']!r}"
    assert out["init_mirror_a"] != out["init_mirror_b"], "Baseline A and Candidate B mirrors should reflect diff"

    # R-A2L-CMP.14
    assert out["breaking_rows"] == 4, f"Expected 4 breaking symbols, got {out['breaking_rows']}"
    assert out["limits_rows"] == 1, f"Expected 1 limits symbol, got {out['limits_rows']}"
    assert out["removed_rows"] == 4, f"Expected 4 removed symbols, got {out['removed_rows']}"
    assert 1 <= out["search_rows"] < 124, f"Search did not narrow picker cleanly: {out['search_rows']}"
    assert any("CURVE.STD_AXIS" in row for row in out["search_rows_text"]), (
        f"CURVE.STD_AXIS missing in filtered picker rows: {out['search_rows_text']}"
    )
    assert "CURVE.STD_AXIS" in out["search_mirrors"][0], f"Mirror A missed highlighted symbol: {out['search_mirrors'][0]!r}"
    assert "CURVE.STD_AXIS" in out["search_mirrors"][1], f"Mirror B missed highlighted symbol: {out['search_mirrors'][1]!r}"
    assert out["search_mirrors"] != out["removed_mirrors"], "Dual mirror did not resync after filter/search change"
    assert out["restored_rows"] == 124, f"Clearing search should restore 124 rows, got {out['restored_rows']}"

    # R-A2L-CMP.15
    assert len(copied_payloads) == 1, f"Expected 1 clipboard payload, got {len(copied_payloads)}"
    assert "\t" in copied_payloads[0], f"Expected TSV payload, got {copied_payloads[0]!r}"
    assert "A2L reports written:" in out["report_status"], f"Unexpected report status: {out['report_status']!r}"
    md_files = list(export_dir.glob("*-a2l-diff-report.md"))
    html_files = list(export_dir.glob("*-a2l-diff-report.html"))
    assert len(md_files) == 1 and md_files[0].stat().st_size > 0
    assert len(html_files) == 1 and html_files[0].stat().st_size > 0

    # R-A2L-CMP.16
    assert "refused" in out["refusal_status"].lower(), f"Expected refusal status, got {out['refusal_status']!r}"
    assert out["retained_rows"] == 124 and out["retained_rows"] > 0
    assert out["has_cmp_after"] is True


def test_r_a2l_cmp_17_c17_and_multi_width_geometry(tmp_path: Path) -> None:
    """R-A2L-CMP.17: Hostile Rich markup stays literal (C-17) and picker + dual mirrors render non-zero geometry at 80x24 and 120x34."""
    a2l_a = _write_a2l(
        tmp_path / "[red]evil[@click=app.quit].a2l",
        desc="Safe baseline description",
        addr="0x80040000",
    )
    a2l_b = _write_a2l(
        tmp_path / "b.a2l",
        desc="[bold red]PWNED[/] [@click=app.quit]x[/]",
        addr="0x80040010",
    )

    for w, h in ((80, 24), (120, 34)):
        async def _drive(size_wh: tuple[int, int]) -> tuple[bool, int, int, int, int, int, int]:
            from s19_app.tui.screens_directionb.a2l_compare import A2lComparePanel

            app = S19TuiApp(base_dir=tmp_path)
            async with app.run_test(size=size_wh) as pilot:
                await pilot.pause()
                app.action_show_screen("diff")
                await pilot.pause(0.05)
                await pilot.click("#diff_mode_a2l")
                await pilot.pause(0.05)

                app.query_one("#a2l_cmp_path_a", OsClipboardInput).value = str(a2l_a)
                app.query_one("#a2l_cmp_path_b", OsClipboardInput).value = str(a2l_b)
                await pilot.click("#a2l_cmp_run_button")
                await pilot.pause(0.05)

                panel = app.query_one("#a2l_compare_panel", A2lComparePanel)
                pane_a = app.query_one("#a2l_cmp_pane_a")

                # C-17: hostile filename in border_title must render literally with zero @click spans
                rendered_title = pane_a._border_title
                assert rendered_title is not None
                assert "[red]evil[@click=app.quit]" in rendered_title.plain
                assert not any("@click" in str(sp.style) for sp in rendered_title.spans)

                # C-17: hostile symbol name + description render literally in table & both mirrors (no vacuous `or`)
                table = app.query_one("#a2l_cmp_table", DataTable)
                row_cells = table.get_row_at(0)
                sym_cell = row_cells[2]
                sym_cell_plain = _cell_plain(sym_cell)
                assert "[red]H[@click=app.quit]" in sym_cell_plain, (
                    f"Hostile symbol name not rendered literally in picker at {size_wh}: {sym_cell_plain!r}"
                )
                if hasattr(sym_cell, "spans"):
                    assert not any("@click" in str(sp.style) for sp in sym_cell.spans)

                mirror_a = app.query_one("#a2l_cmp_mirror_a", Static)
                mirror_b = app.query_one("#a2l_cmp_mirror_b", Static)
                rendered_a = mirror_a.render()
                rendered_a_plain = rendered_a.plain if hasattr(rendered_a, "plain") else str(rendered_a)
                assert "[red]H[@click=app.quit]" in rendered_a_plain
                if hasattr(rendered_a, "spans"):
                    assert not any("@click" in str(sp.style) for sp in rendered_a.spans)

                rendered_b = mirror_b.render()
                rendered_b_plain = rendered_b.plain if hasattr(rendered_b, "plain") else str(rendered_b)
                assert "[red]H[@click=app.quit]" in rendered_b_plain
                assert "[bold red]PWNED[/]" in rendered_b_plain, (
                    f"Hostile markup was interpreted or dropped at {size_wh}: {rendered_b_plain!r}"
                )
                if hasattr(rendered_b, "spans"):
                    assert not any("@click" in str(sp.style) for sp in rendered_b.spans)

                return (
                    panel.has_class("a2l-cmp-narrow"),
                    table.region.width,
                    table.region.height,
                    mirror_a.region.width,
                    mirror_a.region.height,
                    mirror_b.region.width,
                    mirror_b.region.height,
                )

        is_narrow, tw, th, maw, mah, mbw, mbh = asyncio.run(_drive((w, h)))
        assert is_narrow is (w < 100), f"Narrow class mismatch at {w}x{h}: {is_narrow}"
        assert tw > 0 and th > 0, f"#a2l_cmp_table collapsed at {w}x{h}: ({tw}, {th})"
        assert maw > 0 and mah > 0, f"#a2l_cmp_mirror_a collapsed at {w}x{h}: ({maw}, {mah})"
        assert mbw > 0 and mbh > 0, f"#a2l_cmp_mirror_b collapsed at {w}x{h}: ({mbw}, {mbh})"


def test_r_a2l_cmp_18_c7_purity_and_clipboard_inputs() -> None:
    """R-A2L-CMP.18: A2lComparePanel imports zero service/parser modules (C-7), makes zero stock Input() calls, and uses >= 4 OsClipboardInput() widgets."""
    panel_path = REPO_ROOT / "s19_app" / "tui" / "screens_directionb" / "a2l_compare.py"
    assert panel_path.is_file(), f"Missing panel module: {panel_path}"

    tree = ast.parse(panel_path.read_text(encoding="utf-8"), filename=str(panel_path))

    def _is_forbidden_part(part: str) -> bool:
        return (
            part
            in {
                "services",
                "a2l",
                "a2l_definition",
                "parse_a2l_file",
                "extract_memory_segments",
                "compare_a2l_files",
                "generate_a2l_diff_report",
                "generate_a2l_diff_report_html",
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
    assert os_clipboard_input_calls >= 4, (
        f"Expected >= 4 OsClipboardInput() calls (path_a, path_b, report_dest, search), got {os_clipboard_input_calls}"
    )
