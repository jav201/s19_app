"""TUI Design 0.8.0 Batch 2 — Core Inspection Surfaces acceptance & regression guards.

Covers requirements R-TB2.1 .. R-TB2.* across:
  - Inc 1: MAC View 80x24 rescue, adaptive 8/16-byte hex renderer & resize/switch refresh
  - Inc 2: Calm Dark WCAG AA severity/MAC glyph tokens, DataTable fixed-column surface,
           and honest floor=True MAC coverage strip
  - Inc 3: Issues Report filtered-empty truth, Up/Down keyboard travel, compact narrow
           stacked cards, scrollable 8-byte hex peek & floor=True severity microbars
  - Inc 4: Workspace compact 1-row hex/MAC toolbars, is_valid=False ✗ fix, #ws_stats
           microbar/telemetry, deterministic focus, responsive Workspace/A2L hex &
           Upgrade U2 live Byte Decoder / Address Breadcrumb
"""
from __future__ import annotations

import asyncio
from pathlib import Path

from rich.cells import cell_len

from s19_app.render import hexview as hv
from s19_app.tui.app import S19TuiApp


# ---------------------------------------------------------------------------
# R-TB2.1 — Compact 8-byte hex rendering (49 cells, exact marker & highlights)
# ---------------------------------------------------------------------------


def test_r_tb2_1_compact_8byte_hex_rendering_markers_and_highlights() -> None:
    """R-TB2.1: `render_hex_view_text(..., bytes_per_row=8)` emits exact 49-cell aligned
    8-byte rows, puts `> ` only on the 8-byte half containing `focus_row_marker_address`,
    preserves cross-boundary search highlights, MAC overlays, byte-kind styles, and
    ASCII sanitization without rebuilding `row_bases`."""
    mem = {0x1000 + i: 0x41 + i for i in range(16)}
    mem[0x1000] = 0x00  # non-printable / dim byte
    row_bases = [0x1000]

    rendered = hv.render_hex_view_text(
        mem,
        focus_address=0x1008,
        row_bases=row_bases,
        highlight=(0x1007, 2),  # spans 0x1007 (half 0) -> 0x1008 (half 1)
        mac_highlight_addresses={0x100A},
        focus_row_marker_address=0x1008,
        bytes_per_row=8,
    )
    lines = rendered.plain.splitlines()
    assert len(lines) == 2, lines
    assert lines[0].startswith("  0x00001000  "), repr(lines[0])
    assert lines[1].startswith("> 0x00001008  "), repr(lines[1])
    for ln in lines:
        assert cell_len(ln) == 49, f"expected 49-cell 8B row, got {cell_len(ln)}: {ln!r}"
    # Verify non-printable 0x00 rendered as '.' in ASCII gutter
    assert "|.BCDEFGH|" in lines[0], repr(lines[0])
    assert "|IJKLMNOP|" in lines[1], repr(lines[1])
    # Verify cross-boundary search highlight (yellow) on BOTH halves and MAC overlay on line 1 (F-11)
    nl = rendered.plain.index("\n")
    line0_styles = [str(sp.style) for sp in rendered.spans if sp.end <= nl]
    line1_styles = [str(sp.style) for sp in rendered.spans if sp.start > nl]
    assert any(hv.FOCUS_HIGHLIGHT_STYLE in st for st in line0_styles), line0_styles
    assert any(hv.FOCUS_HIGHLIGHT_STYLE in st for st in line1_styles), line1_styles
    assert any(hv.MAC_ADDRESS_OVERLAY_STYLE in st for st in line1_styles), line1_styles
    # Default 16-byte path remains exact 81-cell single row
    wide = hv.render_hex_view_text(mem, 0x1008, row_bases, None, focus_row_marker_address=0x1008)
    wide_lines = wide.plain.splitlines()
    assert len(wide_lines) == 1 and cell_len(wide_lines[0]) == 81, wide_lines
    # Half-row suppression: sparse image with only second half (0x1008..0x100F) omits empty first half
    sparse = hv.render_hex_view_text({0x1008: 0x5A}, 0x1008, [0x1000], None, bytes_per_row=8)
    sparse_lines = sparse.plain.splitlines()
    assert len(sparse_lines) == 1 and "0x00001008" in sparse_lines[0], sparse_lines


# ---------------------------------------------------------------------------
# R-TB2.2 — Adaptive hex row stride selection (< 82 -> 8B, >= 82 or <= 0 -> 16B)
# ---------------------------------------------------------------------------


def test_r_tb2_2_adaptive_hex_bytes_per_row_boundaries() -> None:
    """R-TB2.2: `adaptive_hex_bytes_per_row` returns 8 for `0 < interior < 82` and 16 for
    `interior >= 82` or unmeasured (`<= 0`)."""
    assert hasattr(hv, "adaptive_hex_bytes_per_row"), "adaptive_hex_bytes_per_row missing"
    assert hv.adaptive_hex_bytes_per_row(74) == 8
    assert hv.adaptive_hex_bytes_per_row(81) == 8
    assert hv.adaptive_hex_bytes_per_row(82) == 16
    assert hv.adaptive_hex_bytes_per_row(120) == 16
    assert hv.adaptive_hex_bytes_per_row(0) == 16
    assert hv.adaptive_hex_bytes_per_row(-5) == 16


# ---------------------------------------------------------------------------
# R-TB2.3 — Compact < 104 vertical MAC stacking & >= 119 horizontal preservation
# ---------------------------------------------------------------------------


def test_r_tb2_3_mac_compact_vertical_stack_below_104_and_wide_floor(tmp_path: Path) -> None:
    """R-TB2.3: Below 104 cols (`80x24`), `#workspace_body.width-compact` stacks `#mac_panes`
    vertically with full-width `#mac_records_pane` and `#mac_hex_pane`, positive-area
    `#mac_coverage_strip`, and 0 crushed slivers; at `119x30`, `120x30`, and `250x40`,
    `width-compact` is inactive and the horizontal floor holds untouched."""

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.action_show_screen("mac")
            await pilot.pause(0.1)
            body = app.query_one("#workspace_body")
            panes = app.query_one("#mac_panes")
            rec = app.query_one("#mac_records_pane")
            hx = app.query_one("#mac_hex_pane")
            cov = app.query_one("#mac_coverage_strip")
            tbl = app.query_one("#mac_records_list")
            return {
                "compact": body.has_class("width-compact"),
                "layout": panes.styles.layout.name if panes.styles.layout else "",
                "rec_reg": rec.region,
                "hex_reg": hx.region,
                "cov_reg": cov.region,
                "tbl_reg": tbl.region,
                "rec_pad": tuple(rec.styles.padding),
                "hex_pad": tuple(hx.styles.padding),
            }

    narrow = asyncio.run(_probe((80, 24)))
    assert narrow["compact"] is True, narrow
    assert narrow["layout"] == "vertical", narrow
    assert narrow["rec_reg"].width >= 76, f"80x24 #mac_records_pane crushed: {narrow['rec_reg']}"
    assert narrow["hex_reg"].width >= 76, f"80x24 #mac_hex_pane width: {narrow['hex_reg']}"
    assert narrow["hex_reg"].y >= narrow["rec_reg"].bottom, (narrow["rec_reg"], narrow["hex_reg"])
    assert narrow["cov_reg"].width > 0 and narrow["tbl_reg"].width > 0 and narrow["tbl_reg"].height > 0, narrow
    assert narrow["rec_pad"] == (0, 1, 0, 1) and narrow["hex_pad"] == (0, 1, 0, 1), narrow

    # Exact < 104 breakpoint boundary (F-12)
    b103 = asyncio.run(_probe((103, 24)))
    assert b103["compact"] is True and b103["layout"] == "vertical", b103
    b104 = asyncio.run(_probe((104, 24)))
    assert b104["compact"] is False and b104["layout"] == "horizontal", b104
    assert b104["hex_reg"].width >= 82, b104

    for wide_sz in ((119, 30), (120, 30), (250, 40)):
        wide = asyncio.run(_probe(wide_sz))
        assert wide["compact"] is False, (wide_sz, wide)
        assert wide["layout"] == "horizontal", (wide_sz, wide)
        assert wide["hex_reg"].width >= 82, (wide_sz, wide["hex_reg"])
        assert wide["rec_reg"].y == wide["hex_reg"].y, (wide_sz, wide)


# ---------------------------------------------------------------------------
# R-TB2.4 — Live adaptive MAC hex stride across viewports, screen switch & resize
# ---------------------------------------------------------------------------


def test_r_tb2_4_mac_hex_view_zero_wrap_across_viewports_and_screen_switch(tmp_path: Path) -> None:
    """R-TB2.4: Loading an S19+MAC pair while on Workspace and switching to MAC renders
    wrap-free 49-cell 8-byte rows at `80x24` and `120x34` and 81-cell 16-byte rows at
    `250x40`, while round-tripping MAC -> Patch -> MAC preserves scroll & visible window."""
    s19_path = tmp_path / "demo.s19"
    s19_path.write_text(
        "S1130000000102030405060708090A0B0C0D0E0F74\n"
        "S1130010101112131415161718191A1B1C1D1E1F64\n"
        "S1130020202122232425262728292A2B2C2D2E2F54\n"
        "S1130030303132333435363738393A3B3C3D3E3F44\n"
        "S9030000FC\n",
        encoding="utf-8",
    )
    mac_path = tmp_path / "demo.mac"
    mac_path.write_text("SIG_A = 0x0000\nSIG_B = 0x0020\nSIG_C = 0x0030\n", encoding="utf-8")

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            # Load while still on Workspace (so #screen_mac is .hidden at load time, F-1)
            app.load_selected_file(s19_path)
            app.load_selected_file(mac_path)
            await pilot.pause(0.2)
            app.action_show_screen("mac")
            await pilot.pause(0.2)
            scroll = app.query_one("#mac_hex_scroll")
            view = app.query_one("#mac_hex_view")
            text = str(view.render())
            data_lines = [ln for ln in text.splitlines() if ln.startswith(("  0x", "> 0x"))]
            first_addr_before = app._mac_first_visible_address

            # Round-trip MAC -> Patch -> MAC must preserve window cleanly (F-5)
            app.action_show_screen("patch")
            await pilot.pause(0.1)
            app.action_show_screen("mac")
            await pilot.pause(0.15)
            first_addr_after = app._mac_first_visible_address

            return {
                "interior_w": scroll.content_region.width,
                "data_lines": data_lines,
                "max_line_w": max((cell_len(ln) for ln in data_lines), default=0),
                "first_addr_before": first_addr_before,
                "first_addr_after": first_addr_after,
            }

    r80 = asyncio.run(_probe((80, 24)))
    assert r80["data_lines"], r80
    assert r80["max_line_w"] == 49, f"80x24 MAC hex expected 49-cell 8B rows, got {r80}"
    assert r80["max_line_w"] <= r80["interior_w"], r80
    assert r80["first_addr_before"] == r80["first_addr_after"]

    r120 = asyncio.run(_probe((120, 34)))
    assert r120["data_lines"], r120
    assert r120["max_line_w"] == 49, f"120x34 MAC hex expected 49-cell 8B rows (no wrap in 78 cols), got {r120}"
    assert r120["max_line_w"] <= r120["interior_w"], r120
    assert r120["first_addr_before"] == r120["first_addr_after"]

    r250 = asyncio.run(_probe((250, 40)))
    assert r250["data_lines"], r250
    assert r250["max_line_w"] == 81, f"250x40 MAC hex expected 81-cell 16B rows, got {r250}"
    assert r250["max_line_w"] <= r250["interior_w"], r250

    # Live terminal resize transitions across 8B <-> 16B threshold (F-9, F-10)
    async def _probe_live_resize() -> list[dict[str, object]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app.load_selected_file(s19_path)
            app.load_selected_file(mac_path)
            await pilot.pause(0.15)
            app.action_show_screen("mac")
            await pilot.pause(0.15)
            # Position non-zero visible window + active goto marker at 0x0020
            app._mac_goto_focus_address = 0x0020
            app.update_mac_hex_view(0x0020, near_top=True)
            await pilot.pause(0.1)

            def _snap(label: str) -> dict[str, object]:
                sc = app.query_one("#mac_hex_scroll")
                txt = str(app.query_one("#mac_hex_view").render())
                lines = [ln for ln in txt.splitlines() if ln.startswith(("  0x", "> 0x"))]
                return {
                    "label": label,
                    "interior_w": sc.content_region.width,
                    "max_w": max((cell_len(ln) for ln in lines), default=0),
                    "first_addr": app._mac_first_visible_address,
                    "marked": [ln for ln in lines if ln.startswith("> ")],
                }

            snaps = [_snap("init_120")]
            for lbl, sz in (("resize_250", (250, 40)), ("resize_80", (80, 24)), ("resize_104", (104, 24))):
                await pilot.resize_terminal(*sz)
                await pilot.pause(0.25)
                snaps.append(_snap(lbl))
            return snaps

    resizes = asyncio.run(_probe_live_resize())
    want_widths = {"init_120": 49, "resize_250": 81, "resize_80": 49, "resize_104": 49}
    expected_first = resizes[0]["first_addr"]
    assert isinstance(expected_first, int) and expected_first > 0, resizes[0]
    for snap in resizes:
        lbl = str(snap["label"])
        assert snap["max_w"] == want_widths[lbl], f"{lbl}: {snap}"
        assert snap["max_w"] <= snap["interior_w"], f"{lbl} wrapped: {snap}"
        assert snap["first_addr"] == expected_first, f"{lbl} lost window: {snap}"
        assert snap["marked"] and "0x00000020" in snap["marked"][0], f"{lbl} lost marker: {snap}"


# ---------------------------------------------------------------------------
# R-TB2.5 — Calm Dark WCAG AA severity tokens, MAC glyphs & fixed table cols
# ---------------------------------------------------------------------------


def _wcag_contrast_ratio(fg_spec: str, bg_spec: str) -> float:
    """Compute WCAG 2.1 contrast ratio between two Rich/CSS color specs."""
    from rich.color import Color

    def _rel_lum(rgb: tuple[int, int, int]) -> float:
        def _chan(c: int) -> float:
            s = c / 255.0
            return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4

        return 0.2126 * _chan(rgb[0]) + 0.7152 * _chan(rgb[1]) + 0.0722 * _chan(rgb[2])

    c1 = Color.parse(fg_spec).get_truecolor()
    c2 = Color.parse(bg_spec).get_truecolor()
    l1, l2 = _rel_lum((c1.red, c1.green, c1.blue)), _rel_lum((c2.red, c2.green, c2.blue))
    return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)


def test_r_tb2_5_severity_and_mac_glyph_wcag_aa_contrast() -> None:
    """R-TB2.5: All 5 validation severities and all 4 MAC status glyphs map to Calm Dark
    tokens achieving >= 4.5:1 WCAG AA contrast across all 4 dark workbench surfaces,
    while preserving orange3 warning continuity and legend-matching white INFO."""
    from s19_app.tui.app.mac_view import _mac_status_glyph
    from s19_app.tui.app.shared import (
        _MAC_GLYPH_IN_IMAGE,
        _MAC_GLYPH_OUT_OF_IMAGE,
        _MAC_GLYPH_PARSE_ERROR,
        _MAC_GLYPH_UNCHECKED,
        _SEVERITY_TO_RICH_STYLE,
        _severity_style,
    )
    from s19_app.tui.insight_style import DGRAY, GREEN, RED, VALUE
    from s19_app.validation import ValidationSeverity

    # Exact Calm Dark token mapping + orange3 / white legend continuity
    assert _SEVERITY_TO_RICH_STYLE[ValidationSeverity.OK] == GREEN
    assert _SEVERITY_TO_RICH_STYLE[ValidationSeverity.ERROR] == RED
    assert _SEVERITY_TO_RICH_STYLE[ValidationSeverity.WARNING] == "orange3"
    assert _SEVERITY_TO_RICH_STYLE[ValidationSeverity.INFO] == VALUE
    assert _SEVERITY_TO_RICH_STYLE[ValidationSeverity.NEUTRAL] == DGRAY
    assert _severity_style(ValidationSeverity.ERROR) == RED
    assert _severity_style(None) == ""  # type: ignore[arg-type]
    assert _severity_style("unknown") == ""  # type: ignore[arg-type]

    assert _MAC_GLYPH_PARSE_ERROR == ("✗", RED)
    assert _MAC_GLYPH_OUT_OF_IMAGE == ("!", "orange3")
    assert _MAC_GLYPH_IN_IMAGE == ("✓", GREEN)
    assert _MAC_GLYPH_UNCHECKED == ("·", DGRAY)
    assert _mac_status_glyph("ERR_PARSE", "no") == ("✗", RED)
    assert _mac_status_glyph("OK", "no") == ("!", "orange3")
    assert _mac_status_glyph("OK", "yes") == ("✓", GREEN)
    assert _mac_status_glyph("OK", "n/a") == ("·", DGRAY)

    calm_dark_surfaces = ("#0a0e1b", "#0f1525", "#131a2c", "#1b233a")
    styles_to_check = {
        "OK": _severity_style(ValidationSeverity.OK),
        "ERROR": _severity_style(ValidationSeverity.ERROR),
        "WARNING": _severity_style(ValidationSeverity.WARNING),
        "INFO": _severity_style(ValidationSeverity.INFO),
        "NEUTRAL": _severity_style(ValidationSeverity.NEUTRAL),
        "MAC_PARSE_ERROR": _MAC_GLYPH_PARSE_ERROR[1],
        "MAC_OUT_OF_IMAGE": _MAC_GLYPH_OUT_OF_IMAGE[1],
        "MAC_IN_IMAGE": _MAC_GLYPH_IN_IMAGE[1],
        "MAC_UNCHECKED": _MAC_GLYPH_UNCHECKED[1],
    }
    for name, fg in styles_to_check.items():
        for bg in calm_dark_surfaces:
            ratio = _wcag_contrast_ratio(fg, bg)
            assert ratio >= 4.5, f"{name} ({fg}) on {bg} failed WCAG AA: {ratio:.2f}:1"


def test_r_tb2_5_live_tables_and_fixed_columns_wcag_aa(tmp_path: Path) -> None:
    """R-TB2.5: Live #mac_records_list and #a2l_tags_list (including fixed_columns=2)
    propagate Calm Dark severity tokens and render fixed columns on dark surface
    backgrounds so every severity clears WCAG AA >= 4.5:1 on live cells."""
    from rich.text import Text
    from textual.widgets import DataTable

    from s19_app.tui.app.shared import _SEVERITY_TO_RICH_STYLE
    from s19_app.tui.insight_style import GREEN, RED, VALUE
    from s19_app.validation import ValidationSeverity

    s19_path = tmp_path / "demo.s19"
    s19_path.write_text(
        "S1130000000102030405060708090A0B0C0D0E0F74\n"
        "S9030000FC\n",
        encoding="utf-8",
    )
    mac_path = tmp_path / "demo.mac"
    mac_path.write_text(
        "IN_IMG = 0x0000\nOUT_IMG = 0x9999\nBAD_LINE_NO_EQUALS\n",
        encoding="utf-8",
    )
    a2l_path = tmp_path / "demo.a2l"
    a2l_path.write_text(
        "/begin PROJECT Demo\n"
        "  /begin MODULE Engine\n"
        "    /begin CHARACTERISTIC CAL_OK\n"
        "      ECU_ADDRESS 0x0000\n"
        "      LENGTH 2\n"
        "    /end CHARACTERISTIC\n"
        "    /begin CHARACTERISTIC CAL_OUT\n"
        "      ECU_ADDRESS 0x9999\n"
        "      LENGTH 2\n"
        "    /end CHARACTERISTIC\n"
        "    /begin CHARACTERISTIC CAL_DUP\n"
        "      ECU_ADDRESS 0x0004\n"
        "      LENGTH 2\n"
        "    /end CHARACTERISTIC\n"
        # Exact-name duplicate: #227 (R-VH-021) matches A2L duplicates case-sensitively per module.
        "    /begin CHARACTERISTIC CAL_DUP\n"
        "      ECU_ADDRESS 0x0008\n"
        "      LENGTH 2\n"
        "    /end CHARACTERISTIC\n"
        "  /end MODULE\n"
        "/end PROJECT\n",
        encoding="utf-8",
    )

    async def _probe() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        app.current_a2l_path = a2l_path
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app.load_selected_file(s19_path)
            await pilot.pause(0.2)
            app.load_selected_file(mac_path)
            await pilot.pause(0.25)

            # 1) Live MAC table propagation
            app.action_show_screen("mac")
            await pilot.pause(0.2)
            mac_tbl = app.query_one("#mac_records_list", DataTable)
            mac_row_styles: list[str] = []
            mac_glyph_styles: list[str] = []
            for row_key in mac_tbl.rows:
                row = mac_tbl.get_row(row_key)
                if isinstance(row[0], Text) and row[0].spans:
                    mac_glyph_styles.append(str(row[0].spans[0].style))
                if len(row) > 4 and isinstance(row[4], Text):
                    mac_row_styles.append(str(row[4].style))

            # 2) Live A2L table fixed_columns=2 surface + severity propagation
            app.action_show_screen("a2l")
            await pilot.pause(0.2)
            a2l_tbl = app.query_one("#a2l_tags_list", DataTable)
            assert a2l_tbl.row_count >= 4, f"expected >= 4 A2L rows, got {a2l_tbl.row_count}"
            a2l_cell_styles: list[str] = []
            for row_key in a2l_tbl.rows:
                row = a2l_tbl.get_row(row_key)
                if row and isinstance(row[0], Text):
                    a2l_cell_styles.append(str(row[0].style))
            # Capture unfocused & focused non-cursor (.datatable--fixed) AND cursor fixed-col bg hex
            fixed_bgs: dict[str, str] = {}
            app.set_focus(None)
            await pilot.pause(0.05)
            for label, line_idx in (("cursor_unfocused", 1), ("fixed_unfocused", 2)):
                for seg in a2l_tbl.render_line(line_idx):
                    if seg.style and seg.style.bgcolor:
                        fixed_bgs[label] = seg.style.bgcolor.get_truecolor().hex
                        break
            a2l_tbl.focus()
            await pilot.pause(0.05)
            for label, line_idx in (("cursor_focused", 1), ("fixed_focused", 2)):
                for seg in a2l_tbl.render_line(line_idx):
                    if seg.style and seg.style.bgcolor:
                        fixed_bgs[label] = seg.style.bgcolor.get_truecolor().hex
                        break

            return {
                "mac_row_styles": mac_row_styles,
                "mac_glyph_styles": mac_glyph_styles,
                "a2l_cell_styles": a2l_cell_styles,
                "fixed_bgs": fixed_bgs,
            }

    res = asyncio.run(_probe())
    assert GREEN in res["mac_glyph_styles"], f"in-image MAC glyph must use GREEN {GREEN}: {res}"
    assert "orange3" in res["mac_glyph_styles"], f"out-of-image MAC glyph must keep 'orange3': {res}"
    assert RED in res["mac_glyph_styles"], f"parse-error MAC glyph must use RED {RED}: {res}"
    assert RED in res["mac_row_styles"], f"parse-error MAC row must use RED {RED}: {res}"
    assert VALUE in res["mac_row_styles"], f"OUT_OF_IMAGE MAC row must use VALUE {VALUE}: {res}"
    assert GREEN in res["a2l_cell_styles"], f"in-image A2L tag must use GREEN {GREEN}: {res}"
    assert RED in res["a2l_cell_styles"], f"duplicate A2L tag must use RED {RED}: {res}"
    assert VALUE in res["a2l_cell_styles"], f"out-of-image A2L tag must use VALUE {VALUE}: {res}"
    expected_states = {"cursor_unfocused", "fixed_unfocused", "cursor_focused", "fixed_focused"}
    assert set(res["fixed_bgs"]) == expected_states, f"missing rendered fixed-column states: {res}"
    for state, bg in res["fixed_bgs"].items():
        assert bg.lower() != "#2c495e", f"{state} fell back to Textual default #2c495e: {res}"
        for sev, fg in _SEVERITY_TO_RICH_STYLE.items():
            ratio = _wcag_contrast_ratio(fg, bg)
            assert ratio >= 4.5, f"Live fixed column {state} {sev.name} ({fg}) on {bg} CR={ratio:.2f} < 4.5"


# ---------------------------------------------------------------------------
# R-TB2.6 — Honest floor=True MAC coverage strip microbar
# ---------------------------------------------------------------------------


def test_r_tb2_6_mac_coverage_strip_honest_nonzero_floor(tmp_path: Path) -> None:
    """R-TB2.6: `build_mac_coverage_strip` paints >= 1 filled GREEN microbar cell for tiny
    non-zero coverage (`1 of 100`), keeps zero coverage strictly empty (`0 of 0`, `0 of 100`,
    `None`, `mac_total == 0`), clamps over-100%, respects `bar_width=0`, and renders live."""
    from rich.text import Text
    from textual.widgets import Static

    from s19_app.render.format import GREEN, MICROBAR_EMPTY, MICROBAR_FILLED
    from s19_app.tui.services.validation_service import build_mac_coverage_strip
    from s19_app.validation.model import CoverageMetrics

    # 1) None -> 0 of 0 empty
    s_none = build_mac_coverage_strip(None)
    assert isinstance(s_none, Text)
    assert f"0 of 0 {MICROBAR_EMPTY * 5}" in s_none.plain

    # 2) 0 of 0 -> empty
    s_zero = build_mac_coverage_strip(CoverageMetrics(mac_total=0, mac_in_s19=0))
    assert f"0 of 0 {MICROBAR_EMPTY * 5}" in s_zero.plain

    # 3) 0 of 100 -> strictly empty (no false floor on zero)
    s_zero_of_100 = build_mac_coverage_strip(CoverageMetrics(mac_total=100, mac_in_s19=0))
    assert f"0 of 100 {MICROBAR_EMPTY * 5}" in s_zero_of_100.plain

    # 4) 1 of 100 (1%, < half cell) -> >= 1 filled cell in GREEN!
    s_one_of_100 = build_mac_coverage_strip(CoverageMetrics(mac_total=100, mac_in_s19=1))
    assert f"1 of 100 {MICROBAR_FILLED}{MICROBAR_EMPTY * 4}" in s_one_of_100.plain, s_one_of_100.plain
    filled_spans = [
        sp for sp in s_one_of_100.spans
        if MICROBAR_FILLED in s_one_of_100.plain[sp.start:sp.end]
    ]
    assert filled_spans and str(filled_spans[0].style) == GREEN, s_one_of_100.spans

    # 5) 1 of 2 (50%) -> 2 filled cells (banker's rounding 2.5 -> 2)
    s_half = build_mac_coverage_strip(
        CoverageMetrics(mac_total=2, mac_in_s19=1, a2l_mac_address_matches=3)
    )
    assert f"1 of 2 {MICROBAR_FILLED * 2}{MICROBAR_EMPTY * 3}" in s_half.plain
    assert "3 matches" in s_half.plain

    # 6) 100 of 100 -> 5 filled cells
    s_full = build_mac_coverage_strip(CoverageMetrics(mac_total=100, mac_in_s19=100))
    assert f"100 of 100 {MICROBAR_FILLED * 5}" in s_full.plain

    # 7) bar_width=0 -> zero bar glyphs even when non-zero
    s_w0 = build_mac_coverage_strip(CoverageMetrics(mac_total=100, mac_in_s19=1), bar_width=0)
    assert MICROBAR_FILLED not in s_w0.plain and MICROBAR_EMPTY not in s_w0.plain

    # 8) Over-100% clamps to bar_width; mac_total == 0 with mac_in_s19 > 0 stays empty
    s_over = build_mac_coverage_strip(CoverageMetrics(mac_total=10, mac_in_s19=15))
    assert f"15 of 10 {MICROBAR_FILLED * 5}" in s_over.plain
    assert s_over.plain.count(MICROBAR_FILLED) == 5
    s_div0 = build_mac_coverage_strip(CoverageMetrics(mac_total=0, mac_in_s19=5))
    assert f"5 of 0 {MICROBAR_EMPTY * 5}" in s_div0.plain

    # Live Pilot #mac_coverage_strip with 1 of 100 in-image MAC records
    s19_path = tmp_path / "tiny.s19"
    s19_path.write_text(
        "S1130000000102030405060708090A0B0C0D0E0F74\n"
        "S9030000FC\n",
        encoding="utf-8",
    )
    mac_lines = ["SIG_IN = 0x0000"] + [f"SIG_OUT_{i:02d} = 0x{0x9000 + i:04X}" for i in range(99)]
    mac_path = tmp_path / "hundred.mac"
    mac_path.write_text("\n".join(mac_lines) + "\n", encoding="utf-8")

    async def _probe_live() -> tuple[str, list[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app.load_selected_file(s19_path)
            app.load_selected_file(mac_path)
            await pilot.pause(0.25)
            app.action_show_screen("mac")
            await pilot.pause(0.15)
            strip = app.query_one("#mac_coverage_strip", Static)
            rendered = strip.content
            assert isinstance(rendered, Text)
            filled_st = [
                str(sp.style)
                for sp in rendered.spans
                if MICROBAR_FILLED in rendered.plain[sp.start:sp.end]
            ]
            return rendered.plain, filled_st

    plain, filled_st = asyncio.run(_probe_live())
    assert f"1 of 100 {MICROBAR_FILLED}{MICROBAR_EMPTY * 4}" in plain, plain
    assert GREEN in filled_st, filled_st


# ---------------------------------------------------------------------------
# R-TB2.7 — Issues Report filtered-empty truth, Show All CTA & active filter bar
# ---------------------------------------------------------------------------


def _seed_issues_fixture(app: S19TuiApp, tmp_path: Path, issues: list) -> None:
    """Load a tiny contiguous S19 image (0x0000..0x013F) and seed validation issues."""
    from s19_app.core import S19File
    from s19_app.tui.changes.io import emit_s19_from_mem_map
    from s19_app.tui.services.load_service import build_loaded_s19

    mem = {addr: (addr & 0xFF) for addr in range(0x0000, 0x0140)}
    path = tmp_path / "issues_demo.s19"
    path.write_text(emit_s19_from_mem_map(mem, [(0x0000, 0x0140)]), encoding="utf-8")
    app.current_file = build_loaded_s19(path, S19File(str(path)), a2l_path=None, a2l_data=None)
    app._apply_empty_state()
    app._validation_issues = list(issues)
    app.validation_issue_filter_mode = "all"
    app._validation_issues_window_start = 0
    app.update_validation_issues_view()


def test_r_tb2_7_issues_filtered_empty_truth_and_filter_bar(tmp_path: Path) -> None:
    """R-TB2.7: Active filter buttons display live unclipped counts + active styling
    without losing focus ring; filtering out all present warnings renders a markup-safe
    filtered-empty summary & panel with a focusable [ Show All ] CTA that restores all rows;
    genuinely empty list preserves exact 'No validation issues.'."""
    from rich.text import Text
    from textual.widgets import Button, Label, Static

    from s19_app.tui.issues_view import GroupedIssuesPanel, IssueRow
    from s19_app.validation import ValidationIssue, ValidationSeverity

    warnings = [
        ValidationIssue(
            code=f"WARN_{i}",
            severity=ValidationSeverity.WARNING,
            message=f"Warning detail {i}",
            artifact="a2l",
            address=0x0010 * i,
        )
        for i in range(3)
    ]

    async def _probe() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(0.1)
            app.action_show_screen("issues")
            _seed_issues_fixture(app, tmp_path, warnings)
            await pilot.pause(0.15)

            b_all = app.query_one("#issues_filter_all", Button)
            b_err = app.query_one("#issues_filter_error", Button)
            b_wrn = app.query_one("#issues_filter_warning", Button)
            b_leg = app.query_one("#issues_legend_button", Button)

            init_labels = (str(b_all.label), str(b_err.label), str(b_wrn.label))
            init_active = (
                b_all.has_class("issues-filter-active"),
                b_err.has_class("issues-filter-active"),
                b_wrn.has_class("issues-filter-active"),
            )
            btn_right_edges = [b.region.x + b.region.width for b in (b_all, b_err, b_wrn, b_leg)]
            init_wrn_width = b_wrn.region.width

            # Dynamically grow counts WHILE #issues_content is already visible -> proves refresh(layout=True) (F-3, F-8)
            app._update_issues_filter_buttons(1234, 99, 1135)
            await pilot.pause(0.15)
            grown_all_cw = b_all.content_region.width
            grown_wrn_cw = b_wrn.content_region.width
            grown_wrn_w = b_wrn.region.width
            grown_edges = [b.region.x + b.region.width for b in (b_all, b_err, b_wrn, b_leg)]
            grown_heights = [b.region.height for b in (b_all, b_err, b_wrn, b_leg)]
            # Restore real counts before continuing
            app.update_validation_issues_view()
            await pilot.pause(0.1)

            # Focus active filter button -> must keep dual-channel focus bg != unfocused bg (F-2)
            app.set_focus(None)
            await pilot.pause(0.05)
            unfoc_bg = b_all.styles.background.hex
            b_all.focus()
            await pilot.pause(0.05)
            foc_bg = b_all.styles.background.hex

            # Click Errors filter -> 0 matching out of 3 warnings
            await pilot.click("#issues_filter_error")
            await pilot.pause(0.15)
            err_active = (
                b_all.has_class("issues-filter-active"),
                b_err.has_class("issues-filter-active"),
            )
            summary_lbl = app.query_one("#validation_issues_summary", Label)
            filtered_summary_obj = summary_lbl.content
            filtered_summary_plain = str(summary_lbl.render())
            panel = app.query_one("#validation_issues_groups", GroupedIssuesPanel)
            note_nodes = list(panel.query(".issues-empty-note"))
            note_is_text = bool(note_nodes and isinstance(note_nodes[0].content, Text))
            note_texts = [str(s.render()) for s in note_nodes]
            reset_btns = list(panel.query(".issues-empty-reset-btn"))
            reset_focusable = bool(reset_btns and reset_btns[0].can_focus)

            # Rapid repeat filtered-empty render must not raise DuplicateIds (F-12)
            app.update_validation_issues_view()
            app.update_validation_issues_view()
            await pilot.pause(0.05)

            # Hostile filter mode forced through BOTH filtered-empty summary AND panel safe_text paths (F-5, F-9)
            app.validation_issue_filter_mode = "[bold red]bad[/x]"
            app._filtered_validation_issues = lambda: []  # type: ignore[method-assign]
            try:
                app.update_validation_issues_view()
                await pilot.pause(0.05)
                hostile_summary_is_text = isinstance(summary_lbl.content, Text)
                hostile_summary = str(summary_lbl.render())
            finally:
                del app._filtered_validation_issues
            panel.render_groups([], {}, active_filter="[bold red]bad[/x]", hidden_total=3)
            await pilot.pause(0.05)
            hostile_note_node = panel.query_one(".issues-empty-note", Static)
            hostile_note_is_text = isinstance(hostile_note_node.content, Text)
            hostile_note_plain = str(hostile_note_node.render())

            # Restore to "error", verify dual-channel focus styling on [ Show All ] CTA (F-2, F-10), then press Enter
            app.validation_issue_filter_mode = "error"
            app.update_validation_issues_view()
            await pilot.pause(0.1)
            reset_btn = panel.query_one(".issues-empty-reset-btn", Button)
            app.set_focus(None)
            await pilot.pause(0.05)
            reset_unfoc = (
                reset_btn.styles.background.hex,
                reset_btn.styles.color.hex,
                bool(reset_btn.styles.text_style.underline),
            )
            reset_btn.focus()
            await pilot.pause(0.05)
            reset_foc = (
                reset_btn.styles.background.hex,
                reset_btn.styles.color.hex,
                bool(reset_btn.styles.text_style.underline),
            )
            await pilot.press("enter")
            await pilot.pause(0.15)
            after_reset_mode = app.validation_issue_filter_mode
            after_reset_rows = len(list(panel.query(IssueRow)))
            after_reset_focused = isinstance(app.focused, IssueRow)

            # Truly empty list -> keeps exact str "No validation issues."
            app._validation_issues = []
            app.update_validation_issues_view()
            await pilot.pause(0.05)
            truly_empty_summary = str(summary_lbl.render())
            truly_empty_btns = len(list(panel.query(".issues-empty-reset-btn")))

            return {
                "init_labels": init_labels,
                "init_active": init_active,
                "btn_right_edges": btn_right_edges,
                "init_wrn_width": init_wrn_width,
                "grown_all_cw": grown_all_cw,
                "grown_wrn_cw": grown_wrn_cw,
                "grown_wrn_w": grown_wrn_w,
                "grown_edges": grown_edges,
                "grown_heights": grown_heights,
                "unfoc_bg": unfoc_bg,
                "foc_bg": foc_bg,
                "err_active": err_active,
                "filtered_summary_is_text": isinstance(filtered_summary_obj, Text),
                "filtered_summary_plain": filtered_summary_plain,
                "note_is_text": note_is_text,
                "note_texts": note_texts,
                "reset_focusable": reset_focusable,
                "hostile_summary_is_text": hostile_summary_is_text,
                "hostile_summary": hostile_summary,
                "hostile_note_is_text": hostile_note_is_text,
                "hostile_note_plain": hostile_note_plain,
                "reset_unfoc": reset_unfoc,
                "reset_foc": reset_foc,
                "after_reset_mode": after_reset_mode,
                "after_reset_rows": after_reset_rows,
                "after_reset_focused": after_reset_focused,
                "truly_empty_summary": truly_empty_summary,
                "truly_empty_btns": truly_empty_btns,
            }

    res = asyncio.run(_probe())
    assert res["init_labels"] == ("All (3)", "Errors (0)", "Warnings (3)"), res
    assert res["init_active"] == (True, False, False), res
    assert all(edge <= 80 for edge in res["btn_right_edges"]), res
    # Verify refresh(layout=True) resized live buttons cleanly when counts grew (F-3, F-8)
    assert res["grown_all_cw"] >= len("All (1234)"), res
    assert res["grown_wrn_cw"] >= len("Warnings (1135)"), res
    assert res["grown_wrn_w"] > res["init_wrn_width"], res
    assert all(edge <= 80 for edge in res["grown_edges"]) and res["grown_heights"] == [1, 1, 1, 1], res
    assert res["unfoc_bg"] != res["foc_bg"], f"active filter button lost focus visual delta: {res}"
    assert res["err_active"] == (False, True), res
    assert res["filtered_summary_is_text"] and res["note_is_text"], res
    assert res["filtered_summary_plain"] == "No issue matches filter 'error' (3 total).", res
    assert "No validation issues." not in res["filtered_summary_plain"], res
    assert any("No issue matches filter 'error' (3 total)." in t for t in res["note_texts"]), res
    assert res["reset_focusable"], res
    assert res["hostile_summary_is_text"] and res["hostile_summary"] == "No issue matches filter '[bold red]bad[/x]' (3 total).", res
    assert res["hostile_note_is_text"] and res["hostile_note_plain"] == "No issue matches filter '[bold red]bad[/x]' (3 total).", res
    # Dual-channel focus delta on [ Show All ] CTA (F-2, F-10)
    assert res["reset_foc"][0] != res["reset_unfoc"][0], f"reset CTA bg unchanged on focus: {res}"
    assert res["reset_foc"][1] != res["reset_unfoc"][1], f"reset CTA fg unchanged on focus: {res}"
    assert res["reset_foc"][2] is True, f"reset CTA missing underline on focus: {res}"
    assert res["after_reset_mode"] == "all" and res["after_reset_rows"] == 3, res
    assert res["after_reset_focused"], res
    assert res["truly_empty_summary"] == "No validation issues." and res["truly_empty_btns"] == 0, res


# ---------------------------------------------------------------------------
# R-TB2.8 — IssueRow Up/Down travel (LLR-115.4) & floor=True severity microbars
# ---------------------------------------------------------------------------


def test_r_tb2_8_issues_keyboard_travel_and_microbar_floor(tmp_path: Path) -> None:
    """R-TB2.8: Up/Down keys move focus cleanly across sibling IssueRows (crossing group
    headers, clamping at ends) without obstructing global k Legend (LLR-115.4);
    build_issues_severity_strip paints >=1 filled cell for tiny non-zero counts while
    keeping zero counts strictly empty."""
    from s19_app.render.format import MICROBAR_EMPTY, MICROBAR_FILLED
    from s19_app.tui.insight_style import RED
    from s19_app.tui.issues_view import IssueRow, build_issues_severity_strip
    from s19_app.validation import ValidationIssue, ValidationSeverity

    # 1) Microbar floor=True on tiny non-zero count (1 error among 501 total)
    strip = build_issues_severity_strip(1, 500, 0)
    assert f"Errors 1 {MICROBAR_FILLED}{MICROBAR_EMPTY * 4}" in strip.plain, strip.plain
    assert f"Warnings 500 {MICROBAR_FILLED * 5}" in strip.plain, strip.plain
    assert f"Info 0 {MICROBAR_EMPTY * 5}" in strip.plain, strip.plain
    err_bar_spans = [
        sp for sp in strip.spans
        if strip.plain[sp.start:sp.end] == MICROBAR_FILLED and sp.start < strip.plain.index("Warnings")
    ]
    assert err_bar_spans and str(err_bar_spans[0].style) == RED, strip.spans
    # Zero total stays completely empty
    strip_zero = build_issues_severity_strip(0, 0, 0)
    assert MICROBAR_FILLED not in strip_zero.plain, strip_zero.plain

    # 2) Live Up/Down focus travel + unobstructed global 'k' Legend
    mixed = [
        ValidationIssue(code="E_0", severity=ValidationSeverity.ERROR, message="err 0", artifact="s19", address=0x0000),
        ValidationIssue(code="W_0", severity=ValidationSeverity.WARNING, message="warn 0", artifact="a2l", address=0x0010),
        ValidationIssue(code="I_0", severity=ValidationSeverity.INFO, message="info 0", artifact="mac", address=0x0020),
    ]

    async def _probe() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app.action_show_screen("issues")
            _seed_issues_fixture(app, tmp_path, mixed)
            await pilot.pause(0.15)

            rows = list(app.query(IssueRow))
            assert len(rows) == 3
            rows[0].focus()
            await pilot.pause(0.05)

            seq: list[str] = [app.focused.issue.code]  # type: ignore[union-attr]
            for key in ("down", "down", "down", "up", "up", "up"):
                await pilot.press(key)
                await pilot.pause(0.05)
                assert isinstance(app.focused, IssueRow), (key, app.focused)
                seq.append(app.focused.issue.code)

            # Pressing 'k' while focused on IssueRow must open Legend (LLR-115.4, F-4)
            stack_before = len(app.screen_stack)
            await pilot.press("k")
            await pilot.pause(0.1)
            stack_after_k = len(app.screen_stack)
            if stack_after_k > stack_before:
                await pilot.press("escape")
                await pilot.pause(0.05)
            return {"seq": seq, "opened_legend": stack_after_k > stack_before}

    res = asyncio.run(_probe())
    assert res["seq"] == ["E_0", "W_0", "I_0", "I_0", "W_0", "E_0", "E_0"], res
    assert res["opened_legend"], f"IssueRow shadowed global 'k' Legend binding: {res}"


# ---------------------------------------------------------------------------
# R-TB2.9 — Narrow (< 104 col) stacked Issues layout & compact stacked cards
# ---------------------------------------------------------------------------


def test_r_tb2_9_issues_narrow_stacked_layout_and_cards(tmp_path: Path) -> None:
    """R-TB2.9: At 80x24 (width-compact), Issues stacks list above hex scroll with
    #validation_issues_groups height >= 8 and vertical stacked IssueRow cards (<= 4 rows);
    at 120x34, horizontal split stays intact."""
    from s19_app.tui.issues_view import IssueRow
    from s19_app.validation import ValidationIssue, ValidationSeverity

    issues = [
        ValidationIssue(
            code="A2L_CHARACTERISTIC_OUT_OF_IMAGE",
            severity=ValidationSeverity.WARNING,
            message="Characteristic CAL_LONG_NAME_01 lies outside S19 memory ranges.",
            artifact="a2l",
            symbol="CAL_LONG_NAME_01",
            address=0x0040,
            related_artifacts=("a2l", "s19"),
        ),
        ValidationIssue(
            code="MAC_OUT_OF_IMAGE",
            severity=ValidationSeverity.ERROR,
            message="MAC record SIG_B is outside S19 image.",
            artifact="mac",
            symbol="SIG_B",
            address=0x0080,
            related_artifacts=("mac",),
        ),
    ]

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.action_show_screen("issues")
            _seed_issues_fixture(app, tmp_path, issues)
            await pilot.pause(0.15)
            lst = app.query_one("#issues_list_stack").region
            grp = app.query_one("#validation_issues_groups").region
            hx = app.query_one("#issues_hex_scroll").region
            row_regs = [r.region for r in app.query(IssueRow)]
            return {
                "compact": app.query_one("#workspace_body").has_class("width-compact"),
                "lst": lst,
                "grp": grp,
                "hx": hx,
                "row_heights": [r.height for r in row_regs],
                "row_widths": [r.width for r in row_regs],
            }

    r80 = asyncio.run(_probe((80, 24)))
    assert r80["compact"] is True, r80
    assert r80["hx"].y >= r80["lst"].y + r80["lst"].height, f"80x24 must stack vertically: {r80}"
    assert r80["grp"].height >= 8, f"#validation_issues_groups collapsed at 80x24: {r80}"
    assert r80["hx"].height >= 5, f"#issues_hex_scroll collapsed at 80x24: {r80}"
    assert r80["row_heights"] and all(h <= 4 for h in r80["row_heights"]), (
        f"narrow stacked IssueRow must be <= 4 rows tall (F-6), got {r80}"
    )

    r120 = asyncio.run(_probe((120, 34)))
    assert r120["compact"] is False, r120
    assert r120["hx"].x >= r120["lst"].x + r120["lst"].width, f"120x34 must stay horizontal: {r120}"


# ---------------------------------------------------------------------------
# R-TB2.10 — Scrollable non-wrapping 8-byte hex peek with visible > marker
# ---------------------------------------------------------------------------


def test_r_tb2_10_issues_scrollable_8byte_hex_peek(tmp_path: Path) -> None:
    """R-TB2.10: Selecting an addressed IssueRow renders 49-cell 8-byte rows with `> `
    focus marker scrolled into view inside ScrollableContainer#issues_hex_scroll (wrapping
    Static#issues_hex_pane with border_title=='Hex Peek') without wrapping at 80x24 or
    120x34, and clears + resets scroll cleanly on address-less selection."""
    from textual.containers import ScrollableContainer
    from textual.widgets import Static

    from s19_app.tui.issues_view import IssueRow
    from s19_app.validation import ValidationIssue, ValidationSeverity

    issues = [
        ValidationIssue(
            code="ERR_ADDR",
            severity=ValidationSeverity.ERROR,
            message="Target at 0x0100",
            artifact="s19",
            address=0x0100,
        ),
        ValidationIssue(
            code="WARN_NO_ADDR",
            severity=ValidationSeverity.WARNING,
            message="Cross-artifact note",
            artifact="a2l",
            address=None,
        ),
    ]

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.action_show_screen("issues")
            _seed_issues_fixture(app, tmp_path, issues)
            await pilot.pause(0.15)

            scroll = app.query_one("#issues_hex_scroll", ScrollableContainer)
            pane = app.query_one("#issues_hex_pane", Static)
            assert pane in scroll.walk_children(), "#issues_hex_pane must sit inside #issues_hex_scroll"
            assert str(pane.border_title) == "Hex Peek"

            rows = list(app.query(IssueRow))
            rows[0].focus()
            await pilot.pause(0.05)
            await pilot.press("enter")
            await pilot.pause(0.1)

            rendered = str(pane.render())
            all_lines = rendered.splitlines()
            data_lines = [ln for ln in all_lines if ln.startswith(("  0x", "> 0x"))]
            max_w = max((cell_len(ln) for ln in data_lines), default=0)
            marked_idx = [i for i, ln in enumerate(all_lines) if ln.startswith("> ")]
            scroll_y = int(scroll.scroll_offset.y)
            vis_h = scroll.content_region.height
            pane_w = pane.region.width

            # Scroll right at 120x34 before selecting address-less row to prove explicit scroll_to(0, 0) (F-7, F-11)
            if size == (120, 34):
                scroll.scroll_to(x=12, y=scroll_y, animate=False)
                await pilot.pause(0.05)
                assert scroll.scroll_offset.x > 0, f"expected horizontal scroll > 0 before reset: {scroll.scroll_offset}"

            # Select address-less row -> clears bytes and resets scroll to (0, 0)
            rows[1].focus()
            await pilot.pause(0.05)
            await pilot.press("enter")
            await pilot.pause(0.1)
            cleared_text = str(pane.render())
            cleared_scroll = (int(scroll.scroll_offset.x), int(scroll.scroll_offset.y))

            return {
                "max_w": max_w,
                "pane_w": pane_w,
                "marked_idx": marked_idx,
                "marked_line": all_lines[marked_idx[0]] if marked_idx else "",
                "scroll_y": scroll_y,
                "vis_h": vis_h,
                "cleared_text": cleared_text,
                "cleared_scroll": cleared_scroll,
            }

    for sz in ((80, 24), (120, 34)):
        res = asyncio.run(_probe(sz))
        assert res["max_w"] == 49, f"{sz}: expected 49-cell 8B rows, got {res}"
        assert res["pane_w"] >= 49, f"{sz}: #issues_hex_pane crushed below 49 cells (wrapped): {res}"
        assert res["marked_idx"] and "0x00000100" in res["marked_line"], f"{sz}: missing > marker: {res}"
        target_y = res["marked_idx"][0]
        assert res["scroll_y"] <= target_y < res["scroll_y"] + max(1, res["vis_h"]), (
            f"{sz}: target line {target_y} not visible in [{res['scroll_y']}, {res['scroll_y'] + res['vis_h']}): {res}"
        )
        assert "no address" in res["cleared_text"].lower() and res["cleared_scroll"] == (0, 0), res


# ---------------------------------------------------------------------------
# R-TB2.11 — Compact 1-row hex & MAC toolbars + suppressed inner hex titles
# ---------------------------------------------------------------------------


def test_r_tb2_11_compact_hex_and_mac_toolbars(tmp_path: Path) -> None:
    """R-TB2.11: Workspace, A2L, and MAC hex/page control bars are 1 row tall with
    unclipped compact controls across 80x24, 104x24, and 120x34, compact hex inputs
    carry distinct $odd-row backgrounds, and inner hex titles remain DOM-queryable
    while hidden."""
    from textual.geometry import Spacing
    from textual.widgets import Button, Input

    s19_path = tmp_path / "tb2_11.s19"
    s19_path.write_text(
        "S1130000000102030405060708090A0B0C0D0E0F74\n"
        "S9030000FC\n",
        encoding="utf-8",
    )

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.load_selected_file(s19_path)
            await pilot.pause(0.2)

            # 1) Workspace
            ws_center = app.query_one("#ws_center")
            hex_ctrl = app.query_one("#hex_controls")
            goto_btn = app.query_one("#goto_button", Button)
            search_inp = app.query_one("#search_input", Input)
            ws_load_btn = app.query_one("#ws_load_project_button", Button)
            hex_title = app.query_one("#hex_title")
            ws_stats = app.query_one("#ws_stats")
            a2l_scroll = app.query_one("#a2l_scroll")
            ws_data = {
                "ctrl_h": hex_ctrl.region.height,
                "load_h": ws_load_btn.region.height,
                "title_disp": bool(hex_title.display),
                "goto_ok": goto_btn.region.right <= ws_center.content_region.right and goto_btn.region.width >= 6,
                "inp_bg": search_inp.styles.background.hex.lower(),
                "pane_bg": ws_center.styles.background.hex.lower(),
                "stats_pad_b": ws_stats.styles.padding.bottom,
                "a2l_scroll_h": a2l_scroll.region.height,
            }

            # 2) A2L Explorer
            app.action_show_screen("a2l")
            await pilot.pause(0.15)
            a2l_box = app.query_one("#a2l_hexbox")
            alt_ctrl = app.query_one("#alt_hex_controls")
            alt_goto = app.query_one("#alt_goto_button", Button)
            alt_title = app.query_one("#alt_hex_title")
            a2l_data = {
                "ctrl_h": alt_ctrl.region.height,
                "title_disp": bool(alt_title.display),
                "goto_ok": alt_goto.region.right <= a2l_box.content_region.right and alt_goto.region.width >= 6,
            }

            # 3) MAC View
            app.action_show_screen("mac")
            await pilot.pause(0.15)
            mac_rec = app.query_one("#mac_records_pane")
            mac_hex = app.query_one("#mac_hex_pane")
            mac_page = app.query_one("#mac_page_controls")
            mac_leg = app.query_one("#mac_legend_button", Button)
            mac_ctrl = app.query_one("#mac_hex_controls")
            mac_goto = app.query_one("#mac_goto_button", Button)
            mac_title = app.query_one("#mac_hex_title")
            mac_data = {
                "page_h": mac_page.region.height,
                "ctrl_h": mac_ctrl.region.height,
                "title_disp": bool(mac_title.display),
                "leg_ok": mac_leg.region.right <= mac_rec.content_region.right and mac_leg.region.width >= 6,
                "goto_ok": mac_goto.region.right <= mac_hex.content_region.right and mac_goto.region.width >= 6,
                "rec_pad": mac_rec.styles.padding,
            }
            return {"size": size, "ws": ws_data, "a2l": a2l_data, "mac": mac_data}

    for sz in ((80, 24), (104, 24), (120, 34)):
        res = asyncio.run(_probe(sz))
        assert res["ws"]["ctrl_h"] == 1 and res["ws"]["load_h"] == 1, res
        assert res["ws"]["title_disp"] is False, res
        assert res["ws"]["goto_ok"] is True, res
        assert res["ws"]["inp_bg"] != res["ws"]["pane_bg"], f"compact input blends into pane bg: {res}"
        if sz[0] < 120:
            assert res["ws"]["stats_pad_b"] == 0 and res["ws"]["a2l_scroll_h"] >= 1, res
        assert res["a2l"]["ctrl_h"] == 1 and res["a2l"]["title_disp"] is False and res["a2l"]["goto_ok"], res
        assert res["mac"]["page_h"] == 1 and res["mac"]["ctrl_h"] == 1 and res["mac"]["title_disp"] is False, res
        assert res["mac"]["leg_ok"] is True and res["mac"]["goto_ok"] is True, res
        if sz == (80, 24):
            assert res["mac"]["rec_pad"] == Spacing(0, 1, 0, 1), res
        elif sz == (104, 24):
            assert res["mac"]["rec_pad"] == Spacing(0, 0, 0, 0), res


# ---------------------------------------------------------------------------
# R-TB2.12 — Workspace valid/invalid glyph, #ws_stats microbar & focus hygiene
# ---------------------------------------------------------------------------


def test_r_tb2_12_workspace_validity_glyph_stats_and_focus(tmp_path: Path) -> None:
    """R-TB2.12: Invalid ranges render red ✗ (valid ranges keep green ✓), #ws_stats
    renders floor=True coverage microbar + severity-colored counts, loaded Workspace
    lands deterministic non-None non-input focus on #files_list, and #a2l_scroll:focus
    recolors its pre-reserved left border with zero horizontal layout shift."""
    from rich.text import Text
    from textual.containers import ScrollableContainer
    from textual.widgets import Input, ListView, Static

    from s19_app.render.format import MICROBAR_EMPTY, MICROBAR_FILLED
    from s19_app.tui.app.workspace_view import build_workspace_stats_text
    from s19_app.tui.insight_style import GREEN, RED, YELLOW
    from s19_app.tui.models import LoadedFile
    from s19_app.tui.screens_directionb import CoverageStats

    # 1) Pure #ws_stats microbar floor=True + severity colors
    tiny_stats = CoverageStats(
        image_span=100, covered_bytes=1, coverage_pct=1.0,
        valid_count=1, invalid_count=0, gap_count=1, largest_gap=99, total_issues=3,
    )
    st_text = build_workspace_stats_text(tiny_stats, error_count=2, warning_count=1)
    assert isinstance(st_text, Text)
    assert f"Coverage: 1.00%  {MICROBAR_FILLED}{MICROBAR_EMPTY * 7}" in st_text.plain, st_text.plain
    assert "Ranges: 1" in st_text.plain and "Errors: 2" in st_text.plain and "Warnings: 1" in st_text.plain
    assert "entropy" not in st_text.plain.lower()
    err_spans = [str(sp.style) for sp in st_text.spans if "Errors: 2" in st_text.plain[sp.start:sp.end]]
    wrn_spans = [str(sp.style) for sp in st_text.spans if "Warnings: 1" in st_text.plain[sp.start:sp.end]]
    assert RED in err_spans, st_text.spans
    assert YELLOW in wrn_spans, st_text.spans

    # 2) Live valid ✓ vs invalid ✗, deterministic focus, zero-shift #a2l_scroll:focus
    async def _probe() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            loaded = LoadedFile(
                path=tmp_path / "mixed.s19",
                file_type="s19",
                mem_map={0x1000: 0xAA, 0x2000: 0xBB},
                row_bases=[0x1000, 0x2000],
                ranges=[(0x1000, 0x1001), (0x2000, 0x2001)],
                range_validity=[True, False],
                errors=["bad checksum at 0x2000"],
                a2l_path=None,
                a2l_data=None,
            )
            app.current_file = loaded
            app._apply_empty_state()
            app.set_focus(None)
            app.update_sections()
            await pilot.pause(0.15)

            focused_id = app.focused.id if app.focused is not None else None
            focused_is_input = isinstance(app.focused, Input)

            sec_list = app.query_one("#sections_list", ListView)
            row_glyphs: list[tuple[str, str]] = []
            for item in sec_list.children:
                lbl = item.query_one("Label")
                c = lbl.content
                assert isinstance(c, Text)
                first_span = str(c.spans[0].style) if c.spans else ""
                row_glyphs.append((c.plain[:2], first_span))

            a2l_scroll = app.query_one("#a2l_scroll", ScrollableContainer)
            a2l_view = app.query_one("#a2l_view", Static)
            app.set_focus(None)
            await pilot.pause(0.05)
            unfoc_x = a2l_view.region.x
            unfoc_border = a2l_scroll.styles.border_left
            a2l_scroll.focus()
            await pilot.pause(0.05)
            foc_x = a2l_view.region.x
            foc_border = a2l_scroll.styles.border_left
            return {
                "focused_id": focused_id,
                "focused_is_input": focused_is_input,
                "row_glyphs": row_glyphs,
                "unfoc_x": unfoc_x,
                "foc_x": foc_x,
                "unfoc_border": unfoc_border,
                "foc_border": foc_border,
            }

    res = asyncio.run(_probe())
    assert res["row_glyphs"][0] == ("✓ ", GREEN), res
    assert res["row_glyphs"][1] == ("✗ ", RED), res
    assert res["focused_id"] == "files_list" and not res["focused_is_input"], res
    assert res["unfoc_x"] == res["foc_x"], f"#a2l_scroll:focus shifted content horizontally: {res}"
    assert res["unfoc_border"] != res["foc_border"], f"#a2l_scroll:focus border unchanged: {res}"


# ---------------------------------------------------------------------------
# R-TB2.13 — Responsive adaptive 8/16-byte hex in Workspace and A2L Explorer
# ---------------------------------------------------------------------------


def test_r_tb2_13_workspace_and_a2l_adaptive_hex_stride(tmp_path: Path) -> None:
    """R-TB2.13: Workspace #hex_view and A2L #alt_hex_view adapt cleanly between
    49-cell 8-byte rows (< 82 interior cols) and 81-cell 16-byte rows (>= 82 cols)
    across initial load, hidden->visible screen switch, and live terminal resizes."""
    s19_path = tmp_path / "adapt.s19"
    s19_path.write_text(
        "S1130000000102030405060708090A0B0C0D0E0F74\n"
        "S1130010101112131415161718191A1B1C1D1E1F64\n"
        "S1130020202122232425262728292A2B2C2D2E2F54\n"
        "S9030000FC\n",
        encoding="utf-8",
    )
    a2l_path = tmp_path / "adapt.a2l"
    a2l_path.write_text(
        "/begin PROJECT Demo\n"
        "  /begin MODULE M\n"
        "    /begin CHARACTERISTIC CAL_A\n"
        "      ECU_ADDRESS 0x0010\n"
        "      LENGTH 4\n"
        "    /end CHARACTERISTIC\n"
        "  /end MODULE\n"
        "/end PROJECT\n",
        encoding="utf-8",
    )

    def _max_data_w(app: S19TuiApp, view_id: str) -> int:
        txt = str(app.query_one(view_id).render())
        rows = [ln for ln in txt.splitlines() if ln.startswith(("  0x", "> 0x"))]
        return max((cell_len(ln) for ln in rows), default=0)

    async def _probe() -> dict[str, int]:
        app = S19TuiApp(base_dir=tmp_path)
        app.current_a2l_path = a2l_path
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app.load_selected_file(s19_path)
            await pilot.pause(0.25)

            # Workspace 120 -> 250 -> 120
            ws_120 = _max_data_w(app, "#hex_view")
            await pilot.resize_terminal(250, 40)
            await pilot.pause(0.25)
            ws_250 = _max_data_w(app, "#hex_view")
            await pilot.resize_terminal(120, 34)
            await pilot.pause(0.25)
            ws_back_120 = _max_data_w(app, "#hex_view")

            # Switch to A2L (was hidden during load!) at 120 -> 250 -> 120
            app.action_show_screen("a2l")
            await pilot.pause(0.25)
            a2l_120 = _max_data_w(app, "#alt_hex_view")
            await pilot.resize_terminal(250, 40)
            await pilot.pause(0.25)
            a2l_250 = _max_data_w(app, "#alt_hex_view")
            await pilot.resize_terminal(120, 34)
            await pilot.pause(0.25)
            a2l_back_120 = _max_data_w(app, "#alt_hex_view")
            return {
                "ws_120": ws_120,
                "ws_250": ws_250,
                "ws_back_120": ws_back_120,
                "a2l_120": a2l_120,
                "a2l_250": a2l_250,
                "a2l_back_120": a2l_back_120,
            }

    res = asyncio.run(_probe())
    assert res == {
        "ws_120": 49,
        "ws_250": 81,
        "ws_back_120": 49,
        "a2l_120": 49,
        "a2l_250": 81,
        "a2l_back_120": 49,
    }, res


# ---------------------------------------------------------------------------
# R-TB2.14 — Upgrade U2 Live Byte Decoder & Synchronized Origin Breadcrumb
# ---------------------------------------------------------------------------


def test_r_tb2_14_live_byte_decoder_and_origin_breadcrumb(tmp_path: Path) -> None:
    """R-TB2.14: format_byte_decoder_ribbon decodes u8/u16LE/u32LE/f32/ASCII +
    markup-safe symbol cleanly across full, sparse, NaN/Inf, negative/bool, and None
    inputs; resolve_symbol_at_address filters out parse_ok=False MAC records; live
    Memory Map OpenInHexRequested(0x0010) lights up [ ← Map ] on Workspace, preserves
    0x00000010 across post-unhide resize, returns to Map on Back, and clears on reload."""
    from rich.text import Text
    from textual.widgets import Button, Static

    from s19_app.tui.app.workspace_view import (
        AddressDecoderBar,
        format_byte_decoder_ribbon,
        resolve_symbol_at_address,
    )
    from s19_app.tui.screens_directionb import MemoryMapPanel

    # 1) Pure formatter & symbol resolver unit checks
    f1_mem = {0x10: 0x00, 0x11: 0x00, 0x12: 0x80, 0x13: 0x3F}  # IEEE-754 float 1.0
    rib = format_byte_decoder_ribbon(f1_mem, 0x10, "CAL[bold red]x[/bad]")
    assert isinstance(rib, Text)
    assert "0x00000010" in rib.plain and "0x00 (0)" in rib.plain
    assert "0x0000" in rib.plain and "0x3F800000" in rib.plain and "f32: 1" in rib.plain
    assert "CAL[bold red]x[/bad]" in rib.plain

    # NaN / +Inf / -Inf
    nan_rib = format_byte_decoder_ribbon({0: 0x00, 1: 0x00, 2: 0xC0, 3: 0x7F}, 0)
    assert "f32: NaN" in nan_rib.plain, nan_rib.plain
    pinf_rib = format_byte_decoder_ribbon({0: 0x00, 1: 0x00, 2: 0x80, 3: 0x7F}, 0)
    assert "f32: +Inf" in pinf_rib.plain, pinf_rib.plain
    ninf_rib = format_byte_decoder_ribbon({0: 0x00, 1: 0x00, 2: 0x80, 3: 0xFF}, 0)
    assert "f32: -Inf" in ninf_rib.plain, ninf_rib.plain

    # Sparse byte gap (b0='A', b1 missing, b2='C') -> u16LE/u32LE/f32 must be '—'
    sparse_rib = format_byte_decoder_ribbon({0: 0x41, 2: 0x43}, 0, "\x1b\x9b")
    assert "'A'" in sparse_rib.plain and "u16LE: —" in sparse_rib.plain and "u32LE: —" in sparse_rib.plain
    assert " · " not in sparse_rib.plain, sparse_rib.plain  # blank-after-scrub symbol suppressed

    # None / negative / bool address
    for bad_addr in (None, -1, True):
        empty_rib = format_byte_decoder_ribbon(f1_mem, bad_addr)  # type: ignore[arg-type]
        assert "No address focused" in empty_rib.plain

    # Symbol lookup ignores parse_ok=False MAC records & bool addresses
    assert resolve_symbol_at_address(
        [{"name": "CAL_A", "address": 0x10, "byte_size": 4}],
        [{"name": "BROKEN", "address": 0x10, "parse_ok": False}],
        0x12,
    ) == "CAL_A"
    assert resolve_symbol_at_address(
        [],
        [{"name": "BROKEN", "address": 0x10, "parse_ok": False}],
        0x10,
    ) is None
    assert resolve_symbol_at_address(
        [],
        [{"name": "SIG_OK", "address": 0x10, "parse_ok": True}],
        0x10,
    ) == "SIG_OK"

    # 2) Live cross-surface Map -> OpenInHexRequested(0x0010) -> Workspace -> Back -> Map & reload clear
    s19_a = tmp_path / "u2_a.s19"
    s19_a.write_text(
        "S1130000000102030405060708090A0B0C0D0E0F74\n"
        "S11300100000803F4142434408090A0B0C0D0E0FA1\n"
        "S9030000FC\n",
        encoding="utf-8",
    )
    s19_b = tmp_path / "u2_b.s19"
    s19_b.write_text(
        "S1130000112233445566778899AABBCCDDEEFF007C\n"
        "S9030000FC\n",
        encoding="utf-8",
    )
    a2l_a = tmp_path / "u2_a.a2l"
    a2l_a.write_text(
        "/begin PROJECT Demo\n"
        "  /begin MODULE M\n"
        "    /begin CHARACTERISTIC CAL_FLOAT_ONE\n"
        "      ECU_ADDRESS 0x0010\n"
        "      LENGTH 4\n"
        "    /end CHARACTERISTIC\n"
        "  /end MODULE\n"
        "/end PROJECT\n",
        encoding="utf-8",
    )

    async def _probe_live() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        app.current_a2l_path = a2l_a
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app.load_selected_file(s19_a)
            await pilot.pause(0.25)

            bar = app.query_one("#ws_decoder_bar", AddressDecoderBar)
            back_btn = app.query_one("#ws_decoder_back_button", Button)
            dec_txt = app.query_one("#ws_decoder_text", Static)
            init_back_hidden = back_btn.has_class("hidden")

            # Self-loop ("workspace") and bogus origin guard checks (F-8, F-12)
            bar.set_origin("workspace", file_id=(app._image_generation, id(app.current_file)))
            await pilot.pause(0.05)
            ws_self_hidden = back_btn.has_class("hidden")
            app.on_address_decoder_bar_back_requested(
                AddressDecoderBar.BackRequested("bogus_screen")
            )
            await pilot.pause(0.05)
            after_bogus_screen = app._active_screen_key

            # Switch to Map, emit OpenInHexRequested(0x0010) (non-zero address, F-7)
            app.action_show_screen("map")
            await pilot.pause(0.15)
            app.on_memory_map_panel_open_in_hex_requested(
                MemoryMapPanel.OpenInHexRequested(0x0010)
            )
            await pilot.pause(0.25)  # allow post-unhide resize to settle

            after_jump_screen = app._active_screen_key
            bar_h = bar.region.height
            back_visible = not back_btn.has_class("hidden")
            back_label = str(back_btn.label)
            decoded_plain = str(dec_txt.render())

            # Verify #ws_decoder_back_button dual-channel focus styling (F-12) then press Enter
            app.set_focus(None)
            await pilot.pause(0.05)
            back_unfoc = (
                back_btn.styles.background.hex.lower(),
                back_btn.styles.color.hex.lower(),
            )
            back_btn.focus()
            await pilot.pause(0.05)
            back_foc = (
                back_btn.styles.background.hex.lower(),
                back_btn.styles.color.hex.lower(),
                bool(back_btn.styles.text_style.underline),
            )
            await pilot.press("enter")
            await pilot.pause(0.15)
            after_back_screen = app._active_screen_key
            after_back_hidden = back_btn.has_class("hidden")

            # Jump again, then reload another file -> stale origin must auto-clear (F-8)
            app.on_memory_map_panel_open_in_hex_requested(
                MemoryMapPanel.OpenInHexRequested(0x0010)
            )
            await pilot.pause(0.15)
            assert not back_btn.has_class("hidden")
            app.load_selected_file(s19_b)
            await pilot.pause(0.25)
            after_reload_hidden = back_btn.has_class("hidden")

            return {
                "init_back_hidden": init_back_hidden,
                "ws_self_hidden": ws_self_hidden,
                "after_bogus_screen": after_bogus_screen,
                "after_jump_screen": after_jump_screen,
                "bar_h": bar_h,
                "back_visible": back_visible,
                "back_label": back_label,
                "decoded_plain": decoded_plain,
                "back_unfoc": back_unfoc,
                "back_foc": back_foc,
                "after_back_screen": after_back_screen,
                "after_back_hidden": after_back_hidden,
                "after_reload_hidden": after_reload_hidden,
            }

    res = asyncio.run(_probe_live())
    assert res["init_back_hidden"] is True and res["ws_self_hidden"] is True, res
    assert res["after_bogus_screen"] == "workspace", res
    assert res["after_jump_screen"] == "workspace" and res["bar_h"] == 1, res
    assert res["back_visible"] is True and "Map" in str(res["back_label"]), res
    assert "0x00000010" in str(res["decoded_plain"]), f"jump addr clobbered by resize (F-7): {res}"
    assert "f32: 1" in str(res["decoded_plain"]) and "CAL_FLOAT_ONE" in str(res["decoded_plain"]), res
    assert res["back_foc"][0] == "#91abec" and res["back_foc"][0] != res["back_unfoc"][0], res
    assert res["back_foc"][1] != res["back_unfoc"][1] and res["back_foc"][2] is True, res
    assert res["after_back_screen"] == "map" and res["after_back_hidden"] is True, res
    assert res["after_reload_hidden"] is True, res


# ---------------------------------------------------------------------------
# R-TB2.15 — Memory Map single-border framing, visible 80x24 inspector,
#            human_bytes header, floor=True microbars, space before ↵
# ---------------------------------------------------------------------------


def _make_map_demo_loaded() -> object:
    """Multi-band demo image mirroring test_tui_map_big._demo_loaded (5376 B)."""
    from s19_app.tui.models import LoadedFile
    from s19_app.tui.services.entropy_service import compute_entropy

    def _lcg(seed: int, n: int) -> list[int]:
        out, state = [], seed
        for _ in range(n):
            state = (state * 1103515245 + 12345) & 0x7FFFFFFF
            out.append((state >> 16) & 0xFF)
        return out

    mem: dict[int, int] = {}

    def put(addr: int, data: list[int]) -> None:
        for i, v in enumerate(data):
            mem[addr + i] = v

    put(0x00000000, [(0x08, 0x00, 0x10 + (i % 8), 0x00)[i % 4] for i in range(0x100)])
    put(0x08000000, [(i // 4) & 0xFF for i in range(0x800)])
    put(0x08001000, _lcg(0xC0FFEE, 0x600))
    put(0x08002000, [0xFF] * 0x400)
    put(0x1FFF0000, [(0x30 + (i * 7) % 60) for i in range(0x200)])
    ranges = [
        (0x00000000, 0x00000100),
        (0x08000000, 0x08000800),
        (0x08001000, 0x08001600),
        (0x08002000, 0x08002400),
        (0x1FFF0000, 0x1FFF0200),
    ]
    return LoadedFile(
        path=Path("ecu_fw_v3.s19"),
        file_type="s19",
        mem_map=mem,
        row_bases=sorted({a - a % 16 for a in mem}),
        ranges=ranges,
        range_validity=[True] * len(ranges),
        errors=[],
        a2l_path=None,
        a2l_data=None,
        entropy_windows=compute_entropy(mem),
    )


def _make_skewed_loaded(sizes: list[int]) -> object:
    """Create contiguous distinct-band regions with exact byte sizes."""
    from s19_app.tui.models import LoadedFile
    from s19_app.tui.services.entropy_service import compute_entropy

    mem: dict[int, int] = {}
    ranges: list[tuple[int, int]] = []
    addr = 0x08000000
    state = 0x1234567
    for idx, sz in enumerate(sizes):
        ranges.append((addr, addr + sz))
        for i in range(sz):
            if idx % 3 == 0:
                mem[addr + i] = 0x00  # constant/padding
            elif idx % 3 == 1:
                state = (state * 1103515245 + 12345) & 0x7FFFFFFF
                mem[addr + i] = (state >> 16) & 0xFF  # high/random
            else:
                mem[addr + i] = (i // 8) & 0xFF  # medium/low
        addr += sz
    return LoadedFile(
        path=Path("skewed.s19"),
        file_type="s19",
        mem_map=mem,
        row_bases=sorted({a - a % 16 for a in mem}),
        ranges=ranges,
        range_validity=[True] * len(ranges),
        errors=[],
        a2l_path=None,
        a2l_data=None,
        entropy_windows=compute_entropy(mem),
    )


def test_r_tb2_15_map_single_border_visible_detail_and_row_microbar(tmp_path: Path) -> None:
    """R-TB2.15: #map_content drops its double outer border while keeping horizontal
    inset, #map_header formats mapped bytes with human_bytes(), #map_detail paints
    visibly at 80x24 (visible height >= 5) while 120x24 keeps scrollability,
    tiny positive regions show a floor=True microbar starting with █, and every
    RegionRow separates band short label from ↵ with a space (40/35-cell fixed)."""
    from s19_app.tui.screens_directionb import MemoryMapPanel

    demo = _make_map_demo_loaded()
    skewed_tiny = _make_skewed_loaded([8192, 64])

    async def _probe(size: tuple[int, int], loaded: LoadedFile) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            panel = app.query_one("#memory_map_panel", MemoryMapPanel)
            for _ in range(12):
                await pilot.pause(0.05)
                if panel._selected_cell_start is not None:
                    break
            content = app.query_one("#map_content")
            body = app.query_one("#map_body")
            grid = app.query_one("#map_grid")
            detail = app.query_one("#map_detail")
            stats = app.query_one("#map_stats")
            header_txt = str(app.query_one("#map_header").render())
            rows = [str(r.render()) for r in panel._live_region_rows()]
            scroll = app.query_one(".map-region-scroll")
            vis_inter = body.region.intersection(detail.region)
            return {
                "border_top": content.styles.border_top[0],
                "border_left": content.styles.border_left[0],
                "panel_w": panel.size.width,
                "header_txt": header_txt,
                "grid_h": grid.region.height,
                "detail_y": detail.region.y,
                "stats_y": stats.region.y,
                "detail_vis_h": vis_inter.height if vis_inter else 0,
                "scroll_max_y": scroll.max_scroll_y,
                "rows": rows,
            }

    narrow = asyncio.run(_probe((80, 24), demo))
    assert narrow["border_top"] == "" and narrow["border_left"] == "", narrow
    assert narrow["panel_w"] == 74, f"horizontal inset drifted (expected 80-6=74): {narrow}"
    assert "5.2 KiB mapped" in str(narrow["header_txt"]) and "5376 B" not in str(narrow["header_txt"]), narrow
    assert int(narrow["detail_y"]) < int(narrow["stats_y"]), narrow
    assert int(narrow["detail_vis_h"]) >= 5, f"#map_detail clipped at 80x24: {narrow}"
    narrow_rows = list(narrow["rows"])  # type: ignore[arg-type]
    assert len(narrow_rows) == 9, narrow_rows
    for row_txt in narrow_rows:
        assert " ↵" in row_txt and len(row_txt) == 40, f"missing space before ↵ or width != 40: {row_txt!r}"
    assert any("high/rnd ↵" in r for r in narrow_rows), narrow_rows

    wide_short = asyncio.run(_probe((120, 24), demo))
    assert int(wide_short["scroll_max_y"]) >= 1, f"F-1 regression: 120x24 must keep scroll overflow: {wide_short}"

    tiny_probe = asyncio.run(_probe((120, 34), skewed_tiny))
    tiny_rows = list(tiny_probe["rows"])  # type: ignore[arg-type]
    assert len(tiny_rows) == 2, tiny_rows
    # Tiny 64 B region next to 8.0 KiB (frac=0.0078 -> round(0.031)=0 without floor) must paint █
    for row_txt in tiny_rows:
        bar_slice = row_txt[22:26]
        assert bar_slice.startswith("█"), f"floor=True missing on tiny region microbar: {row_txt!r}"
        assert " ↵" in row_txt and len(row_txt) == 40, row_txt


# ---------------------------------------------------------------------------
# R-TB2.16 — Proportionally aligned MapRuler ticks matching BandBar columns
# ---------------------------------------------------------------------------


def test_r_tb2_16_map_ruler_proportional_alignment(tmp_path: Path) -> None:
    """R-TB2.16: _compute_proportional_tick_layout and MapRuler align retained tick
    columns proportionally to _allocate_band_widths segment offsets without overlap,
    preserving bounds, elision ceiling, k=1 and infeasible-width fallbacks, and
    zero remount churn on same-label width updates."""
    from s19_app.tui.screens_directionb.map_parts import (
        BandSegment,
        MapRuler,
        _compute_proportional_tick_layout,
    )

    # 1) Pure unit tests for _compute_proportional_tick_layout (F-3, F-4)
    # [1024, 512, 512] at W=65 -> _allocate_band_widths == [32, 17, 16] -> starts [0, 32, 49], end 57 -> [0, 32, 48, 57]
    lay = _compute_proportional_tick_layout(
        [0x0, 0x400, 0x600, 0x7FF],
        [0x0, 0x400, 0x600],
        [1024, 512, 512],
        [False, False, False],
        65,
    )
    assert lay is not None and len(lay) == 4, lay
    widths = [w for w, _ in lay]
    assert sum(widths) == 65 and all(w >= 8 for w in widths), lay
    assert widths[0] == 32, f"tick 1 must start at exact seg1_x=32 (not 1fr 16): {lay}"
    assert widths[0] + widths[1] == 48, f"tick 2 must sit within 1 col of seg2_x=49: {lay}"
    assert lay[-1] == (8, True), lay

    # [2048, 256, 256] at W=65 -> backward-clamp non-overlap: starts [0, 39, 48, 57]
    clamped = _compute_proportional_tick_layout(
        [0x0, 0x800, 0x900, 0x9FF],
        [0x0, 0x800, 0x900],
        [2048, 256, 256],
        [False, False, False],
        65,
    )
    assert clamped == [(39, False), (9, False), (9, False), (8, True)], clamped

    # Leading gap offset honored
    gapped = _compute_proportional_tick_layout(
        [0x100, 0x900, 0xAFF],
        [0x100, 0x900],
        [2048, 512],
        [True, True],
        65,
    )
    assert gapped is not None and sum(w for w, _ in gapped) == 65 and gapped[0][0] >= 48, gapped

    # Edge cases: k=1, infeasible width k*8 <= W < (k-1)*9 + 8 (F-4), direct MapRuler fallback
    assert _compute_proportional_tick_layout([0x8000], [0x8000], [1], [False], 20) == [(20, False)]
    assert _compute_proportional_tick_layout([0x8000], [0x8000], [1], [False], 7) is None
    assert _compute_proportional_tick_layout([0x0, 0x100], [0x0], [256], [False], 16) is None
    assert _compute_proportional_tick_layout([0x0, 0x100], [0x0], [256], [False], 17) == [(9, False), (8, True)]
    assert MapRuler([0x8000], 0x80FF)._tick_addrs == [0x8000, 0x80FF]
    assert MapRuler([0x8000], 0x8000)._tick_addrs == [0x8000]

    # 2) Live Memory Map at 120x34 on skewed [1024, 512, 512] image
    skewed = _make_skewed_loaded([1024, 512, 512])

    async def _probe_live() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app.current_file = skewed
            app.action_show_screen("map")
            app.update_memory_map()
            for _ in range(15):
                await pilot.pause(0.05)
                if len(list(app.query(".map-ruler-tick"))) == 4:
                    bar_w = app.query_one(".map-band-bar").region.width
                    if bar_w > 0:
                        break
            ruler = app.query_one(".map-ruler", MapRuler)
            segs = list(app.query(BandSegment))
            ticks = list(ruler.query(".map-ruler-tick"))
            tick_ids_before = [id(t) for t in ticks]
            # Resize slightly without changing elision count -> zero remount churn (F-6)
            await pilot.resize_terminal(126, 34)
            await pilot.pause(0.15)
            ticks_after = list(ruler.query(".map-ruler-tick"))
            tick_ids_after = [id(t) for t in ticks_after]

            # Proportional -> fallback (layout is None) transition resets width=None & right-align (F-6, F-10)
            two_ruler = MapRuler([0x8000], 0x80FF, run_bytes=[256], gap_before=[False])
            await app.query_one("#map_grid").mount(two_ruler)
            await pilot.pause(0.05)
            two_ruler._reflow_ticks(20)
            await pilot.pause(0.05)
            prop_ticks = list(two_ruler.query(".map-ruler-tick"))
            prop_state = (
                [t.styles.width.value if t.styles.width else None for t in prop_ticks],
                [t.has_class("map-ruler-tick-end") for t in prop_ticks],
            )
            two_ruler._reflow_ticks(16)  # infeasible for k=2 (16 < 17) -> fallback None
            await pilot.pause(0.05)
            fb_ticks = list(two_ruler.query(".map-ruler-tick"))
            fb_state = (
                [bool(t.styles.width and t.styles.width.is_fraction) for t in fb_ticks],
                [t.has_class("map-ruler-tick-end") for t in fb_ticks],
            )
            await two_ruler.remove()
            return {
                "ruler_x": ruler.region.x,
                "ruler_w": ruler.region.width,
                "seg_xs": [s.region.x - ruler.region.x for s in segs],
                "tick_xs": [t.region.x - ruler.region.x for t in ticks],
                "tick_ws": [t.region.width for t in ticks],
                "tick_labels": [str(t.render()) for t in ticks],
                "same_widgets_on_reflow": tick_ids_before == tick_ids_after,
                "prop_state": prop_state,
                "fb_state": fb_state,
            }

    res = asyncio.run(_probe_live())
    seg_xs = list(res["seg_xs"])  # type: ignore[arg-type]
    tick_xs = list(res["tick_xs"])  # type: ignore[arg-type]
    tick_ws = list(res["tick_ws"])  # type: ignore[arg-type]
    assert len(seg_xs) == 3 and len(tick_xs) == 4, res
    # Tick 1 must align with seg 1 within <= 2 cols (strictly rightward of 1fr ~16)
    assert abs(tick_xs[1] - seg_xs[1]) <= 2 and tick_xs[1] >= 28, res
    assert abs(tick_xs[2] - seg_xs[2]) <= 2, res
    assert all(w >= 8 for w in tick_ws), res
    assert res["same_widgets_on_reflow"] is True, f"F-6 in-place reflow mutated widget identities: {res}"
    assert res["prop_state"] == ([12.0, 8.0], [False, True]), res
    assert res["fb_state"] == ([True, True], [False, False]), f"F-6/F-10 fallback width reset failed: {res}"


# ---------------------------------------------------------------------------
# R-TB2.17 — Keyboard-focusable Open in Hex CTA inside #map_detail
# ---------------------------------------------------------------------------


def test_r_tb2_17_map_keyboard_open_in_hex_cta(tmp_path: Path) -> None:
    """R-TB2.17: #map_open_hex_button inside #map_detail is compact (1 row, 0 top margin),
    focusable with visible :focus delta, hidden on _reset_detail(), and pressing Enter on
    it navigates to Workspace at the selected region with [ ← Map ] breadcrumb while
    preserving RegionRow.BINDINGS == [], arrow focus-only, and chain=1 inspect."""
    from textual.widgets import Button

    from s19_app.tui.screens_directionb import MemoryMapPanel, RegionRow

    assert list(RegionRow.BINDINGS) == [], "LLR-115.4 violated: RegionRow.BINDINGS must stay empty"
    demo = _make_map_demo_loaded()

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.current_file = demo
            app.action_show_screen("map")
            app.update_memory_map()
            panel = app.query_one("#memory_map_panel", MemoryMapPanel)
            for _ in range(15):
                await pilot.pause(0.05)
                if panel._selected_cell_start is not None and isinstance(app.focused, RegionRow):
                    break
            rows = panel._live_region_rows()
            first_start = rows[0].region_start
            second_start = rows[1].region_start

            # Arrow down moves focus ONLY (AT-B77-08 preserved), Enter selects second region
            await pilot.press("down")
            await pilot.pause(0.05)
            sel_after_down = panel._selected_cell_start
            await pilot.press("enter")
            await pilot.pause(0.1)
            sel_after_enter = panel._selected_cell_start
            screen_after_enter = app._active_screen_key

            btn = app.query_one("#map_open_hex_button", Button)
            detail = app.query_one("#map_detail")
            btn_visible = not btn.has_class("hidden")
            btn_h = btn.region.height
            btn_margin_top = btn.styles.margin.top

            # F-2 / F-10: Repeated _recut_peek_for_height() must stay at an exact fixed point (no height:auto runaway)
            recut_heights: list[int] = []
            for _ in range(3):
                panel._recut_peek_for_height()
                await pilot.pause(0.05)
                recut_heights.append(detail.region.height)

            # Focus delta on #map_open_hex_button
            app.set_focus(None)
            await pilot.pause(0.05)
            unfoc_bg = btn.styles.background.hex.lower()
            btn.focus()
            await pilot.pause(0.05)
            foc_bg = btn.styles.background.hex.lower()
            foc_ul = bool(btn.styles.text_style.underline)

            # Keyboard Enter on focused button navigates to Workspace at second_start + [ ← Map ]
            await pilot.press("enter")
            await pilot.pause(0.2)
            screen_after_btn = app._active_screen_key
            back_btn = app.query_one("#ws_decoder_back_button", Button)
            back_visible = not back_btn.has_class("hidden")
            dec_plain = str(app.query_one("#ws_decoder_text").render())

            # F-9 / F-10: Explicit _reset_detail() while Map is visible clears button, title, and row marker
            # and survives live resizes (including crossing the microbar threshold on wide -> 96x34).
            app.action_show_screen("map")
            await pilot.pause(0.1)
            panel._reset_detail()
            await pilot.pause(0.05)
            reset_title = detail.border_title
            reset_selected_rows = [
                r.region_start for r in panel._live_region_rows() if r.has_class("map-region-selected")
            ]
            next_w = 78 if size[0] == 80 else 96
            await pilot.resize_terminal(next_w, size[1])
            await pilot.pause(0.15)
            sel_after_reset_resize = panel._selected_cell_start
            hidden_after_reset_resize = btn.has_class("hidden")

            return {
                "first_start": first_start,
                "second_start": second_start,
                "sel_after_down": sel_after_down,
                "sel_after_enter": sel_after_enter,
                "screen_after_enter": screen_after_enter,
                "btn_visible": btn_visible,
                "btn_h": btn_h,
                "btn_margin_top": btn_margin_top,
                "recut_heights": recut_heights,
                "unfoc_bg": unfoc_bg,
                "foc_bg": foc_bg,
                "foc_ul": foc_ul,
                "screen_after_btn": screen_after_btn,
                "back_visible": back_visible,
                "dec_plain": dec_plain,
                "reset_title": reset_title,
                "reset_selected_rows": reset_selected_rows,
                "sel_after_reset_resize": sel_after_reset_resize,
                "hidden_after_reset_resize": hidden_after_reset_resize,
            }

    for sz in ((80, 24), (120, 34)):
        res = asyncio.run(_probe(sz))
        assert res["sel_after_down"] == res["first_start"], (sz, res)
        assert res["sel_after_enter"] == res["second_start"] and res["screen_after_enter"] == "map", (sz, res)
        assert res["btn_visible"] is True and res["btn_h"] == 1 and res["btn_margin_top"] == 0, (sz, res)
        assert len(set(res["recut_heights"])) == 1, f"F-2/F-10 peek runaway: {sz} {res}"
        assert res["foc_bg"] == "#91abec" and res["foc_bg"] != res["unfoc_bg"] and res["foc_ul"] is True, (sz, res)
        assert res["screen_after_btn"] == "workspace" and res["back_visible"] is True, (sz, res)
        assert f"0x{int(res['second_start']):08X}" in str(res["dec_plain"]), (sz, res)
        assert res["reset_title"] == "" and res["reset_selected_rows"] == [], (sz, res)
        assert res["sel_after_reset_resize"] is None and res["hidden_after_reset_resize"] is True, (sz, res)


# ---------------------------------------------------------------------------
# R-TB2.18 — Framed 3-part EmptyStatePanel card with focusable CTAs
# ---------------------------------------------------------------------------


def test_r_tb2_18_empty_state_three_part_card_and_ctas(tmp_path: Path) -> None:
    """R-TB2.18: EmptyStatePanel renders as a framed 3-part card (title, PROMPT_TEXT body,
    class-keyed compact Load Firmware + Open Project CTAs with zero static child IDs)
    across all file-dependent screens, keeps startup focus on #empty_state_panel with
    visible :focus deltas on card and CTAs, stops button bubbling and dispatches
    action_load_file / action_load_project, and hides cleanly when a file loads."""
    from textual.widgets import Button

    from s19_app.tui.screens_directionb import EmptyStatePanel

    s19_path = tmp_path / "empty_hide.s19"
    s19_path.write_text(
        "S1130000000102030405060708090A0B0C0D0E0F74\n"
        "S9030000FC\n",
        encoding="utf-8",
    )

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        calls: list[str] = []
        bubbled_empty_presses: list[str] = []

        class _EmptySpyApp(S19TuiApp):
            CSS_PATH = str(Path(__file__).resolve().parents[1] / "s19_app" / "tui" / "styles.tcss")

            def on_button_pressed(self, event: Button.Pressed) -> None:
                if event.button.has_class("empty-cta-load") or event.button.has_class("empty-cta-project"):
                    bubbled_empty_presses.append(" ".join(sorted(event.button.classes)))
                super().on_button_pressed(event)

        app = _EmptySpyApp(base_dir=tmp_path)
        app.action_load_file = lambda: calls.append("load_file")  # type: ignore[method-assign]
        app.action_load_project = lambda: calls.append("load_project")  # type: ignore[method-assign]
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.15)
            startup_focused_id = app.focused.id if app.focused is not None else None
            all_eps = list(app.query(EmptyStatePanel))
            child_ids = [
                c.id for ep in all_eps for c in ep.query("*") if c.id is not None
            ]

            screen_ok: dict[str, bool] = {}
            for key in ("workspace", "map", "issues", "checks"):
                app.action_show_screen(key)
                await pilot.pause(0.1)
                win = app.query_one(f"#{S19TuiApp.SCREEN_CONTAINER_IDS[key]}")
                ep = win.query_one(EmptyStatePanel)
                title_w = ep.query_one(".empty-state-title")
                body_w = ep.query_one(".empty-state-body")
                btn_load = ep.query_one(".empty-cta-load", Button)
                btn_proj = ep.query_one(".empty-cta-project", Button)
                screen_ok[key] = (
                    ep.id == "empty_state_panel"
                    and ep.can_focus is True
                    and ep.region.height >= 5
                    and ep.styles.border_top[0] in ("round", "tall")
                    and bool(str(title_w.render()).strip())
                    and EmptyStatePanel.PROMPT_TEXT in str(body_w.render())
                    and btn_load.region.height == 1
                    and btn_proj.region.height == 1
                    and btn_proj.region.right <= ep.content_region.right
                )

            # Focus deltas & CTA dispatch on Workspace (both buttons + bubbling spy, F-10)
            app.action_show_screen("workspace")
            await pilot.pause(0.1)
            ws_ep = app.query_one("#screen_workspace").query_one(EmptyStatePanel)
            app.set_focus(None)
            await pilot.pause(0.05)
            card_unfoc = (ws_ep.styles.border_top[1].hex.lower(), ws_ep.styles.background.hex.lower())
            ws_ep.focus()
            await pilot.pause(0.05)
            card_foc = (ws_ep.styles.border_top[1].hex.lower(), ws_ep.styles.background.hex.lower())

            btn_load = ws_ep.query_one(".empty-cta-load", Button)
            btn_proj = ws_ep.query_one(".empty-cta-project", Button)
            btn_load_unfoc = btn_load.styles.background.hex.lower()
            btn_proj_unfoc = btn_proj.styles.background.hex.lower()
            btn_load.focus()
            await pilot.pause(0.05)
            btn_load_foc = (btn_load.styles.background.hex.lower(), bool(btn_load.styles.text_style.underline))
            await pilot.press("enter")
            await pilot.pause(0.05)
            btn_proj.focus()
            await pilot.pause(0.05)
            btn_proj_foc = (btn_proj.styles.background.hex.lower(), bool(btn_proj.styles.text_style.underline))
            await pilot.press("enter")
            await pilot.pause(0.05)

            # Load file -> #empty_state_panel.hidden must hide card cleanly (F-7)
            app.load_selected_file(s19_path)
            await pilot.pause(0.25)
            ws_ep_hidden = ws_ep.has_class("hidden") and ws_ep.styles.display == "none"

            return {
                "startup_focused_id": startup_focused_id,
                "ep_count": len(all_eps),
                "child_ids": child_ids,
                "screen_ok": screen_ok,
                "card_unfoc": card_unfoc,
                "card_foc": card_foc,
                "btn_load_unfoc": btn_load_unfoc,
                "btn_load_foc": btn_load_foc,
                "btn_proj_unfoc": btn_proj_unfoc,
                "btn_proj_foc": btn_proj_foc,
                "calls": calls,
                "bubbled_empty_presses": bubbled_empty_presses,
                "ws_ep_hidden": ws_ep_hidden,
            }

    for sz in ((80, 24), (120, 34)):
        res = asyncio.run(_probe(sz))
        assert res["startup_focused_id"] == "empty_state_panel", (sz, res)
        assert int(res["ep_count"]) >= 4 and res["child_ids"] == [], (sz, res)
        assert all(dict(res["screen_ok"]).values()), (sz, res)  # type: ignore[arg-type]
        assert res["card_foc"] != res["card_unfoc"] and res["card_foc"][0] == "#91abec", (sz, res)
        assert res["btn_load_foc"][0] == "#91abec" and res["btn_load_foc"][0] != res["btn_load_unfoc"], (sz, res)
        assert res["btn_load_foc"][1] is True, (sz, res)
        assert res["btn_proj_foc"][0] == "#91abec" and res["btn_proj_foc"][0] != res["btn_proj_unfoc"], (sz, res)
        assert res["btn_proj_foc"][1] is True, (sz, res)
        assert res["calls"] == ["load_file", "load_project"], (sz, res)
        assert res["bubbled_empty_presses"] == [], f"F-7/F-10 empty CTA press bubbled to app: {res}"
        assert res["ws_ep_hidden"] is True, (sz, res)


# ---------------------------------------------------------------------------
# R-TB2.19 — Compact A2L filter bar unclipped at 120x34 & 136x48,
#            h-scrollable 2-row at 80x24, distinct -on & :focus cues
# ---------------------------------------------------------------------------


def _write_inc6_s19_a2l(folder: Path) -> tuple[Path, Path]:
    """Create a small valid S19 + A2L fixture with 6 tags (including a CURVE)."""
    s19_path = folder / "inc6.s19"
    s19_path.write_text(
        "S1130000000102030405060708090A0B0C0D0E0F74\n"
        "S1130010101112131415161718191A1B1C1D1E1F64\n"
        "S1130020202122232425262728292A2B2C2D2E2F54\n"
        "S9030000FC\n",
        encoding="utf-8",
    )
    a2l_path = folder / "inc6.a2l"
    a2l_path.write_text(
        "/begin PROJECT Demo\n"
        "  /begin MODULE M\n"
        "    /begin CHARACTERISTIC CAL_ALPHA\n"
        "      ECU_ADDRESS 0x0000\n"
        "      LENGTH 4\n"
        "    /end CHARACTERISTIC\n"
        "    /begin CHARACTERISTIC CAL_BETA\n"
        "      ECU_ADDRESS 0x0004\n"
        "      LENGTH 4\n"
        "    /end CHARACTERISTIC\n"
        "    /begin CHARACTERISTIC CAL_GAMMA\n"
        "      ECU_ADDRESS 0x0010\n"
        "      LENGTH 4\n"
        "    /end CHARACTERISTIC\n"
        "    /begin CHARACTERISTIC MAP_TORQUE\n"
        "      ECU_ADDRESS 0x0020\n"
        "      LENGTH 4\n"
        "    /end CHARACTERISTIC\n"
        "    /begin CHARACTERISTIC OUT_OF_IMG\n"
        "      ECU_ADDRESS 0x9000\n"
        "      LENGTH 4\n"
        "    /end CHARACTERISTIC\n"
        "  /end MODULE\n"
        "/end PROJECT\n",
        encoding="utf-8",
    )
    return s19_path, a2l_path


def test_r_tb2_19_a2l_compact_filter_bar_unclipped(tmp_path: Path) -> None:
    """R-TB2.19: #a2l_tags_filters keeps height <= 2 at 80x24/120x34/136x48, fits all
    7 secondary-row controls unclipped at 120x34 and 136x48 with scroll_x == 0,
    preserves documented button labels & 80x24 horizontal scrollability, and shows
    distinct active -on and -on:focus contrast without regressing :disabled styling."""
    from textual.widgets import Button

    s19_path, a2l_path = _write_inc6_s19_a2l(tmp_path)
    sec_ids = (
        "a2l_filter_all",
        "a2l_filter_invalid",
        "a2l_filter_inmem",
        "a2l_tag_find_input",
        "a2l_tag_find_next",
        "a2l_page_prev_button",
        "a2l_page_next_button",
    )

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        app.current_a2l_path = a2l_path
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.load_selected_file(s19_path)
            await pilot.pause(0.25)
            app.action_show_screen("a2l")
            await pilot.pause(0.2)

            bar = app.query_one("#a2l_tags_filters")
            pane = app.query_one("#a2l_tags_pane")
            row2 = app.query_one("#a2l_filter_row_secondary")
            subrows = list(bar.query(".a2l-filter-subrow"))
            regions = {wid: app.query_one(f"#{wid}").region for wid in sec_ids}
            labels = {
                wid: str(app.query_one(f"#{wid}", Button).label)
                for wid in (
                    "a2l_filter_all",
                    "a2l_filter_invalid",
                    "a2l_filter_inmem",
                    "a2l_tag_find_next",
                    "a2l_page_prev_button",
                    "a2l_page_next_button",
                )
            }

            # Active -on pill vs -on:focus contrast (F-2)
            all_btn = app.query_one("#a2l_filter_all", Button)
            inv_btn = app.query_one("#a2l_filter_invalid", Button)
            app.set_focus(None)
            await pilot.pause(0.05)
            on_unfoc = (all_btn.styles.background.hex.lower(), all_btn.styles.color.hex.lower())
            off_unfoc = (inv_btn.styles.background.hex.lower(), inv_btn.styles.color.hex.lower())
            all_btn.focus()
            await pilot.pause(0.05)
            on_foc = (
                all_btn.styles.background.hex.lower(),
                all_btn.styles.color.hex.lower(),
                bool(all_btn.styles.text_style.underline),
            )
            prev_btn = app.query_one("#a2l_page_prev_button", Button)
            prev_btn.disabled = True
            await pilot.pause(0.05)
            prev_dis = (prev_btn.disabled, prev_btn.styles.background.hex.lower(), prev_btn.styles.text_opacity)
            prev_btn.disabled = False

            return {
                "bar_h": bar.region.height,
                "pane_w": pane.content_region.width,
                "pane_right": pane.content_region.right,
                "row2_scroll_x": row2.scroll_x,
                "row2_max_sx": row2.max_scroll_x,
                "subrows_hscroll": all(sr.allow_horizontal_scroll for sr in subrows),
                "regions": regions,
                "labels": labels,
                "on_unfoc": on_unfoc,
                "off_unfoc": off_unfoc,
                "on_foc": on_foc,
                "prev_dis": prev_dis,
            }

    r120 = asyncio.run(_probe((120, 34)))
    assert r120["bar_h"] <= 2, r120
    assert r120["pane_w"] == 66 and dict(r120["regions"])["a2l_tag_find_input"].width >= 8, r120  # type: ignore[arg-type,index]
    assert r120["row2_max_sx"] == 0 and r120["row2_scroll_x"] == 0, f"120x34 secondary row clipped: {r120}"
    for wid, reg in dict(r120["regions"]).items():  # type: ignore[arg-type]
        assert reg.area > 0 and reg.right <= int(r120["pane_right"]), (wid, reg, r120["pane_right"])
    assert r120["labels"] == {
        "a2l_filter_all": "All",
        "a2l_filter_invalid": "Invalid",
        "a2l_filter_inmem": "In-Memory",
        "a2l_tag_find_next": "Find next",
        "a2l_page_prev_button": "Page Prev",
        "a2l_page_next_button": "Page Next",
    }, r120["labels"]
    assert r120["on_unfoc"] != r120["off_unfoc"], r120
    assert r120["on_foc"][0] == "#91abec" and r120["on_foc"][0] != r120["on_unfoc"][0] and r120["on_foc"][2] is True, r120
    assert r120["prev_dis"][0] is True and r120["prev_dis"][1] == "#0f1525", r120

    r136 = asyncio.run(_probe((136, 48)))
    assert r136["bar_h"] <= 2 and r136["row2_max_sx"] == 0, r136
    assert dict(r136["regions"])["a2l_tag_find_input"].width >= 10, r136  # type: ignore[index]

    r80 = asyncio.run(_probe((80, 24)))
    assert r80["bar_h"] <= 2 and r80["subrows_hscroll"] is True, r80


# ---------------------------------------------------------------------------
# R-TB2.20 — Quiet 1-row idle #a2l_list_chips ribbon & resize adaptive hex
# ---------------------------------------------------------------------------


def test_r_tb2_20_a2l_quiet_idle_ribbon_and_resize_hex(tmp_path: Path) -> None:
    """R-TB2.20: In idle unfiltered All-mode text state, #a2l_list_chips folds to 1
    quiet line (height == 1); text filter, non-All mode, and LIST mode each expand
    the mode status line; resizing A2L Explorer 120x34 -> 250x40 -> 120x34 cleanly
    synchronizes #alt_hex_view between 49-cell 8B and 81-cell 16B rows."""
    from textual.widgets import Button, Input, Static

    s19_path, a2l_path = _write_inc6_s19_a2l(tmp_path)

    def _max_hex_w(app: S19TuiApp) -> int:
        txt = str(app.query_one("#alt_hex_view").render())
        rows = [ln for ln in txt.splitlines() if ln.startswith(("  0x", "> 0x"))]
        return max((cell_len(ln) for ln in rows), default=0)

    async def _probe() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        app.current_a2l_path = a2l_path
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app.load_selected_file(s19_path)
            await pilot.pause(0.25)
            app.action_show_screen("a2l")
            await pilot.pause(0.25)

            chips = app.query_one("#a2l_list_chips", Static)
            idle_lines = str(chips.render()).splitlines()
            idle_h = chips.region.height

            # Non-All mode with empty filter expands mode line
            app.query_one("#a2l_filter_inmem", Button).press()
            await pilot.pause(0.15)
            inmem_lines = str(chips.render()).splitlines()

            # Back to All + text filter expands mode line
            app.query_one("#a2l_filter_all", Button).press()
            await pilot.pause(0.1)
            box = app.query_one("#a2l_tags_filter_input", Input)
            box.value = "CAL"
            await pilot.pause(0.35)
            filtered_lines = str(chips.render()).splitlines()

            # LIST mode (2+ names) expands to 3 lines + #a2l_list_missing
            box.value = "CAL_ALPHA, CAL_BETA"
            await pilot.pause(0.35)
            list_lines = str(chips.render()).splitlines()

            # Clear filter back to idle -> returns to 1 line
            box.value = ""
            await pilot.pause(0.35)
            back_idle_lines = str(chips.render()).splitlines()

            # Resize A2L body 120x34 -> 250x40 -> 120x34
            hex_120 = _max_hex_w(app)
            await pilot.resize_terminal(250, 40)
            await pilot.pause(0.25)
            hex_250 = _max_hex_w(app)
            await pilot.resize_terminal(120, 34)
            await pilot.pause(0.25)
            hex_back = _max_hex_w(app)

            return {
                "idle_lines": idle_lines,
                "idle_h": idle_h,
                "inmem_lines": inmem_lines,
                "filtered_lines": filtered_lines,
                "list_lines": list_lines,
                "back_idle_lines": back_idle_lines,
                "hex_widths": (hex_120, hex_250, hex_back),
            }

    res = asyncio.run(_probe())
    assert len(list(res["idle_lines"])) == 1 and res["idle_h"] == 1, res  # type: ignore[arg-type]
    assert "no text filter" in list(res["idle_lines"])[0], res  # type: ignore[index]
    assert len(list(res["inmem_lines"])) == 2 and "mode In-memory" in list(res["inmem_lines"])[1], res  # type: ignore[arg-type,index]
    assert len(list(res["filtered_lines"])) == 2 and "mode All" in list(res["filtered_lines"])[1], res  # type: ignore[arg-type,index]
    assert len(list(res["list_lines"])) == 3 and "LIST" in list(res["list_lines"])[0], res  # type: ignore[arg-type,index]
    assert len(list(res["back_idle_lines"])) == 1, res  # type: ignore[arg-type]
    assert res["hex_widths"] == (49, 81, 49), res

    # Isolated unit guard for A2LExplorerBody.on_resize scheduling hex refresh (F-8)
    from types import SimpleNamespace
    from textual import events as _t_events
    from textual.geometry import Size as _TSize
    from s19_app.tui.a2l_label_list import A2LExplorerBody

    scheduled: list[object] = []

    class _StubBody(A2LExplorerBody):
        @property
        def size(self) -> _TSize:  # type: ignore[override]
            return _TSize(120, 30)

        @property
        def app(self):  # type: ignore[override]
            return SimpleNamespace(
                current_file=object(),
                _refresh_alt_hex_for_viewport=lambda: None,
                call_after_refresh=lambda fn: scheduled.append(fn),
                update_styles=lambda *_a, **_kw: None,
            )

    body = _StubBody(Static(), Static(), id="a2l_panes")
    body.on_resize(_t_events.Resize(_TSize(120, 30), _TSize(120, 30)))
    assert len(scheduled) == 1, f"A2LExplorerBody.on_resize did not schedule hex refresh: {scheduled}"


# ---------------------------------------------------------------------------
# R-TB2.21 — LabelListPasteModal responsive columns, zero border collision,
#            non-overlapping footer dock & focus cues
# ---------------------------------------------------------------------------


def test_r_tb2_21_label_list_paste_modal_responsive_and_keybar(tmp_path: Path) -> None:
    """R-TB2.21: LabelListPasteModal opens side-by-side at 120x34 with zero right-border
    collision and 1-row borderless #a2l_list_add (unfocused & focused), stacks vertically
    below 100 cols at 80x24, docks #a2l_list_buttons cleanly above #a2l_list_keybar
    with zero overlap, and shows visible focus deltas on both action buttons."""
    from textual.widgets import Button, Input, Static, TextArea

    from s19_app.tui.a2l_label_list import LabelListPasteModal

    s19_path, a2l_path = _write_inc6_s19_a2l(tmp_path)

    async def _probe() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        app.current_a2l_path = a2l_path
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app.load_selected_file(s19_path)
            await pilot.pause(0.25)
            app.action_show_screen("a2l")
            await pilot.pause(0.2)
            app.a2l_open_label_list()
            await pilot.pause(0.2)
            assert isinstance(app.screen, LabelListPasteModal)
            modal = app.screen
            # Seed several found + missing names to exercise preview & similar box (F-7)
            modal.query_one("#a2l_list_text", TextArea).text = (
                "CAL_ALPHA\nCAL_BETA\nMISS_1\nMISS_2\nMISS_3\nMISS_4\nMISS_5\nMISS_6\n"
            )
            await pilot.pause(0.35)
            await pilot.wait_for_scheduled_animations()
            await pilot.pause(0.2)

            dlg = modal.query_one("#a2l_list_dialog")
            left = modal.query_one(".a2l-list-left")
            right = modal.query_one(".a2l-list-right")
            add_inp = modal.query_one("#a2l_list_add", Input)
            similar = modal.query_one("#a2l_list_similar", Static)
            btns = modal.query_one("#a2l_list_buttons")
            kb = modal.query_one("#a2l_list_keybar", Static)
            apply_btn = modal.query_one("#a2l_list_apply", Button)
            cancel_btn = modal.query_one("#a2l_list_cancel", Button)

            # Check borderless 1-row #a2l_list_add both unfocused and focused (F-3)
            add_h_unfoc = add_inp.region.height
            add_inp.focus()
            await pilot.pause(0.05)
            add_h_foc = add_inp.region.height

            # Focus deltas on both action buttons (F-2)
            modal.set_focus(None)
            await pilot.pause(0.05)
            apply_unfoc = apply_btn.styles.background.hex.lower()
            cancel_unfoc = cancel_btn.styles.background.hex.lower()
            apply_btn.focus()
            await pilot.pause(0.05)
            apply_foc = (apply_btn.styles.background.hex.lower(), bool(apply_btn.styles.text_style.underline))
            cancel_btn.focus()
            await pilot.pause(0.05)
            cancel_foc = (cancel_btn.styles.background.hex.lower(), bool(cancel_btn.styles.text_style.underline))

            wide_snap = {
                "stacked": dlg.has_class("-stacked"),
                "dlg_in_screen": dlg.region.bottom <= 34 and dlg.region.right <= 120,
                "side_by_side": right.region.x >= left.region.right,
                "right_in_dlg": right.region.right <= dlg.content_region.right,
                "similar_h": similar.region.height,
                "similar_lines": len(str(similar.render()).splitlines()),
                "similar_overflow_y": similar.styles.overflow_y,
                "btns_above_kb": btns.region.bottom <= kb.region.y and not btns.region.overlaps(kb.region),
                "btns_h": btns.region.height,
                "kb_h": kb.region.height,
                "kb_text": str(kb.render()),
                "add_h": (add_h_unfoc, add_h_foc),
                "apply_h": apply_btn.region.height,
                "cancel_h": cancel_btn.region.height,
            }

            # Live resize to 80x24 (< 100 cols) -> must toggle -stacked vertically
            await pilot.resize_terminal(80, 24)
            await pilot.pause(0.2)
            narrow_snap = {
                "stacked": dlg.has_class("-stacked"),
                "dlg_in_screen": dlg.region.bottom <= 24 and dlg.region.right <= 80,
                "vert_stacked": right.region.y >= left.region.bottom,
                "btns_above_kb": btns.region.bottom <= kb.region.y and not btns.region.overlaps(kb.region),
            }

            # Resize back to 120x34 -> unstacks cleanly
            await pilot.resize_terminal(120, 34)
            await pilot.pause(0.15)
            restored_stacked = dlg.has_class("-stacked")

            return {
                "wide": wide_snap,
                "narrow": narrow_snap,
                "restored_stacked": restored_stacked,
                "apply_unfoc": apply_unfoc,
                "apply_foc": apply_foc,
                "cancel_unfoc": cancel_unfoc,
                "cancel_foc": cancel_foc,
            }

    async def _probe_frame0_80x24() -> tuple[bool, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        app.current_a2l_path = a2l_path
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(0.1)
            app.load_selected_file(s19_path)
            await pilot.pause(0.25)
            app.action_show_screen("a2l")
            await pilot.pause(0.2)
            app.a2l_open_label_list()
            await pilot.pause(0.2)
            assert isinstance(app.screen, LabelListPasteModal)
            dlg = app.screen.query_one("#a2l_list_dialog")
            left = app.screen.query_one(".a2l-list-left")
            right = app.screen.query_one(".a2l-list-right")
            return dlg.has_class("-stacked"), right.region.y >= left.region.bottom

    res = asyncio.run(_probe())
    w = dict(res["wide"])  # type: ignore[arg-type]
    n = dict(res["narrow"])  # type: ignore[arg-type]
    assert w["stacked"] is False and w["dlg_in_screen"] is True, w
    assert w["side_by_side"] is True and w["right_in_dlg"] is True, w
    assert int(w["similar_lines"]) >= 5 and int(w["similar_h"]) <= 4 and w["similar_overflow_y"] == "auto", w
    assert w["btns_above_kb"] is True and w["btns_h"] == 1 and w["kb_h"] == 1, w
    assert "Alt+F" in str(w["kb_text"]) and "Esc" in str(w["kb_text"]), w
    assert w["add_h"] == (1, 1) and w["apply_h"] == 1 and w["cancel_h"] == 1, w
    assert n["stacked"] is True and n["dlg_in_screen"] is True and n["vert_stacked"] is True, n
    assert n["btns_above_kb"] is True, n
    assert res["restored_stacked"] is False, res
    assert res["apply_foc"][0] == "#e9e9e9" and res["apply_foc"][0] != res["apply_unfoc"] and res["apply_foc"][1] is True, res
    assert res["cancel_foc"][0] == "#91abec" and res["cancel_foc"][0] != res["cancel_unfoc"] and res["cancel_foc"][1] is True, res
    f0_stacked, f0_vert = asyncio.run(_probe_frame0_80x24())
    assert f0_stacked is True and f0_vert is True, (f0_stacked, f0_vert)


# ---------------------------------------------------------------------------
# R-TB2.22 — CurveDescriptionScreen scrollable viewport, keyboard scroll,
#            C-17 title sanitization & clipping, non-overlapping footer dock
# ---------------------------------------------------------------------------


def test_r_tb2_22_curve_description_modal_scrollable_and_keybar(tmp_path: Path) -> None:
    """R-TB2.22: CurveDescriptionScreen caps height inside 80x24 and 120x34, sanitizes
    and clips hostile long tag titles (F-4), wraps #a2l_curve_desc_body in a keyboard-
    scrollable VerticalScroll with zero-shift :focus cue, docks compact Close cleanly
    above #a2l_curve_desc_keybar (F-1/F-2), and dismisses on Esc."""
    from textual.containers import VerticalScroll
    from textual.widgets import Button, Label, Static

    from s19_app.tui.a2l_describe import CurveDescriptionScreen

    hostile_name = "CURVE[bold red]\x1b\u202e" + ("LONG_TAG_" * 25)
    desc = {
        "name": hostile_name,
        "status": "ok",
        "kind": "CURVE",
        "address": 0x08001000,
        "unit": "rpm",
        "limits": (0.0, 1000.0),
        "conversion_type": "LINEAR",
        "compu_method_name": "CM_rpm",
        "compu_description": "engine speed \x1b[31m\u202eBIDI curve",
        "axes": [{"kind": "STD_AXIS", "max_axis_points": 40, "external": False}],
        "points": [
            {"x": i * 10, "y": float(i * 25), "x_raw": i, "y_raw": i, "x_note": None, "outside_limits": False}
            for i in range(40)
        ],
        "notes": [],
    }

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.push_screen(CurveDescriptionScreen(desc))
            await pilot.pause(0.15)
            modal = app.screen
            assert isinstance(modal, CurveDescriptionScreen)

            dlg = modal.query_one("#a2l_curve_desc_dialog")
            title_lbl = dlg.query_one(".modal-title", Label)
            scroll = modal.query_one("#a2l_curve_desc_scroll", VerticalScroll)
            body = modal.query_one("#a2l_curve_desc_body", Static)
            btns = modal.query_one("#a2l_curve_desc_buttons")
            close_btn = modal.query_one("#a2l_curve_desc_close", Button)
            kb = modal.query_one("#a2l_curve_desc_keybar", Static)

            title_plain = str(title_lbl.render())
            body_plain = str(body.render())
            # Keyboard scroll while #a2l_curve_desc_close holds initial focus (no double-scroll)
            y0 = scroll.scroll_y
            await pilot.press("down")
            await pilot.pause(0.05)
            y_down = scroll.scroll_y
            await pilot.press("pagedown")
            await pilot.pause(0.05)
            y_pgdn = scroll.scroll_y
            await pilot.press("pageup")
            await pilot.pause(0.05)
            y_pgup = scroll.scroll_y
            await pilot.press("up")
            await pilot.pause(0.05)
            y_up = scroll.scroll_y

            # Focus deltas on #a2l_curve_desc_close and #a2l_curve_desc_scroll (F-2)
            modal.set_focus(None)
            await pilot.pause(0.05)
            close_unfoc = close_btn.styles.background.hex.lower()
            scroll_unfoc = (scroll.styles.border_left[1].hex.lower(), scroll.styles.background.hex.lower())
            close_btn.focus()
            await pilot.pause(0.05)
            close_foc = (close_btn.styles.background.hex.lower(), bool(close_btn.styles.text_style.underline))
            scroll.focus()
            await pilot.pause(0.05)
            scroll_foc = (scroll.styles.border_left[1].hex.lower(), scroll.styles.background.hex.lower())

            # Scroll-focused single-step down/down/up (F-7: verify zero double-scroll)
            scroll.scroll_home(animate=False)
            await pilot.pause(0.05)
            sf0 = scroll.scroll_y
            await pilot.press("down")
            await pilot.pause(0.05)
            sf1 = scroll.scroll_y
            await pilot.press("down")
            await pilot.pause(0.05)
            sf2 = scroll.scroll_y
            await pilot.press("up")
            await pilot.pause(0.05)
            sf3 = scroll.scroll_y

            snap = {
                "dlg_in_screen": dlg.region.bottom <= size[1] and dlg.region.right <= size[0],
                "title_plain": title_plain,
                "body_plain": body_plain,
                "title_w": title_lbl.region.width,
                "dlg_inner_w": dlg.content_region.width,
                "title_h": title_lbl.region.height,
                "body_in_scroll": scroll in body.ancestors,
                "max_scroll_y": scroll.max_scroll_y,
                "scroll_trace": (y0, y_down, y_pgdn, y_pgup, y_up),
                "scroll_focused_trace": (sf0, sf1, sf2, sf3),
                "btns_above_kb": btns.region.bottom <= kb.region.y and not btns.region.overlaps(kb.region),
                "scroll_above_btns": not scroll.region.overlaps(btns.region),
                "close_h": close_btn.region.height,
                "kb_h": kb.region.height,
                "kb_text": str(kb.render()),
                "close_unfoc": close_unfoc,
                "close_foc": close_foc,
                "scroll_unfoc": scroll_unfoc,
                "scroll_foc": scroll_foc,
            }

            # Esc dismisses modal cleanly
            await pilot.press("escape")
            await pilot.pause(0.1)
            snap["dismissed_esc"] = not isinstance(app.screen, CurveDescriptionScreen)

            # Re-open and verify Close button press dismissal (F-7)
            app.push_screen(CurveDescriptionScreen(desc))
            await pilot.pause(0.15)
            assert isinstance(app.screen, CurveDescriptionScreen)
            app.screen.query_one("#a2l_curve_desc_close", Button).press()
            await pilot.pause(0.1)
            snap["dismissed_close"] = not isinstance(app.screen, CurveDescriptionScreen)
            return snap

    for sz in ((80, 24), (120, 34)):
        res = asyncio.run(_probe(sz))
        assert res["dlg_in_screen"] is True, (sz, res)
        assert "\x1b" not in str(res["title_plain"]) and "\u202e" not in str(res["title_plain"]), (sz, res)
        assert "\x1b" not in str(res["body_plain"]) and "\u202e" not in str(res["body_plain"]), (sz, res)
        assert "[bold red]" in str(res["title_plain"]), (sz, res)
        assert int(res["title_w"]) <= int(res["dlg_inner_w"]) and res["title_h"] == 1, (sz, res)
        assert res["body_in_scroll"] is True and float(res["max_scroll_y"]) > 0, (sz, res)
        y0, y_down, y_pgdn, y_pgup, y_up = res["scroll_trace"]  # type: ignore[misc]
        assert y0 == 0 and y_down == 1 and y_pgdn > y_down and y_pgup < y_pgdn and y_up < y_down, (sz, res)
        assert res["scroll_focused_trace"] == (0.0, 1.0, 2.0, 1.0), (sz, res)
        assert res["btns_above_kb"] is True and res["scroll_above_btns"] is True, (sz, res)
        assert res["close_h"] == 1 and res["kb_h"] == 1 and "Esc" in str(res["kb_text"]), (sz, res)
        assert res["close_foc"][0] == "#e9e9e9" and res["close_foc"][0] != res["close_unfoc"] and res["close_foc"][1] is True, (sz, res)
        assert res["scroll_foc"] != res["scroll_unfoc"] and res["scroll_foc"][0] == "#91abec", (sz, res)
        assert res["dismissed_esc"] is True and res["dismissed_close"] is True, (sz, res)
