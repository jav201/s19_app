"""TUI Design 0.8.0 Batch 2 — Core Inspection Surfaces acceptance & regression guards.

Covers requirements R-TB2.1 .. R-TB2.* across:
  - Inc 1: MAC View 80x24 rescue, adaptive 8/16-byte hex renderer & resize/switch refresh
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
