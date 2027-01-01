"""Acceptance tests for TUI Design 0.8.0 Batch 4 (Verification, Flows & Export).

Covers US-TB4-1..6 (R-TB4.1..*).
"""
from __future__ import annotations

import asyncio
import re
import subprocess
import sys
from pathlib import Path

from rich.cells import cell_len
from rich.style import Style
from textual.containers import Vertical
from textual.widgets import Button, Select, Static

from s19_app.tui.app import S19TuiApp

REPO_ROOT = Path(__file__).resolve().parents[1]
STYLES_PATH = REPO_ROOT / "s19_app" / "tui" / "styles.tcss"
_RAW_HEX_RE = re.compile(r"#[0-9a-fA-F]{6}\b")


def _wcag_contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    def _lum(h: str) -> float:
        r, g, b = (int(h[i : i + 2], 16) / 255.0 for i in (1, 3, 5))

        def _lin(c: float) -> float:
            return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

        return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)

    l1, l2 = sorted((_lum(fg_hex), _lum(bg_hex)))
    return (l2 + 0.05) / (l1 + 0.05)


def _find_css_raw_hexes(css_text: str) -> list[tuple[int, str]]:
    """Return (line_no, hex) for any raw #RRGGBB outside /* ... */ comments."""
    out: list[tuple[int, str]] = []
    in_comment = False
    for idx, raw_line in enumerate(css_text.splitlines(), 1):
        line = raw_line
        cleaned = []
        i = 0
        while i < len(line):
            if in_comment:
                end = line.find("*/", i)
                if end == -1:
                    break
                in_comment = False
                i = end + 2
            else:
                start = line.find("/*", i)
                if start == -1:
                    cleaned.append(line[i:])
                    break
                cleaned.append(line[i:start])
                in_comment = True
                i = start + 2
        code_part = "".join(cleaned)
        for m in _RAW_HEX_RE.findall(code_part):
            out.append((idx, m))
    return out


# ---------------------------------------------------------------------------
# Batch 4, Increment 1 (US-TB4-1, R-TB4.1..4)
# ---------------------------------------------------------------------------


def _build_sje_demo_loaded(tmp_path: Path):
    """Build a 3-segment S19 image with unequal sizes (34B, 16B, 32B) across 0x80010000..0x80010140."""
    import struct

    from s19_app.core import S19File
    from s19_app.tui.services.load_service import build_loaded_s19

    def _s3(addr: int, data: bytes) -> str:
        body = bytes([len(data) + 5]) + struct.pack(">I", addr) + data
        return "S3" + body.hex().upper() + f"{(~sum(body)) & 0xFF:02X}"

    lines = ["S00600004844521B"]
    # 34B at 0x80010000..0x80010022
    lines.append(_s3(0x80010000, bytes([0x11] * 16)))
    lines.append(_s3(0x80010010, bytes([0x22] * 16)))
    lines.append(_s3(0x80010020, bytes([0x33] * 2)))
    # 16B at 0x80010080..0x80010090
    lines.append(_s3(0x80010080, bytes([0x44] * 16)))
    # 32B at 0x80010120..0x80010140
    lines.append(_s3(0x80010120, bytes([0x55] * 16)))
    lines.append(_s3(0x80010130, bytes([0x66] * 16)))
    lines.append("S7058001000079")
    s19_path = tmp_path / "sje_demo.s19"
    s19_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return build_loaded_s19(s19_path, S19File(str(s19_path)), None, None)


def test_r_tb4_1_python_hex_centralization_and_aa_contrast(tmp_path: Path) -> None:
    """R-TB4.1: PATCH_TEAL, SJE_FILL (#8b94a8), and SJE_CTX (#6b7fa8) live in insight_style.py;
    segment_split_view.py and flow_screens.py carry 0 raw #RRGGBB literals; SJE fill/ctx glyphs
    and live SelectCurrent .arrow pass >= 4.5:1 WCAG AA contrast; calm_dark_tokens() keeps 18 keys."""
    from s19_app.tui import flow_screens, insight_style, segment_split_view

    patch_teal = getattr(insight_style, "PATCH_TEAL", None)
    sje_fill = getattr(insight_style, "SJE_FILL", None)
    sje_ctx = getattr(insight_style, "SJE_CTX", None)
    assert patch_teal == "#56e0d6", patch_teal
    assert sje_fill == "#8b94a8", sje_fill
    assert sje_ctx == "#6b7fa8", sje_ctx
    assert len(insight_style.calm_dark_tokens()) == 18

    # Zero raw hex literals anywhere in segment_split_view.py or flow_screens.py
    for rel in ("s19_app/tui/segment_split_view.py", "s19_app/tui/flow_screens.py"):
        hits = _RAW_HEX_RE.findall((REPO_ROOT / rel).read_text(encoding="utf-8"))
        assert hits == [], f"raw hex literals still in {rel}: {hits}"

    assert flow_screens._KIND_LOOK[flow_screens.BLOCK_PATCH][2] == patch_teal
    assert segment_split_view.BAND_STYLES["fill"] == Style(color=sje_fill)
    assert segment_split_view.BAND_STYLES["ctx"] == Style(color=sje_ctx)
    assert _wcag_contrast_ratio(sje_fill, "#0f1525") >= 5.9
    assert _wcag_contrast_ratio(sje_ctx, "#0f1525") >= 4.5

    # Live SelectCurrent .arrow rendered color on $odd-row (#131a2c) >= 4.5:1 AA
    async def _probe_arrow() -> tuple[str, float]:
        app = S19TuiApp(base_dir=tmp_path / "arrow")
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            sel = app.query(Select).first()
            arrow = sel.query_one("SelectCurrent .arrow")
            fg = arrow.styles.color.hex.lower()
            alpha = arrow.styles.color.a
            return fg, alpha

    arrow_hex, arrow_alpha = asyncio.run(_probe_arrow())
    assert arrow_alpha == 1.0, (arrow_hex, arrow_alpha)
    assert arrow_hex == "#969aad", arrow_hex
    assert _wcag_contrast_ratio(arrow_hex, "#131a2c") >= 6.0


def test_r_tb4_2_sje_ruler_and_shared_scale_gantt(tmp_path: Path) -> None:
    """R-TB4.2: ruler_text renders both start and end addresses at narrow width 26 (80x24)
    without dropping the right end address (and guards >32-bit midpoints); gantt_text projects
    unequal 34B/16B/32B split files onto shared [band_lo, band_hi) with unlit '·' track,
    strictly increasing start offsets, proportional bar widths, verbatim empty-file text at 54,
    fallback when span_lo is None or join=concat, and zero overflow across widths 36/54/86."""
    from s19_app.tui.segment_split_view import (
        Block,
        OutFile,
        Plan,
        SegRow,
        build_plan,
        gantt_text,
        ruler_text,
    )

    # Narrow 80x24 ruler (width 26) must show BOTH start and end addresses
    r26 = ruler_text(0x80010000, 0x80010140, 26).plain
    assert r26.startswith("0x80010000") and r26.rstrip().endswith("0x8001013F"), repr(r26)
    assert len(r26) <= 26, (len(r26), repr(r26))

    # Wide ruler retains midpoint + ends; >32-bit narrow midpoint guard never drops end
    r54 = ruler_text(0x80010000, 0x80010140, 54).plain
    assert r54.startswith("0x80010000") and "0x800100A0" in r54 and r54.rstrip().endswith("0x8001013F"), repr(r54)
    r_big = ruler_text(0x100000000, 0x100001000, 34).plain
    assert r_big.startswith("0x100000000") and r_big.rstrip().endswith("0x100000FFF"), repr(r_big)
    assert len(r_big) <= 34, (len(r_big), repr(r_big))

    # Shared-scale Gantt over unequal 34B, 16B, 32B split segments
    loaded = _build_sje_demo_loaded(tmp_path)
    rows = [SegRow(f"range_{i:02d}", "ranges", s, e - s) for i, (s, e) in enumerate(loaded.ranges)]
    plan = build_plan(
        rows, {0, 1, 2}, list(loaded.ranges), loaded.mem_map,
        mode="split", gap="skip", stem="demo", ext="s19",
    )
    assert len(plan.files) == 3
    for idx, (s, e) in enumerate(loaded.ranges):
        assert getattr(plan.files[idx], "span_lo", None) == s
        assert getattr(plan.files[idx], "span_hi", None) == e

    for width in (36, 54, 86):
        g = gantt_text(plan, width).plain
        lines = g.splitlines()
        assert len(lines) == 3, (width, lines)
        assert all(cell_len(ln) <= width for ln in lines), (width, [(cell_len(ln), ln) for ln in lines])
        # Each row contains unlit '·' track outside its own span and '▓' data inside
        assert all("·" in ln and "▓" in ln for ln in lines), (width, lines)
        starts = [ln.index("▓") for ln in lines]
        assert starts[0] < starts[1] < starts[2], f"width={width}: waterfall offsets not monotonic {starts}: {lines}"
        counts = [ln.count("▓") for ln in lines]
        if width >= 54:
            # 34B and 32B must draw strictly more cells than 16B
            assert counts[0] > counts[1] and counts[2] > counts[1], (width, counts, lines)

    # Empty-file verbatim contract at width=54 and compact non-overflow at width=36/48/50/8 + legacy 6-arg OutFile
    legacy_empty = OutFile("demo_empty.s19", [], 0, 0, 0, True)
    legacy_nonempty = OutFile("demo_legacy.s19", [Block("data", 16)], 16, 0, 0, False)
    mixed_plan = Plan(
        [legacy_empty, legacy_nonempty], [Block("data", 16)],
        0x1000, 0x1010, 16, 16, 0, 0, 1, True, False, False,
    )
    g_emp54 = gantt_text(mixed_plan, 54).plain.splitlines()
    assert "∅ empty — 0 B of source in span" in g_emp54[0], g_emp54
    assert all(cell_len(ln) <= 54 for ln in g_emp54), g_emp54
    for odd_w in (8, 36, 48, 50):
        g_odd = gantt_text(mixed_plan, odd_w).plain.splitlines()
        assert all(cell_len(ln) <= odd_w for ln in g_odd), (odd_w, g_odd)

    # Non-address-preserving join=concat plan falls back cleanly without ctx projection
    concat_plan = build_plan(
        rows, {0, 1, 2}, list(loaded.ranges), loaded.mem_map,
        mode="join", gap="concat", stem="demo", ext="s19",
    )
    assert concat_plan.address_preserving is False
    g_cat = gantt_text(concat_plan, 54).plain.splitlines()
    assert len(g_cat) == 1 and cell_len(g_cat[0]) <= 54 and "▓" in g_cat[0] and "·" not in g_cat[0], g_cat

    # Multi-island split file with len(f.blocks) > band_w collapses cleanly without overflow
    many_blocks = [Block("data" if i % 2 == 0 else "fill", 4) for i in range(20)]
    island_file = OutFile(
        "demo_islands.s19", many_blocks, 40, 40, 0, False,
        span_lo=0x80010040, span_hi=0x80010090,
    )
    island_plan = Plan(
        [island_file], [Block("ctx", 64), *many_blocks, Block("ctx", 64)],
        0x80010000, 0x800100D0, 40, 80, 40, 0, 0, True, False, False,
    )
    g_isl = gantt_text(island_plan, 36).plain.splitlines()
    assert len(g_isl) == 1 and cell_len(g_isl[0]) <= 36 and "·" in g_isl[0] and "▓" in g_isl[0], g_isl


def test_r_tb4_3_sje_focusable_interactive_chips(tmp_path: Path) -> None:
    """R-TB4.3: #sje_tabs, #sje_mode, #sje_gap, #sje_fmt, #sje_dest are focusable _ChipRow(Static)
    widgets preserving exact chassis DOM order, showing inline [t]/[m]/[g]/[p]/[f]/[d] hints
    unclipped at 80x24 & 120x34, firing primary & secondary ([a]ll/[n]one/[p] PAD) actions on
    click and Enter/Space, displaying visible :focus bg delta, and obeying hidden-window guard."""
    from s19_app.tui.segment_split_view import SplitJoinWindow, _chips_tabs

    # Non-compact 2-digit counts must fit <= 58 cols without clipping [n]one (E5 F-9)
    wide_tabs = _chips_tabs(False, "ranges", {"a2l": 99, "ranges": 99, "manual": 99}).plain
    assert cell_len(wide_tabs) <= 58 and "[t]" in wide_tabs and "[n]one" in wide_tabs, repr(wide_tabs)

    async def _probe(size: tuple[int, int] = (80, 24)) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"chips_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.current_file = _build_sje_demo_loaded(tmp_path)
            await pilot.pause(0.08)
            app.action_open_split_join_export()
            await pilot.pause(0.15)
            win = app.query_one("#screen_split_join", SplitJoinWindow)

            left_ids = [w.id for w in win.query_one("#sje_left").children]
            chip_ids = ("sje_tabs", "sje_mode", "sje_gap", "sje_fmt", "sje_dest")
            chip_focusable = {cid: bool(win.query_one(f"#{cid}").can_focus) for cid in chip_ids}
            naming_focusable = bool(win.query_one("#sje_naming").can_focus)

            # Check inline hints at 80x24 (all unclipped <= width)
            win.action_cycle_gap()  # enter fill mode so [p] PAD is visible
            await pilot.pause(0.08)
            chip_texts_80 = {
                cid: (
                    str(win.query_one(f"#{cid}", Static).render()),
                    win.query_one(f"#{cid}").content_size.width,
                )
                for cid in chip_ids
            }

            # Focus delta check on #sje_mode
            app.set_focus(None)
            await pilot.pause(0.04)
            mode_w = win.query_one("#sje_mode")
            bg_unfoc = mode_w.styles.background.hex.lower()
            mode_w.focus()
            await pilot.pause(0.04)
            bg_foc = mode_w.styles.background.hex.lower()

            # Enter & real Pilot Space on focused #sje_mode toggle mode through Textual's
            # live dispatch order without invoking SplitJoinWindow's Binding("space", "toggle_row");
            # also verify visible Space sets both _stop_propagation and _no_default_action (E3 F-2, E5 Claude F-2)
            from textual import events as tx_events

            sel_before = set(win._sel[win._tab])
            mode_before = win._mode
            await pilot.press("enter")
            await pilot.pause(0.06)
            mode_after_enter = win._mode
            await pilot.press("space")
            await pilot.pause(0.06)
            mode_after_pilot_space = win._mode
            sel_after_pilot_space = set(win._sel[win._tab])
            ev_vis_space = tx_events.Key("space", " ")
            mode_w.on_key(ev_vis_space)
            vis_space_flags = (bool(ev_vis_space._stop_propagation), bool(ev_vis_space._no_default_action))
            mode_after_space = win._mode
            sel_after_space = set(win._sel[win._tab])
            # Restore mode to mode_before so downstream click toggle stays deterministic
            if win._mode != mode_before:
                win.action_toggle_mode()
                await pilot.pause(0.04)

            # Real Pilot Enter on focused #sje_tabs cycles active tab cleanly (E5 Claude F-2)
            tabs_w = win.query_one("#sje_tabs")
            tab_before = win._tab
            tabs_w.focus()
            await pilot.pause(0.04)
            await pilot.press("enter")
            await pilot.pause(0.06)
            tab_after_enter = win._tab
            while win._tab != tab_before:
                win.action_cycle_tab()
            await pilot.pause(0.04)

            # Primary-area click on #sje_mode toggles mode (E5 F-8)
            mode_pre_click = win._mode
            await pilot.click("#sje_mode", offset=(2, 0))
            await pilot.pause(0.06)
            mode_post_primary_click = win._mode
            await pilot.click("#sje_mode", offset=(2, 0))
            await pilot.pause(0.06)

            # Click secondary zones: [a]ll, [n]one on #sje_tabs, and [p] PAD on #sje_gap
            tabs_w = win.query_one("#sje_tabs")
            tabs_plain = str(tabs_w.render())
            all_x = tabs_plain.index("[a]ll") + 1
            await pilot.click("#sje_tabs", offset=(all_x, 0))
            await pilot.pause(0.06)
            sel_after_all = set(win._sel[win._tab])
            none_x = str(tabs_w.render()).index("[n]one") + 1
            await pilot.click("#sje_tabs", offset=(none_x, 0))
            await pilot.pause(0.06)
            sel_after_none = set(win._sel[win._tab])

            # Switch gap to fill and click on [p] PAD tail zone
            if win._gap != "fill":
                win.action_cycle_gap()
                await pilot.pause(0.06)
            gap_w = win.query_one("#sje_gap")
            gap_plain = str(gap_w.render())
            pad_before = win._pad_int
            pad_x = gap_plain.index("[p]") + 1
            await pilot.click("#sje_gap", offset=(pad_x, 0))
            await pilot.pause(0.06)
            pad_after = win._pad_int
            gap_after_pad_click = win._gap

            # SR2-1 hidden-window guard: while hidden, on_key AND on_click neither run nor
            # swallow events, and direct _invoke is a no-op (E3 F-2, E5 F-8)
            win.add_class("hidden")
            mode_hidden_before = win._mode
            ev_hidden = tx_events.Key("enter", "\r")
            mode_w.on_key(ev_hidden)
            hidden_key_stopped = bool(
                ev_hidden._stop_propagation or ev_hidden._no_default_action
            )
            ev_click_hidden = tx_events.Click(
                mode_w, 2, 0, 0, 0, 2, 0, 1, False, False, False, 1
            )
            mode_w.on_click(ev_click_hidden)
            hidden_click_stopped = bool(
                ev_click_hidden._stop_propagation or ev_click_hidden._no_default_action
            )
            mode_w._invoke("action_toggle_mode")
            mode_hidden_after = win._mode
            win.remove_class("hidden")

            return {
                "left_ids": left_ids,
                "chip_focusable": chip_focusable,
                "naming_focusable": naming_focusable,
                "chip_texts_80": chip_texts_80,
                "bg_unfoc": bg_unfoc,
                "bg_foc": bg_foc,
                "mode_before": mode_before,
                "mode_after_enter": mode_after_enter,
                "mode_after_pilot_space": mode_after_pilot_space,
                "sel_after_pilot_space": sel_after_pilot_space,
                "mode_after_space": mode_after_space,
                "tab_before": tab_before,
                "tab_after_enter": tab_after_enter,
                "vis_space_flags": vis_space_flags,
                "mode_pre_click": mode_pre_click,
                "mode_post_primary_click": mode_post_primary_click,
                "sel_before": sel_before,
                "sel_after_space": sel_after_space,
                "sel_after_all": sel_after_all,
                "sel_after_none": sel_after_none,
                "pad_before": pad_before,
                "pad_after": pad_after,
                "gap_after_pad_click": gap_after_pad_click,
                "mode_hidden_before": mode_hidden_before,
                "mode_hidden_after": mode_hidden_after,
                "hidden_key_stopped": hidden_key_stopped,
                "hidden_click_stopped": hidden_click_stopped,
            }

    for sz in ((80, 24), (120, 34)):
        res = asyncio.run(_probe(sz))
        assert res["left_ids"] == [
            "sje_tabs", "sje_table", "sje_manual", "sje_mode",
            "sje_gap", "sje_fmt", "sje_dest", "sje_naming",
        ], (sz, res["left_ids"])
        assert all(res["chip_focusable"].values()), (sz, res["chip_focusable"])  # type: ignore[union-attr]
        assert res["naming_focusable"] is False, (sz, res)
        texts = res["chip_texts_80"]
        assert isinstance(texts, dict)
        for cid, token in (
            ("sje_tabs", "[t]"),
            ("sje_tabs", "[a]ll"),
            ("sje_tabs", "[n]one"),
            ("sje_mode", "[m]"),
            ("sje_gap", "[g]"),
            ("sje_gap", "[p]"),
            ("sje_fmt", "[f]"),
            ("sje_dest", "[d]"),
        ):
            txt, cw = texts[cid]
            assert token in txt, (sz, cid, token, txt)
            assert cell_len(txt) <= cw and "…" not in txt, (sz, cid, cell_len(txt), cw, txt)
        assert res["bg_foc"] != res["bg_unfoc"], (sz, res)
        assert res["mode_after_enter"] != res["mode_before"], (sz, res)
        assert res["mode_after_pilot_space"] == res["mode_before"], (sz, res)
        assert res["sel_after_pilot_space"] == res["sel_before"], (sz, res)
        assert res["mode_after_space"] != res["mode_after_pilot_space"], (sz, res)
        assert res["tab_after_enter"] != res["tab_before"], (sz, res)
        assert res["vis_space_flags"] == (True, True), (sz, res)
        assert res["mode_post_primary_click"] != res["mode_pre_click"], (sz, res)
        assert res["sel_after_space"] == res["sel_before"], (sz, res)
        assert res["sel_after_all"] == {0, 1, 2} and res["sel_after_none"] == set(), (sz, res)
        assert res["pad_after"] != res["pad_before"] and res["gap_after_pad_click"] == "fill", (sz, res)
        assert res["mode_hidden_after"] == res["mode_hidden_before"], (sz, res)
        assert res["hidden_key_stopped"] is False and res["hidden_click_stopped"] is False, (sz, res)


def test_r_tb4_4_sje_padding_narrow_summary_and_xwide(tmp_path: Path) -> None:
    """R-TB4.4: #sje_stats preserves padding.left == 1 across all 4 sizes; #sje_summary stays
    visible (1 line, unclipped) with #sje_export in viewport at 80x24 (initial & dynamic resize);
    #sje_right stays exact 58 cols at 160x48 and expands proportionally (76..92) at 200x44;
    styles.tcss has 0 raw hexes and repo-wide tui_lint --strict passes 0E/0W."""
    from s19_app.tui.segment_split_view import SplitJoinWindow

    async def _probe(size: tuple[int, int], *, resize_to: tuple[int, int] | None = None) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"sje4_{size[0]}x{size[1]}_{bool(resize_to)}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.current_file = _build_sje_demo_loaded(tmp_path)
            await pilot.pause(0.08)
            app.action_open_split_join_export()
            await pilot.pause(0.15)
            win = app.query_one("#screen_split_join", SplitJoinWindow)
            win.action_select_all()
            await pilot.pause(0.1)
            if resize_to is not None:
                await pilot.resize_terminal(*resize_to)
                await pilot.pause(0.18)
                size = resize_to
            right = win.query_one("#sje_right", Vertical)
            stats = win.query_one("#sje_stats", Static)
            summary = win.query_one("#sje_summary", Static)
            exp = win.query_one("#sje_export", Button)
            sum_plain = str(summary.render())
            return {
                "size": size,
                "narrow": win.has_class("narrow"),
                "wide": win.has_class("wide"),
                "xwide": win.has_class("-xwide"),
                "right_w": right.region.width,
                "stats_pad_left": stats.styles.padding.left,
                "stats_pad_right": stats.styles.padding.right,
                "sum_display": bool(summary.display),
                "sum_h": summary.region.height,
                "sum_w": summary.content_size.width,
                "sum_plain": sum_plain,
                "exp_bottom": exp.region.bottom,
            }

    for sz in ((80, 24), (104, 30), (120, 34), (160, 48), (200, 44)):
        r = asyncio.run(_probe(sz))
        assert r["stats_pad_left"] == 1 and r["stats_pad_right"] == 1, r
        if sz == (80, 24):
            assert r["narrow"] is True and r["xwide"] is False, r
            assert r["sum_display"] is True and r["sum_h"] == 1 and str(r["sum_plain"]).strip(), r
            assert cell_len(str(r["sum_plain"])) <= int(r["sum_w"]), r
            assert int(r["exp_bottom"]) <= 24, r
        elif sz == (160, 48):
            assert r["wide"] is True and r["xwide"] is False and r["right_w"] == 58, r
        elif sz == (200, 44):
            assert r["wide"] is True and r["xwide"] is True and 76 <= int(r["right_w"]) <= 92, r

    # Dynamic 120x34 -> 80x24 and 80x24 -> 120x34 resizes sync summary cleanly (E3 F-6, E5 F-8)
    dyn = asyncio.run(_probe((120, 34), resize_to=(80, 24)))
    assert dyn["narrow"] is True and dyn["sum_display"] is True and dyn["sum_h"] == 1, dyn
    assert cell_len(str(dyn["sum_plain"])) <= int(dyn["sum_w"]), dyn

    dyn_up = asyncio.run(_probe((80, 24), resize_to=(120, 34)))
    assert dyn_up["narrow"] is False and dyn_up["wide"] is True and dyn_up["sum_display"] is True, dyn_up
    assert 30 < cell_len(str(dyn_up["sum_plain"])) <= int(dyn_up["sum_w"]), dyn_up

    # Zero raw hexes in styles.tcss + fail-loud local tui_lint --strict check (CI-safe only if CI=true & skill dir absent)
    import os

    css_text = STYLES_PATH.read_text(encoding="utf-8")
    assert _find_css_raw_hexes(css_text) == []
    b4_tail = css_text.split("TUI Design 0.8.0 Batch 4", 1)[1]
    assert "light" not in b4_tail.lower(), "Batch 4 CSS must contain zero 'light' tokens"
    assert ".patch-chip" not in b4_tail, "Batch 4 CSS must not add .patch-chip selectors"
    lint_script = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"
    if lint_script.is_file() or not os.environ.get("CI"):
        assert lint_script.is_file(), f"strict tui_lint.py missing at {lint_script}"
        proc = subprocess.run(
            [sys.executable, "-B", str(lint_script), "--strict", str(REPO_ROOT / "s19_app" / "tui")],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr


# ---------------------------------------------------------------------------
# Batch 4, Increment 2 (US-TB4-2, R-TB4.5..8)
# ---------------------------------------------------------------------------


def test_r_tb4_5_check_editor_narrow_rescue_and_zero_clip(tmp_path: Path) -> None:
    """R-TB4.5: Check Editor <108c compact picker & <92c stacked layout keep all controls unclipped."""
    from textual.widgets import DataTable

    from tests.b97_fixtures import CE_IDS_9C7BEAF, DEMO_A2L, open_check_editor
    from tests.b97_probes import is_displayed, settle

    picker_ctrl_ids = (
        "check_param_page_prev_button",
        "check_param_page_label",
        "check_param_page_next_button",
        "check_param_include_button",
        "check_param_bulk_button",
    )
    dock_ids = (
        "check_validate_button",
        "check_write_button",
        "check_report_button",
        "check_apply_ghost",
        "check_fields_count",
    )

    async def _drive() -> dict:
        out: dict = {}
        # 1) 80x24 stacked + narrow rescue
        app80 = S19TuiApp(base_dir=tmp_path / "w80")
        async with app80.run_test(size=(80, 24)) as pilot:
            panel = await open_check_editor(app80, pilot, a2l=DEMO_A2L)
            await settle(pilot, 6)
            left = panel.query_one("#check_left_column")
            right = panel.query_one("#check_right_column")
            ids = {panel.id} | {w.id for w in panel.query("*") if w.id}
            applies = [b.id for b in panel.query(Button) if b.id and "apply" in b.id.lower()]
            hints = [w for w in panel.query(".ce-hint")]
            out["80"] = {
                "size": (panel.outer_size.width, panel.outer_size.height),
                "classes": (
                    panel.has_class("-stacked"),
                    panel.has_class("-narrow"),
                    panel.has_class("-hide-apply-hint"),
                ),
                "left": left.region,
                "right": right.region,
                "left_content": left.content_region,
                "panel_region": panel.region,
                "max_scroll_y": panel.max_scroll_y,
                "picker_contained": {
                    cid: left.content_region.contains_region(panel.query_one(f"#{cid}").region)
                    for cid in picker_ctrl_ids
                },
                "picker_labels": {
                    cid: str(panel.query_one(f"#{cid}", Button).label)
                    for cid in (
                        "check_param_page_prev_button",
                        "check_param_page_next_button",
                        "check_param_include_button",
                        "check_param_bulk_button",
                    )
                },
                "hint_displayed": [is_displayed(h) for h in hints],
                "dock_contained": {
                    did: panel.region.contains_region(panel.query_one(f"#{did}").region)
                    for did in dock_ids
                },
                "ghost_text": panel.query_one("#check_apply_ghost", Static).render().plain,
                "missing_ce_ids": sorted(CE_IDS_9C7BEAF - ids),
                "applies": applies,
                "table_rows": panel.query_one("#check_param_table", DataTable).row_count,
            }

        # 2) 104x30 compact side-by-side rescue
        app104 = S19TuiApp(base_dir=tmp_path / "w104")
        async with app104.run_test(size=(104, 30)) as pilot:
            panel = await open_check_editor(app104, pilot, a2l=DEMO_A2L)
            await settle(pilot, 6)
            left = panel.query_one("#check_left_column")
            right = panel.query_one("#check_right_column")
            hints = [w for w in panel.query(".ce-hint")]
            out["104"] = {
                "size": (panel.outer_size.width, panel.outer_size.height),
                "classes": (
                    panel.has_class("-stacked"),
                    panel.has_class("-narrow"),
                    panel.has_class("-hide-apply-hint"),
                ),
                "left": left.region,
                "right": right.region,
                "picker_contained": {
                    cid: left.content_region.contains_region(panel.query_one(f"#{cid}").region)
                    for cid in picker_ctrl_ids
                },
                "picker_labels": {
                    cid: str(panel.query_one(f"#{cid}", Button).label)
                    for cid in (
                        "check_param_page_prev_button",
                        "check_param_page_next_button",
                        "check_param_include_button",
                        "check_param_bulk_button",
                    )
                },
                "hint_displayed": [is_displayed(h) for h in hints],
                "dock_contained": {
                    did: panel.region.contains_region(panel.query_one(f"#{did}").region)
                    for did in dock_ids
                },
                "ghost_text": panel.query_one("#check_apply_ghost", Static).render().plain,
            }

        # 3) Dynamic resize round-trip 120x34 -> 80x24 -> 120x34 + Patch Editor isolation
        app_rt = S19TuiApp(base_dir=tmp_path / "wrt")
        async with app_rt.run_test(size=(120, 34)) as pilot:
            panel = await open_check_editor(app_rt, pilot, a2l=DEMO_A2L)
            await settle(pilot, 6)

            def _snap() -> dict:
                left = panel.query_one("#check_left_column")
                right = panel.query_one("#check_right_column")
                hints = [w for w in panel.query(".ce-hint")]
                return {
                    "classes": (
                        panel.has_class("-stacked"),
                        panel.has_class("-narrow"),
                        panel.has_class("-hide-apply-hint"),
                    ),
                    "stacked_geom": right.region.y >= left.region.bottom,
                    "include_label": str(panel.query_one("#check_param_include_button", Button).label),
                    "prev_label": str(panel.query_one("#check_param_page_prev_button", Button).label),
                    "next_label": str(panel.query_one("#check_param_page_next_button", Button).label),
                    "hint_displayed": [is_displayed(h) for h in hints],
                    "ghost_text": panel.query_one("#check_apply_ghost", Static).render().plain,
                }

            out["rt_before"] = _snap()
            await pilot.resize_terminal(91, 24)
            await settle(pilot, 6)
            out["b91"] = (panel.outer_size.width, panel.has_class("-stacked"), panel.has_class("-narrow"))
            await pilot.resize_terminal(92, 24)
            await settle(pilot, 6)
            out["b92"] = (panel.outer_size.width, panel.has_class("-stacked"), panel.has_class("-narrow"))
            await pilot.resize_terminal(107, 30)
            await settle(pilot, 6)
            out["b107"] = (
                panel.outer_size.width,
                panel.has_class("-narrow"),
                str(panel.query_one("#check_param_include_button", Button).label),
                [is_displayed(h) for h in panel.query(".ce-hint")],
            )
            await pilot.resize_terminal(108, 30)
            await settle(pilot, 6)
            out["b108"] = (
                panel.outer_size.width,
                panel.has_class("-narrow"),
                str(panel.query_one("#check_param_include_button", Button).label),
                [is_displayed(h) for h in panel.query(".ce-hint")],
            )
            await pilot.resize_terminal(80, 24)
            await settle(pilot, 8)
            out["rt_mid"] = _snap()
            await pilot.resize_terminal(120, 34)
            await settle(pilot, 8)
            out["rt_after"] = _snap()
            app_rt.action_show_screen("patch")
            await settle(pilot, 4)
            out["patch_include_label"] = str(
                app_rt.query_one("#patch_param_include_button", Button).label
            )

        return out

    data = asyncio.run(_drive())

    s80 = data["80"]
    assert s80["size"] == (80, 20), s80["size"]
    assert s80["classes"] == (True, True, True), s80["classes"]
    assert s80["right"].y >= s80["left"].bottom, (s80["left"], s80["right"])
    assert s80["right"].width == s80["left"].width, (s80["left"], s80["right"])
    assert s80["max_scroll_y"] == 0, s80["max_scroll_y"]
    assert all(s80["picker_contained"].values()), s80["picker_contained"]
    assert s80["picker_labels"] == {
        "check_param_page_prev_button": "<",
        "check_param_page_next_button": ">",
        "check_param_include_button": "Include",
        "check_param_bulk_button": "Add list",
    }, s80["picker_labels"]
    assert s80["hint_displayed"] and not any(s80["hint_displayed"]), s80["hint_displayed"]
    assert all(s80["dock_contained"].values()), s80["dock_contained"]
    assert s80["ghost_text"] == "APPLY — n/a", s80["ghost_text"]
    assert s80["missing_ce_ids"] == [], s80["missing_ce_ids"]
    assert s80["applies"] == [], s80["applies"]
    assert s80["table_rows"] == 75

    s104 = data["104"]
    assert s104["size"] == (104, 26), s104["size"]
    assert s104["classes"] == (False, True, True), s104["classes"]
    assert s104["right"].x >= s104["left"].right, (s104["left"], s104["right"])
    assert all(s104["picker_contained"].values()), s104["picker_contained"]
    assert s104["picker_labels"] == {
        "check_param_page_prev_button": "<",
        "check_param_page_next_button": ">",
        "check_param_include_button": "Include",
        "check_param_bulk_button": "Add list",
    }, s104["picker_labels"]
    assert s104["hint_displayed"] and not any(s104["hint_displayed"]), s104["hint_displayed"]
    assert all(s104["dock_contained"].values()), s104["dock_contained"]
    assert s104["ghost_text"] == "APPLY — not available", s104["ghost_text"]

    assert data["rt_before"]["classes"] == (False, False, False)
    assert data["b91"] == (91, True, True), data["b91"]
    assert data["b92"] == (92, False, True), data["b92"]
    assert data["b107"][:3] == (107, True, "Include") and not any(data["b107"][3]), data["b107"]
    assert data["b108"][:3] == (108, False, "Include parameter") and any(data["b108"][3]), data["b108"]
    assert data["rt_before"]["include_label"] == "Include parameter"
    assert data["rt_before"]["prev_label"] == "Prev"
    assert data["rt_before"]["next_label"] == "Next"
    assert any(data["rt_before"]["hint_displayed"])
    assert data["rt_mid"]["classes"] == (True, True, True)
    assert data["rt_mid"]["stacked_geom"] is True
    assert data["rt_mid"]["include_label"] == "Include"
    assert data["rt_after"] == data["rt_before"], (data["rt_after"], data["rt_before"])
    assert data["patch_include_label"] == "▽ Pick", data["patch_include_label"]


def test_r_tb4_6_check_editor_aa_ghost_hint_and_input_caps(tmp_path: Path) -> None:
    """R-TB4.6: AA NO-APPLY ghost, exact 109/110 hint hide, wide field caps, and strict lint."""
    from s19_app.tui.insight_style import calm_dark_tokens
    from tests.b97_fixtures import DEMO_A2L, open_check_editor
    from tests.b97_probes import is_displayed, settle

    bg_panel = calm_dark_tokens()["bg-panel"]

    async def _drive() -> dict:
        out: dict = {}
        # 1) Desktop mount + boundary 109 vs 110 + 80x24 ghost
        app = S19TuiApp(base_dir=tmp_path / "aa")
        async with app.run_test(size=(120, 34)) as pilot:
            panel = await open_check_editor(app, pilot, a2l=DEMO_A2L)
            await settle(pilot, 6)
            ghost = panel.query_one("#check_apply_ghost", Static)
            out["mount_ghost_spans"] = [str(s.style) for s in ghost.render().spans]
            out["mount_ghost_css_dim"] = bool(ghost.styles.text_style.dim)
            out["mount_ghost_fg"] = ghost.styles.color.hex
            out["mount_bg"] = panel.styles.background.hex if panel.styles.background.a else bg_panel
            out["120_hint"] = is_displayed(panel.query_one("#check_apply_hint"))

            await pilot.resize_terminal(109, 30)
            await settle(pilot, 6)
            out["109"] = (
                panel.outer_size.width,
                is_displayed(panel.query_one("#check_apply_hint")),
                panel.has_class("-hide-apply-hint"),
            )

            await pilot.resize_terminal(110, 30)
            await settle(pilot, 6)
            out["110"] = (
                panel.outer_size.width,
                is_displayed(panel.query_one("#check_apply_hint")),
                panel.has_class("-hide-apply-hint"),
            )

            await pilot.resize_terminal(80, 24)
            await settle(pilot, 6)
            out["80_ghost_spans"] = [str(s.style) for s in ghost.render().spans]
            out["80_ghost_css_dim"] = bool(ghost.styles.text_style.dim)
            out["80_ghost_fg"] = ghost.styles.color.hex
            out["80_bg"] = panel.styles.background.hex if panel.styles.background.a else bg_panel

        # 2) Wide 200x44 input caps
        app200 = S19TuiApp(base_dir=tmp_path / "w200")
        async with app200.run_test(size=(200, 44)) as pilot:
            panel = await open_check_editor(app200, pilot, a2l=DEMO_A2L)
            await settle(pilot, 6)
            out["200"] = {
                "filter_w": panel.query_one("#check_param_filter").region.width,
                "spec_path_w": panel.query_one("#check_spec_path_input").region.width,
                "file_name_w": panel.query_one("#check_file_name_input").region.width,
                "mem_addr_w": panel.query_one("#check_mem_address_input").region.width,
                "mem_label_w": panel.query_one("#check_mem_label_input").region.width,
                "hint_displayed": is_displayed(panel.query_one("#check_apply_hint")),
            }
        return out

    data = asyncio.run(_drive())

    for key in ("mount_ghost_spans", "80_ghost_spans"):
        joined = " ".join(data[key]).lower()
        assert "strike" in joined, (key, data[key])
        assert "dim" not in joined, (key, data[key])
    assert data["mount_ghost_css_dim"] is False
    assert data["80_ghost_css_dim"] is False

    cr_mount = _wcag_contrast_ratio(data["mount_ghost_fg"], data["mount_bg"])
    cr_80 = _wcag_contrast_ratio(data["80_ghost_fg"], data["80_bg"])
    assert cr_mount >= 4.5, f"mount ghost contrast {cr_mount:.2f} < 4.5 ({data['mount_ghost_fg']} on {data['mount_bg']})"
    assert cr_80 >= 4.5, f"80x24 ghost contrast {cr_80:.2f} < 4.5 ({data['80_ghost_fg']} on {data['80_bg']})"

    assert data["120_hint"] is True
    assert data["109"] == (109, False, True), data["109"]
    assert data["110"] == (110, True, False), data["110"]

    w200 = data["200"]
    assert 0 < w200["filter_w"] <= 72, w200
    assert 0 < w200["spec_path_w"] <= 72, w200
    assert 0 < w200["file_name_w"] <= 48, w200
    assert w200["mem_addr_w"] == 48 and w200["mem_label_w"] == 48, w200
    assert w200["hint_displayed"] is True

    css_text = STYLES_PATH.read_text(encoding="utf-8")
    assert _find_css_raw_hexes(css_text) == []
    b4_tail = css_text.split("TUI Design 0.8.0 Batch 4", 1)[1]
    assert "light" not in b4_tail.lower(), "Batch 4 CSS must contain zero 'light' tokens"
    assert ".patch-chip" not in b4_tail, "Batch 4 CSS must not add .patch-chip selectors"
    lint_script = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"
    if lint_script.is_file():
        proc = subprocess.run(
            [sys.executable, str(lint_script), str(REPO_ROOT / "s19_app" / "tui"), "--strict"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr


def test_r_tb4_7_check_editor_validate_populates_checks_view(tmp_path: Path) -> None:
    """R-TB4.7: Check Editor Validate/Report publish to isolated external slot with zero Patch/Reports leak."""
    import pytest

    from s19_app.tui.changes.model import CheckRunEntry, CheckRunResult
    from s19_app.tui.screens_directionb import CheckEditorPanel
    from s19_app.tui.services.change_service import GLYPH_NO_RESULT
    from tests.b97_probes import settle
    from tests.test_tui_patch_editor_v2 import _load_image, _make_s19_image, _set_entry_inputs

    s19_path = _make_s19_image(tmp_path)

    async def _drive() -> dict:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            _load_image(app, s19_path)
            await settle(pilot, 3)

            service = app._change_service
            pub_fn = getattr(service, "publish_external_check_result", None)
            is_curr_fn = getattr(service, "checks_view_is_current", None)
            disp_fn = getattr(service, "checks_view_display_rows", None)
            agg_fn = getattr(service, "checks_view_aggregates", None)
            assert callable(pub_fn), "ChangeService.publish_external_check_result missing"
            assert callable(is_curr_fn), "ChangeService.checks_view_is_current missing"
            assert callable(disp_fn), "ChangeService.checks_view_display_rows missing"
            assert callable(agg_fn), "ChangeService.checks_view_aggregates missing"

            # Source validation: empty, whitespace, None, and patch/PATCH must raise ValueError
            dummy_res = CheckRunResult(
                source_path=None,
                timestamp_utc="2026-12-17T00:00:00Z",
                variant_id=None,
                aggregates={"passed": 0, "failed": 0, "uncheckable": 0},
                entries=[],
            )
            bad_sources = ("", "   ", "patch", "PATCH", " Patch ", None)
            rejected = []
            for bad in bad_sources:
                try:
                    pub_fn(dummy_res, source=bad)
                except ValueError:
                    rejected.append(bad)

            # Stage a Patch Editor entry (+ undo step) so cross-contamination is observable
            app.action_show_screen("patch")
            await settle(pilot, 3)
            _set_entry_inputs(app, address="0x100", bytes_text="AA")
            app.query_one("#patch_entry_add_button", Button).press()
            await settle(pilot, 3)
            _set_entry_inputs(app, address="0x101", bytes_text="BB")
            app.query_one("#patch_entry_add_button", Button).press()
            await settle(pilot, 3)
            patch_entry_count = len(service.document.entries)

            # Open Check Editor and load an asymmetric 1 pass / 1 fail / 1 uncheckable spec
            app.action_show_screen("check_editor")
            await settle(pilot, 4)
            panel = app.query_one("#check_editor_panel", CheckEditorPanel)
            panel.load_spec(
                [
                    {"address": 0x100, "size": 1, "name": "ok_byte", "expected": (0x00,)},
                    {"address": 0x102, "size": 1, "name": "bad_byte", "expected": (0xFF,)},
                    {"address": 0x9000, "size": 1, "name": "oob_byte", "expected": (0xEE,)},
                ],
                "asym.chk.json",
            )
            await settle(pilot, 3)

            # 1) Validate publishes to external Checks View slot & calls update_checks_view
            refresh_calls = 0
            orig_update_checks = app.update_checks_view

            def _spy_update_checks() -> None:
                nonlocal refresh_calls
                refresh_calls += 1
                orig_update_checks()

            app.update_checks_view = _spy_update_checks  # type: ignore[method-assign]
            panel.query_one("#check_validate_button", Button).press()
            await settle(pilot, 4)
            validate_refresh_calls = refresh_calls
            after_validate = {
                "cv_current": is_curr_fn(),
                "cv_aggs": agg_fn(),
                "cv_tokens": sorted(r.result for r in disp_fn()),
                "patch_current": service.check_run_is_current(),
                "patch_last_result": service.last_check_result,
                "patch_rows": service.check_rows(),
                "patch_status": service.check_status_line(),
                "patch_aggs": service.check_aggregates(),
                "patch_glyphs": [r.check_glyph for r in service.rows(app.current_file.ranges)],
                "reports_hub_result": app._build_report_session_snapshot().check_run_result,
            }

            # 2) Patch undo & redo MUST preserve the Check Editor external run
            service.undo()
            after_patch_undo = is_curr_fn()
            service.redo()
            after_patch_redo = is_curr_fn()

            # 3) end_check_run clears the external slot cleanly
            service.end_check_run()
            after_end = {
                "cv_current": is_curr_fn(),
                "cv_aggs": agg_fn(),
                "cv_rows": disp_fn(),
            }

            # 4) Report (after end_check_run) independently publishes to external slot
            before_report_calls = refresh_calls
            panel.query_one("#check_report_button", Button).press()
            await settle(pilot, 4)
            report_refresh_calls = refresh_calls - before_report_calls
            after_report = {
                "cv_current": is_curr_fn(),
                "cv_aggs": agg_fn(),
                "cv_tokens": sorted(r.result for r in disp_fn()),
                "patch_current": service.check_run_is_current(),
                "patch_aggs": service.check_aggregates(),
                "reports_hub_result": app._build_report_session_snapshot().check_run_result,
            }

            # 5) Live Patch Editor run BEFORE Check Editor Validate is preserved 100% intact
            service.run_checks(app.current_file.mem_map, app.current_file.ranges)
            patch_live_before = {
                "last_result": service.last_check_result,
                "status": service.check_status_line(),
                "aggs": service.check_aggregates(),
                "glyphs": [r.check_glyph for r in service.rows(app.current_file.ranges)],
                "reports_hub": app._build_report_session_snapshot().check_run_result,
            }
            panel.query_one("#check_validate_button", Button).press()
            await settle(pilot, 4)
            patch_live_after = {
                "last_result": service.last_check_result,
                "status": service.check_status_line(),
                "aggs": service.check_aggregates(),
                "glyphs": [r.check_glyph for r in service.rows(app.current_file.ranges)],
                "reports_hub": app._build_report_session_snapshot().check_run_result,
                "cv_aggs": agg_fn(),
            }

            # 6) Image generation bump invalidates the external slot
            service.set_image_generation(service.image_generation + 1)
            after_gen_bump = {
                "cv_current": is_curr_fn(),
                "cv_aggs": agg_fn(),
                "cv_rows": disp_fn(),
            }

            # 7) Patch run_checks + undo still clears Patch branch cleanly
            service.run_checks(app.current_file.mem_map, app.current_file.ranges)
            after_patch_run = is_curr_fn()
            service.undo()
            after_patch_run_undo = is_curr_fn()
            app.update_checks_view = orig_update_checks  # type: ignore[method-assign]

            return {
                "rejected": rejected,
                "bad_sources": list(bad_sources),
                "patch_entry_count": patch_entry_count,
                "validate_refresh_calls": validate_refresh_calls,
                "report_refresh_calls": report_refresh_calls,
                "after_validate": after_validate,
                "after_patch_undo": after_patch_undo,
                "after_patch_redo": after_patch_redo,
                "after_end": after_end,
                "after_report": after_report,
                "patch_live_before": patch_live_before,
                "patch_live_after": patch_live_after,
                "after_gen_bump": after_gen_bump,
                "after_patch_run": after_patch_run,
                "after_patch_run_undo": after_patch_run_undo,
            }

    data = asyncio.run(_drive())
    assert data["rejected"] == data["bad_sources"], data["rejected"]
    assert data["patch_entry_count"] == 2
    assert data["validate_refresh_calls"] >= 1
    assert data["report_refresh_calls"] >= 1

    val = data["after_validate"]
    assert val["cv_current"] is True
    assert val["cv_aggs"] == {"passed": 1, "failed": 1, "uncheckable": 1}, val["cv_aggs"]
    assert val["cv_tokens"] == ["fail", "pass", "uncheckable"], val["cv_tokens"]
    assert val["patch_current"] is False
    assert val["patch_last_result"] is None
    assert val["patch_rows"] == []
    assert val["patch_status"] == ""
    assert val["patch_aggs"] == {"passed": 0, "failed": 0, "uncheckable": 0}
    assert val["patch_glyphs"] == [GLYPH_NO_RESULT, GLYPH_NO_RESULT], val["patch_glyphs"]
    assert val["reports_hub_result"] is None

    assert data["after_patch_undo"] is True
    assert data["after_patch_redo"] is True

    assert data["after_end"] == {
        "cv_current": False,
        "cv_aggs": {"passed": 0, "failed": 0, "uncheckable": 0},
        "cv_rows": [],
    }

    rep = data["after_report"]
    assert rep["cv_current"] is True
    assert rep["cv_aggs"] == {"passed": 1, "failed": 1, "uncheckable": 1}, rep["cv_aggs"]
    assert rep["cv_tokens"] == ["fail", "pass", "uncheckable"], rep["cv_tokens"]
    assert rep["patch_current"] is False
    assert rep["patch_aggs"] == {"passed": 0, "failed": 0, "uncheckable": 0}
    assert rep["reports_hub_result"] is None

    plb = data["patch_live_before"]
    pla = data["patch_live_after"]
    assert plb["last_result"] is not None and plb["status"].startswith("Checks:")
    assert plb["reports_hub"] is plb["last_result"]
    assert all(g != GLYPH_NO_RESULT for g in plb["glyphs"]), plb["glyphs"]
    assert pla["last_result"] is plb["last_result"]
    assert pla["status"] == plb["status"]
    assert pla["aggs"] == plb["aggs"]
    assert pla["glyphs"] == plb["glyphs"]
    assert pla["reports_hub"] is plb["reports_hub"]
    assert pla["cv_aggs"] == {"passed": 1, "failed": 1, "uncheckable": 1}

    assert data["after_gen_bump"] == {
        "cv_current": False,
        "cv_aggs": {"passed": 0, "failed": 0, "uncheckable": 0},
        "cv_rows": [],
    }
    assert data["after_patch_run"] is True
    assert data["after_patch_run_undo"] is False


def test_r_tb4_8_check_editor_u4_g_jump_and_guards(tmp_path: Path) -> None:
    """R-TB4.8: Upgrade U4 g jump on param/mem/button with Back round-trip and SR2-1/input/no-image guards."""
    from textual.actions import SkipAction
    from textual.widgets import DataTable, Input

    from s19_app.tui.screens_directionb import CheckEditorPanel
    from tests.b97_fixtures import DEMO_A2L, open_check_editor
    from tests.b97_probes import is_displayed, settle

    async def _drive() -> dict:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            panel = await open_check_editor(app, pilot, a2l=DEMO_A2L, cover_image=True)
            await settle(pilot, 4)

            jump_cls = getattr(CheckEditorPanel, "JumpToAddressRequested", None)
            jump_action = getattr(panel, "action_jump_to_hex", None)
            assert jump_cls is not None, "CheckEditorPanel.JumpToAddressRequested missing"
            assert callable(jump_action), "CheckEditorPanel.action_jump_to_hex missing"

            # Add a memory row at 0x00000200 (distinct from highlighted A2L param address)
            panel.query_one("#check_mem_address_input", Input).value = "0x200"
            panel.query_one("#check_mem_label_input", Input).value = "mem_probe"
            panel.query_one("#check_mem_size_input", Input).value = "2"
            panel.query_one("#check_mem_add_button", Button).press()
            await settle(pilot, 3)

            param_table = panel.query_one("#check_param_table", DataTable)
            mem_table = panel.query_one("#check_mem_table", DataTable)
            param_table.move_cursor(row=2)
            await settle(pilot, 2)
            param_rec = panel._picker.highlighted_parameter
            assert isinstance(param_rec, dict) and isinstance(param_rec.get("address"), int)
            param_addr = param_rec["address"]
            assert param_addr != 0x200

            # Arm 1: g on focused #check_param_table jumps to param_addr + Back returns
            param_table.focus()
            await settle(pilot, 2)
            await pilot.press("g")
            await settle(pilot, 4)
            back_btn = app.query_one("#ws_decoder_back_button", Button)
            arm1_screen = app._active_screen_key
            arm1_focus_addr = app.query_one("#ws_decoder_bar")._current_address
            arm1_back_visible = is_displayed(back_btn)
            arm1_back_label = str(back_btn.label)
            back_btn.press()
            await settle(pilot, 4)
            arm1_returned = app._active_screen_key

            # Arm 2: g on focused #check_mem_table (while #check_param_table highlights param_addr) jumps to 0x200
            mem_table.move_cursor(row=0)
            mem_table.focus()
            await settle(pilot, 2)
            await pilot.press("g")
            await settle(pilot, 4)
            arm2_screen = app._active_screen_key
            arm2_focus_addr = app.query_one("#ws_decoder_bar")._current_address
            back_btn.press()
            await settle(pilot, 4)
            arm2_returned = app._active_screen_key

            # Arm 3: g on non-table button fallback jumps to highlighted param_addr
            panel.query_one("#check_param_include_button", Button).focus()
            await settle(pilot, 2)
            await pilot.press("g")
            await settle(pilot, 4)
            arm3_screen = app._active_screen_key
            arm3_focus_addr = app.query_one("#ws_decoder_bar")._current_address
            back_btn.press()
            await settle(pilot, 4)

            # Arm 3b: filtered-empty ledger (0 visible A2L params) + 0x200 memory row:
            #   (a) non-table button on Fields tab falls back to 0x200
            #   (b) non-table button on JSON tab (mem_table ancestor hidden) does NOT jump and sets #check_status
            #   (c) focused #check_param_table with 0 rows does NOT fall back to #check_mem_table
            filt = panel.query_one("#check_param_filter", Input)
            filt.value = "__NO_MATCHING_A2L_TOKEN__"
            await settle(pilot, 4)
            assert panel._visible_params == []
            panel.query_one("#check_param_include_button", Button).focus()
            await settle(pilot, 2)
            await pilot.press("g")
            await settle(pilot, 4)
            arm3b_fields_screen = app._active_screen_key
            arm3b_fields_addr = app.query_one("#ws_decoder_bar")._current_address
            back_btn.press()
            await settle(pilot, 4)

            panel.query_one("#check_tab_json", Button).press()
            await settle(pilot, 3)
            panel.query_one("#check_param_include_button", Button).focus()
            await settle(pilot, 2)
            await pilot.press("g")
            await settle(pilot, 3)
            arm3b_json_screen = app._active_screen_key
            arm3b_json_status = str(panel.query_one("#check_status").render())

            panel.query_one("#check_tab_fields", Button).press()
            await settle(pilot, 3)
            param_table.focus()
            await settle(pilot, 2)
            await pilot.press("g")
            await settle(pilot, 3)
            arm3b_empty_param_screen = app._active_screen_key

            filt.value = ""
            await settle(pilot, 4)

            # Arm 4: typing g inside #check_param_filter types 'g', does NOT jump
            filt.focus()
            await settle(pilot, 2)
            await pilot.press("g")
            await settle(pilot, 3)
            arm4_screen = app._active_screen_key
            arm4_filter_val = filt.value
            filt.value = ""
            await settle(pilot, 2)

            # Arm 5: active modal guard (SR2-1) blocks live pilot.press("g") and raises SkipAction
            panel.query_one("#check_param_bulk_button", Button).press()
            await settle(pilot, 3)
            modal_btn = app.screen.query(Button).first()
            modal_btn.focus()
            await settle(pilot, 2)
            assert not isinstance(app.focused, (Input,)) and isinstance(app.focused, Button)
            await pilot.press("g")
            await settle(pilot, 2)
            modal_still_top = type(app.screen).__name__ == "BulkParameterAddScreen"
            modal_skipped = False
            try:
                panel.action_jump_to_hex()
            except SkipAction:
                modal_skipped = True
            await pilot.press("escape")
            await settle(pilot, 3)

            # Arm 6: hidden screen guard (SR2-1) raises SkipAction
            app.action_show_screen("workspace")
            await settle(pilot, 3)
            hidden_skipped = False
            try:
                panel.action_jump_to_hex()
            except SkipAction:
                hidden_skipped = True
            app.action_show_screen("check_editor")
            await settle(pilot, 3)

            # Arm 7: blurred g preserves app-level go-to notice parity
            captured: list[str] = []
            orig_status = app.set_status
            app.set_status = lambda msg: (captured.append(msg), orig_status(msg))[1]  # type: ignore[method-assign]
            app.set_focus(None)
            await settle(pilot, 2)
            before_blur = len(captured)
            await pilot.press("g")
            await settle(pilot, 3)
            blur_screen = app._active_screen_key
            blur_notices = captured[before_blur:]

            # Arm 8: bool / negative address and no-image refusal stay on check_editor
            panel.post_message(jump_cls(True))
            panel.post_message(jump_cls(-1))
            await settle(pilot, 3)
            invalid_addr_screen = app._active_screen_key

            app.current_file = None
            before_no_img = len(captured)
            param_table.focus()
            await settle(pilot, 2)
            await pilot.press("g")
            await settle(pilot, 3)
            no_img_screen = app._active_screen_key
            no_img_notices = captured[before_no_img:]
            app.set_status = orig_status  # type: ignore[method-assign]

            return {
                "param_addr": param_addr,
                "arm1": (arm1_screen, arm1_focus_addr, arm1_back_visible, arm1_back_label, arm1_returned),
                "arm2": (arm2_screen, arm2_focus_addr, arm2_returned),
                "arm3": (arm3_screen, arm3_focus_addr),
                "arm3b": (
                    arm3b_fields_screen,
                    arm3b_fields_addr,
                    arm3b_json_screen,
                    arm3b_json_status,
                    arm3b_empty_param_screen,
                ),
                "arm4": (arm4_screen, arm4_filter_val),
                "modal_still_top": modal_still_top,
                "modal_skipped": modal_skipped,
                "hidden_skipped": hidden_skipped,
                "blur": (blur_screen, blur_notices),
                "invalid_addr_screen": invalid_addr_screen,
                "no_img": (no_img_screen, no_img_notices),
            }

    data = asyncio.run(_drive())
    p_addr = data["param_addr"]
    assert data["arm1"] == ("workspace", p_addr, True, "← Check", "check_editor"), data["arm1"]
    assert data["arm2"] == ("workspace", 0x200, "check_editor"), data["arm2"]
    assert data["arm3"] == ("workspace", p_addr), data["arm3"]
    assert data["arm3b"][0:3] == ("workspace", 0x200, "check_editor"), data["arm3b"]
    assert "no addressed field" in data["arm3b"][3].lower(), data["arm3b"]
    assert data["arm3b"][4] == "check_editor", data["arm3b"]
    assert data["arm4"][0] == "check_editor" and "g" in data["arm4"][1], data["arm4"]
    assert data["modal_still_top"] is True
    assert data["modal_skipped"] is True
    assert data["hidden_skipped"] is True
    assert data["blur"][0] == "check_editor"
    assert any("no go-to" in m.lower() for m in data["blur"][1]), data["blur"]
    assert data["invalid_addr_screen"] == "check_editor"
    assert data["no_img"][0] == "check_editor"
    assert any("image" in m.lower() for m in data["no_img"][1]), data["no_img"]



# ---------------------------------------------------------------------------
# Batch 4, Increment 3 (US-TB4-3, R-TB4.9..12)
# ---------------------------------------------------------------------------


def test_r_tb4_9_checks_view_live_loop_and_c17_isolation(tmp_path: Path) -> None:
    """R-TB4.9: Checks (9) displays Check Editor Validate/Report and Patch Editor runs
    via checks_view_* accessors with fail->uncheckable->pass ordering, zero Patch/Reports
    contamination, Patch undo preservation vs precedence, image-change invalidation, and
    literal C-17 safe rendering of hostile linkage/reason text."""
    from s19_app.tui.changes.model import CheckRunEntry, CheckRunResult
    from s19_app.tui.checks_view import (
        CheckGroupHeader,
        CheckRow,
        GroupedChecksPanel,
        build_checks_aggregate_strip,
    )
    from tests.test_tui_patch_checks_strip import (
        _ASYMMETRIC_ENTRIES,
        _EXPECTED_AGGREGATES,
        _open_patch_with_paste,
        _run_checks,
    )
    from tests.test_tui_patch_editor_v2 import (
        _load_image,
        _make_s19_image,
        _set_entry_inputs,
    )

    s19_a = _make_s19_image(tmp_path)
    s19_b = tmp_path / "second_image.s19"
    s19_b.write_text(s19_a.read_text(encoding="utf-8"), encoding="utf-8")

    hostile_linkage = "[bold]X[/][link=file:///etc]click[/nope]\x1b[31mRED\x1b[0m"
    hostile_reason = "reason[/bold][link=file:///pwn]\x1b[32m!"

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            _load_image(app, s19_a)

            # 1. Stage a Patch doc with history (so we can test Patch undo later) without running Patch checks
            _open_patch_with_paste(app, _ASYMMETRIC_ENTRIES)
            await pilot.pause()
            _set_entry_inputs(app, address="0x9003", bytes_text="EE")
            app.query_one("#patch_entry_add_button", Button).press()
            await pilot.pause()

            # 2. Switch to Check Editor (=), load an asymmetric 1 pass / 1 fail / 1 uncheckable spec, press Validate
            await pilot.press("=")
            await pilot.pause()
            panel_ce = app.query_one("#check_editor_panel")
            panel_ce.load_spec(
                [
                    {"address": 0x100, "size": 1, "name": "ok_byte", "expected": (0x00,)},
                    {"address": 0x102, "size": 1, "name": "bad_byte", "expected": (0xFF,)},
                    {"address": 0x9000, "size": 1, "name": "oob_byte", "expected": (0xEE,)},
                ],
                "asym.chk.json",
            )
            await pilot.pause()

            panel_ce.query_one("#check_validate_button", Button).press()
            await pilot.pause()
            await pilot.pause()

            # Switch to Checks (9) and inspect rendered Check Editor Validate run
            await pilot.press("9")
            await pilot.pause()
            await pilot.pause()
            grp = app.query_one("#checks_grouped", GroupedChecksPanel)
            val_headers = [h.result_label for h in grp.query(CheckGroupHeader)]
            val_rows = [(r.row.result, r.address) for r in grp.query(CheckRow)]
            val_no_run = len(grp.query(".checks-no-run-note"))
            val_strip = app.query_one("#checks_aggregate_strip", Static).render().plain
            patch_current_after_val = app._change_service.check_run_is_current()
            patch_aggs_after_val = app._change_service.check_aggregates()

            # 3. Patch undo must preserve Check Editor's live run in Checks (9)
            app.action_show_screen("patch")
            await pilot.pause()
            app.query_one("#patch_doc_entries_table").focus()
            await pilot.pause()
            await pilot.press("ctrl+z")
            await pilot.pause()
            await pilot.press("9")
            await pilot.pause()
            rows_after_patch_undo = len(grp.query(CheckRow))

            # 4. Check Editor Report also publishes live into Checks (9)
            await pilot.press("=")
            await pilot.pause()
            panel_ce.query_one("#check_report_button", Button).press()
            await pilot.pause()
            await pilot.pause()
            await pilot.press("9")
            await pilot.pause()
            rows_after_report = len(grp.query(CheckRow))
            patch_current_after_report = app._change_service.check_run_is_current()

            # 5. Patch Editor Run Checks takes precedence in Checks (9), then Patch undo clears it
            _set_entry_inputs(app, address="0x9004", bytes_text="DD")
            app.action_show_screen("patch")
            await pilot.pause()
            app.query_one("#patch_entry_add_button", Button).press()
            await pilot.pause()
            _run_checks(app)
            await pilot.pause()
            await pilot.press("9")
            await pilot.pause()
            patch_prec_rows = len(grp.query(CheckRow))
            patch_prec_strip = app.query_one("#checks_aggregate_strip", Static).render().plain

            app.action_show_screen("patch")
            await pilot.pause()
            app.query_one("#patch_doc_entries_table").focus()
            await pilot.pause()
            await pilot.press("ctrl+z")
            await pilot.pause()
            await pilot.press("9")
            await pilot.pause()
            cleared_after_patch_run_undo = (
                len(grp.query(CheckRow)),
                len(grp.query(".checks-no-run-note")),
            )

            # 6. Hostile linkage/reason published via external slot renders literal C-17 safe
            hostile_res = CheckRunResult(
                source_path=None,
                timestamp_utc="2026-12-17T00:00:00Z",
                variant_id=None,
                aggregates={"passed": 0, "failed": 0, "uncheckable": 1},
                entries=[
                    CheckRunEntry(
                        entry_type="bytes",
                        address_start=0x9000,
                        address_end=0x9001,
                        expected_bytes=(0xEE,),
                        actual_bytes=None,
                        result="uncheckable",
                        linkage="",
                        linkage_symbol=hostile_linkage,
                        reason=hostile_reason,
                    )
                ],
            )
            app._change_service.publish_external_check_result(
                hostile_res, source="check_editor"
            )
            app.update_checks_view()
            await pilot.pause()
            linkage_w = next(w for w in grp.query(Static) if w.has_class("check-linkage"))
            detail_w = next(w for w in grp.query(Static) if w.has_class("check-detail"))
            linkage_text = linkage_w.render()
            detail_text = detail_w.render()

            # 7. Loading a new image through the real app install path invalidates the Check Editor run
            from s19_app.core import S19File
            from s19_app.tui.services.load_service import build_loaded_s19

            loaded_b = build_loaded_s19(s19_b, S19File(str(s19_b)), a2l_path=None, a2l_data=None)
            app._apply_loaded_file(loaded_b, s19_b, 0.0)
            await pilot.pause()
            await pilot.press("9")
            await pilot.pause()
            post_reload_rows = len(grp.query(CheckRow))
            post_reload_no_run = len(grp.query(".checks-no-run-note"))
            post_reload_collapsed = app.query_one("#checks_columns").has_class(
                "checks-pane-collapsed"
            )

            return {
                "val_headers": val_headers,
                "val_rows": val_rows,
                "val_no_run": val_no_run,
                "val_strip": val_strip,
                "patch_current_after_val": patch_current_after_val,
                "patch_aggs_after_val": patch_aggs_after_val,
                "rows_after_patch_undo": rows_after_patch_undo,
                "rows_after_report": rows_after_report,
                "patch_current_after_report": patch_current_after_report,
                "patch_prec_rows": patch_prec_rows,
                "patch_prec_strip": patch_prec_strip,
                "cleared_after_patch_run_undo": cleared_after_patch_run_undo,
                "linkage_plain": linkage_text.plain,
                "linkage_spans": list(linkage_text.spans),
                "detail_plain": detail_text.plain,
                "detail_spans": list(detail_text.spans),
                "post_reload": (post_reload_rows, post_reload_no_run, post_reload_collapsed),
            }

    res = asyncio.run(_drive())
    assert res["val_headers"] == ["FAILED", "UNCHECKABLE", "PASSED"], res["val_headers"]
    assert res["val_rows"] == [("fail", 0x102), ("uncheckable", 0x9000), ("pass", 0x100)], res["val_rows"]
    assert res["val_no_run"] == 0, res["val_no_run"]
    assert res["val_strip"] == build_checks_aggregate_strip(
        {"passed": 1, "failed": 1, "uncheckable": 1}
    ).plain, res["val_strip"]
    assert res["patch_current_after_val"] is False
    assert res["patch_aggs_after_val"] == {"passed": 0, "failed": 0, "uncheckable": 0}
    assert res["rows_after_patch_undo"] == 3, res["rows_after_patch_undo"]
    assert res["rows_after_report"] == 3, res["rows_after_report"]
    assert res["patch_current_after_report"] is False
    assert res["patch_prec_rows"] == 7, res["patch_prec_rows"]
    assert "Fail 1" in str(res["patch_prec_strip"]) and "Pass 2" in str(res["patch_prec_strip"])
    assert res["cleared_after_patch_run_undo"] == (0, 1), res["cleared_after_patch_run_undo"]

    control = frozenset(range(0x00, 0x20)) | frozenset(range(0x7F, 0xA0))
    scrub = lambda s: "".join(ch for ch in s if ord(ch) not in control)
    assert res["linkage_plain"] == scrub(hostile_linkage), res["linkage_plain"]
    assert res["linkage_spans"] == []
    assert scrub(hostile_reason) in str(res["detail_plain"])
    assert res["detail_spans"] == []
    assert not any(ord(ch) in control for ch in str(res["linkage_plain"]) + str(res["detail_plain"]))
    assert res["post_reload"] == (0, 1, True), res["post_reload"]


def test_r_tb4_10_adaptive_hex_stride_navigation_and_compact_toggle(
    tmp_path: Path,
) -> None:
    """R-TB4.10: adaptive_peek_bytes_per_row boundaries, 4B/8B/16B wrap-free hex peek
    with visible `> ` marker inside interior height across 80x24/104x30/120x34/200x44,
    dynamic resize re-striding, compact `i` toggle, j/k/up/down live traversal without
    Legend collision, and zero raw hexes / strict lint clean."""
    from s19_app.render import hexview as hv
    from s19_app.tui.changes.model import CheckRunEntry, CheckRunResult
    from s19_app.tui.checks_view import CheckRow, GroupedChecksPanel
    from tests.test_tui_patch_editor_v2 import _load_image, _make_s19_image

    # 1. Exact stride helper boundary contract + untouched Batch 2 adaptive_hex_bytes_per_row
    assert hasattr(hv, "adaptive_peek_bytes_per_row")
    for w, want in (
        (33, 4),
        (34, 4),
        (49, 4),
        (50, 8),
        (81, 8),
        (82, 16),
        (83, 16),
        (0, 8),
        (-1, 8),
        (None, 8),
        (True, 8),
    ):
        assert hv.adaptive_peek_bytes_per_row(w) == want, (w, hv.adaptive_peek_bytes_per_row(w))
    assert hv.adaptive_hex_bytes_per_row(81) == 8
    assert hv.adaptive_hex_bytes_per_row(82) == 16
    assert hv.adaptive_hex_bytes_per_row(0) == 16

    # 2. render_hex_view_text 4-byte mode line width & marker precision
    mem = {0x100 + i: i for i in range(16)}
    txt4_a = hv.render_hex_view_text(
        mem, 0x102, [0x100], None, focus_row_marker_address=0x102, bytes_per_row=4
    ).plain
    lines4_a = txt4_a.splitlines()
    assert lines4_a and max(cell_len(ln) for ln in lines4_a) <= 33, lines4_a
    assert any(ln.startswith("> 0x00000100") for ln in lines4_a), lines4_a
    txt4_b = hv.render_hex_view_text(
        mem, 0x106, [0x100], None, focus_row_marker_address=0x106, bytes_per_row=4
    ).plain
    assert any(ln.startswith("> 0x00000104") for ln in txt4_b.splitlines()), txt4_b

    # Build a populated 256-byte image (0x100..0x1FF) so preceding 16B rows around 0x182 are fully populated
    import struct

    def _s1_line(addr: int, data: bytes) -> str:
        body = bytes([len(data) + 3]) + struct.pack(">H", addr) + data
        return "S1" + body.hex().upper() + f"{(~sum(body)) & 0xFF:02X}"

    s19_lines = ["S00600004844521B"]
    for row_a in range(0x100, 0x200, 16):
        s19_lines.append(_s1_line(row_a, bytes((row_a + j) & 0xFF for j in range(16))))
    s19_lines.append("S9030000FC")
    s19_path = tmp_path / "dense_checks.s19"
    s19_path.write_text("\n".join(s19_lines) + "\n", encoding="utf-8")

    def _run_result(multi: bool = True) -> CheckRunResult:
        entries = [
            CheckRunEntry(
                entry_type="bytes",
                address_start=0x182,
                address_end=0x183,
                expected_bytes=(0xFF,),
                actual_bytes=(0x82,),
                result="fail",
                linkage="",
                linkage_symbol="SYM_FAIL",
            )
        ]
        if multi:
            entries.append(
                CheckRunEntry(
                    entry_type="bytes",
                    address_start=0x190,
                    address_end=0x191,
                    expected_bytes=(0x90,),
                    actual_bytes=(0x90,),
                    result="pass",
                    linkage="",
                    linkage_symbol="SYM_PASS",
                )
            )
        return CheckRunResult(
            source_path=None,
            timestamp_utc="2026-12-17T00:00:00Z",
            variant_id=None,
            aggregates={"passed": 1 if multi else 0, "failed": 1, "uncheckable": 0},
            entries=entries,
        )

    async def _probe_size(sz: tuple[int, int], open_i: bool = False) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=sz) as pilot:
            await pilot.pause()
            _load_image(app, s19_path)
            app._change_service.publish_external_check_result(
                _run_result(multi=True), source="check_editor"
            )
            await pilot.press("9")
            await pilot.pause()
            await pilot.pause()
            await pilot.pause()
            cols = app.query_one("#checks_columns")
            pane = app.query_one("#checks_hex_pane", Static)
            default_pane_visible = pane.region.width > 0 and pane.region.height > 0
            if open_i:
                await pilot.press("i")
                await pilot.pause()
                await pilot.pause()
                await pilot.pause()
            opened_pane_visible = pane.region.width > 0 and pane.region.height > 0
            rendered_obj = pane.render()
            plain = rendered_obj.plain
            all_lines = plain.splitlines()
            lines = [ln for ln in all_lines if ln.strip()]
            inner_w = int(pane.content_size.width)
            inner_h = int(pane.content_size.height)
            marker_idxs = [i for i, ln in enumerate(all_lines) if ln.startswith("> ")]
            grp = app.query_one("#checks_grouped", GroupedChecksPanel)
            grp_subtitle = str(grp.border_subtitle or "")
            no_wrap_ok = bool(getattr(pane.content, "no_wrap", False))
            overflow_val = getattr(pane.content, "overflow", None)
            closed_after_second_i = None
            if open_i:
                await pilot.press("i")
                await pilot.pause()
                await pilot.pause()
                closed_after_second_i = pane.region.width == 0 or pane.region.height == 0
            return {
                "default_visible": default_pane_visible,
                "opened_visible": opened_pane_visible,
                "closed_second_i": closed_after_second_i,
                "wide_cls": cols.has_class("checks-wide"),
                "subtitle": str(pane.border_subtitle or ""),
                "grp_subtitle": grp_subtitle,
                "no_wrap": no_wrap_ok,
                "overflow": overflow_val,
                "inner_w": inner_w,
                "inner_h": inner_h,
                "max_len": max((cell_len(ln) for ln in lines), default=0),
                "marker_idxs": marker_idxs,
                "plain": plain,
            }

    p80 = asyncio.run(_probe_size((80, 24), open_i=True))
    assert p80["default_visible"] is False, p80
    assert p80["opened_visible"] is True, p80
    assert p80["closed_second_i"] is True, p80
    assert p80["subtitle"] == "8B/row", p80
    assert p80["grp_subtitle"] == "i: peek · g: hex", p80
    assert p80["no_wrap"] is True and p80["overflow"] == "crop", p80
    assert p80["max_len"] <= p80["inner_w"] and p80["max_len"] <= 49, p80
    assert p80["marker_idxs"] and p80["marker_idxs"][0] < p80["inner_h"], p80
    assert "> 0x00000180" in str(p80["plain"]), p80["plain"]

    p104 = asyncio.run(_probe_size((104, 30)))
    assert p104["default_visible"] is True, p104
    assert p104["subtitle"] == "4B/row", p104
    assert p104["grp_subtitle"] == "grouped", p104
    assert p104["max_len"] <= p104["inner_w"] and p104["max_len"] <= 33, p104
    assert p104["marker_idxs"] and p104["marker_idxs"][0] < p104["inner_h"], p104
    assert "> 0x00000180" in str(p104["plain"]), p104["plain"]

    p120 = asyncio.run(_probe_size((120, 34)))
    assert p120["default_visible"] is True, p120
    assert p120["subtitle"] == "8B/row", p120
    assert p120["grp_subtitle"] == "grouped", p120
    assert p120["max_len"] <= p120["inner_w"] and p120["max_len"] <= 49, p120
    assert p120["marker_idxs"] and p120["marker_idxs"][0] < p120["inner_h"], p120
    assert "> 0x00000180" in str(p120["plain"]), p120["plain"]

    p200 = asyncio.run(_probe_size((200, 44)))
    assert p200["default_visible"] is True, p200
    assert p200["wide_cls"] is True, p200
    assert p200["subtitle"] == "16B/row", p200
    assert p200["max_len"] <= p200["inner_w"] and p200["max_len"] <= 81, p200
    assert p200["marker_idxs"] and p200["marker_idxs"][0] < p200["inner_h"], p200
    assert "> 0x00000180" in str(p200["plain"]), p200["plain"]

    # 3. Dynamic resize (including height-only shrink 104x30 -> 104x16), j/k/up/down/enter/click,
    #    has_first_row latch on unaddressed row 0, and 80x24 populated -> no-run subtitle reset
    from s19_app.tui.services.change_service import CheckDisplayRow

    async def _drive_nav_and_resize() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(104, 30)) as pilot:
            await pilot.pause()
            _load_image(app, s19_path)
            app._change_service.publish_external_check_result(
                _run_result(multi=True), source="check_editor"
            )
            await pilot.press("9")
            await pilot.pause()
            await pilot.pause()
            await pilot.pause()
            pane = app.query_one("#checks_hex_pane", Static)
            cols = app.query_one("#checks_columns")
            sub_104 = str(pane.border_subtitle or "")

            # Height-only shrink: 104x30 -> 104x12 (inner_h=5) must re-render so `> ` stays inside inner_h
            await pilot.resize_terminal(104, 12)
            await pilot.pause()
            await pilot.pause()
            await pilot.pause()
            h_shrink_inner_h = int(pane.content_size.height)
            h_shrink_lines = pane.render().plain.splitlines()
            h_shrink_markers = [i for i, ln in enumerate(h_shrink_lines) if ln.startswith("> ")]

            await pilot.resize_terminal(200, 44)
            await pilot.pause()
            await pilot.pause()
            await pilot.pause()
            sub_200 = str(pane.border_subtitle or "")

            await pilot.resize_terminal(80, 24)
            await pilot.pause()
            await pilot.pause()
            grp = app.query_one("#checks_grouped", GroupedChecksPanel)
            sub_80_populated = str(grp.border_subtitle or "")

            # Populated -> no-run at 80x24 (peek closed, no height resize) must synchronously reset subtitle to "grouped"
            app._change_service.end_check_run()
            app.update_checks_view()
            await pilot.pause()
            sub_80_norun = str(grp.border_subtitle or "")

            # Restore populated run, toggle `i` open at 80x24, then resize 80x24 -> 104x30
            app._change_service.publish_external_check_result(
                _run_result(multi=True), source="check_editor"
            )
            app.update_checks_view()
            await pilot.pause()
            await pilot.press("i")
            await pilot.pause()
            await pilot.pause()
            peek_open_at_80 = cols.has_class("checks-peek-open")
            await pilot.resize_terminal(104, 30)
            await pilot.pause()
            await pilot.pause()
            await pilot.pause()
            peek_cleared_at_104 = not cols.has_class("checks-peek-open")
            sub_back_104 = str(pane.border_subtitle or "")

            # From initial panel focus, press `j` -> focuses row 0 (0x182), no Legend/dump
            grp.focus()
            await pilot.pause()
            await pilot.press("j")
            await pilot.pause()
            focused_after_j = getattr(app.focused, "address", None)
            # Press `k` at row 0 (clamped) -> stays on row 0 AND no Legend modal
            await pilot.press("k")
            await pilot.pause()
            focused_after_clamped_k = getattr(app.focused, "address", None)
            stack_after_clamped_k = len(app.screen_stack)
            # Press `j` to move to row 1 (0x190) -> live hex peek updates without Enter
            await pilot.press("j")
            await pilot.pause()
            focused_row1 = getattr(app.focused, "address", None)
            pane_row1 = pane.render().plain
            # Press `k` back to row 0 (0x182) -> live hex peek reverts to 0x180
            await pilot.press("k")
            await pilot.pause()
            focused_back_row0 = getattr(app.focused, "address", None)
            pane_row0 = pane.render().plain

            # Explicit `down` and `up` arrow traversal + `enter` activation on focused row
            await pilot.press("down")
            await pilot.pause()
            focused_after_down = getattr(app.focused, "address", None)
            await pilot.press("enter")
            await pilot.pause()
            pane_after_enter = pane.render().plain
            await pilot.press("up")
            await pilot.pause()
            focused_after_up = getattr(app.focused, "address", None)

            # Real mouse click on row 1 updates peek to 0x190 cleanly
            sel_events: list[object] = []
            orig_upd = app._update_checks_hex_pane

            def _spy_upd(addr) -> None:
                sel_events.append(addr)
                orig_upd(addr)

            app._update_checks_hex_pane = _spy_upd  # type: ignore[method-assign]
            row1_widget = list(grp.query(CheckRow))[1]
            await pilot.click(row1_widget)
            await pilot.pause()
            pane_after_click = pane.render().plain
            click_sel_addrs = list(sel_events)
            app._update_checks_hex_pane = orig_upd  # type: ignore[method-assign]

            # F-7 has_first_row latch: unaddressed row 0 + addressed row 1 keeps _selected_address == None
            grp.render_groups(
                [
                    CheckDisplayRow("fail", None, "first unaddr", "sev-error", None),
                    CheckDisplayRow("pass", 0x190, "second addr", "sev-ok", None),
                ],
                {"fail": 1, "uncheckable": 0, "pass": 1},
            )
            await pilot.pause()
            latch_selected_addr = grp._selected_address

            # 1-row run: pressing j and k stays clamped with stack == 1
            app._change_service.publish_external_check_result(
                _run_result(multi=False), source="check_editor"
            )
            app.update_checks_view()
            await pilot.pause()
            rows_1 = list(grp.query(CheckRow))
            rows_1[0].focus()
            await pilot.pause()
            await pilot.press("k")
            await pilot.press("j")
            await pilot.pause()
            stack_1row = len(app.screen_stack)

            return {
                "sub_104": sub_104,
                "h_shrink": (h_shrink_inner_h, h_shrink_markers),
                "sub_200": sub_200,
                "sub_80_populated": sub_80_populated,
                "sub_80_norun": sub_80_norun,
                "peek_open_at_80": peek_open_at_80,
                "peek_cleared_at_104": peek_cleared_at_104,
                "sub_back_104": sub_back_104,
                "focused_after_j": focused_after_j,
                "focused_after_clamped_k": focused_after_clamped_k,
                "stack_after_clamped_k": stack_after_clamped_k,
                "focused_row1": focused_row1,
                "pane_row1": pane_row1,
                "focused_back_row0": focused_back_row0,
                "pane_row0": pane_row0,
                "focused_after_down": focused_after_down,
                "pane_after_enter": pane_after_enter,
                "focused_after_up": focused_after_up,
                "pane_after_click": pane_after_click,
                "click_sel_addrs": click_sel_addrs,
                "latch_selected_addr": latch_selected_addr,
                "stack_1row": stack_1row,
            }

    nav = asyncio.run(_drive_nav_and_resize())
    assert nav["sub_104"] == "4B/row", nav
    assert nav["h_shrink"][1] and nav["h_shrink"][1][0] < nav["h_shrink"][0], nav["h_shrink"]
    assert nav["sub_200"] == "16B/row", nav
    assert nav["sub_80_populated"] == "i: peek · g: hex", nav
    assert nav["sub_80_norun"] == "grouped", nav
    assert nav["peek_open_at_80"] is True, nav
    assert nav["peek_cleared_at_104"] is True, nav
    assert nav["sub_back_104"] == "4B/row", nav
    assert nav["focused_after_j"] == 0x182, nav
    assert nav["focused_after_clamped_k"] == 0x182, nav
    assert nav["stack_after_clamped_k"] == 1, nav
    assert nav["focused_row1"] == 0x190, nav
    assert "> 0x00000190" in str(nav["pane_row1"]), nav["pane_row1"]
    assert nav["focused_back_row0"] == 0x182, nav
    assert "> 0x00000180" in str(nav["pane_row0"]), nav["pane_row0"]
    assert nav["focused_after_down"] == 0x190, nav
    assert "> 0x00000190" in str(nav["pane_after_enter"]), nav["pane_after_enter"]
    assert nav["focused_after_up"] == 0x182, nav
    assert "> 0x00000190" in str(nav["pane_after_click"]), nav["pane_after_click"]
    assert 0x190 in nav["click_sel_addrs"], nav["click_sel_addrs"]
    assert nav["latch_selected_addr"] is None, nav["latch_selected_addr"]
    assert nav["stack_1row"] == 1, nav

    # Batch 4 CSS raw-hex check
    css_text = STYLES_PATH.read_text(encoding="utf-8")
    b4_idx = css_text.find("Batch 4")
    assert b4_idx != -1
    assert _find_css_raw_hexes(css_text[b4_idx:]) == []


def test_r_tb4_11_no_run_collapsed_pane_and_guided_ctas(tmp_path: Path) -> None:
    """R-TB4.11: No-run collapses #checks_hex_pane, preserves single .checks-no-run-note
    with 3-part CTAs (Open Check Editor, Patch Editor), rejects non-allowlisted targets,
    and distinguishes a real 0/0/0 empty run while keeping its hex pane collapsed."""
    from s19_app.tui.changes.model import CheckRunResult
    from s19_app.tui.checks_view import GroupedChecksPanel
    from tests.test_tui_patch_editor_v2 import _load_image, _make_s19_image

    s19_path = _make_s19_image(tmp_path)

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            _load_image(app, s19_path)
            await pilot.press("9")
            await pilot.pause()
            await pilot.pause()

            grp = app.query_one("#checks_grouped", GroupedChecksPanel)
            cols = app.query_one("#checks_columns")
            pane = app.query_one("#checks_hex_pane", Static)

            no_run_count = len(grp.query(".checks-no-run-note"))
            empty_count = len(grp.query(".checks-empty-note"))
            hint_count = len(grp.query(".checks-no-run-hint"))
            collapsed_cls = cols.has_class("checks-pane-collapsed")
            pane_hidden = pane.region.width == 0 or pane.region.height == 0
            ce_btn = grp.query_one(".checks-cta-check-editor", Button)
            pe_btn = grp.query_one(".checks-cta-patch", Button)
            btns_focusable = ce_btn.can_focus and pe_btn.can_focus

            # Pressing `i` during no-run AT 80x24 (width-compact active!) must NOT uncollapse the dead pane,
            # and even if both classes coexist the (3,3,0) CSS override keeps #checks_hex_pane hidden.
            await pilot.resize_terminal(80, 24)
            await pilot.pause()
            await pilot.pause()
            assert app.query_one("#workspace_body").has_class("width-compact")
            await pilot.press("i")
            await pilot.pause()
            peek_still_closed = (
                not cols.has_class("checks-peek-open")
                and (pane.region.width == 0 or pane.region.height == 0)
            )
            cols.add_class("checks-peek-open")
            await pilot.pause()
            css_330_hidden = pane.region.width == 0 or pane.region.height == 0
            cols.remove_class("checks-peek-open")
            await pilot.resize_terminal(120, 34)
            await pilot.pause()

            # CTA 1: Open Check Editor
            ce_btn.press()
            await pilot.pause()
            screen_after_ce = app._active_screen_key

            # Return to Checks -> CTA 2: Patch Editor
            await pilot.press("9")
            await pilot.pause()
            grp.query_one(".checks-cta-patch", Button).press()
            await pilot.pause()
            screen_after_pe = app._active_screen_key

            # Return to Checks -> non-allowlisted target AND active-modal OpenScreenRequested rejected
            await pilot.press("9")
            await pilot.pause()
            grp.post_message(GroupedChecksPanel.OpenScreenRequested("workspace"))
            await pilot.pause()
            screen_after_bad = app._active_screen_key

            app.set_focus(None)
            await pilot.pause()
            await pilot.press("k")  # open Legend modal
            await pilot.pause()
            grp.post_message(GroupedChecksPanel.OpenScreenRequested("check_editor"))
            await pilot.pause()
            screen_after_modal_open = app._active_screen_key
            await pilot.press("escape")
            await pilot.pause()

            # Hidden-screen guard on OpenScreenRequested
            app.action_show_screen("workspace")
            await pilot.pause()
            grp.post_message(GroupedChecksPanel.OpenScreenRequested("check_editor"))
            await pilot.pause()
            screen_after_hidden_open = app._active_screen_key

            # Real 0/0/0 empty run: distinct .checks-empty-note, 0 .checks-no-run-note, pane & subtitle cleared
            empty_res = CheckRunResult(
                source_path=None,
                timestamp_utc="2026-12-17T00:00:00Z",
                variant_id=None,
                aggregates={"passed": 0, "failed": 0, "uncheckable": 0},
                entries=[],
            )
            app._change_service.publish_external_check_result(
                empty_res, source="check_editor"
            )
            await pilot.press("9")
            await pilot.pause()
            await pilot.pause()
            zero_no_run = len(grp.query(".checks-no-run-note"))
            zero_empty = len(grp.query(".checks-empty-note"))
            zero_collapsed = cols.has_class("checks-pane-collapsed")
            grp.post_message(GroupedChecksPanel.PeekRefreshRequested(0x100))
            await pilot.pause()
            zero_pane_text = pane.render().plain
            zero_pane_sub = str(pane.border_subtitle or "")

            return {
                "no_run_count": no_run_count,
                "empty_count": empty_count,
                "hint_count": hint_count,
                "collapsed_cls": collapsed_cls,
                "pane_hidden": pane_hidden,
                "btns_focusable": btns_focusable,
                "peek_still_closed": peek_still_closed,
                "css_330_hidden": css_330_hidden,
                "screen_after_ce": screen_after_ce,
                "screen_after_pe": screen_after_pe,
                "screen_after_bad": screen_after_bad,
                "screen_after_modal_open": screen_after_modal_open,
                "screen_after_hidden_open": screen_after_hidden_open,
                "zero_run": (zero_no_run, zero_empty, zero_collapsed, zero_pane_text, zero_pane_sub),
            }

    res = asyncio.run(_drive())
    assert res["no_run_count"] == 1, res
    assert res["empty_count"] == 0, res
    assert res["hint_count"] == 1, res
    assert res["collapsed_cls"] is True, res
    assert res["pane_hidden"] is True, res
    assert res["btns_focusable"] is True, res
    assert res["peek_still_closed"] is True, res
    assert res["css_330_hidden"] is True, res
    assert res["screen_after_ce"] == "check_editor", res
    assert res["screen_after_pe"] == "patch", res
    assert res["screen_after_bad"] == "checks", res
    assert res["screen_after_modal_open"] == "checks", res
    assert res["screen_after_hidden_open"] == "workspace", res
    assert res["zero_run"] == (0, 1, True, "", ""), res["zero_run"]


def test_r_tb4_12_checks_u4_g_jump_and_sr2_guards(tmp_path: Path) -> None:
    """R-TB4.12: Shared _valid_address SR2-1 validation, focused CheckRow `g` jump to
    Workspace hex with Checks Back round-trip, blurred-g notice parity, unaddressed-row
    suppression, and hidden/modal/no-image/invalid-address guards."""
    from s19_app.tui.changes.model import CheckRunEntry, CheckRunResult
    from s19_app.tui.checks_view import CheckRow, GroupedChecksPanel, _valid_address
    from s19_app.tui.services.change_service import CheckDisplayRow
    from tests.test_tui_patch_editor_v2 import _load_image, _make_s19_image

    # 1. Shared _valid_address SR2-1 table
    assert _valid_address(0) == 0
    assert _valid_address(0x102) == 0x102
    assert _valid_address(0xFFFFFFFF) == 0xFFFFFFFF
    for bad in (True, False, -1, 2**32, None, "1", 1.0):
        assert _valid_address(bad) is None, bad
    assert (
        CheckRow(
            CheckDisplayRow("fail", True, "bad bool", "sev-error", None)  # type: ignore[arg-type]
        ).address
        is None
    )
    assert (
        CheckRow(
            CheckDisplayRow("fail", -5, "bad neg", "sev-error", None)
        ).address
        is None
    )

    s19_path = _make_s19_image(tmp_path)
    run_res = CheckRunResult(
        source_path=None,
        timestamp_utc="2026-12-17T00:00:00Z",
        variant_id=None,
        aggregates={"passed": 0, "failed": 1, "uncheckable": 0},
        entries=[
            CheckRunEntry(
                entry_type="bytes",
                address_start=0x102,
                address_end=0x103,
                expected_bytes=(0xFF,),
                actual_bytes=(0x00,),
                result="fail",
                linkage="",
                linkage_symbol="FAIL_ADDR",
            ),
        ],
    )

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            _load_image(app, s19_path)
            app._change_service.publish_external_check_result(
                run_res, source="check_editor"
            )
            await pilot.press("9")
            await pilot.pause()
            await pilot.pause()

            grp = app.query_one("#checks_grouped", GroupedChecksPanel)
            rows = list(grp.query(CheckRow))
            addr_row = next(r for r in rows if r.address == 0x102)

            # Arm 1: focused addressed CheckRow + live `g` -> Workspace focused on 0x102 + Back: Checks round-trip
            addr_row.focus()
            await pilot.pause()
            await pilot.press("g")
            await pilot.pause()
            await pilot.pause()
            arm1_screen = app._active_screen_key
            arm1_focus = app.query_one("#ws_decoder_bar")._current_address
            back_btn = app.query_one("#ws_decoder_back_button", Button)
            arm1_back_visible = (
                back_btn.display is not False and not back_btn.has_class("hidden")
            )
            arm1_back_label = str(back_btn.label)
            back_btn.press()
            await pilot.pause()
            arm1_returned = app._active_screen_key

            # Arm 2: blurred `g` preserves app-level notice parity
            captured: list[str] = []
            orig_status = app.set_status
            app.set_status = lambda msg: (captured.append(msg), orig_status(msg))[1]  # type: ignore[method-assign]
            app.set_focus(None)
            await pilot.pause()
            before_blur = len(captured)
            await pilot.press("g")
            await pilot.pause()
            blur_screen = app._active_screen_key
            blur_notices = captured[before_blur:]

            # Arm 3: focused unaddressed CheckRow(address=None) + `g` stays on Checks without misleading Workspace go-to notice
            grp.render_groups(
                [CheckDisplayRow("uncheckable", None, "unresolved symbol", "sev-warning", None)],
                {"fail": 0, "uncheckable": 1, "pass": 0},
            )
            await pilot.pause()
            unaddr_row = grp.query_one(CheckRow)
            assert unaddr_row.address is None
            unaddr_row.focus()
            await pilot.pause()
            before_unaddr = len(captured)
            await pilot.press("g")
            await pilot.pause()
            unaddr_screen = app._active_screen_key
            unaddr_notices = captured[before_unaddr:]

            # Restore addressed run for Arms 4-6
            app.update_checks_view()
            await pilot.pause()

            # Arm 4: active modal guard blocks live `g` and direct JumpToAddressRequested
            app.set_focus(None)
            await pilot.pause()
            await pilot.press("k")  # open Legend modal
            await pilot.pause()
            modal_open = len(app.screen_stack) > 1
            grp.post_message(GroupedChecksPanel.JumpToAddressRequested(0x102))
            await pilot.pause()
            modal_blocked_screen = app._active_screen_key
            await pilot.press("escape")
            await pilot.pause()

            # Arm 5: hidden-screen guard blocks direct JumpToAddressRequested
            app.action_show_screen("patch")
            await pilot.pause()
            grp.post_message(GroupedChecksPanel.JumpToAddressRequested(0x102))
            await pilot.pause()
            hidden_blocked_screen = app._active_screen_key

            # Arm 6: invalid addresses (bool, negative, >32-bit) & no-image refusal
            await pilot.press("9")
            await pilot.pause()
            for bad in (True, -1, 2**32):
                grp.post_message(GroupedChecksPanel.JumpToAddressRequested(bad))  # type: ignore[arg-type]
            await pilot.pause()
            invalid_addr_screen = app._active_screen_key

            app.current_file = None
            before_no_img = len(captured)
            grp.post_message(GroupedChecksPanel.JumpToAddressRequested(0x102))
            await pilot.pause()
            no_img_screen = app._active_screen_key
            no_img_notices = captured[before_no_img:]
            app.set_status = orig_status  # type: ignore[method-assign]

            return {
                "arm1": (arm1_screen, arm1_focus, arm1_back_visible, arm1_back_label, arm1_returned),
                "blur": (blur_screen, blur_notices),
                "unaddr": (unaddr_screen, unaddr_notices),
                "modal": (modal_open, modal_blocked_screen),
                "hidden_blocked_screen": hidden_blocked_screen,
                "invalid_addr_screen": invalid_addr_screen,
                "no_img": (no_img_screen, no_img_notices),
            }

    res = asyncio.run(_drive())
    assert res["arm1"] == ("workspace", 0x102, True, "← Checks", "checks"), res["arm1"]
    assert res["blur"][0] == "checks", res["blur"]
    assert any("no go-to" in m.lower() for m in res["blur"][1]), res["blur"]
    assert res["unaddr"][0] == "checks", res["unaddr"]
    assert not any("no go-to" in m.lower() for m in res["unaddr"][1]), res["unaddr"]
    assert res["modal"] == (True, "checks"), res["modal"]
    assert res["hidden_blocked_screen"] == "patch", res["hidden_blocked_screen"]
    assert res["invalid_addr_screen"] == "checks", res["invalid_addr_screen"]
    assert res["no_img"][0] == "checks", res["no_img"]
    assert any("image" in m.lower() for m in res["no_img"][1]), res["no_img"]


# ---------------------------------------------------------------------------
# Batch 4, Increment 4 (US-TB4-4, R-TB4.13..16)
# ---------------------------------------------------------------------------


def test_r_tb4_13_crc_compact_bench_fold_and_zero_clipping(tmp_path: Path) -> None:
    """R-TB4.13: All 6 CRC Designer Selects use compact=True (height 1), #crc_json_preview
    sits above the fold at 120x34 & 200x44 across pristine/dirty/refusal/error states,
    narrow hero stays >= 5 outer rows unclipping store (even 64-bit mismatch at 80x24),
    and zero .crc-field-row children clip horizontally across all 4 sizes."""
    from textual.widgets import Input

    from s19_app.tui.operations.crc_kernel import PRESETS
    from tests.test_crc_designer_view import _loaded

    select_ids = (
        "crc_preset_select",
        "crc_field_store_endianness",
        "crc_coverage_intra_gap",
        "crc_coverage_join",
        "crc_coverage_on_gap_conflict",
        "crc_custom_vector_mode",
    )

    # Dense memory at 0x8000..0x8018 with 0x0000..0x0007 present for 64-bit mismatch test
    mem_clean = {0x8000 + i: ord(c) for i, c in enumerate("12345678")}
    mem_clean.update({0x8010 + i: ord(c) for i, c in enumerate("ABCDEFGH")})
    mem_clean.update({0x0000 + i: 0xAA for i in range(8)})

    async def _probe_size(sz: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=sz) as pilot:
            await pilot.pause()
            app.current_file = _loaded(mem_clean)
            await pilot.press("0")
            await pilot.pause()
            await pilot.pause()
            panel = app.query_one("#crc_designer_panel")
            hero = app.query_one("#crc_coverage_window", Static)
            jp = app.query_one("#crc_json_preview", Static)
            compact_flags = {
                sid: (app.query_one(f"#{sid}", Select).compact, app.query_one(f"#{sid}", Select).region.height)
                for sid in select_ids
            }
            clipped: list[tuple[str, int, int]] = []
            for row in panel.query(".crc-field-row"):
                row_r = row.region.right
                for child in row.children:
                    if child.display is False or child.has_class("hidden"):
                        continue
                    if child.region.width <= 0 or child.region.right > row_r:
                        clipped.append((child.id or type(child).__name__, child.region.right, row_r))
            widths = {
                fid: app.query_one(f"#{fid}", Input).region.width
                for fid in ("crc_field_width", "crc_field_poly", "crc_coverage_ranges")
            }
            hero_plain = hero.render().plain
            hero_lines = hero_plain.splitlines()
            fold_pristine = (jp.region.y, panel.region.bottom)
            hero_geom = (hero.region.height, hero.content_size.height, hero.content_size.width)

            # Check 64-bit mismatch and partial wrap safety at 80x24
            max_64_mismatch = (0, "")
            max_64_partial = (0, "")
            if sz == (80, 24):
                crc64 = next((p.name for p in PRESETS if p.width == 64), None)
                assert crc64 is not None, "expected a 64-bit preset in PRESETS"
                app.query_one("#crc_preset_select", Select).value = crc64
                await pilot.pause()
                await pilot.pause()
                plain64_mm = hero.render().plain
                lines64_mm = plain64_mm.splitlines()
                max_64_mismatch = (max((cell_len(ln) for ln in lines64_mm), default=0), plain64_mm)
                # Partial 64-bit mapping (4 of 8 bytes present at output_address 0x0)
                partial_mem = dict(mem_clean)
                for off in range(4, 8):
                    partial_mem.pop(off, None)
                app.current_file = _loaded(partial_mem)
                await pilot.pause(0.25)
                plain64_pt = hero.render().plain
                lines64_pt = plain64_pt.splitlines()
                max_64_partial = (max((cell_len(ln) for ln in lines64_pt), default=0), plain64_pt)

            # Check 120x34 fold under dirty, abort-refusal, and invalid-param states
            fold_states: dict[str, tuple[int, int]] = {}
            if sz == (120, 34):
                # dirty
                app.query_one("#crc_field_xorout", Input).value = "0x00000000"
                await pilot.pause(0.25)
                fold_states["dirty"] = (jp.region.y, panel.region.bottom)
                # invalid
                app.query_one("#crc_field_poly", Input).value = "ZZZ"
                await pilot.pause(0.25)
                fold_states["invalid"] = (jp.region.y, panel.region.bottom)
                # restore + abort refusal with dirty gap
                app.query_one("#crc_preset_select", Select).value = "CRC-32/ISO-HDLC"
                dirty_mem = dict(mem_clean)
                dirty_mem[0x800A] = 0x55
                app.current_file = _loaded(dirty_mem)
                app.query_one("#crc_coverage_join", Select).value = "fill"
                app.query_one("#crc_coverage_on_gap_conflict", Select).value = "abort"
                await pilot.pause(0.25)
                fold_states["abort"] = (jp.region.y, panel.region.bottom)

            return {
                "compact": compact_flags,
                "clipped": clipped,
                "widths": widths,
                "hero_geom": hero_geom,
                "hero_plain": hero_plain,
                "hero_lines": len(hero_lines),
                "max_64_mismatch": max_64_mismatch,
                "max_64_partial": max_64_partial,
                "fold_pristine": fold_pristine,
                "fold_states": fold_states,
            }

    p80 = asyncio.run(_probe_size((80, 24)))
    p104 = asyncio.run(_probe_size((104, 30)))
    p120 = asyncio.run(_probe_size((120, 34)))
    p200 = asyncio.run(_probe_size((200, 44)))

    for sz_name, p in (("80x24", p80), ("104x30", p104), ("120x34", p120), ("200x44", p200)):
        assert p["clipped"] == [], (sz_name, p["clipped"])
        for sid, (is_cmp, h) in p["compact"].items():  # type: ignore[union-attr]
            assert is_cmp is True and h == 1, (sz_name, sid, is_cmp, h)
        assert "store " in str(p["hero_plain"]), (sz_name, p["hero_plain"])
        assert p["hero_geom"][1] >= 3, (sz_name, p["hero_geom"])

    # Narrow hero fits unclipped (<= 6 outer rows, >= 3 inner rows) and 64-bit mismatch & partial fit width
    assert 5 <= p80["hero_geom"][0] <= 6, p80["hero_geom"]
    assert 5 <= p104["hero_geom"][0] <= 6, p104["hero_geom"]
    mm_len, mm_txt = p80["max_64_mismatch"]  # type: ignore[misc]
    pt_len, pt_txt = p80["max_64_partial"]  # type: ignore[misc]
    assert mm_len >= 50 and "✗ img " in mm_txt, (mm_len, mm_txt)
    assert mm_len <= p80["hero_geom"][2], (mm_len, p80["hero_geom"])
    assert pt_len >= 50 and "◐ partial " in pt_txt, (pt_len, pt_txt)
    assert pt_len <= p80["hero_geom"][2], (pt_len, p80["hero_geom"])

    # Desktop 120x34 & 200x44 JSON preview sits visibly above the fold
    assert p120["fold_pristine"][0] + 3 <= p120["fold_pristine"][1], p120["fold_pristine"]
    for st_name, (jy, pbot) in p120["fold_states"].items():  # type: ignore[union-attr]
        assert jy + 2 <= pbot, (st_name, jy, pbot)
    assert p200["fold_pristine"][0] + 10 <= p200["fold_pristine"][1], p200["fold_pristine"]

    # Desktop 200x44 width caps prevent unbounded stretching
    assert p200["widths"]["crc_field_width"] <= 10, p200["widths"]
    assert p200["widths"]["crc_field_poly"] <= 22, p200["widths"]
    assert p200["widths"]["crc_coverage_ranges"] <= 48, p200["widths"]

    # CSS cleanliness (no raw hexes, no retired selector names anywhere in styles.tcss)
    css_text = STYLES_PATH.read_text(encoding="utf-8")
    assert "crc-hero" not in css_text and "crc_live_verify" not in css_text
    b4_idx = css_text.find("Batch 4")
    assert b4_idx != -1 and _find_css_raw_hexes(css_text[b4_idx:]) == []


def test_r_tb4_14_crc_calm_dark_toggles_badges_and_single_status_bar(
    tmp_path: Path,
) -> None:
    """R-TB4.14: Calm Dark Switch slider CSS (no verdict green), synchronized [on]/[off]
    non-markup Static badges preserving TC-510 Label list, single bounded C-17 safe
    #crc_form_status in _RECOMPUTE_SURFACE_IDS for errors & dirty baseline across save/load."""
    from textual.widgets import Input, Label, Switch

    from s19_app.tui import crc_designer_view as cdv
    from s19_app.tui import insight_style

    tokens = insight_style.calm_dark_tokens()
    accent_calm = tokens["accent-calm"].lower()
    text_muted = tokens["text-muted"].lower()
    css_text = STYLES_PATH.read_text(encoding="utf-8")
    assert ".crc-field-switch > .switch--slider" in css_text
    assert ".crc-field-switch.-on > .switch--slider" in css_text
    assert "crc_form_status" in cdv._RECOMPUTE_SURFACE_IDS

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            await pilot.press("0")
            await pilot.pause()

            refin = app.query_one("#crc_field_refin", Switch)
            refout = app.query_one("#crc_field_refout", Switch)
            b_in = app.query_one("#crc_refin_state", Static)
            b_out = app.query_one("#crc_refout_state", Static)
            status = app.query_one("#crc_form_status", Static)

            row_labels = [str(lbl.render()) for lbl in refin.parent.query(Label)]
            on_slider_hex = refin.get_component_styles("switch--slider").color.hex.lower()
            seed_state = (
                refin.region.y == refout.region.y,
                b_in.render().plain,
                b_out.render().plain,
                b_in._render_markup,
                b_out._render_markup,
                status._render_markup,
                status.has_class("hidden"),
            )

            # Toggle refin -> [off] immediately & dirty status appears
            refin.value = False
            await pilot.pause()
            off_slider_hex = refin.get_component_styles("switch--slider").color.hex.lower()
            after_toggle = (
                b_in.render().plain,
                b_in.has_class("crc-toggle-on"),
                status.has_class("hidden"),
                status.has_class("crc-status-dirty"),
                status.render().plain,
            )

            # Save template -> dirty baseline resets cleanly (status hidden again)
            app.query_one("#crc_field_name", Input).value = "my_custom_crc"
            app.query_one("#crc_save_btn", Button).press()
            await pilot.pause(0.25)
            after_save_hidden = status.has_class("hidden")

            # Preset switch to CRC-16/CCITT-FALSE (refin=False, refout=False) -> both [off] & pristine
            app.query_one("#crc_preset_select", Select).value = "CRC-16/CCITT-FALSE"
            await pilot.pause()
            after_preset = (
                b_in.render().plain,
                b_out.render().plain,
                status.has_class("hidden"),
            )

            # Dirty edit, then Load saved my_custom_crc (refin=False, refout=True) via #crc_load_btn -> badges sync & dirty clears
            app.query_one("#crc_field_xorout", Input).value = "0x1234"
            await pilot.pause(0.25)
            assert status.has_class("crc-status-dirty")
            saved_custom = tmp_path / ".s19tool" / "templates" / "my_custom_crc.crc.json"
            app.query_one("#crc_load_path", Input).value = str(saved_custom)
            app.query_one("#crc_load_btn", Button).press()
            await pilot.pause(0.25)
            after_load = (
                b_in.render().plain,
                b_out.render().plain,
                status.has_class("hidden"),
            )

            # Direct refout toggle -> [off] immediately
            refout.value = False
            await pilot.pause()
            refout_off = (b_out.render().plain, b_out.has_class("crc-toggle-on"))

            # Hostile template name carrying OSC/CSI/newline + 120 chars -> scrubbed, 1-row, bounded dirty status
            import json
            raw_tpl = json.loads(saved_custom.read_text(encoding="utf-8"))
            raw_tpl["name"] = "evil\n\x1b]0;PWNED\x07\x1b[31mRED" + ("Y" * 120)
            hostile_tpl = tmp_path / ".s19tool" / "templates" / "hostile_dirty.crc.json"
            hostile_tpl.write_text(json.dumps(raw_tpl), encoding="utf-8")
            app.query_one("#crc_load_path", Input).value = str(hostile_tpl)
            app.query_one("#crc_load_btn", Button).press()
            await pilot.pause(0.25)
            hostile_load_msg = app.query_one("#crc_loadsave_status", Static).render().plain
            app.query_one("#crc_field_xorout", Input).value = "0x00000001"
            await pilot.pause(0.25)
            hostile_dirty_rendered = status.render()
            hostile_dirty = (
                hostile_load_msg,
                hostile_dirty_rendered.plain,
                list(hostile_dirty_rendered.spans),
                status.region.height,
            )

            # Hostile oversized non-hex payload -> single bounded literal error in #crc_form_status only
            hostile = "[bold]BAD[/]\x1b[31m" + ("Z" * 120)
            app.query_one("#crc_field_poly", Input).value = hostile
            await pilot.pause(0.25)
            err_rendered = status.render()
            err_state = (
                status.has_class("hidden"),
                status.has_class("crc-status-error"),
                err_rendered.plain,
                list(err_rendered.spans),
                app.query_one("#crc_json_preview", Static).render().plain,
                app.query_one("#crc_coverage_preview", Static).render().plain,
                app.query_one("#crc_coverage_window", Static).render().plain,
            )

            return {
                "row_labels": row_labels,
                "slider_hexes": (on_slider_hex, off_slider_hex),
                "seed": seed_state,
                "after_toggle": after_toggle,
                "after_save_hidden": after_save_hidden,
                "after_preset": after_preset,
                "after_load": after_load,
                "refout_off": refout_off,
                "hostile_dirty": hostile_dirty,
                "err": err_state,
            }

    res = asyncio.run(_drive())
    assert res["row_labels"] == ["Reflection", "in", "out"], res["row_labels"]
    assert res["slider_hexes"] == (accent_calm, text_muted), res["slider_hexes"]
    assert res["seed"] == (True, "[on]", "[on]", False, False, False, True), res["seed"]
    assert res["after_toggle"][0:4] == ("[off]", False, False, True), res["after_toggle"]
    assert "differs from" in str(res["after_toggle"][4]).lower(), res["after_toggle"]
    assert res["after_save_hidden"] is True, res
    assert res["after_preset"] == ("[off]", "[off]", True), res["after_preset"]
    assert res["after_load"] == ("[off]", "[on]", True), res["after_load"]
    assert res["refout_off"] == ("[off]", False), res["refout_off"]
    hd_load, hd_plain, hd_spans, hd_h = res["hostile_dirty"]  # type: ignore[misc]
    assert "Loaded template" in hd_load, hd_load
    assert "evil" in hd_plain and "RED" in hd_plain, repr(hd_plain)
    assert "\x1b" not in hd_plain and "\x07" not in hd_plain and "\n" not in hd_plain, repr(hd_plain)
    assert "PWNED" not in hd_plain and len(hd_plain) <= 100 and hd_spans == [] and hd_h == 1, (hd_plain, hd_spans, hd_h)
    assert res["err"][0] is False and res["err"][1] is True, res["err"]
    assert "Invalid parameters:" in str(res["err"][2]), res["err"]
    assert "\x1b" not in str(res["err"][2]) and len(str(res["err"][2])) <= 115, repr(res["err"][2])
    assert res["err"][3] == [], res["err"][3]
    # Error string is NOT spammed across preview / coverage / window
    for other_surface in res["err"][4:7]:
        assert "Invalid parameters:" not in str(other_surface), other_surface


def test_r_tb4_15_crc_keybar_bindings_and_sr2_guards(
    tmp_path: Path, monkeypatch
) -> None:
    """R-TB4.15: WINDOW_KEYS['crc_designer'] and CrcDesignerPanel.BINDINGS expose
    alt+s, alt+l, [, ]; live entry from Workspace and Rail cycles presets with single
    recompute without jumping to Flow Execution; alt+s/alt+l work from Input; Input [,
    expanded Select, hidden screen, and covering modal guards all hold."""
    from textual.widgets import Input

    from s19_app.tui import crc_designer_view as cdv
    from s19_app.tui import window_help as wh
    from s19_app.tui.operations.crc_kernel import PRESETS, SEED_ALGORITHM
    from s19_app.tui.rail import Rail

    preset_names = [p.name for p in PRESETS]
    seed_idx = preset_names.index(SEED_ALGORITHM.name)
    next_from_seed = preset_names[(seed_idx + 1) % len(preset_names)]

    expected_keys = ["alt+s", "alt+l", "left_square_bracket", "right_square_bracket"]
    assert [e.key for e in wh.WINDOW_KEYS["crc_designer"]] == expected_keys
    assert all(e.owner == "#crc_designer_panel" for e in wh.WINDOW_KEYS["crc_designer"])

    recompute_calls = 0
    orig_recompute = cdv.CrcDesignerPanel._recompute

    def _counted_recompute(self) -> None:
        nonlocal recompute_calls
        recompute_calls += 1
        orig_recompute(self)

    monkeypatch.setattr(cdv.CrcDesignerPanel, "_recompute", _counted_recompute)

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()

            # Enter CRC Designer via Rail + `0` (no .focus() proxy!)
            app.query_one(Rail).focus()
            await pilot.pause()
            await pilot.press("0")
            await pilot.pause()

            panel = app.query_one("#crc_designer_panel", cdv.CrcDesignerPanel)
            sel = app.query_one("#crc_preset_select", Select)
            seed_name = str(sel.value)

            # KeyBar row 2 paints CRC Designer keys
            key_row_text = str(app.query_one("#key_bar_window", Static).render())

            # Press `]` from landing focus -> cycles to next preset in EXACTLY 1 recompute (even past debounce) & stays on crc_designer
            before_rc = recompute_calls
            await pilot.press("right_square_bracket")
            await pilot.pause(0.3)
            after_next = (
                app._active_screen_key,
                str(sel.value),
                recompute_calls - before_rc,
            )

            # Press `[` -> back to seed; set PRESETS[0] and press `[` -> wraps to PRESETS[-1]; press `]` -> wraps to PRESETS[0]
            await pilot.press("left_square_bracket")
            await pilot.pause()
            back_seed = str(sel.value)
            sel.value = PRESETS[0].name
            await pilot.pause()
            panel.focus()
            await pilot.pause()
            await pilot.press("left_square_bracket")
            await pilot.pause()
            wrapped_last = str(sel.value)
            await pilot.press("right_square_bracket")
            await pilot.pause()
            wrapped_first = str(sel.value)

            # Return to PRESETS[0], focus #crc_field_name Input, type `[` -> stays in Input, does NOT cycle preset
            sel.value = PRESETS[0].name
            await pilot.pause()
            name_in = app.query_one("#crc_field_name", Input)
            name_in.value = "tok"
            name_in.focus()
            await pilot.pause()
            await pilot.press("left_square_bracket")
            await pilot.pause()
            # Also invoke action_prev_preset directly while Input is focused (defense-in-depth guard)
            panel.action_prev_preset()
            await pilot.pause()
            input_bracket = (str(sel.value), name_in.value)

            # Expanded Select guard: _step_preset is a no-op when a Select is expanded,
            # both when SelectOverlay is focused and when focus stays on the panel.
            sel.expanded = True
            await pilot.pause()
            panel._step_preset(1)
            sel.expanded = False
            panel.focus()
            await pilot.pause()
            sel.set_reactive(Select.expanded, True)
            panel._step_preset(1)
            sel.set_reactive(Select.expanded, False)
            await pilot.pause()
            expanded_unchanged = str(sel.value)

            # `alt+s` from inside #crc_load_path saves template; `alt+l` loads it back
            name_in.value = "keybar_saved_crc"
            load_in = app.query_one("#crc_load_path", Input)
            load_in.focus()
            await pilot.pause()
            await pilot.press("alt+s")
            await pilot.pause()
            save_status = app.query_one("#crc_loadsave_status", Static).render().plain
            saved_file = tmp_path / ".s19tool" / "templates" / "keybar_saved_crc.crc.json"
            saved_exists = saved_file.exists()

            load_in.value = str(saved_file)
            load_in.focus()
            await pilot.pause()
            await pilot.press("alt+l")
            await pilot.pause()
            load_status = (
                app.query_one("#crc_loadsave_status", Static).render().plain,
                app.query_one("#crc_form_status", Static).has_class("hidden"),
            )

            # Covering modal (`?` WindowHelpScreen): check_action False & `]` does not cycle preset
            panel.focus()
            await pilot.pause()
            await pilot.press("question_mark")
            await pilot.pause()
            modal_open = len(app.screen_stack) > 1
            modal_check_action = panel.check_action("next_preset", ())
            help_body = ""
            for w in app.screen.query(Static):
                help_body += "\n" + w.render().plain
            before_modal_preset = str(sel.value)
            await pilot.press("right_square_bracket")
            await pilot.pause()
            after_modal_preset = str(sel.value)
            await pilot.press("escape")
            await pilot.pause()

            # Hidden screen guard: switch to Workspace (`1`), check_action False & `]` opens flow_execution
            await pilot.press("1")
            await pilot.pause()
            hidden_check_action = panel.check_action("next_preset", ())
            await pilot.press("right_square_bracket")
            await pilot.pause()
            screen_after_hidden_bracket = app._active_screen_key

            return {
                "seed_name": seed_name,
                "key_row_text": key_row_text,
                "after_next": after_next,
                "back_seed": back_seed,
                "wrapped_last": wrapped_last,
                "wrapped_first": wrapped_first,
                "input_bracket": input_bracket,
                "expanded_unchanged": expanded_unchanged,
                "save": (save_status, saved_exists),
                "load_status": load_status,
                "modal": (modal_open, modal_check_action, before_modal_preset == after_modal_preset, help_body),
                "hidden": (hidden_check_action, screen_after_hidden_bracket),
            }

    res = asyncio.run(_drive())
    assert res["seed_name"] == SEED_ALGORITHM.name
    for tok in ("Save template", "Load template", "Preset -", "Preset +"):
        assert tok in str(res["key_row_text"]), (tok, res["key_row_text"])
    assert res["after_next"] == ("crc_designer", next_from_seed, 1), res["after_next"]
    assert res["back_seed"] == SEED_ALGORITHM.name, res["back_seed"]
    assert res["wrapped_last"] == PRESETS[-1].name, res["wrapped_last"]
    assert res["wrapped_first"] == PRESETS[0].name, res["wrapped_first"]
    assert res["input_bracket"][0] == PRESETS[0].name and "[" in str(res["input_bracket"][1]), res["input_bracket"]
    assert res["expanded_unchanged"] == PRESETS[0].name
    assert res["save"][1] is True and "Saved" in str(res["save"][0]), res["save"]
    assert "Loaded template" in str(res["load_status"][0]) and res["load_status"][1] is True, res["load_status"]
    assert res["modal"][0:3] == (True, False, True), res["modal"][0:3]
    assert "Save template" in str(res["modal"][3]) and "Preset +" in str(res["modal"][3])
    assert res["hidden"] == (False, "flow_execution"), res["hidden"]


def test_r_tb4_16_crc_u4_live_stored_word_comparator(tmp_path: Path) -> None:
    """R-TB4.16: Upgrade U4 live read-only 4-state stored-word comparator inside
    #crc_coverage_window: ✓ match, ✗ img <HEX>, endianness sensitivity, ◐ partial,
    ○ unmapped, clean abort refusal, and zero mem_map mutation."""
    import copy
    import zlib

    from textual.widgets import Input

    from tests.test_crc_designer_view import _loaded

    payload = b"12345678"
    expected_crc = zlib.crc32(payload)
    le_bytes = expected_crc.to_bytes(4, "little")
    be_bytes = expected_crc.to_bytes(4, "big")
    assert le_bytes != be_bytes

    def _make_loaded(extra: dict[int, int]):
        mem = {0x8000 + i: b for i, b in enumerate(payload)}
        mem.update(extra)
        return _loaded(mem)

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            await pilot.press("0")
            await pilot.pause()

            win = app.query_one("#crc_coverage_window", Static)
            app.query_one("#crc_coverage_ranges", Input).value = "0x00008000-0x00008008"
            app.query_one("#crc_field_output_address", Input).value = "0x00008100"
            app.query_one("#crc_field_store_endianness", Select).value = "little"
            await pilot.pause(0.25)

            # 1. Matching little-endian bytes -> ✓ match, zero mem_map mutation
            loaded_match = _make_loaded({0x8100 + i: le_bytes[i] for i in range(4)})
            snap_match = copy.deepcopy(loaded_match.mem_map)
            app.current_file = loaded_match
            await pilot.pause(0.25)
            txt_match = win.render().plain
            mutated_match = loaded_match.mem_map != snap_match

            # 2. Switch endianness to big -> same image bytes now mismatch (✗ img <LE_HEX>)
            app.query_one("#crc_field_store_endianness", Select).value = "big"
            await pilot.pause(0.25)
            txt_endian_mismatch = win.render().plain

            # 3. Partial mapping (only bytes 0..1 present, 2..3 absent) -> ◐ partial
            app.query_one("#crc_field_store_endianness", Select).value = "little"
            loaded_partial = _make_loaded({0x8100: le_bytes[0], 0x8101: le_bytes[1]})
            app.current_file = loaded_partial
            await pilot.pause(0.25)
            txt_partial = win.render().plain

            # 4. Unmapped output address (0 bytes present at 0x9000) -> ○ unmapped
            app.query_one("#crc_field_output_address", Input).value = "0x00009000"
            await pilot.pause(0.25)
            txt_unmapped = win.render().plain

            # 5. Abort refusal on dirty gap emits NO store bytes and NO comparator tokens
            app.query_one("#crc_coverage_ranges", Input).value = "0x00008000-0x00008008, 0x00008010-0x00008018"
            app.query_one("#crc_field_output_address", Input).value = "0x00008100"
            dirty_loaded = _make_loaded(
                {0x800A: 0x77, **{0x8010 + i: 0x11 for i in range(8)}, **{0x8100 + i: le_bytes[i] for i in range(4)}}
            )
            app.current_file = dirty_loaded
            app.query_one("#crc_coverage_join", Select).value = "fill"
            app.query_one("#crc_coverage_on_gap_conflict", Select).value = "abort"
            await pilot.pause(0.25)
            txt_refused = win.render().plain

            return {
                "txt_match": txt_match,
                "mutated_match": mutated_match,
                "txt_endian_mismatch": txt_endian_mismatch,
                "txt_partial": txt_partial,
                "txt_unmapped": txt_unmapped,
                "txt_refused": txt_refused,
            }

    res = asyncio.run(_drive())
    assert "✓ match" in str(res["txt_match"]), res["txt_match"]
    assert res["mutated_match"] is False
    assert f"✗ img {le_bytes.hex(' ').upper()}" in str(res["txt_endian_mismatch"]), res["txt_endian_mismatch"]
    assert f"◐ partial {le_bytes[0]:02X} {le_bytes[1]:02X} -- --" in str(res["txt_partial"]), res["txt_partial"]
    assert "○ unmapped" in str(res["txt_unmapped"]), res["txt_unmapped"]
    assert "refused" in str(res["txt_refused"]).lower(), res["txt_refused"]
    assert le_bytes.hex(" ").upper() not in str(res["txt_refused"]), res["txt_refused"]
    assert be_bytes.hex(" ").upper() not in str(res["txt_refused"]), res["txt_refused"]
    for tok in ("✓ match", "✗ img", "◐ partial", "○ unmapped"):
        assert tok not in str(res["txt_refused"]), (tok, res["txt_refused"])


# ===========================================================================
# Batch 4, Increment 5 — Flow Builder & Block Edit Modal Polish (R-TB4.17..20)
# ===========================================================================


def test_r_tb4_17_flow_builder_compact_cards_narrow_palette_and_caps(
    tmp_path: Path,
) -> None:
    """R-TB4.17: Compact 6-7 row cards below 36 rows preserving primary in/out rows,
    collapsed margins below 28 rows so palette/add/clip/run sit inside 80x24 at scroll 0,
    1-row unclipped 8-chip palette (max_scroll_x==0) at 80x24, expanded #flow_result at
    104x30 & 120x34, full desktop cards at 118x54 & 200x44, and #flow_ref <= 64c at 200x44."""
    from s19_app.tui.services.flow_model import (
        EXTERNAL_MODE_TERMINAL,
        REPORT_FMT_MD,
        CheckBlock,
        ExternalStepBlock,
        Flow,
        PatchBlock,
        ReportBlock,
        SourceBlock,
        WriteOutBlock,
    )
    from tests.b97_fixtures import flow_project, open_flow_builder
    from tests.b97_probes import painted_rows, settle

    demo_blocks = [
        SourceBlock("prg.s19"),
        PatchBlock("calib_hotfix.json"),
        CheckBlock("baseline.chk.json"),
        WriteOutBlock("out_patched.s19"),
    ]
    from s19_app.tui import flow_screens as _fs_17

    ext_rpt_lines = _fs_17.pipeline_text(
        [
            SourceBlock("prg.s19"),
            ExternalStepBlock(EXTERNAL_MODE_TERMINAL, "echo ok", "run.log", "ext.s19"),
            ReportBlock(report_format=REPORT_FMT_MD, title="Sprint"),
        ],
        24,
        0,
        compact=True,
    ).plain.splitlines()
    assert 6 <= len(ext_rpt_lines) <= 7, len(ext_rpt_lines)
    assert any("terminal · human" in ln for ln in ext_rpt_lines), ext_rpt_lines
    assert any("in · feeds" in ln for ln in ext_rpt_lines), ext_rpt_lines

    async def _probe(sz: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"s_{sz[0]}x{sz[1]}")
        async with app.run_test(size=sz) as pilot:
            await settle(pilot)
            await flow_project(app)
            panel = await open_flow_builder(app, pilot)
            panel.set_blocks(Flow(name="b4_inc5", blocks=list(demo_blocks)))
            await settle(pilot, 3)
            panel.scroll_home(animate=False)
            await settle(pilot, 2)

            pipe = panel.query_one("#flow_pipeline", Static)
            pipe_lines = pipe.render().plain.splitlines()
            pal = panel.query_one("#flow_palette")
            rpt_chip = panel.query_one("#flow_palette_report", Button)
            run_btn = panel.query_one("#flow_run", Button)
            add_btn = panel.query_one("#flow_add", Button)
            clip_row = panel.query_one("#flow_clip_row")
            result_box = panel.query_one("#flow_result")
            ref_in = panel.query_one("#flow_ref")
            a2l_in = panel.query_one("#flow_a2l_ref")

            return {
                "card_h": len(pipe_lines),
                "has_in": any("in · " in ln for ln in pipe_lines),
                "has_out": any(ln.lstrip("│ ").startswith("out ·") for ln in pipe_lines),
                "pal_h": pal.region.height,
                "pal_msx": pal.max_scroll_x,
                "rpt_inside_pal": rpt_chip.region.right <= pal.region.right,
                "rpt_painted": "\n".join(painted_rows(app, rpt_chip)),
                "panel_region": panel.region,
                "run_inside": panel.region.contains_region(run_btn.region),
                "add_inside": panel.region.contains_region(add_btn.region),
                "clip_inside": panel.region.contains_region(clip_row.region),
                "pal_inside": panel.region.contains_region(pal.region),
                "result_h": result_box.region.height,
                "ref_w": ref_in.region.width,
                "a2l_ref_w": a2l_in.region.width,
                "compact_h": panel.has_class("flow-compact-h"),
                "pal_margin_top": pal.styles.margin.top,
            }

    p80 = asyncio.run(_probe((80, 24)))
    p104 = asyncio.run(_probe((104, 30)))
    p120 = asyncio.run(_probe((120, 34)))
    p118 = asyncio.run(_probe((118, 54)))
    p200 = asyncio.run(_probe((200, 44)))
    p220 = asyncio.run(_probe((220, 60)))

    # Compact 6-7 row cards below 36 rows preserving in · / out ·
    for name, p in (("80x24", p80), ("104x30", p104), ("120x34", p120)):
        assert 6 <= int(p["card_h"]) <= 7, (name, p["card_h"])
        assert p["has_in"] and p["has_out"], (name, p)

    # Full desktop cards preserved at 118x54, 200x44 & 220x60 with named separator margin
    assert int(p118["card_h"]) >= 11 and p118["pal_margin_top"] == 1, p118
    assert int(p200["card_h"]) >= 11, p200["card_h"]
    assert int(p220["card_h"]) >= 11 and p220["pal_margin_top"] == 1, p220

    # 80x24 scroll-0 visibility & 1-row unclipped 8-chip palette + compact-h margin collapse
    assert p80["compact_h"] is True and p80["pal_margin_top"] == 0, p80
    assert p104["compact_h"] is False, p104
    assert p80["pal_h"] == 1 and p80["pal_msx"] == 0 and p80["rpt_inside_pal"], (p80["pal_h"], p80["pal_msx"], p80["rpt_inside_pal"])
    assert "REPORT" in str(p80["rpt_painted"]), p80["rpt_painted"]
    assert p80["pal_inside"] and p80["add_inside"] and p80["clip_inside"] and p80["run_inside"], p80
    assert int(p80["result_h"]) >= 3, p80["result_h"]

    # Expanded #flow_result space at 104x30 and 120x34 (1-row #flow_a2l_row
    # under R-FB-ADD.17 on default kind LOAD adjusts 8->7 and 12->11; still +4
    # rows over pre-Batch-4 while keeping 80x24 scroll-0 intact)
    assert int(p104["result_h"]) >= 7, p104["result_h"]
    assert int(p120["result_h"]) >= 11, p120["result_h"]

    # 200x44 and 220x60 single-reference entry width cap <= 64
    assert int(p200["ref_w"]) <= 64 and int(p200["a2l_ref_w"]) <= 64, p200
    assert int(p220["ref_w"]) <= 64 and int(p220["a2l_ref_w"]) <= 64, p220


def test_r_tb4_18_flow_pipeline_keyboard_canvas_and_guards(tmp_path: Path) -> None:
    """R-TB4.18: Focusable FlowPipelineCanvas accepts left/right/home/end clamped to chain
    bounds syncing #flow_pick & clip status without dirtying, auto-scrolls selected card
    without jumping on scrolled click, opens Edit on Enter and Remove confirm on Delete
    only when selected, and ignores keys when empty, hidden, or modal-covered."""
    from textual.widgets import Input

    from s19_app.tui import flow_screens as fs
    from s19_app.tui.services.flow_model import (
        Flow,
        PatchBlock,
        SourceBlock,
        WriteOutBlock,
    )
    from tests.b97_fixtures import flow_project, open_flow_builder
    from tests.b97_probes import settle

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await settle(pilot)
            await flow_project(app)
            panel = await open_flow_builder(app, pilot)
            canvas = panel.query_one("#flow_pipeline", fs.FlowPipelineCanvas)
            scroller = panel.query_one("#flow_pipeline_scroll")
            pick = panel.query_one("#flow_pick", Input)
            clip_status = panel.query_one("#flow_clip_status", Static)

            can_focus = canvas.can_focus

            # Empty chain: keys are no-ops
            canvas.focus()
            await settle(pilot, 2)
            await pilot.press("right", "enter", "delete")
            await settle(pilot, 2)
            empty_state = (pick.value, len(app.screen_stack), panel.is_dirty)

            # Populate 6-card scrolling chain
            blocks = [
                SourceBlock("prg.s19"),
                PatchBlock("p1.json"),
                PatchBlock("p2.json"),
                PatchBlock("p3.json"),
                PatchBlock("p4.json"),
                WriteOutBlock("out.s19"),
            ]
            panel.set_blocks(Flow(name="kb_chain", blocks=blocks))
            await settle(pilot, 3)

            # Unselected Delete/Enter MUST NOT open Remove/Edit or paint wiring refusal
            from textual import events as _ev

            wiring_notice = panel.query_one("#flow_wiring_notice", Static)
            pick.focus()
            await settle(pilot, 2)
            border_unfocused = str(scroller.styles.border_top)
            canvas.focus()
            await settle(pilot, 2)
            border_focused = str(scroller.styles.border_top)
            await pilot.press("delete")
            await settle(pilot, 2)
            unselected_delete_stack = len(app.screen_stack)
            unselected_delete_notice = wiring_notice.display
            await pilot.press("enter")
            await settle(pilot, 2)
            unselected_enter_stack = len(app.screen_stack)
            unselected_enter_notice = wiring_notice.display

            # Right -> selects #1, Right -> #2, Left -> #1, Left clamps at #1
            await pilot.press("right")
            await settle(pilot, 2)
            pick_1 = (pick.value, clip_status.render().plain, panel.is_dirty)
            await pilot.press("right")
            await settle(pilot, 2)
            pick_2 = pick.value
            await pilot.press("left")
            await settle(pilot, 2)
            pick_back_1 = pick.value
            await pilot.press("left")
            await settle(pilot, 2)
            pick_clamped_1 = pick.value

            # End -> selects #6 and auto-scrolls horizontally; Right clamps at #6
            await pilot.press("end")
            await settle(pilot, 2)
            end_state = (pick.value, scroller.scroll_x, panel.is_dirty)
            await pilot.press("right")
            await settle(pilot, 2)
            clamped_end = pick.value

            # Scrolled click on card #6 focuses canvas WITHOUT jumping scroll_x back to 0
            pick.focus()
            await settle(pilot, 2)
            sx_before_click = scroller.scroll_x
            span_fn = getattr(fs, "pipeline_card_x_span", None)
            span6 = span_fn(5, 6, panel._card_w, panel._spare) if span_fn else None
            vis_x = int(span6[0] - sx_before_click) + 3 if span6 else 3
            await pilot.click("#flow_pipeline_scroll", offset=(max(2, vis_x), 2))
            await settle(pilot, 2)
            sx_after_click = scroller.scroll_x
            click_focused = canvas.has_focus

            # Home -> selects #1 and scrolls back to 0
            await pilot.press("home")
            await settle(pilot, 2)
            home_state = (pick.value, scroller.scroll_x)

            # Enter -> opens FlowBlockEditScreen for #1; while modal covers screen,
            # canvas is non-interactive AND on_key ignores right/delete (SR2-1)
            await pilot.press("enter")
            await settle(pilot, 3)
            edit_modal = type(app.screen).__name__
            modal_interactive = (
                canvas._is_interactive() if hasattr(canvas, "_is_interactive") else True
            )
            pick_before_modal_key = pick.value
            stack_before_modal_key = len(app.screen_stack)
            canvas.on_key(_ev.Key("right", "right"))
            canvas.on_key(_ev.Key("delete", "delete"))
            await settle(pilot, 2)
            modal_key_noop = (
                pick.value == pick_before_modal_key
                and len(app.screen_stack) == stack_before_modal_key
            )
            if len(app.screen_stack) > 1:
                app.screen.dismiss(None)
                await settle(pilot, 2)

            # Delete & Backspace -> open ConfirmQuestionScreen for #1
            canvas.focus(scroll_visible=False)
            await settle(pilot, 2)
            await pilot.press("delete")
            await settle(pilot, 3)
            remove_modal = type(app.screen).__name__
            if len(app.screen_stack) > 1:
                app.screen.dismiss(False)
                await settle(pilot, 2)
            canvas.focus(scroll_visible=False)
            await settle(pilot, 2)
            await pilot.press("backspace")
            await settle(pilot, 3)
            backspace_modal = type(app.screen).__name__
            if len(app.screen_stack) > 1:
                app.screen.dismiss(False)
                await settle(pilot, 2)

            # Hidden screen guard: switch to Workspace (`1`), canvas is non-interactive
            # AND direct on_key(right/delete) causes zero selection or modal side effects
            canvas.focus(scroll_visible=False)
            await settle(pilot, 2)
            app.action_show_screen("workspace")
            await settle(pilot, 2)
            hidden_interactive = (
                canvas._is_interactive() if hasattr(canvas, "_is_interactive") else True
            )
            pick_before_hidden_key = pick.value
            stack_before_hidden_key = len(app.screen_stack)
            canvas.on_key(_ev.Key("right", "right"))
            canvas.on_key(_ev.Key("delete", "delete"))
            await settle(pilot, 2)
            hidden_key_noop = (
                pick.value == pick_before_hidden_key
                and len(app.screen_stack) == stack_before_hidden_key
            )

            return {
                "can_focus": can_focus,
                "focus_within_border": (border_unfocused, border_focused),
                "empty_state": empty_state,
                "unselected_stacks": (
                    unselected_delete_stack,
                    unselected_enter_stack,
                    unselected_delete_notice,
                    unselected_enter_notice,
                ),
                "pick_1": pick_1,
                "pick_2": pick_2,
                "pick_back_1": pick_back_1,
                "pick_clamped_1": pick_clamped_1,
                "end_state": end_state,
                "clamped_end": clamped_end,
                "click_scroll": (sx_before_click, sx_after_click),
                "click_focused": click_focused,
                "home_state": home_state,
                "edit_modal": edit_modal,
                "modal_interactive": modal_interactive,
                "modal_key_noop": modal_key_noop,
                "remove_modal": remove_modal,
                "backspace_modal": backspace_modal,
                "hidden_interactive": hidden_interactive,
                "hidden_key_noop": hidden_key_noop,
            }

    res = asyncio.run(_drive())
    assert res["can_focus"] is True
    assert res["focus_within_border"][0] != res["focus_within_border"][1], res["focus_within_border"]
    assert res["empty_state"] == ("", 1, False), res["empty_state"]
    assert res["unselected_stacks"] == (1, 1, False, False), res["unselected_stacks"]
    assert res["pick_1"][0] == "1" and "#1" in str(res["pick_1"][1]) and res["pick_1"][2] is False, res["pick_1"]
    assert res["pick_2"] == "2" and res["pick_back_1"] == "1" and res["pick_clamped_1"] == "1"
    assert res["end_state"][0] == "6" and int(res["end_state"][1]) > 0 and res["end_state"][2] is False, res["end_state"]
    assert res["clamped_end"] == "6"
    assert res["click_scroll"][1] == res["click_scroll"][0] and int(res["click_scroll"][0]) > 0, res["click_scroll"]
    assert res["click_focused"] is True, res["click_focused"]
    assert res["home_state"] == ("1", 0), res["home_state"]
    assert res["edit_modal"] == "FlowBlockEditScreen", res["edit_modal"]
    assert res["modal_interactive"] is False and res["modal_key_noop"] is True, res
    assert res["remove_modal"] == "ConfirmQuestionScreen", res["remove_modal"]
    assert res["backspace_modal"] == "ConfirmQuestionScreen", res["backspace_modal"]
    assert res["hidden_interactive"] is False and res["hidden_key_noop"] is True, res


def test_r_tb4_19_flow_builder_role_colors_missing_red_and_flow_refs(
    tmp_path: Path,
) -> None:
    """R-TB4.19: CHECK uses CYAN and WRITE-OUT uses LBLUE off verdict GREEN; missing:
    paints in alert RED; ONLY typed A2B_INPUT_FLOW #N bindings paint in LBLUE (literal
    filenames like '#1.s19' stay VALUE); exact card_w cell clamping; >= 20 deg from WAITING_HUMAN."""
    from rich.cells import cell_len

    from s19_app.tui import flow_screens as fs
    from s19_app.tui import insight_style
    from s19_app.tui.services.flow_model import (
        A2B_INPUT_FILE,
        A2B_INPUT_FLOW,
        A2BBlock,
        A2BInputBinding,
        BLOCK_CHECK,
        BLOCK_CRC,
        BLOCK_WRITE_OUT,
        CheckBlock,
        CrcBlock,
        SourceBlock,
        WriteOutBlock,
    )
    from tests.b97_probes import hue_distance

    look_fn = getattr(fs, "flow_kind_look", None)
    assert look_fn is not None, "flow_kind_look helper missing"
    assert look_fn(BLOCK_CHECK)[2] == insight_style.CYAN
    assert look_fn(BLOCK_WRITE_OUT)[2] == insight_style.LBLUE
    assert look_fn(BLOCK_CHECK)[2] != insight_style.GREEN
    assert look_fn(BLOCK_WRITE_OUT)[2] != insight_style.GREEN
    assert look_fn(BLOCK_CRC)[2] == insight_style.CRC_FAMILY
    assert insight_style.RED in fs._S_MISSING

    # Every role hue and alert hue stays >= 20 deg from WAITING_HUMAN
    for kind, (_g, _lbl, col, _d) in fs._KIND_LOOK.items():
        assert hue_distance(col, insight_style.WAITING_HUMAN) >= 20.0, (kind, col)
    assert hue_distance(insight_style.RED, insight_style.WAITING_HUMAN) >= 20.0

    # Render both full and compact chains with missing ref, typed flow binding #1, and literal file '#1.s19'
    blocks = [
        SourceBlock("prg.s19"),
        CheckBlock("missing_chk.json"),
        A2BBlock(
            image_a=A2BInputBinding(A2B_INPUT_FLOW, "0"),
            image_b=A2BInputBinding(A2B_INPUT_FILE, "#1.s19"),
        ),
        CrcBlock("crc.json"),
        WriteOutBlock("out.s19"),
    ]
    resolver = lambda ref: "project" if ref == "prg.s19" else "missing"  # noqa: E731

    for compact in (False, True):
        txt = fs.pipeline_text(blocks, 22, 0, resolver=resolver, compact=compact)
        lines = txt.plain.splitlines()
        expected_w = 5 * 22 + 4 * fs.CABLE_W
        assert all(cell_len(ln) == expected_w for ln in lines), (compact, [cell_len(ln) for ln in lines])

        # Find missing: span -> carries insight_style.RED
        miss_pos = txt.plain.index("missing:")
        miss_styles = [str(sp.style) for sp in txt.spans if sp.start <= miss_pos < sp.end]
        assert any(insight_style.RED.lower() in s.lower() for s in miss_styles), (compact, miss_styles)

        # Find typed '#1' (NOT '#1.s19') -> carries LBLUE; literal '#1.s19' -> carries VALUE, NOT LBLUE
        plain = txt.plain
        literal_pos = plain.index("#1.s19")
        lit_styles = [str(sp.style) for sp in txt.spans if sp.start <= literal_pos < sp.end]
        assert all(insight_style.LBLUE.lower() not in s.lower() for s in lit_styles), (compact, lit_styles)
        assert any(insight_style.VALUE.lower() in s.lower() for s in lit_styles), (compact, lit_styles)

        # Find typed A2B flow ref '#1' followed by space/box (not '.s19')
        typed_positions = []
        idx = 0
        while True:
            pos = plain.find("#1", idx)
            if pos == -1:
                break
            if not plain[pos : pos + 6].startswith("#1.s19") and plain[pos - 1 : pos] != "←":
                # Exclude top border "─ 1 ─" (which has no '#') and "← #1"
                if plain[pos - 2 : pos] != "← ":
                    typed_positions.append(pos)
            idx = pos + 2
        assert typed_positions, (compact, plain)
        typed_styles = [str(sp.style) for sp in txt.spans if sp.start <= typed_positions[0] < sp.end]
        assert any(insight_style.LBLUE.lower() in s.lower() for s in typed_styles), (compact, typed_styles)

    # Wide-character (CJK) cell clamping, two-missing A2B visibility at card_w=22,
    # and hostile markup + C0/C1/CSI/OSC literal rendering in compact & full modes
    import re as _re_h
    from s19_app.tui.services.flow_model import (
        EXTERNAL_MODE_TERMINAL,
        REPORT_FMT_MD,
        ExternalStepBlock,
        PatchBlock,
        ReportBlock,
    )

    cjk_blocks = [
        SourceBlock("日本語ファイル名.s19"),
        A2BBlock(
            image_a=A2BInputBinding(A2B_INPUT_FILE, "日本語Aファイル.s19"),
            image_b=A2BInputBinding(A2B_INPUT_FILE, "日本語Bファイル.s19"),
        ),
        ExternalStepBlock(EXTERNAL_MODE_TERMINAL, "日本語コマンド実行", "日.log", "出力.s19"),
    ]
    cjk_expected_w = 3 * 22 + 2 * fs.CABLE_W
    for compact in (False, True):
        cjk_txt = fs.pipeline_text(cjk_blocks, 22, 0, resolver=lambda _r: "missing", compact=compact)
        cjk_lines = cjk_txt.plain.splitlines()
        assert all(cell_len(ln) == cjk_expected_w for ln in cjk_lines), (
            compact,
            [cell_len(ln) for ln in cjk_lines],
        )
        # Compact two-missing A2B annotation at card_w=22 shows BOTH A and B unresolved
        assert "A miss" in cjk_txt.plain and "B miss" in cjk_txt.plain, (compact, cjk_txt.plain)

    hostile = "[red][bold][link=file:///x][@click=app.quit]\x1b[31m\x9b31m\x9d0;t\x07\x00"
    hostile_blocks = [
        PatchBlock(hostile + ".json"),
        A2BBlock(
            image_a=A2BInputBinding(A2B_INPUT_FILE, hostile + "A.s19"),
            image_b=A2BInputBinding(A2B_INPUT_FILE, hostile + "B.s19"),
        ),
        ExternalStepBlock(EXTERNAL_MODE_TERMINAL, hostile, hostile + ".log", hostile + ".s19"),
        ReportBlock(report_format=REPORT_FMT_MD, title=hostile),
    ]
    ctrl_bytes = frozenset(range(0x00, 0x20)) | frozenset(range(0x7F, 0xA0))
    forbid_re = _re_h.compile(r"link|click|^red$")
    for compact in (False, True):
        h_txt = fs.pipeline_text(hostile_blocks, 28, 0, resolver=lambda _r: "missing", compact=compact)
        h_lines = h_txt.plain.splitlines()
        assert all(cell_len(ln) == 4 * 28 + 3 * fs.CABLE_W for ln in h_lines), (compact, [cell_len(ln) for ln in h_lines])
        assert not any(ord(ch) in ctrl_bytes and ch != "\n" for ch in h_txt.plain), (compact, repr(h_txt.plain))
        assert "[red]" in h_txt.plain or "[bold]" in h_txt.plain, (compact, h_txt.plain)
        bad_h_spans = [str(sp.style) for sp in h_txt.spans if forbid_re.search(str(sp.style))]
        assert bad_h_spans == [], (compact, bad_h_spans)


def test_r_tb4_20_flow_block_edit_polish_alts_writeout_and_report_80x24(
    tmp_path: Path,
) -> None:
    """R-TB4.20: FlowBlockEditScreen renders block glyph & role color in title across all 8
    kinds with zero forbidden markup spans, priority Alt+S saves from focused Input/matrix,
    WriteOutBlock omits Browse, and ReportBlock reflows cleanly below 112 cols (80x24 & 104x30)
    preserving presets/matrix/title/contract/Save/Cancel at scroll 0 while keeping 3-zone at 120x30."""
    import re as _re

    from textual.widgets import DataTable, Input

    from s19_app.tui import flow_screens as fs
    from s19_app.tui import screens as scr
    from s19_app.tui.services import flow_persistence_service as fps
    from s19_app.tui.services.flow_model import (
        A2B_INPUT_FILE,
        A2B_INPUT_FLOW,
        A2BBlock,
        A2BInputBinding,
        CHECK_GATING_ADVISORY,
        EXTERNAL_MODE_TERMINAL,
        REPORT_FMT_MD,
        CheckBlock,
        CrcBlock,
        ExternalStepBlock,
        Flow,
        PatchBlock,
        ReportBlock,
        SourceBlock,
        WriteOutBlock,
    )
    from tests.b97_fixtures import flow_project
    from tests.b97_probes import painted_rows, settle, span_colours

    forbidden_span_re = _re.compile(r"link|click|bold|^red$")
    all_8 = [
        SourceBlock("prg.s19"),
        PatchBlock("calib_hotfix.json"),
        CheckBlock("baseline.chk.json", gating=CHECK_GATING_ADVISORY),
        CrcBlock("crc.json"),
        WriteOutBlock("out_patched.s19"),
        A2BBlock(
            image_a=A2BInputBinding(A2B_INPUT_FLOW, "0"),
            image_b=A2BInputBinding(A2B_INPUT_FILE, "alt.s19"),
        ),
        ExternalStepBlock(EXTERNAL_MODE_TERMINAL, "echo ok", "run.log", "out.s19"),
        ReportBlock(report_format=REPORT_FMT_MD, title="Sprint Summary"),
    ]
    wire_all = fps.flow_to_dict(Flow(name="e8", blocks=all_8))["blocks"]

    async def _drive_titles_and_alts() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / "t1")
        async with app.run_test(size=(120, 34)) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)

            title_checks = []
            write_out_browse = -1
            for idx, blk in enumerate(all_8):
                modal = scr.FlowBlockEditScreen(idx, blk, wire_all, project_dir)
                app.push_screen(modal)
                await settle(pilot, 3)
                title_w = modal.query_one(".modal-title", Static)
                rendered = title_w.render()
                glyph, _lbl, role_col, _d = fs._KIND_LOOK[blk.kind]
                bad_spans = [
                    str(sp.style)
                    for sp in getattr(rendered, "spans", [])
                    if forbidden_span_re.search(str(sp.style))
                ]
                painted_runs = [
                    r for r in span_colours(app, title_w) if r.source == "strip"
                ]
                has_role_col = any(
                    r.fg and r.fg.lower() == role_col.lower() and glyph in r.text
                    for r in painted_runs
                )
                title_checks.append((blk.kind, glyph in rendered.plain, blk.kind in rendered.plain.lower(), has_role_col, bad_spans))
                if isinstance(blk, WriteOutBlock):
                    write_out_browse = len(modal.query("#flow_edit_browse"))
                modal.dismiss(None)
                await settle(pilot, 2)

            # Live priority Alt+S save from focused #flow_edit_ref Input (no stray 's')
            # and SR2-1 top-screen guard when a child modal sits above FlowBlockEditScreen
            saved_out: list = []
            modal_s = scr.FlowBlockEditScreen(0, all_8[0], wire_all, project_dir)
            app.push_screen(modal_s, lambda res: saved_out.append(res))
            await settle(pilot, 3)
            inp = modal_s.query_one("#flow_edit_ref", Input)
            inp.value = "prg_v2.s19"
            child = scr.ConfirmQuestionScreen("Child guard", "noop", "Yes", "No")
            app.push_screen(child)
            await settle(pilot, 2)
            modal_s.action_save()
            await settle(pilot, 2)
            blocked_by_child = (len(saved_out) == 0 and len(app.screen_stack) == 3)
            child.dismiss(False)
            await settle(pilot, 2)

            inp.focus()
            await settle(pilot, 2)
            await pilot.press("alt+s")
            await settle(pilot, 3)
            alts_closed = len(app.screen_stack) == 1

            # Live priority Alt+S save from focused #flow_edit_rpt_matrix DataTable
            rpt_saved: list = []
            modal_r = scr.FlowBlockEditScreen(7, all_8[7], wire_all, project_dir)
            app.push_screen(modal_r, lambda res: rpt_saved.append(res))
            await settle(pilot, 3)
            modal_r.query_one("#flow_edit_rpt_title", Input).value = "Matrix Saved"
            modal_r.query_one("#flow_edit_rpt_matrix", DataTable).focus()
            await settle(pilot, 2)
            await pilot.press("alt+s")
            await settle(pilot, 3)
            rpt_alts_closed = len(app.screen_stack) == 1

            # Hostile markup + control-byte refusal on ExternalStepBlock (empty log) via Alt+S
            hostile_payload = "[red][bold][link=file:///pwn][@click=app.quit]\x1b[31m\x9b31m\x00"
            bad_ext = ExternalStepBlock(EXTERNAL_MODE_TERMINAL, hostile_payload, "run.log", "out.s19")
            refused_saved: list = []
            modal_bad = scr.FlowBlockEditScreen(6, bad_ext, wire_all, project_dir)
            app.push_screen(modal_bad, lambda res: refused_saved.append(res))
            await settle(pilot, 3)
            modal_bad.query_one("#flow_edit_ext_log", Input).value = ""
            modal_bad.query_one("#flow_edit_ext_output", Input).value = hostile_payload
            modal_bad.query_one("#flow_edit_ext_log", Input).focus()
            await settle(pilot, 2)
            await pilot.press("alt+s")
            await settle(pilot, 3)
            ref_w = modal_bad.query_one("#block_edit_refusal", Static)
            ref_rendered = ref_w.render()
            ref_plain = ref_rendered.plain
            ref_spans = [
                str(sp.style)
                for sp in getattr(ref_rendered, "spans", [])
                if forbidden_span_re.search(str(sp.style))
            ]
            ref_modal_open = len(app.screen_stack) == 2 and ref_w.display is True
            ref_saved_during = len(refused_saved)
            modal_bad.dismiss(None)
            await settle(pilot, 2)

            return {
                "title_checks": title_checks,
                "write_out_browse": write_out_browse,
                "blocked_by_child": blocked_by_child,
                "saved_out": saved_out,
                "alts_closed": alts_closed,
                "rpt_saved": rpt_saved,
                "rpt_alts_closed": rpt_alts_closed,
                "refusal": (ref_modal_open, ref_plain, ref_spans, ref_saved_during),
            }

    async def _probe_report(sz: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"rpt_{sz[0]}x{sz[1]}")
        async with app.run_test(size=sz) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            modal = scr.FlowBlockEditScreen(7, all_8[7], wire_all, project_dir)
            app.push_screen(modal)
            await settle(pilot, 3)

            dlg = modal.query_one("#block_edit_dialog")
            zones = modal.query_one("#flow_edit_rpt_zones")
            left_z = modal.query_one("#flow_edit_rpt_left")
            center_z = modal.query_one("#flow_edit_rpt_center")
            right_z = modal.query_one("#flow_edit_rpt_right")
            presets = modal.query_one("#flow_edit_rpt_presets")
            matrix = modal.query_one("#flow_edit_rpt_matrix", DataTable)
            title_in = modal.query_one("#flow_edit_rpt_title", Input)
            contract = modal.query_one("#flow_edit_rpt_contract", Static)
            save_btn = modal.query_one("#flow_edit_save", Button)
            cancel_btn = modal.query_one("#flow_edit_cancel", Button)

            out = {
                "narrow_cls": (dlg.has_class("rpt-modal-narrow"), zones.has_class("rpt-modal-narrow")),
                "zones_x": (left_z.region.x, center_z.region.x, right_z.region.x),
                "presets_msx": presets.max_scroll_x,
                "presets_painted": "\n".join(painted_rows(app, presets)),
                "matrix_painted": "\n".join(painted_rows(app, matrix)),
                "title_painted": "\n".join(painted_rows(app, title_in)),
                "contract_painted": "\n".join(painted_rows(app, contract)),
                "matrix_h": matrix.region.height,
                "save_in_vp": save_btn.region.bottom <= sz[1] and save_btn.region.width > 0,
                "cancel_in_vp": cancel_btn.region.bottom <= sz[1] and cancel_btn.region.width > 0,
            }
            if sz == (120, 30):
                await pilot.resize_terminal(80, 24)
                await settle(pilot, 4)
                out["after_resize_narrow"] = (
                    dlg.has_class("rpt-modal-narrow"),
                    zones.has_class("rpt-modal-narrow"),
                )
            return out

    res = asyncio.run(_drive_titles_and_alts())
    for kind, has_g, has_k, has_c, bad in res["title_checks"]:  # type: ignore[union-attr]
        assert has_g and has_k and has_c and bad == [], (kind, has_g, has_k, has_c, bad)
    assert res["write_out_browse"] == 0, res["write_out_browse"]
    assert any(
        getattr(b, "key", None) == "alt+s" and getattr(b, "priority", False)
        for b in scr.FlowBlockEditScreen.BINDINGS
    ), scr.FlowBlockEditScreen.BINDINGS
    assert res["blocked_by_child"] is True, res["blocked_by_child"]
    assert res["alts_closed"] is True
    assert len(res["saved_out"]) == 1 and res["saved_out"][0].image_ref == "prg_v2.s19", res["saved_out"]
    assert res["rpt_alts_closed"] is True
    assert len(res["rpt_saved"]) == 1 and res["rpt_saved"][0].title == "Matrix Saved", res["rpt_saved"]
    ctrl_bytes_20 = frozenset(range(0x00, 0x20)) | frozenset(range(0x7F, 0xA0))
    ref_open, ref_plain, ref_spans, ref_count = res["refusal"]  # type: ignore[misc]
    assert ref_open is True and ref_count == 0 and ref_plain and ref_spans == [], res["refusal"]
    assert not any(ord(ch) in ctrl_bytes_20 and ch != "\n" for ch in str(ref_plain)), repr(ref_plain)

    r80 = asyncio.run(_probe_report((80, 24)))
    r104 = asyncio.run(_probe_report((104, 30)))
    r120 = asyncio.run(_probe_report((120, 30)))

    for sz_name, rp in (("80x24", r80), ("104x30", r104)):
        assert rp["narrow_cls"] == (True, True), (sz_name, rp["narrow_cls"])
        assert rp["presets_msx"] == 0, (sz_name, rp["presets_msx"])
        for lbl in ("All Auto", "Checks Only", "Exec Summary", "Toggle Cell"):
            assert lbl in str(rp["presets_painted"]), (sz_name, lbl, rp["presets_painted"])
        assert int(rp["matrix_h"]) >= 3 and "[x]" in str(rp["matrix_painted"]), (sz_name, rp["matrix_h"], rp["matrix_painted"])
        assert "Sprint" in str(rp["title_painted"]), (sz_name, rp["title_painted"])
        assert "Included" in str(rp["contract_painted"]), (sz_name, rp["contract_painted"])
        assert rp["save_in_vp"] and rp["cancel_in_vp"], (sz_name, rp)
    lx, cx, rx = r120["zones_x"]  # type: ignore[misc]
    assert r120["narrow_cls"] == (False, False) and r120["presets_msx"] == 0, r120
    assert lx < cx < rx, r120["zones_x"]
    assert r120["after_resize_narrow"] == (True, True), r120["after_resize_narrow"]


# ===========================================================================
# Batch 4, Increment 6 (US-TB4-6, R-TB4.21..24) — Flow Execution & Async Workers
# ===========================================================================


def test_r_tb4_21_fx_docked_confirm_banner_and_boundaries(tmp_path: Path) -> None:
    """R-TB4.21: Docked Confirm: #N (c) inside single-row #fx_required at scroll 0
    across 80x24..200x44, zero margin bleed (BLANK=True), click & space confirmation
    through _post_confirm, disabled during in-flight run, preserved _filled & WAITING_HUMAN
    owner boundaries, and literal hostile chain-name rendering."""
    import re as _re21

    from s19_app.tui import flow_screens as fs
    from s19_app.tui import insight_style
    from tests.b97_fixtures import (
        flash_evidence,
        fx_project,
        import_lanes,
        run_lanes,
    )
    from tests.b97_probes import hue_matches, is_displayed, painted_rows, settle
    from tests.test_b97_flow_execution import poll, strip_runs

    THREE = ("patch_chain", "flash_chain", "err_chain")
    WAITING = insight_style.WAITING_HUMAN

    req_bar_cls = getattr(fs, "_FxRequiredBar", None)
    assert req_bar_cls is not None, "_FxRequiredBar container class missing"
    assert getattr(req_bar_cls, "BLANK", False) is True, "_FxRequiredBar.BLANK must be True"
    assert req_bar_cls().render().plain == "", "unmounted _FxRequiredBar.render() must not raise"

    def _filled(panel) -> list[str]:
        return sorted(
            w.id
            for w in panel.query("*")
            if w.id
            and is_displayed(w)
            and (w.has_class("fill-accent") or (isinstance(w, Button) and w.variant == "primary"))
        )

    async def _probe_size(sz: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"d_{sz[0]}x{sz[1]}")
        async with app.run_test(size=sz) as pilot:
            await settle(pilot)
            project_dir = await fx_project(app)
            flash_evidence(project_dir)
            panel = await import_lanes(app, pilot, *THREE)
            await run_lanes(app, pilot, panel, key=True)
            await settle(pilot, 3)

            req = panel.query_one("#fx_required")
            dock = panel.query_one("#fx_dock_confirm", Button)
            req_painted = [r for r in painted_rows(app, req) if r.strip()]
            dock_painted = " ".join(painted_rows(app, dock)).strip()
            # Live margin-gap cell between #fx_required_text and #fx_dock_confirm must be blank (0 bleed)
            gap_col = dock.region.x - req.region.x - 1
            gap_char = req_painted[0][gap_col] if (req_painted and 0 <= gap_col < len(req_painted[0])) else " "
            filled_waiting = _filled(panel)

            # Every WAITING cell in #fx_required belongs inside req.region (no bleed outside)
            owners = {
                panel.query_one("#fx_card_1_2"),
                panel.query_one("#fx_cable_1_1"),
                panel.query_one("#fx_lane_1_head"),
                panel.query_one("#fx_confirm_1"),
                req,
            }
            log_w = panel.query_one("#fx_log")
            wait_log_ys = {
                log_w.region.y + i
                for i, row in enumerate(painted_rows(app, log_w))
                if "□" in row
            }
            stray_wait = [
                r
                for r in strip_runs(app, panel)
                if (hue_matches(r.fg, WAITING) or hue_matches(r.bg, WAITING))
                and not any(w.region.contains(r.x, r.y) for w in owners)
                and not (r.y in wait_log_ys and "□" in r.text)
            ]

            return {
                "req_h": req.region.height,
                "req_in_panel": panel.region.contains_region(req.region),
                "dock_in_req": req.region.contains_region(dock.region),
                "dock_label": str(dock.label),
                "dock_painted": dock_painted,
                "gap_char": gap_char,
                "req_painted": req_painted,
                "req_render_plain": req.render().plain,
                "filled_waiting": filled_waiting,
                "stray_wait": stray_wait,
                "is_flow_chip": isinstance(dock, fs.FlowChip),
            }

    for sz in ((80, 24), (104, 30), (120, 34), (200, 44)):
        res = asyncio.run(_probe_size(sz))
        assert res["req_h"] == 1 and res["req_in_panel"] is True, (sz, res)
        assert res["dock_in_req"] is True, (sz, res)
        assert res["dock_label"] == "Confirm: #2 (c)", (sz, res["dock_label"])
        assert "Confirm: #2 (c)" in str(res["dock_painted"]), (sz, res["dock_painted"])
        assert res["gap_char"] == " ", (sz, res["gap_char"], res["req_painted"])
        assert "flash_chain" in str(res["req_render_plain"]), (sz, res["req_render_plain"])
        assert res["filled_waiting"] == ["fx_confirm_1", "fx_run"], (sz, res["filled_waiting"])
        assert res["stray_wait"] == [], (sz, res["stray_wait"])
        assert res["is_flow_chip"] is True

    # Activation via click and space, in-flight disable, and hostile chain-name literal safety
    async def _drive_activation_and_hostile() -> dict[str, object]:
        from tests.test_b97_flow_execution import HOSTILE_NAME, hostile_flow_file

        app = S19TuiApp(base_dir=tmp_path / "act")
        async with app.run_test(size=(80, 24)) as pilot:
            await settle(pilot)
            project_dir = await fx_project(app)
            flash_evidence(project_dir)
            panel = await import_lanes(app, pilot, *THREE)
            await run_lanes(app, pilot, panel, key=True)
            await settle(pilot, 3)

            # In-flight disable locks #fx_dock_confirm and _enable_runs restores it unconditionally
            panel._disable_runs()
            disabled_mid = panel.query_one("#fx_dock_confirm").disabled
            panel._enable_runs()
            disabled_after = panel.query_one("#fx_dock_confirm").disabled

            # Activate via Space key on focused #fx_dock_confirm (FlowChip)
            dock = panel.query_one("#fx_dock_confirm", Button)
            dock.focus()
            await settle(pilot, 2)
            await pilot.press("space")
            await poll(pilot, lambda: not panel.query_one("#fx_required").display and not panel.query_one("#fx_run").disabled, 200)
            await settle(pilot, 3)
            after_space_req = panel.query_one("#fx_required").display
            after_space_status = panel._lanes[1].last_status

            # Re-run and activate via live click on #fx_dock_confirm, then Enter on #fx_dock_confirm
            await run_lanes(app, pilot, panel)
            await settle(pilot, 3)
            await pilot.click("#fx_dock_confirm")
            await poll(pilot, lambda: not panel.query_one("#fx_required").display and not panel.query_one("#fx_run").disabled, 200)
            await settle(pilot, 3)
            after_click_state = (panel.query_one("#fx_required").display, panel._lanes[1].last_status)

            await run_lanes(app, pilot, panel)
            await settle(pilot, 3)
            dock.focus()
            await settle(pilot, 2)
            await pilot.press("enter")
            await poll(pilot, lambda: not panel.query_one("#fx_required").display and not panel.query_one("#fx_run").disabled, 200)
            await settle(pilot, 3)
            after_enter_state = (panel.query_one("#fx_required").display, panel._lanes[1].last_status)

            # Hostile chain name renders literally in live #fx_required with 0 forbidden spans/control bytes
            from tests.b97_fixtures import flash_chain_demo, import_flow, write_flow

            write_flow(project_dir, HOSTILE_NAME, flash_chain_demo(project_dir))
            await panel.begin_set_restore("h")
            await settle(pilot, 2)
            await import_flow(app, pilot, HOSTILE_NAME)
            await run_lanes(app, pilot, panel)
            await settle(pilot, 3)
            req_t = panel.query_one("#fx_required").render()
            req_plain = req_t.plain
            forbid = _re21.compile(r"link|click|^red$")
            req_bad_spans = [
                str(sp.style) for sp in getattr(req_t, "spans", []) if forbid.search(str(sp.style))
            ]
            req_ctrl = [ch for ch in req_plain if (ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F)]

            return {
                "disabled_mid": disabled_mid,
                "disabled_after": disabled_after,
                "after_space": (after_space_req, after_space_status),
                "after_click": after_click_state,
                "after_enter": after_enter_state,
                "hostile": (req_plain, req_bad_spans, req_ctrl),
            }

    act = asyncio.run(_drive_activation_and_hostile())
    assert act["disabled_mid"] is True and act["disabled_after"] is False, act
    assert act["after_space"] == (False, "ok"), act["after_space"]
    assert act["after_click"] == (False, "ok"), act["after_click"]
    assert act["after_enter"] == (False, "ok"), act["after_enter"]
    h_plain, h_spans, h_ctrl = act["hostile"]  # type: ignore[misc]
    assert "[bold]x[red]y" in str(h_plain) and h_spans == [] and h_ctrl == [], act["hostile"]


def test_r_tb4_22_fx_lane_progress_tracker_and_glyph_law(tmp_path: Path) -> None:
    """R-TB4.22: Pure _lane_progress_tracker uses strictly closed FX_CABLE_GLYPHS +
    FLOW_CABLE_GLYPHS (capped at 16 cells), paints right after status in #fx_lane_N_head
    at scroll x=0 across 80x24..200x44 even for 6-block and long hostile chain names,
    and preserves col-0 worst-status mark, '▓ <chain> · done' prefix, and set clock."""
    from rich.cells import cell_len

    from s19_app.tui import flow_screens as fs
    from s19_app.tui import insight_style
    from s19_app.tui.services.flow_model import (
        BLOCK_STATUS_ERROR,
        BLOCK_STATUS_NOTICES,
        BLOCK_STATUS_OK,
        BLOCK_STATUS_SKIPPED,
        BLOCK_STATUS_WAITING,
        Flow,
        PatchBlock,
        SourceBlock,
    )
    from tests.b97_fixtures import (
        flash_evidence,
        fx_project,
        import_lanes,
        patch_chain_demo,
        run_lanes,
        write_flow,
    )
    from tests.b97_probes import painted_rows, settle
    from tests.test_b97_flow_execution import poll

    tracker_fn = getattr(fs, "_lane_progress_tracker", None)
    assert tracker_fn is not None, "_lane_progress_tracker helper missing"

    allowed = set(fs.FX_CABLE_GLYPHS) | set(fs.FLOW_CABLE_GLYPHS)

    # Unit contract: compact vs dashed, unrun, waiting hue, >16 cap
    blocks4 = [SourceBlock("a.s19"), PatchBlock("p1.json"), PatchBlock("p2.json"), PatchBlock("p3.json")]
    lane_wait = fs._FxLane(
        name="demo",
        template="demo",
        flow=Flow(name="demo", blocks=blocks4),
        block_status={0: BLOCK_STATUS_OK, 1: BLOCK_STATUS_OK, 2: BLOCK_STATUS_WAITING, 3: BLOCK_STATUS_SKIPPED},
    )
    t_wide = tracker_fn(lane_wait, compact=False)
    t_comp = tracker_fn(lane_wait, compact=True)
    assert t_wide.plain == "▓─▓─□─░", t_wide.plain
    assert t_comp.plain == "▓▓□░", t_comp.plain
    assert set(t_wide.plain) <= allowed and set(t_comp.plain) <= allowed
    w_pos = t_wide.plain.index("□")
    w_styles = [str(sp.style) for sp in t_wide.spans if sp.start <= w_pos < sp.end]
    assert any("bold" in s.lower() and insight_style.WAITING_HUMAN.lower() in s.lower() for s in w_styles), w_styles

    lane_unrun = fs._FxLane(name="u", template="u", flow=Flow(name="u", blocks=blocks4))
    assert tracker_fn(lane_unrun, compact=False).plain == "░─░─░─░"

    lane_err = fs._FxLane(
        name="e",
        template="e",
        flow=Flow(name="e", blocks=blocks4),
        block_status={0: BLOCK_STATUS_OK, 1: BLOCK_STATUS_NOTICES, 2: BLOCK_STATUS_ERROR},
    )
    assert tracker_fn(lane_err, compact=True).plain == "▓◇✗░"

    blocks20 = [SourceBlock("a.s19")] + [PatchBlock(f"p{i}.json") for i in range(19)]
    lane_20 = fs._FxLane(
        name="big",
        template="big",
        flow=Flow(name="big", blocks=blocks20),
        block_status={0: BLOCK_STATUS_OK, 19: BLOCK_STATUS_ERROR},
    )
    t_20 = tracker_fn(lane_20, compact=False)
    assert cell_len(t_20.plain) <= 16 and "─" in t_20.plain and t_20.plain.endswith("✗"), t_20.plain
    assert set(t_20.plain) <= allowed

    # Live 4-size verification including done (▓), 6-block six_wait, and long hostile name at 80x24
    from tests.b97_fixtures import HOSTILE_NAME, flash_chain_demo
    from tests.b97_probes import hue_matches
    from tests.test_b97_flow_execution import strip_runs

    THREE = ("patch_chain", "flash_chain", "err_chain")
    WAITING = insight_style.WAITING_HUMAN

    async def _probe_size(sz: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"tr_{sz[0]}x{sz[1]}")
        async with app.run_test(size=sz) as pilot:
            await settle(pilot)
            project_dir = await fx_project(app)
            flash_evidence(project_dir)
            from dataclasses import replace as _dc_replace

            # A clean 1-block "done" lane (▓) so done-prefix + set clock are verified live
            write_flow(project_dir, "ok_done", [SourceBlock("prg.s19")])
            # Distinct 6-block waiting lane & long hostile waiting lane (no D7 output-name collision)
            from tests.b97_fixtures import six_wait_demo

            six_blocks = six_wait_demo(project_dir)
            six_blocks[-1] = _dc_replace(six_blocks[-1], output_name="six_wait_unique.s19")
            write_flow(project_dir, "six_wait_u", six_blocks)
            hostile_blocks = flash_chain_demo(project_dir)
            hostile_blocks[2] = _dc_replace(hostile_blocks[2], output_path="hostile_ext.s19")
            hostile_blocks[-1] = _dc_replace(hostile_blocks[-1], output_name="hostile_out.s19")
            write_flow(project_dir, HOSTILE_NAME, hostile_blocks)
            panel = await import_lanes(app, pilot, "ok_done", *THREE, "six_wait_u", HOSTILE_NAME)
            await run_lanes(app, pilot, panel, key=True)
            await settle(pilot, 3)

            scroll = panel.query_one("#fx_lanes_scroll")
            scroll.scroll_to(0, 0, animate=False, immediate=True)
            await settle(pilot, 2)
            painted_heads = []
            for i in range(6):
                hw = panel.query_one(f"#fx_lane_{i}_head", Static)
                scroll.scroll_to_widget(hw, animate=False, immediate=True, top=True)
                scroll.scroll_to(x=0, animate=False, immediate=True)
                await settle(pilot, 1)
                painted_heads.append(painted_rows(app, hw)[0].strip())
            scroll.scroll_to(0, 0, animate=False, immediate=True)
            await settle(pilot, 2)

            # Zero stray WAITING_HUMAN cells outside waiting owners
            waiting_owners = {
                panel.query_one("#fx_required"),
                panel.query_one("#fx_lane_2_head"),
                panel.query_one("#fx_card_2_2"),
                panel.query_one("#fx_cable_2_1"),
                panel.query_one("#fx_confirm_2"),
                panel.query_one("#fx_lane_4_head"),
                panel.query_one("#fx_card_4_4"),
                panel.query_one("#fx_cable_4_3"),
                panel.query_one("#fx_confirm_4"),
                panel.query_one("#fx_lane_5_head"),
                panel.query_one("#fx_card_5_2"),
                panel.query_one("#fx_cable_5_1"),
                panel.query_one("#fx_confirm_5"),
            }
            log_w = panel.query_one("#fx_log")
            wait_ys = {log_w.region.y + idx for idx, row in enumerate(painted_rows(app, log_w)) if "□" in row}
            stray_wait = [
                r
                for r in strip_runs(app, panel)
                if (hue_matches(r.fg, WAITING) or hue_matches(r.bg, WAITING))
                and not any(w.region.contains(r.x, r.y) for w in waiting_owners)
                and not (r.y in wait_ys and "□" in r.text)
            ]
            log_lines = [ln.plain for ln in panel._log]
            return {"heads": painted_heads, "log": log_lines, "stray_wait": stray_wait}

    for sz in ((80, 24), (104, 30), (120, 34), (200, 44)):
        res = asyncio.run(_probe_size(sz))
        heads = res["heads"]  # type: ignore[assignment]
        assert res["stray_wait"] == [], (sz, res["stray_wait"])
        # Lane 0: done (▓) prefix + set-clock stamp across ALL 4 sizes
        assert heads[0].startswith("▓ ok_done · done · ▓"), (sz, heads[0])
        assert [h[:1] for h in heads[1:4]] == ["◇", "□", "✗"], (sz, heads)
        # Lane 2 waiting tracker (▓▓□░ or ▓─▓─□─░) fully painted at scroll x=0
        assert ("▓▓□░" in heads[2] or "▓─▓─□─░" in heads[2]), (sz, heads[2])
        # Lane 3 error tracker painted at scroll x=0
        assert ("✗" in heads[3][2:]), (sz, heads[3])
        # Lane 4: 6-block six_wait (pauses at #5 -> ▓▓◇▓□░) keeps all 6 glyphs painted at scroll x=0
        assert ("▓▓◇▓□░" in heads[4] or "▓─▓─◇─▓─□─░" in heads[4]), (sz, heads[4])
        # Lane 5: long hostile chain name keeps ALL 4 tracker glyphs intact (no off-by-1 ▓▓□… clip!)
        assert ("▓▓□░" in heads[5] or "▓─▓─□─░" in heads[5]), (sz, heads[5])
        if sz[0] >= 104:
            term1 = next(ln for ln in res["log"] if " patch_chain · " in ln and "started" not in ln)  # type: ignore[union-attr]
            assert term1.split(" ")[0] in heads[1], (sz, heads[1], term1)


def test_r_tb4_23_fx_one_row_set_select_and_header_budget(tmp_path: Path) -> None:
    """R-TB4.23: 1-row #fx_set_select with borderless ellipsized Static#label on long
    saved set names, #fx_set_name <= 36c at 200x44, 8/8 header controls inside panel
    on 2 single rows across 80x24..200x44, hostile saved-set literal options, and
    strict tui_lint 0E/0W."""
    import subprocess
    import sys

    from textual.widgets import Select

    from tests.b97_fixtures import fx_project, import_lanes
    from tests.b97_probes import painted_rows, settle
    from tests.test_b97_flow_execution import HEADER_IDS, HOSTILE_NAME, hostile_set_file

    long_set = "daily_release_chain_set_v2_long_name"

    async def _probe_size(sz: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"sel_{sz[0]}x{sz[1]}")
        async with app.run_test(size=sz) as pilot:
            await settle(pilot)
            project_dir = await fx_project(app)
            hostile_set_file(project_dir)
            src_set = (project_dir / "flowsets" / f"{HOSTILE_NAME}.json").read_text(encoding="utf-8")
            (project_dir / "flowsets" / f"{long_set}.json").write_text(src_set, encoding="utf-8")
            panel = await import_lanes(app, pilot, "patch_chain")
            panel.set_available_sets([long_set, HOSTILE_NAME])
            await settle(pilot, 3)

            panel.scroll_home(animate=False)
            await settle(pilot, 2)
            sel = panel.query_one("#fx_set_select", Select)
            sel_cur = sel.query_one("SelectCurrent")
            sel_lbl = sel_cur.query_one("#label", Static)
            regions = {wid: panel.query_one(f"#{wid}").region for wid in HEADER_IDS}
            outside = [wid for wid, reg in regions.items() if not panel.region.contains_region(reg)]
            prompts = [p for p, _v in sel._options]
            from rich.text import Text as _RichText

            all_prompts_text = all(isinstance(p, _RichText) for p in prompts)
            bad_opt_spans = [
                str(sp.style)
                for p in prompts
                for sp in getattr(p, "spans", [])
                if any(k in str(sp.style) for k in ("link", "click", "bold", "red"))
            ]
            # Select the hostile saved-set option and verify live SelectCurrent > Static#label renders literally!
            sel.value = HOSTILE_NAME
            await settle(pilot, 2)
            hostile_lbl_r = sel_lbl.render()
            hostile_lbl_plain = hostile_lbl_r.plain
            hostile_lbl_spans = list(getattr(hostile_lbl_r, "spans", []))
            hostile_lbl_ctrl = [
                ch for ch in hostile_lbl_plain if (ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F)
            ]
            # Restore long_set for ellipsis check
            sel.value = long_set
            await settle(pilot, 2)
            return {
                "sel_h": sel.region.height,
                "cur_h": sel_cur.region.height,
                "lbl_h": sel_lbl.region.height,
                "lbl_painted": painted_rows(app, sel_lbl),
                "set_name_w": regions["fx_set_name"].width,
                "outside": outside,
                "heights": {r.height for r in regions.values()},
                "ys": len({r.y for r in regions.values()}),
                "all_prompts_text": all_prompts_text,
                "bad_opt_spans": bad_opt_spans,
                "hostile_lbl": (hostile_lbl_plain, hostile_lbl_spans, hostile_lbl_ctrl),
                "has_hostile_opt": any("[bold]" in str(p) for p in prompts),
            }

    for sz in ((80, 24), (104, 30), (120, 34), (200, 44)):
        res = asyncio.run(_probe_size(sz))
        assert res["sel_h"] == 1 and res["cur_h"] == 1 and res["lbl_h"] == 1, (sz, res)
        assert res["outside"] == [], (sz, res["outside"])
        assert res["heights"] == {1} and res["ys"] == 2, (sz, res)
        assert res["all_prompts_text"] is True and res["bad_opt_spans"] == [] and res["has_hostile_opt"] is True, (sz, res)
        hl_plain, hl_spans, hl_ctrl = res["hostile_lbl"]  # type: ignore[misc]
        assert "[bold]x[red]y" in str(hl_plain) and hl_spans == [] and hl_ctrl == [], (sz, res["hostile_lbl"])
        if sz == (200, 44):
            assert int(res["set_name_w"]) <= 36, res["set_name_w"]
        if sz == (80, 24):
            assert any("…" in row for row in res["lbl_painted"]), res["lbl_painted"]  # type: ignore[union-attr]

    # Verify Inc-6 CSS block is strictly #fx_panel-scoped with 0 raw hexes and 0 'light' tokens
    import re as _re23
    from s19_app.tui import flow_screens as _fs23

    css_path = Path(_fs23.__file__).resolve().parent / "styles.tcss"
    css_text = css_path.read_text(encoding="utf-8")
    marker = "/* --- Batch 4 Inc 6:"
    assert marker in css_text, "Batch 4 Inc 6 CSS block missing"
    inc6_start = css_text.index(marker)
    next_batch = css_text.find("/* === TUI Design 0.8.0 Batch 5", inc6_start)
    inc6_css = css_text[inc6_start:] if next_batch == -1 else css_text[inc6_start:next_batch]
    inc6_no_comments = _re23.sub(r"/\*.*?\*/", "", inc6_css, flags=_re23.S)
    assert not _re23.search(r"#[0-9a-fA-F]{3,8}\b", inc6_no_comments), inc6_no_comments
    assert "light" not in inc6_no_comments.lower(), inc6_no_comments
    for block_sel in _re23.findall(r"([^{}]+)\{", inc6_no_comments):
        for sel_part in block_sel.split(","):
            s = sel_part.strip()
            assert s.startswith("#fx_panel"), f"unscoped Inc-6 CSS selector: {s!r}"

    # Fail-loud strict lint check on repo tui/ (CI-safe only when CI=true and local skill dir absent)
    import os

    repo_root = Path(__file__).resolve().parents[1]
    lint_script = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"
    if lint_script.is_file() or not os.environ.get("CI"):
        assert lint_script.is_file(), f"strict tui_lint.py missing at {lint_script}"
        proc = subprocess.run(
            [sys.executable, "-B", str(lint_script), "--strict", str(repo_root / "s19_app" / "tui")],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr


def test_r_tb4_24_off_thread_workers_responsiveness_and_busy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-TB4.24/1: Builder run_flow and Execution run_chain_set execute off the UI thread
    (worker_tid != ui_tid) while UI events stay responsive, live elapsed busy indicators
    paint safely without matching .flow-banner or mutating self._log or parsing hostile
    chain-name markup, and 0 new S19TuiApp attributes are introduced."""
    import threading

    from s19_app.tui import flow_screens as fs
    from s19_app.tui.services import flow_execution_service as fes
    from tests.b97_fixtures import flow_project, fx_project, import_lanes, open_flow_builder
    from tests.b97_probes import painted_rows, settle
    from tests.test_b97_flow_execution import poll

    ui_tid = threading.get_ident()
    orig_run_flow = fes.run_flow
    orig_run_set = fes.run_chain_set

    builder_entered = threading.Event()
    builder_release = threading.Event()
    builder_tids: list[int] = []

    def slow_run_flow(flow, ctx):
        builder_tids.append(threading.get_ident())
        builder_entered.set()
        builder_release.wait(timeout=5.0)
        return orig_run_flow(flow, ctx)

    fx_entered = threading.Event()
    fx_release = threading.Event()
    fx_tids: list[int] = []

    def slow_run_set(chains, ctx, **kwargs):
        fx_tids.append(threading.get_ident())
        fx_entered.set()
        fx_release.wait(timeout=5.0)
        return orig_run_set(chains, ctx, **kwargs)

    monkeypatch.setattr(fes, "run_flow", slow_run_flow)
    monkeypatch.setattr(fes, "run_chain_set", slow_run_set)

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(104, 30)) as pilot:
            await settle(pilot)
            await flow_project(app)

            # 1. Builder off-thread worker + live UI responsiveness + busy indicator
            builder = await open_flow_builder(app, pilot)
            from s19_app.tui.services.flow_model import Flow, SourceBlock

            builder.set_blocks(Flow(name="w_b", blocks=[SourceBlock("prg.s19")]))
            await settle(pilot, 2)
            builder.query_one("#flow_run", Button).press()
            await poll(pilot, lambda: builder_entered.is_set(), 200)
            await pilot.pause(0.25)

            # While worker is blocked, UI stays responsive (focus shift succeeds!)
            b_busy_running = builder.is_running
            b_run_disabled = builder.query_one("#flow_run").disabled
            b_busy_lines = [w.render().plain for w in builder.query(".flow-busy-line")]
            b_banner_during = len(builder.query("#flow_result .flow-banner"))
            builder.query_one("#flow_clear").focus()
            await settle(pilot, 2)
            b_focus_moved = app.focused is not None and app.focused.id == "flow_clear"

            builder_release.set()
            await poll(pilot, lambda: not builder.is_running and not builder.query_one("#flow_run").disabled, 200)
            await settle(pilot, 3)
            b_timer_after = getattr(builder, "_busy_timer", None)
            b_banner_after = len(builder.query("#flow_result .flow-banner"))

            # 2. Execution off-thread worker + transient busy line on #fx_log (self._log unmutated)
            await fx_project(app)
            fx = await import_lanes(app, pilot, "patch_chain")
            log_before = list(fx._log)
            fx.query_one("#fx_run", Button).press()
            await poll(pilot, lambda: fx_entered.is_set(), 200)
            await pilot.pause(0.25)

            fx_run_disabled = fx.query_one("#fx_run").disabled
            fx_dock_disabled = fx.query_one("#fx_dock_confirm").disabled
            fx_busy_log = fx.run_log_plain()
            fx_busy_rows = [r for r in painted_rows(app, fx.query_one("#fx_log")) if r.strip()]
            fx_internal_log_during = list(fx._log)
            fx.query_one("#fx_import").focus()
            await settle(pilot, 2)
            fx_focus_moved = app.focused is not None and app.focused.id == "fx_import"

            fx_release.set()
            await poll(pilot, lambda: not fx.is_busy and not fx.query_one("#fx_run").disabled, 200)
            await settle(pilot, 3)
            fx_timer_after = getattr(fx, "_busy_timer", None)
            fx_log_after = fx.run_log_plain()

            # 3. Hostile chain-name busy label renders literally with markup=False
            fx.begin_run_busy("Re-running [red][bold][@click=app.quit]\x1b[31m")
            await settle(pilot, 2)
            fx_log_w = fx.query_one("#fx_log", Static)
            hostile_busy_render = fx_log_w.render()
            hostile_busy_plain = hostile_busy_render.plain
            busy_start = hostile_busy_plain.index("Re-running ")
            hostile_busy_bad = [
                str(sp.style)
                for sp in getattr(hostile_busy_render, "spans", [])
                if sp.end > busy_start
                and any(k in str(sp.style) for k in ("link", "click", "bold", "red"))
            ]
            hostile_busy_ctrl = [
                ch for ch in hostile_busy_plain if ch != "\n" and (ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F)
            ]
            fx._end_run_busy()
            fx._paint_log()
            fx._enable_runs()

            return {
                "b_state": (b_busy_running, b_run_disabled, b_busy_lines, b_banner_during, b_focus_moved, b_timer_after, b_banner_after),
                "fx_state": (fx_run_disabled, fx_dock_disabled, fx_busy_log, len(fx_busy_rows), len(log_before), len(fx_internal_log_during), fx_focus_moved, fx_timer_after, fx_log_after),
                "hostile_busy": (hostile_busy_plain, hostile_busy_bad, hostile_busy_ctrl),
            }

    res = asyncio.run(_drive())
    assert builder_tids and builder_tids[0] != ui_tid, (builder_tids, ui_tid)
    assert fx_tids and fx_tids[0] != ui_tid, (fx_tids, ui_tid)

    b_run, b_dis, b_lines, b_ban_dur, b_foc, b_tmr, b_ban_aft = res["b_state"]  # type: ignore[misc]
    assert b_run is True and b_dis is True and b_ban_dur == 0 and b_foc is True, res["b_state"]
    assert any("Running flow ·" in ln for ln in b_lines), b_lines
    assert b_tmr is None and b_ban_aft >= 1, res["b_state"]

    fx_dis, fx_dock_dis, fx_blog, fx_brows, fx_lb, fx_ld, fx_foc, fx_tmr, fx_laft = res["fx_state"]  # type: ignore[misc]
    assert fx_dis is True and fx_dock_dis is True and fx_foc is True, res["fx_state"]
    assert "Running set ·" in str(fx_blog) and fx_brows <= fs.FX_LOG_MAX_ROWS, (fx_blog, fx_brows)
    assert fx_lb == fx_ld, "begin_run_busy must not mutate self._log"
    assert fx_tmr is None and "Running set ·" not in str(fx_laft), (fx_tmr, fx_laft)

    hb_plain, hb_bad, hb_ctrl = res["hostile_busy"]  # type: ignore[misc]
    assert "[red][bold]" in str(hb_plain) and hb_bad == [] and hb_ctrl == [], res["hostile_busy"]


def test_r_tb4_24_worker_exclusion_stale_discard_and_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-TB4.24/2: Off-thread confirm re-run (worker_tid != ui_tid), single-run and
    cross-panel exclusion, stale completion discard across mid-run begin_set_restore and
    project unload (no IndexError, no _last_flow_run leak), late timer tick no-op, and
    single-line English exception recovery on Builder, Execution set, and confirm re-run."""
    import threading

    from s19_app.tui import flow_screens as fs
    from s19_app.tui.services import flow_execution_service as fes
    from s19_app.tui.services.flow_model import Flow, SourceBlock
    from tests.b97_fixtures import (
        flash_evidence,
        flow_project,
        fx_project,
        import_lanes,
        open_flow_builder,
        run_lanes,
    )
    from tests.b97_probes import settle
    from tests.test_b97_flow_execution import poll

    ui_tid = threading.get_ident()
    orig_run_flow = fes.run_flow
    orig_run_set = fes.run_chain_set

    gate: dict[str, object] = {
        "fx_wait": False,
        "fx_raise": None,
        "fx_entered": threading.Event(),
        "fx_release": threading.Event(),
        "fx_calls": [],
        "b_wait": False,
        "b_raise": None,
        "b_entered": threading.Event(),
        "b_release": threading.Event(),
        "b_calls": [],
    }

    def wrapped_run_set(chains, ctx, **kwargs):
        gate["fx_calls"].append((threading.get_ident(), kwargs.get("mode")))  # type: ignore[attr-defined]
        if gate["fx_wait"]:
            gate["fx_entered"].set()  # type: ignore[attr-defined]
            gate["fx_release"].wait(timeout=5.0)  # type: ignore[attr-defined]
        if gate["fx_raise"] is not None:
            raise gate["fx_raise"]  # type: ignore[misc]
        return orig_run_set(chains, ctx, **kwargs)

    def wrapped_run_flow(flow, ctx):
        gate["b_calls"].append(threading.get_ident())  # type: ignore[attr-defined]
        if gate["b_wait"]:
            gate["b_entered"].set()  # type: ignore[attr-defined]
            gate["b_release"].wait(timeout=5.0)  # type: ignore[attr-defined]
        if gate["b_raise"] is not None:
            raise gate["b_raise"]  # type: ignore[misc]
        return orig_run_flow(flow, ctx)

    monkeypatch.setattr(fes, "run_chain_set", wrapped_run_set)
    monkeypatch.setattr(fes, "run_flow", wrapped_run_flow)

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(104, 30)) as pilot:
            await settle(pilot)
            project_dir = await fx_project(app)
            flash_evidence(project_dir)
            builder = app.query_one("#flow_panel", fs.FlowBuilderPanel)
            builder.set_blocks(Flow(name="b", blocks=[SourceBlock("prg.s19")]))
            app.action_show_screen("flow_execution")
            await settle(pilot, 2)
            fx = await import_lanes(app, pilot, "patch_chain", "flash_chain")
            await run_lanes(app, pilot, fx)
            await settle(pilot, 3)

            # 1. Confirm re-run off-thread + concurrent duplicate & cross-panel exclusion
            fx_before = len(gate["fx_calls"])  # type: ignore[arg-type]
            b_before = len(gate["b_calls"])  # type: ignore[arg-type]
            gate["fx_wait"] = True
            gate["fx_entered"].clear()  # type: ignore[attr-defined]
            gate["fx_release"].clear()  # type: ignore[attr-defined]
            fx.query_one("#fx_dock_confirm", Button).press()
            await poll(pilot, lambda: gate["fx_entered"].is_set(), 200)  # type: ignore[attr-defined]

            # Try duplicate Execution confirms, Run, and cross-panel Builder run while in flight
            fx.query_one("#fx_run", Button).press()
            fx.query_one("#fx_confirm_1", Button).press()
            fx.query_one("#fx_dock_confirm", Button).press()
            fx.post_message(fs.FlowExecutionPanel.RunRequested(fx.lane_specs(), fx.mode, "dup"))
            builder.post_message(fs.FlowBuilderPanel.RunRequested(builder.current_flow))
            await settle(pilot, 3)
            calls_during_confirm = (
                len(gate["fx_calls"]) - fx_before,  # type: ignore[arg-type]
                len(gate["b_calls"]) - b_before,  # type: ignore[arg-type]
            )

            # 2. Mid-run begin_set_restore + fresh 2-lane restore keeps _worker_live exclusion
            # active while old thread still runs, then discards stale confirm result without
            # IndexError or overwriting newly restored lane 1 once thread finishes!
            fresh_flow = Flow(name="fresh_lane", blocks=[SourceBlock("prg.s19")])
            await fx.begin_set_restore("fresh")
            fx.add_lane("fresh_a", fresh_flow)
            fx.add_lane("fresh_b", fresh_flow)
            await settle(pilot, 2)
            # While thread is still blocked on fx_release, _worker_live keeps controls locked!
            mid_restore_still_locked = (fx.is_busy, fx.query_one("#fx_run").disabled)
            gate["fx_release"].set()  # type: ignore[attr-defined]
            await poll(pilot, lambda: not fx.is_busy and not fx.query_one("#fx_run").disabled, 200)
            await settle(pilot, 3)
            gate["fx_wait"] = False
            post_restore_state = (
                fx.lane_count(),
                fx._lanes[1].last_status,
                fx.is_busy,
                fx.query_one("#fx_run").disabled,
            )

            # Late timer tick no-op after _end_run_busy (paint fresh log first so log_snap is clean)
            fx._paint_log()
            await settle(pilot, 1)
            log_snap = fx.run_log_plain()
            fx._tick_run_busy()
            late_tick_unchanged = fx.run_log_plain() == log_snap

            # 3. Stale Builder completion after project unload must not write _last_flow_run
            # and must remove .flow-busy-line from #flow_result!
            await open_flow_builder(app, pilot)
            app._last_flow_run = None
            gate["b_wait"] = True
            gate["b_entered"].clear()  # type: ignore[attr-defined]
            gate["b_release"].clear()  # type: ignore[attr-defined]
            builder.query_one("#flow_run", Button).press()
            await poll(pilot, lambda: gate["b_entered"].is_set(), 200)  # type: ignore[attr-defined]
            # Simulate session/project reset mid-run
            orig_proj = app._active_project_dir
            app._active_project_dir = lambda: None  # type: ignore[method-assign]
            gate["b_release"].set()  # type: ignore[attr-defined]
            await poll(pilot, lambda: not builder.is_running and not builder.query_one("#flow_run").disabled, 200)
            await settle(pilot, 3)
            gate["b_wait"] = False
            app._active_project_dir = orig_proj  # type: ignore[method-assign]
            stale_builder_res = (
                app._last_flow_run,
                builder.query_one("#flow_run").disabled,
                len(builder.query(".flow-busy-line")),
            )

            # 3b. Reverse cross-panel exclusion: while Builder runs, pressing Confirm in Execution
            # starts 0 Execution runs, rolls back lane.confirmed, and leaves lane confirmable after Builder finishes!
            app.action_show_screen("flow_execution")
            await settle(pilot, 2)
            await fx.begin_set_restore("rev_cross")
            await settle(pilot, 2)
            fx = await import_lanes(app, pilot, "patch_chain", "flash_chain")
            await run_lanes(app, pilot, fx)
            await settle(pilot, 3)
            fx_calls_before_rev = len(gate["fx_calls"])  # type: ignore[arg-type]
            gate["b_wait"] = True
            gate["b_entered"].clear()  # type: ignore[attr-defined]
            gate["b_release"].clear()  # type: ignore[attr-defined]
            builder.post_message(fs.FlowBuilderPanel.RunRequested(builder.current_flow))
            await poll(pilot, lambda: gate["b_entered"].is_set(), 200)  # type: ignore[attr-defined]
            fx.query_one("#fx_dock_confirm", Button).press()
            await settle(pilot, 4)
            rev_during = (
                len(gate["fx_calls"]) - fx_calls_before_rev,  # type: ignore[arg-type]
                fx._lanes[1].paused_block,
                fx._lanes[1].confirmed,
                fx.query_one("#fx_required").display,
                "another flow run is in progress" in fx.run_log_plain(),
            )
            gate["b_release"].set()  # type: ignore[attr-defined]
            await poll(pilot, lambda: not builder.is_running, 200)
            await settle(pilot, 3)
            gate["b_wait"] = False
            # Now confirm succeeds cleanly because lane 1 was rolled back and re-armed!
            fx.query_one("#fx_dock_confirm", Button).press()
            await poll(pilot, lambda: not fx.query_one("#fx_required").display and not fx.query_one("#fx_run").disabled, 200)
            await settle(pilot, 3)
            rev_after = (
                len(gate["fx_calls"]) - fx_calls_before_rev,  # type: ignore[arg-type]
                fx._lanes[1].last_status,
            )

            # 4. Worker exception recovery on Builder, Execution set run, and confirm re-run
            app._last_flow_run = None
            gate["b_raise"] = RuntimeError("boom_builder")
            builder.query_one("#flow_run", Button).press()
            await poll(pilot, lambda: not builder.is_running and not builder.query_one("#flow_run").disabled, 200)
            await settle(pilot, 3)
            gate["b_raise"] = None
            b_err_text = " ".join(w.render().plain for w in builder.query("#flow_result Static"))
            b_err_state = (app._last_flow_run, builder.query_one("#flow_run").disabled, b_err_text)

            app.action_show_screen("flow_execution")
            await settle(pilot, 2)
            await fx.begin_set_restore("err_case")
            await settle(pilot, 2)
            fx = await import_lanes(app, pilot, "patch_chain", "flash_chain")
            gate["fx_raise"] = RuntimeError("boom_set")
            fx.query_one("#fx_run", Button).press()
            await poll(pilot, lambda: "boom_set" in fx.run_log_plain() and not fx.query_one("#fx_run").disabled, 200)
            await settle(pilot, 3)
            gate["fx_raise"] = None
            fx_err_log = fx.run_log_plain()
            fx_err_enabled = (not fx.query_one("#fx_run").disabled, not fx.query_one("#fx_dock_confirm").disabled)

            # Real run -> lane 1 pauses -> confirm re-run raises -> lane 1 still waiting & enabled
            await run_lanes(app, pilot, fx)
            await settle(pilot, 3)
            log_before_cerr = fx.run_log_plain().splitlines()
            gate["fx_raise"] = RuntimeError("boom_confirm")
            fx.query_one("#fx_dock_confirm", Button).press()
            await poll(pilot, lambda: "boom_confirm" in fx.run_log_plain() and not fx.query_one("#fx_dock_confirm").disabled, 200)
            await settle(pilot, 3)
            gate["fx_raise"] = None
            log_after_cerr = fx.run_log_plain().splitlines()
            cerr_state = (
                len(log_after_cerr) - len(log_before_cerr),
                log_after_cerr[-1] if log_after_cerr else "",
                fx._lanes[1].paused_block,
                fx.query_one("#fx_dock_confirm").disabled,
                fx.query_one("#fx_confirm_1").disabled,
            )

            return {
                "confirm_tid": gate["fx_calls"][fx_before][0],  # type: ignore[index]
                "calls_during_confirm": calls_during_confirm,
                "mid_restore_still_locked": mid_restore_still_locked,
                "post_restore_state": post_restore_state,
                "late_tick_unchanged": late_tick_unchanged,
                "stale_builder_res": stale_builder_res,
                "rev_during": rev_during,
                "rev_after": rev_after,
                "b_err_state": b_err_state,
                "fx_err": (fx_err_log, fx_err_enabled),
                "cerr_state": cerr_state,
            }

    res = asyncio.run(_drive())
    assert res["confirm_tid"] != ui_tid, (res["confirm_tid"], ui_tid)
    assert res["calls_during_confirm"] == (1, 0), res["calls_during_confirm"]
    assert res["mid_restore_still_locked"] == (True, True), res["mid_restore_still_locked"]
    assert res["post_restore_state"] == (2, "", False, False), res["post_restore_state"]
    assert res["late_tick_unchanged"] is True
    assert res["stale_builder_res"] == (None, False, 0), res["stale_builder_res"]
    assert res["rev_during"] == (0, 2, (), True, True), res["rev_during"]
    assert res["rev_after"] == (1, "ok"), res["rev_after"]
    assert res["b_err_state"][0] is None and res["b_err_state"][1] is False, res["b_err_state"]
    assert "boom_builder" in str(res["b_err_state"][2]) and "Traceback" not in str(res["b_err_state"][2])
    assert res["fx_err"][0].splitlines() == ["✗ run failed - RuntimeError: boom_set"], res["fx_err"]
    assert res["fx_err"][1] == (True, True), res["fx_err"]
    c_delta, c_last, c_paused, c_dock_dis, c_btn_dis = res["cerr_state"]  # type: ignore[misc]
    assert c_delta == 1 and "boom_confirm" in str(c_last) and "Traceback" not in str(c_last), res["cerr_state"]
    assert c_paused == 2 and c_dock_dis is False and c_btn_dis is False, res["cerr_state"]

    # Frozen flow_execution_service.py untouched & 0 new S19TuiApp self.* attrs in app/flow.py
    import ast as _ast24
    import subprocess as _sp24

    repo_root = Path(__file__).resolve().parents[1]
    fes_src = (repo_root / "s19_app/tui/services/flow_execution_service.py").read_text(encoding="utf-8")
    fes_tree = _ast24.parse(fes_src)
    for node in _ast24.walk(fes_tree):
        if isinstance(node, _ast24.Import):
            for alias in node.names:
                assert not alias.name.startswith("textual"), alias.name
        elif isinstance(node, _ast24.ImportFrom):
            assert not (node.module or "").startswith("textual"), node.module

    has_base_sha = (
        _sp24.run(
            ["git", "cat-file", "-e", "4687dbae4^{commit}"],
            cwd=str(repo_root),
            capture_output=True,
            check=False,
        ).returncode
        == 0
    )
    if has_base_sha:
        fes_diff = _sp24.run(
            ["git", "diff", "4687dbae4", "--", "s19_app/tui/services/flow_execution_service.py"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        assert fes_diff.returncode == 0 and fes_diff.stdout.strip() == "", fes_diff.stdout[:400]

    def _self_attrs(src: str) -> set[str]:
        attrs: set[str] = set()
        for node in _ast24.walk(_ast24.parse(src)):
            if isinstance(node, (_ast24.Assign, _ast24.AnnAssign)):
                targets = node.targets if isinstance(node, _ast24.Assign) else [node.target]
                for tgt in targets:
                    if isinstance(tgt, _ast24.Attribute) and isinstance(tgt.value, _ast24.Name) and tgt.value.id == "self":
                        attrs.add(tgt.attr)
        return attrs

    flow_attrs = _self_attrs((repo_root / "s19_app/tui/app/flow.py").read_text(encoding="utf-8"))
    assert flow_attrs <= {"_last_flow_run"}, flow_attrs
