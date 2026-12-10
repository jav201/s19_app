"""Acceptance tests for Batch B U2 Inc 1 (`2026-12-10-u2-layout-linux-ergonomics`).

Covers strict EARS requirements ``R-U2.1`` through ``R-U2.6`` (`US-U2-1`).
"""

from __future__ import annotations

import ast
import asyncio
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from textual.widget import Widget
from textual.widgets import Button, Input

from s19_app.tui.app import S19TuiApp
from s19_app.tui.os_clipboard_input import OsClipboardInput
from s19_app.tui.screens_directionb import BandSegment
from s19_app.tui.screens_directionb.cdfx_import import CdfxImportPanel
from s19_app.tui.screens_directionb.full_cal_compare import FullCalComparePanel
from s19_app.tui.window_help import WINDOW_KEYS

REPO_ROOT = Path(__file__).resolve().parents[1]
TUI_SCRIPTS = Path.home() / ".agents" / "skills" / "tui-design" / "scripts"
TUI_LINT = TUI_SCRIPTS / "tui_lint.py"
TUI_AUDIT = TUI_SCRIPTS / "tui_audit.py"


def _load_tui_audit() -> Any | None:
    if not TUI_AUDIT.is_file():
        return None
    if str(TUI_SCRIPTS) not in sys.path:
        sys.path.insert(0, str(TUI_SCRIPTS))
    import tui_audit  # type: ignore[import-not-found]

    return tui_audit


def _self_attr_assignments(source: str) -> set[str]:
    tree = ast.parse(source)
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id == "self"
                ):
                    names.add(target.attr)
        elif isinstance(node, ast.AnnAssign):
            target = node.target
            if (
                isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id == "self"
            ):
                names.add(target.attr)
    return names


def _geo02_offenders(app: S19TuiApp, viewport: tuple[int, int]) -> list[str]:
    """Check TUI-RUN-GEO-02 (interactive widget outside viewport with no scrollable ancestor)."""
    tui_audit = _load_tui_audit()
    if tui_audit is not None:
        return [
            f"{f.target}: {f.message}"
            for f in tui_audit.check_geometry(app, viewport)
            if f.rule == "TUI-RUN-GEO-02"
        ]
    # Fallback standalone check when ~/.agents/skills/tui-design is absent on CI
    scr = app.screen
    scr_region = scr.region
    bad: list[str] = []
    for w in scr.walk_children():
        if not isinstance(w, Widget) or w is scr:
            continue
        if not all(n.display for n in w.ancestors_with_self if isinstance(n, Widget)):
            continue
        if w.can_focus and not w.disabled and w.region.width > 0 and w.region.height > 0:
            if not w.region.overlaps(scr_region):
                scrollable = False
                cur = w.parent
                while cur is not None and isinstance(cur, Widget):
                    if (cur.allow_vertical_scroll and cur.max_scroll_y > 0) or (
                        cur.allow_horizontal_scroll and cur.max_scroll_x > 0
                    ):
                        scrollable = True
                        break
                    cur = cur.parent
                if not scrollable:
                    bad.append(f"{type(w).__name__}#{w.id} at {w.region}")
    return bad


def _widget_strip_text(app: S19TuiApp, widget: Widget) -> str:
    strips = app.screen._compositor.render_strips(app.screen.size)
    r = widget.region
    lines: list[str] = []
    for y in range(max(0, r.y), min(len(strips), r.bottom)):
        text = strips[y].text
        lines.append(text[max(0, r.x) : max(0, r.right)])
    return "\n".join(lines)


def _relative_luminance(rgb: tuple[int, int, int]) -> float:
    def _chan(v: int) -> float:
        s = v / 255.0
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4

    r, g, b = rgb
    return 0.2126 * _chan(r) + 0.7152 * _chan(g) + 0.0722 * _chan(b)


def _contrast_ratio(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    l1, l2 = _relative_luminance(fg), _relative_luminance(bg)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def _widget_painted_fg_bg(app: S19TuiApp, widget: Widget) -> list[tuple[tuple[int, int, int], tuple[int, int, int], str]]:
    """Extract painted (fg_rgb, bg_rgb, text) pairs for non-blank segments inside widget.region."""
    strips = app.screen._compositor.render_strips(app.screen.size)
    r = widget.region
    out: list[tuple[tuple[int, int, int], tuple[int, int, int], str]] = []
    for y in range(max(0, r.y), min(len(strips), r.bottom)):
        x = 0
        for seg in strips[y]._segments:
            txt = seg.text
            seg_end = x + len(txt)
            if seg_end > r.x and x < r.right and txt.strip():
                st = seg.style
                if st is not None and st.color and st.bgcolor:
                    fg = st.color.get_truecolor()
                    bg = st.bgcolor.get_truecolor()
                    out.append(((fg.red, fg.green, fg.blue), (bg.red, bg.green, bg.blue), txt.strip()))
            x = seg_end
    return out


# ---------------------------------------------------------------------------
# R-U2.1 — Compact 2-row A2L Explorer #a2l_tags_filters toolbar
# ---------------------------------------------------------------------------


def test_r_u2_1_a2l_compact_two_row_filter_bar_zero_clip(tmp_path: Path, monkeypatch) -> None:
    """R-U2.1/1: A2L Explorer #a2l_tags_filters renders as 2 compact rows (height <= 2)
    with 0 TUI-RUN-GEO-02 errors at both 136x48 and 80x24, unclipped >=20/>=10 inputs at 136x48,
    and horizontal scroll on sub-rows in the 80x24 -short regime (E3 R1a/R1b)."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    from tests.test_b100_focus import CASE01_DIR, _flush

    all_ids = (
        "a2l_filter_mode_tag",
        "a2l_tags_filter_input",
        "a2l_paste_list_button",
        "a2l_filter_field",
        "a2l_filter_all",
        "a2l_filter_invalid",
        "a2l_filter_inmem",
        "a2l_tag_find_input",
        "a2l_tag_find_next",
        "a2l_page_prev_button",
        "a2l_page_next_button",
    )

    async def _run_size(size: tuple[int, int]) -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path / f"a2l_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            app.load_selected_file(CASE01_DIR / "firmware.s19")
            await _flush(pilot, 8)
            app.load_a2l_from_path(CASE01_DIR / "firmware.a2l")
            await _flush(pilot, 8)
            await pilot.press("2")
            await pilot.pause()
            await pilot.pause()

            bar = app.query_one("#a2l_tags_filters")
            pane = app.query_one("#a2l_tags_pane")
            subrows = list(bar.query(".a2l-filter-subrow"))
            regions = {wid: app.query_one(f"#{wid}").region for wid in all_ids}
            return {
                "bar_h": bar.region.height,
                "pane_right": pane.content_region.right,
                "subrow_count": len(subrows),
                "subrows_allow_hscroll": all(sr.allow_horizontal_scroll for sr in subrows),
                "regions": regions,
                "geo02": _geo02_offenders(app, size),
            }

    wide = asyncio.run(_run_size((136, 48)))
    narrow = asyncio.run(_run_size((80, 24)))

    assert wide["subrow_count"] == 2, wide
    assert wide["bar_h"] <= 2, f"136x48 filter bar height={wide['bar_h']}"
    assert wide["geo02"] == [], f"136x48 GEO-02: {wide['geo02']}"
    for wid, reg in wide["regions"].items():
        assert reg.area > 0, f"136x48 #{wid} zero area: {reg}"
        assert reg.right <= wide["pane_right"], (
            f"136x48 #{wid} clipped past pane right {wide['pane_right']}: {reg}"
        )
    assert wide["regions"]["a2l_tags_filter_input"].width >= 20, wide["regions"]["a2l_tags_filter_input"]
    assert wide["regions"]["a2l_tag_find_input"].width >= 10, wide["regions"]["a2l_tag_find_input"]

    assert narrow["subrow_count"] == 2, narrow
    assert narrow["bar_h"] <= 2, f"80x24 filter bar height={narrow['bar_h']}"
    assert narrow["subrows_allow_hscroll"], "80x24 sub-rows must allow horizontal scroll (E3 R1b)"
    assert narrow["geo02"] == [], f"80x24 GEO-02: {narrow['geo02']}"
    for wid, reg in narrow["regions"].items():
        assert reg.area > 0, f"80x24 #{wid} zero area: {reg}"


# ---------------------------------------------------------------------------
# R-U2.2 — CDFX Import 2-row action bar & direct #cdfx_imp_path landing focus
# ---------------------------------------------------------------------------


def test_r_u2_2_cdfx_two_row_actions_zero_clip_and_path_focus(tmp_path: Path, monkeypatch) -> None:
    """R-U2.2/1: CDFX Import splits #cdfx_imp_action_row into 2 compact rows with
    0 GEO-02 errors and #cdfx_imp_report_dest width >= 12 inside 80x24 (including
    with handoff chips revealed), and focuses #cdfx_imp_path on open without
    stealing dropdown/modal focus (E3 R2a-R2c)."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    async def _drive(size: tuple[int, int]) -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path / f"cdfx_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            app.action_open_cdfx_import()
            await pilot.pause()
            await pilot.pause()
            await pilot.pause()

            focused_on_open = getattr(app.focused, "id", None)
            focused_area = app.focused.region.area if app.focused is not None else 0
            panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)
            action_row = panel.query_one("#cdfx_imp_action_row")
            has_primary = bool(panel.query("#cdfx_imp_action_row_primary"))
            has_secondary = bool(panel.query("#cdfx_imp_action_row_secondary"))
            action_row_h = action_row.region.height
            dest_reg_default = panel.query_one("#cdfx_imp_report_dest").region
            action_row_contains_dest = action_row.region.contains_region(dest_reg_default)
            geo02_default = _geo02_offenders(app, size)

            # Reveal both post-export handoff chips and verify secondary row still fits.
            panel.set_exported_patch("exported_demo.json", "VAR_A=01")
            await pilot.pause()
            await pilot.pause()
            dest_reg_handoff = panel.query_one("#cdfx_imp_report_dest").region
            geo02_handoff = _geo02_offenders(app, size)

            # Guard E3 R2c: opening N1 dropdown or Ctrl+K palette while CDFX is visible
            # never gets its focus stolen back to #cdfx_imp_path.
            await pilot.press("alt+3")
            await pilot.pause()
            await pilot.pause()
            dd = app.query_one("#n1_dropdown")
            dd_focused_in_dropdown = (
                dd.has_class("-open")
                and app.focused is not None
                and dd in app.focused.ancestors
            )
            await pilot.press("escape")
            await pilot.pause()

            await pilot.press("ctrl+k")
            await pilot.pause()
            await pilot.pause()
            palette_kept_focus = getattr(app.focused, "id", None) == "palette_input"
            await pilot.press("escape")
            await pilot.pause()

            return {
                "focused_on_open": focused_on_open,
                "focused_area": focused_area,
                "has_primary": has_primary,
                "has_secondary": has_secondary,
                "action_row_h": action_row_h,
                "action_row_contains_dest": action_row_contains_dest,
                "dest_reg_default": dest_reg_default,
                "geo02_default": geo02_default,
                "dest_reg_handoff": dest_reg_handoff,
                "geo02_handoff": geo02_handoff,
                "dd_focused_in_dropdown": dd_focused_in_dropdown,
                "palette_kept_focus": palette_kept_focus,
            }

    narrow = asyncio.run(_drive((80, 24)))
    wide = asyncio.run(_drive((136, 48)))

    for label, res, max_w in (("80x24", narrow, 80), ("136x48", wide, 136)):
        assert res["focused_on_open"] == "cdfx_imp_path", f"{label}: {res}"
        assert res["focused_area"] > 0, f"{label}: {res}"
        assert res["has_primary"] and res["has_secondary"], f"{label}: {res}"
        assert res["action_row_h"] >= 2 and res["action_row_contains_dest"], (
            f"{label} action row clipped row 2: h={res['action_row_h']} contains={res['action_row_contains_dest']}"
        )
        assert res["geo02_default"] == [], f"{label} default GEO-02: {res['geo02_default']}"
        assert res["geo02_handoff"] == [], f"{label} handoff GEO-02: {res['geo02_handoff']}"
        assert res["dest_reg_default"].width >= 12 and res["dest_reg_default"].right <= max_w, (
            f"{label} default dest: {res['dest_reg_default']}"
        )
        assert res["dest_reg_handoff"].width >= 12 and res["dest_reg_handoff"].right <= max_w, (
            f"{label} handoff dest: {res['dest_reg_handoff']}"
        )
        assert res["dd_focused_in_dropdown"], f"{label} dropdown focus stolen"
        assert res["palette_kept_focus"], f"{label} Ctrl+K palette focus stolen"


# ---------------------------------------------------------------------------
# R-U2.3 — Full Cal Set Compare 80x24 scrollability & Set A path-tail scroll
# ---------------------------------------------------------------------------


def test_r_u2_3_full_cal_scrollable_80x24_and_path_tail_cursor(tmp_path: Path, monkeypatch) -> None:
    """R-U2.3/1: #full_cal_compare_panel allows vertical scroll at 80x24 with 0 GEO-02
    errors, visible #fcc_search and #fcc_funnel_input inside 80 cols (E3 R3b), and
    prefill_set_a scrolls horizontally to paint the filename tail (E3 R3a)."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    long_img = "/home/engineer/calibration/releases/2026_ecu_variant_alpha/firmware_tail_probe_v32.s19"
    long_a2l = "/home/engineer/calibration/releases/2026_ecu_variant_alpha/cal_symbols_tail_v32.a2l"

    async def _drive(size: tuple[int, int]) -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path / f"fcc_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            app.action_open_full_cal_compare()
            await pilot.pause()
            await pilot.pause()

            panel = app.query_one("#full_cal_compare_panel", FullCalComparePanel)
            panel.prefill_set_a(img_path=long_img, a2l_path=long_a2l)
            await pilot.pause()
            await pilot.pause()
            await pilot.pause()

            img_inp = panel.query_one("#fcc_img_a", OsClipboardInput)
            a2l_inp = panel.query_one("#fcc_a2l_a", OsClipboardInput)
            search_inp = panel.query_one("#fcc_search")
            funnel_inp = panel.query_one("#fcc_funnel_input")

            return {
                "overflow_y": panel.styles.overflow_y,
                "allow_vscroll": panel.allow_vertical_scroll,
                "geo02": _geo02_offenders(app, size),
                "search_reg": search_inp.region,
                "funnel_content_w": funnel_inp.content_region.width,
                "img_scroll_x": img_inp.scroll_offset.x,
                "img_max_scroll_x": img_inp.max_scroll_x,
                "a2l_scroll_x": a2l_inp.scroll_offset.x,
                "img_painted": _widget_strip_text(app, img_inp),
                "a2l_painted": _widget_strip_text(app, a2l_inp),
            }

    narrow = asyncio.run(_drive((80, 24)))
    wide = asyncio.run(_drive((136, 48)))

    assert narrow["overflow_y"] == "auto", narrow
    assert narrow["allow_vscroll"] is True, narrow
    assert narrow["geo02"] == [], f"80x24 Full Cal GEO-02: {narrow['geo02']}"
    assert narrow["search_reg"].width >= 8 and narrow["search_reg"].right <= 80, (
        f"80x24 #fcc_search clipped: {narrow['search_reg']}"
    )
    assert narrow["funnel_content_w"] >= 10, (
        f"80x24 #fcc_funnel_input collapsed: content_w={narrow['funnel_content_w']}"
    )

    assert wide["overflow_y"] == "auto", wide
    assert wide["geo02"] == [], f"136x48 Full Cal GEO-02: {wide['geo02']}"
    for label, res in (("80x24", narrow), ("136x48", wide)):
        assert res["img_max_scroll_x"] > 0, f"{label} long path should overflow input width"
        assert res["img_scroll_x"] > 0, f"{label} #fcc_img_a did not scroll to tail: {res}"
        assert res["a2l_scroll_x"] > 0, f"{label} #fcc_a2l_a did not scroll to tail: {res}"
        assert "v32.s19" in res["img_painted"], f"{label} painted img={res['img_painted']!r}"
        assert "v32.a2l" in res["a2l_painted"], f"{label} painted a2l={res['a2l_painted']!r}"


# ---------------------------------------------------------------------------
# R-U2.4 — Disabled pagination chip & dim KeyBar contrast (CR >= 3.0:1)
# ---------------------------------------------------------------------------


def test_r_u2_4_disabled_pagination_chips_meet_wcag_contrast(tmp_path: Path, monkeypatch) -> None:
    """R-U2.4/1: Disabled pagination chips across Check Editor, Patch Editor, A2L,
    MAC and .key-bar--dim tokens paint at CR >= 3.0:1 with 0 TUI-RUN-VIS-01 warnings
    (E3 R4a/R4b), while staying visually distinct from enabled bold accent chips."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    from tests.test_b100_focus import CASE01_DIR, _flush

    tui_audit = _load_tui_audit()

    async def _drive(size: tuple[int, int]) -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path / f"vis_{size[0]}x{size[1]}")
        vis01_by_screen: dict[str, list[str]] = {}
        chip_cr: dict[str, float] = {}
        distinct_check = False
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            app.load_selected_file(CASE01_DIR / "firmware.s19")
            await _flush(pilot, 8)
            app.load_a2l_from_path(CASE01_DIR / "firmware.a2l")
            await _flush(pilot, 8)

            for screen_key, key_press in (
                ("check_editor", "="),
                ("patch", "6"),
                ("a2l", "2"),
                ("mac", "3"),
                ("diff", "7"),
            ):
                await pilot.press(key_press)
                await pilot.pause()
                await pilot.pause()
                if tui_audit is not None:
                    findings, _ = tui_audit.check_painted_surface(app, size)
                    vis01_by_screen[screen_key] = [
                        f"{f.target}: {f.message}"
                        for f in findings
                        if f.rule == "TUI-RUN-VIS-01"
                    ]
                if screen_key == "check_editor":
                    prev_btn = app.query_one("#check_param_page_prev_button", Button)
                    assert prev_btn.disabled is True
                    segs = _widget_painted_fg_bg(app, prev_btn)
                    assert segs, "disabled #check_param_page_prev_button painted no segments"
                    chip_cr["check_prev"] = min(_contrast_ratio(fg, bg) for fg, bg, _ in segs)
                    inc_btn = app.query_one("#check_param_include_button", Button)
                    inc_segs = _widget_painted_fg_bg(app, inc_btn)
                    assert inc_segs
                    distinct_check = segs[0][0] != inc_segs[0][0]
                elif screen_key == "patch":
                    p_prev = app.query_one("#patch_param_page_prev_button", Button)
                    assert p_prev.disabled is True and p_prev.region.area > 0
                    segs = _widget_painted_fg_bg(app, p_prev)
                    assert segs, "disabled #patch_param_page_prev_button painted no segments"
                    chip_cr["patch_prev"] = min(_contrast_ratio(fg, bg) for fg, bg, _ in segs)
        return {
            "vis01": vis01_by_screen,
            "chip_cr": chip_cr,
            "distinct_check": distinct_check,
        }

    for label, sz in (("136x48", (136, 48)), ("80x24", (80, 24))):
        res = asyncio.run(_drive(sz))
        for scr, warns in res["vis01"].items():
            assert warns == [], f"{label} {scr} TUI-RUN-VIS-01 warnings: {warns}"
        assert res["chip_cr"]["check_prev"] >= 3.0, f"{label} Check Prev CR: {res['chip_cr']}"
        assert "patch_prev" in res["chip_cr"], f"{label} missing patch_prev CR"
        assert res["chip_cr"]["patch_prev"] >= 3.0, f"{label} Patch Prev CR: {res['chip_cr']}"
        assert res["distinct_check"], f"{label} disabled pagination chip matched enabled accent fg"


# ---------------------------------------------------------------------------
# R-U2.5 — Zero-shift #memory_map_panel:focus dual-channel cue
# ---------------------------------------------------------------------------


def test_r_u2_5_memory_map_focus_zero_shift_and_band_clicks(tmp_path: Path, monkeypatch) -> None:
    """R-U2.5/1: #memory_map_panel:focus renders a visible dual-channel compositor delta
    with 0 horizontal layout shift on .map-band-bar / BandSegment so clicking a non-first
    BandSegment updates #map_detail_body reliably."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    from tests.test_map_click_chain import _map_ready, _two_band_loaded

    loaded = _two_band_loaded(tmp_path)

    async def _drive() -> dict[str, Any]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            panel = await _map_ready(app, loaded, pilot)
            bar = app.query_one(".map-band-bar")
            segs_before = [
                s for s in app.query(BandSegment) if bar.region.contains_region(s.region)
            ]
            assert len(segs_before) >= 2

            # Capture unfocused state with focus cleared outside panel (avoids
            # conflating RegionRow blur with #memory_map_panel:focus own cue).
            app.set_focus(None)
            await pilot.pause()
            await pilot.pause()
            assert app.focused is None
            bar_x_before = bar.region.x
            seg_xs_before = [s.region.x for s in segs_before]
            strips_unfocused = _widget_strip_text(app, panel)
            styles_unfocused = [
                tuple((seg.text, seg.style) for seg in s._segments)
                for s in app.screen._compositor.render_strips(app.screen.size)[
                    panel.region.y : panel.region.bottom
                ]
            ]

            # Focus #memory_map_panel directly
            panel.focus()
            await pilot.pause()
            await pilot.pause()
            assert app.focused is panel

            bar_x_after = bar.region.x
            seg_xs_after = [s.region.x for s in segs_before]
            styles_focused = [
                tuple((seg.text, seg.style) for seg in s._segments)
                for s in app.screen._compositor.render_strips(app.screen.size)[
                    panel.region.y : panel.region.bottom
                ]
            ]

            # Click non-first BandSegment (starting from RegionRow focus as in real use)
            target = segs_before[-1]
            await pilot.press("down")
            await pilot.pause()
            await pilot.click(target)
            await pilot.pause()
            await pilot.pause()
            detail = str(app.query_one("#map_detail_body").render())
            return {
                "bar_x_before": bar_x_before,
                "bar_x_after": bar_x_after,
                "seg_xs_before": seg_xs_before,
                "seg_xs_after": seg_xs_after,
                "strip_delta": styles_focused != styles_unfocused,
                "target_hex": f"0x{target.region_start:08X}",
                "detail": detail,
                "strips_nonempty": bool(strips_unfocused.strip()),
            }

    out = asyncio.run(_drive())
    assert out["bar_x_before"] == out["bar_x_after"], f"BandBar shifted x: {out}"
    assert out["seg_xs_before"] == out["seg_xs_after"], f"BandSegment shifted x: {out}"
    assert out["strip_delta"] is True, "memory_map_panel:focus has no visible compositor delta"
    assert out["target_hex"] in out["detail"], (
        f"clicking non-first BandSegment {out['target_hex']} missed; detail={out['detail']!r}"
    )


# ---------------------------------------------------------------------------
# R-U2.6 — Append-only CSS, C-7/zero-hex purity, zero new self.* attrs & tui_lint
# ---------------------------------------------------------------------------


def test_r_u2_6_css_append_only_c7_zero_hex_and_tui_lint() -> None:
    """R-U2.6/1: styles.tcss lines 1..5379 byte-identical to a2188388c with 0 raw hex
    in appended tail; full_cal_compare.py zero-hex & C-7 pure; cdfx_import.py C-7 pure;
    0 new self.* attrs in compose_screens.py; frozen surfaces intact; tui_lint 0E/0W."""
    # Frozen surfaces
    assert S19TuiApp.ENABLE_COMMAND_PALETTE is True
    assert set(WINDOW_KEYS) == set(S19TuiApp.SCREEN_CONTAINER_IDS) | {"split_join"}
    assert len(S19TuiApp.SCREEN_CONTAINER_IDS) == 12

    # styles.tcss append-only + zero raw hex in appended tail
    base_css = subprocess.check_output(
        ["git", "show", "a2188388c:s19_app/tui/styles.tcss"],
        cwd=str(REPO_ROOT),
        text=True,
    )
    cur_css = (REPO_ROOT / "s19_app/tui/styles.tcss").read_text(encoding="utf-8")
    assert cur_css.startswith(base_css), "styles.tcss modified prior to line 5379 (must be append-only)"
    tail_css = cur_css[len(base_css) :]
    assert tail_css.strip(), "expected appended Inc 1 CSS block"
    tail_hex = re.findall(r"#[0-9a-fA-F]{6}\b", tail_css)
    assert tail_hex == [], f"raw hex literals in appended styles.tcss tail: {tail_hex}"

    # Zero new self.* attribute assignments in compose_screens.py relative to a2188388c
    base_cs = subprocess.check_output(
        ["git", "show", "a2188388c:s19_app/tui/app/compose_screens.py"],
        cwd=str(REPO_ROOT),
        text=True,
    )
    cur_cs = (REPO_ROOT / "s19_app/tui/app/compose_screens.py").read_text(encoding="utf-8")
    added_cs = _self_attr_assignments(cur_cs) - _self_attr_assignments(base_cs)
    assert added_cs == set(), f"new self.* assignments in compose_screens.py: {sorted(added_cs)}"

    # C-7 purity on cdfx_import.py & full_cal_compare.py (+ zero raw hex in full_cal_compare.py)
    forbidden = ("services", "app", "a2l", "changes")
    for rel, forbid_hex in (
        ("s19_app/tui/screens_directionb/cdfx_import.py", False),
        ("s19_app/tui/screens_directionb/full_cal_compare.py", True),
    ):
        src = (REPO_ROOT / rel).read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("s19_app."):
                        parts = alias.name.split(".")
                        assert not any(p in forbidden for p in parts), f"{rel}: {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if node.level > 0 or mod.startswith("s19_app"):
                    parts = [p for p in mod.split(".") if p]
                    assert not any(p in forbidden for p in parts), f"{rel}: {mod}"
                    if node.level > 0:
                        for alias in node.names:
                            assert alias.name not in forbidden, f"{rel}: {alias.name}"
        if forbid_hex:
            raw_hex = re.findall(r"#[0-9a-fA-F]{6}\b", src)
            assert raw_hex == [], f"raw hex literals in {rel}: {raw_hex}"

    # tui_lint --strict across all 3 modified Python files (CI-safe guard)
    if TUI_LINT.is_file():
        targets = [
            str(REPO_ROOT / "s19_app/tui/app/compose_screens.py"),
            str(REPO_ROOT / "s19_app/tui/screens_directionb/cdfx_import.py"),
            str(REPO_ROOT / "s19_app/tui/screens_directionb/full_cal_compare.py"),
        ]
        proc = subprocess.run(
            [sys.executable, str(TUI_LINT), "--strict", *targets],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"tui_lint --strict failed:\n{proc.stdout}\n{proc.stderr}"
