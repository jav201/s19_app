"""TUI Design 0.8.0 Batch 3 — Compare, Import & Reports acceptance & regression guards.

Covers requirements R-TB3.1 .. R-TB3.* across:
  - Inc 1: Repo-wide CSS token hygiene (82 -> 0 TUI-COL-04, 86 raw hexes -> 0),
           live Calm Dark surface/focus/severity/narrow-chip parity & WCAG AA,
           and dead DiffHubHeader.on_input_changed removal.
"""
from __future__ import annotations

import ast
import asyncio
import json
import re
import subprocess
import sys
from pathlib import Path

from textual.app import App, ComposeResult
from textual.geometry import Spacing
from textual.widgets import Button, DataTable, Input, Static

from s19_app.tui.app import S19TuiApp
from s19_app.tui.screens_directionb.cdfx_import import CdfxImportPanel
from s19_app.tui.screens_directionb.mac_compare import DiffHubHeader, MacComparePanel
from s19_app.tui.screens_directionb.report_hub import ReportHubPanel

REPO_ROOT = Path(__file__).resolve().parents[1]
TUI_ROOT = REPO_ROOT / "s19_app" / "tui"
STYLES_PATH = TUI_ROOT / "styles.tcss"

_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_RAW_HEX_RE = re.compile(r"#[0-9a-fA-F]{3,8}\b")


def _find_css_raw_hexes(css_text: str) -> list[tuple[int, str, str]]:
    """Return ``(line_no, hex_literal, line)`` for every raw hex in property values or
    top-level ``$var: #hex`` declarations outside CSS comments."""
    cleaned = _BLOCK_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), css_text)
    hits: list[tuple[int, str, str]] = []
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        code = stripped.split("//", 1)[0]
        if ":" not in code:
            continue
        value_part = code.split(":", 1)[1]
        for match in _RAW_HEX_RE.finditer(value_part):
            hits.append((lineno, match.group(0).lower(), stripped))
    return hits


def _wcag_contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    """Compute WCAG 2.1 luminance contrast ratio between two ``#rrggbb`` colors."""

    def _rel_lum(hex_str: str) -> float:
        h = hex_str.lstrip("#")
        rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
        lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

    l1 = _rel_lum(fg_hex)
    l2 = _rel_lum(bg_hex)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def _extract_widget_css_strings(py_path: Path) -> list[tuple[str, str]]:
    """Extract every literal ``DEFAULT_CSS`` / ``CSS`` class assignment via AST."""
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    found: list[tuple[str, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for stmt in node.body:
                if isinstance(stmt, ast.Assign):
                    targets = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
                    if any(t in ("DEFAULT_CSS", "CSS") for t in targets):
                        if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                            found.append((node.name, stmt.value.value))
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    if stmt.target.id in ("DEFAULT_CSS", "CSS"):
                        if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                            found.append((node.name, stmt.value.value))
    return found


# ---------------------------------------------------------------------------
# R-TB3.1 — Repo-wide zero raw hex literals across all 138 TUI files
# ---------------------------------------------------------------------------


def test_r_tb3_1_repo_wide_zero_raw_hex_tokens() -> None:
    """R-TB3.1: Every ``DEFAULT_CSS`` / ``CSS`` block across ``s19_app/tui/**/*.py`` and
    ``s19_app/tui/styles.tcss`` resolves all colors via theme ``$`` variables with zero
    raw hex literals (closing all 86 declarations / 82 TUI-COL-04 warnings), and local
    ``tui_lint.py --strict s19_app/tui`` reports 0 errors and 0 warnings."""
    assert "DEFAULT_CSS" not in CdfxImportPanel.__dict__, "CdfxImportPanel must not embed DEFAULT_CSS"
    assert "DEFAULT_CSS" not in ReportHubPanel.__dict__, "ReportHubPanel must not embed DEFAULT_CSS"
    assert "DEFAULT_CSS" not in MacComparePanel.__dict__, "MacComparePanel must not embed DEFAULT_CSS"

    # Unconditional CI-portable AST + CSS sweep over EVERY file under s19_app/tui/
    offenders: list[str] = []
    for py_path in sorted(TUI_ROOT.rglob("*.py")):
        rel = py_path.relative_to(REPO_ROOT).as_posix()
        for cls_name, css_str in _extract_widget_css_strings(py_path):
            for lineno, hx, text in _find_css_raw_hexes(css_str):
                offenders.append(f"{rel}::{cls_name}:L{lineno} {hx} ({text})")

    for tcss_path in sorted(TUI_ROOT.rglob("*.tcss")):
        rel = tcss_path.relative_to(REPO_ROOT).as_posix()
        for lineno, hx, text in _find_css_raw_hexes(tcss_path.read_text(encoding="utf-8")):
            offenders.append(f"{rel}:L{lineno} {hx} ({text})")

    assert offenders == [], f"Raw hex literals found in TUI CSS:\n" + "\n".join(offenders[:20])

    # Pure LF preserved on styles.tcss (required by Batch D EOL guard)
    assert b"\r\n" not in STYLES_PATH.read_bytes(), "styles.tcss must remain pure LF"

    # Local tui_lint --strict check (skips gracefully when local skill script absent on CI)
    lint_script = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"
    if lint_script.is_file():
        proc = subprocess.run(
            [sys.executable, str(lint_script), str(TUI_ROOT), "--strict", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"tui_lint --strict failed:\n{proc.stdout}\n{proc.stderr}"
        payload = json.loads(proc.stdout)
        assert payload["errors"] == 0 and payload["warnings"] == 0 and payload["findings"] == [], payload


# ---------------------------------------------------------------------------
# R-TB3.2 — Live Calm Dark tokens, focus states, severities, narrow MAC chips & AA
# ---------------------------------------------------------------------------


def test_r_tb3_2_tokenized_b3_panels_live_colors_and_contrast(tmp_path: Path) -> None:
    """R-TB3.2: CdfxImportPanel, ReportHubPanel, and MacComparePanel render exact
    Calm Dark tokens from ``styles.tcss`` across unfocused/focused inputs & panes,
    all 5 ``sev-*`` status states, ``80x24`` narrow MAC filter chips, WCAG AA >= 4.5:1,
    and instantiate cleanly on a bare ``App`` without ``StylesheetError``."""

    # 1) Standalone bare-App mount (zero CALM_DARK_THEME) must not raise StylesheetError
    class _BareHost(App):
        def compose(self) -> ComposeResult:
            yield CdfxImportPanel()
            yield ReportHubPanel()
            yield MacComparePanel()

    async def _probe_bare() -> int:
        app = _BareHost()
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.05)
            return (
                int(app.query_one("#cdfx_import_panel") is not None)
                + int(app.query_one("#report_hub_panel") is not None)
                + int(app.query_one("#mac_compare_panel") is not None)
            )

    assert asyncio.run(_probe_bare()) == 3

    # 2) Live S19TuiApp under CALM_DARK_THEME across 120x34 and 80x24
    expected_sev = {
        "sev-info": "#7dd3fc",
        "sev-ok": "#54efae",
        "sev-warning": "#f6ff8f",
        "sev-error": "#fd8383",
        "sev-neutral": "#969aad",
    }

    async def _probe_live(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"live_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)

            # --- CDFX Import ---
            app.action_open_cdfx_import()
            await pilot.pause(0.15)
            cdfx = app.query_one("#cdfx_import_panel", CdfxImportPanel)
            cdfx_path = cdfx.query_one("#cdfx_imp_path", Input)
            cdfx_pane = cdfx.query_one(".cdfx-imp-list-pane")
            cdfx_status = cdfx.query_one("#cdfx_imp_status", Static)
            cdfx_chip = cdfx.query_one("#cdfx_imp_cat_all", Button)

            cdfx_path.focus()
            await pilot.pause(0.05)
            cdfx_path_foc_bg = cdfx_path.styles.background.hex.lower()
            cdfx_path_foc_fg = cdfx_path.styles.color.hex.lower()

            app.set_focus(None)
            await pilot.pause(0.05)
            cdfx_path_unfoc_bg = cdfx_path.styles.background.hex.lower()
            cdfx_pane_unfoc_border = cdfx_pane.styles.border_top[1].hex.lower()

            cdfx.query_one("#cdfx_imp_table", DataTable).focus()
            await pilot.pause(0.05)
            cdfx_pane_foc_border = cdfx_pane.styles.border_top[1].hex.lower()

            cdfx_sevs: dict[str, tuple[str, str]] = {}
            for cls in expected_sev:
                for old in expected_sev:
                    cdfx_status.remove_class(old)
                cdfx_status.add_class(cls)
                await pilot.pause(0.02)
                cdfx_sevs[cls] = (
                    cdfx_status.styles.color.hex.lower(),
                    cdfx_status.styles.background.hex.lower(),
                )

            cdfx_chip_sel = (
                cdfx_chip.styles.color.hex.lower(),
                cdfx_chip.styles.background.hex.lower(),
            )
            cdfx_chip.focus()
            await pilot.pause(0.03)
            cdfx_chip_foc = (
                cdfx_chip.styles.color.hex.lower(),
                cdfx_chip.styles.background.hex.lower(),
            )
            cdfx_btn = cdfx.query_one("#cdfx_imp_close_button", Button)
            app.set_focus(None)
            await pilot.pause(0.03)
            cdfx_btn_unfoc = (
                cdfx_btn.styles.color.hex.lower(),
                cdfx_btn.styles.background.hex.lower(),
            )
            cdfx_btn.focus()
            await pilot.pause(0.03)
            cdfx_btn_foc = (
                cdfx_btn.styles.color.hex.lower(),
                cdfx_btn.styles.background.hex.lower(),
            )

            # --- Reports Hub ---
            app.action_open_reports_hub()
            await pilot.pause(0.15)
            rh = app.query_one("#report_hub_panel", ReportHubPanel)
            rh_dest = rh.query_one("#rpt_hub_dest", Input)
            rh_pane = rh.query_one(".rpt-hub-catalog-pane")
            rh_status = rh.query_one("#rpt_hub_status", Static)
            rh_fmt = rh.query_one("#rpt_hub_fmt_both", Button)

            app.set_focus(None)
            await pilot.pause(0.05)
            rh_dest_unfoc_bg = rh_dest.styles.background.hex.lower()
            rh_pane_unfoc_border = rh_pane.styles.border_top[1].hex.lower()

            rh_dest.focus()
            await pilot.pause(0.05)
            rh_dest_foc_bg = rh_dest.styles.background.hex.lower()

            rh.query_one("#rpt_hub_table", DataTable).focus()
            await pilot.pause(0.05)
            rh_pane_foc_border = rh_pane.styles.border_top[1].hex.lower()

            rh_sevs: dict[str, tuple[str, str]] = {}
            for cls in expected_sev:
                for old in expected_sev:
                    rh_status.remove_class(old)
                rh_status.add_class(cls)
                await pilot.pause(0.02)
                rh_sevs[cls] = (
                    rh_status.styles.color.hex.lower(),
                    rh_status.styles.background.hex.lower(),
                )

            rh_fmt_sel = (
                rh_fmt.styles.color.hex.lower(),
                rh_fmt.styles.background.hex.lower(),
            )
            rh_fmt.focus()
            await pilot.pause(0.03)
            rh_fmt_foc = (
                rh_fmt.styles.color.hex.lower(),
                rh_fmt.styles.background.hex.lower(),
            )
            rh_btn = rh.query_one("#rpt_hub_refresh_button", Button)
            app.set_focus(None)
            await pilot.pause(0.03)
            rh_btn_unfoc = (
                rh_btn.styles.color.hex.lower(),
                rh_btn.styles.background.hex.lower(),
            )
            rh_btn.focus()
            await pilot.pause(0.03)
            rh_btn_foc = (
                rh_btn.styles.color.hex.lower(),
                rh_btn.styles.background.hex.lower(),
            )

            # --- MAC Compare ---
            app.action_show_screen("diff")
            await pilot.pause(0.1)
            app._set_diff_hub_mode("mac")
            await pilot.pause(0.15)
            mac_p = app.query_one("#mac_compare_panel", MacComparePanel)
            mac_search = mac_p.query_one("#mac_cmp_search", Input)
            mac_chip = mac_p.query_one("#mac_cmp_f_all", Button)

            app.set_focus(None)
            await pilot.pause(0.05)
            mac_search_unfoc_bg = mac_search.styles.background.hex.lower()
            mac_search.focus()
            await pilot.pause(0.05)
            mac_search_foc_bg = mac_search.styles.background.hex.lower()

            return {
                "cdfx_bg": cdfx.styles.background.hex.lower(),
                "cdfx_fg": cdfx.styles.color.hex.lower(),
                "cdfx_path_unfoc_bg": cdfx_path_unfoc_bg,
                "cdfx_path_foc_bg": cdfx_path_foc_bg,
                "cdfx_path_foc_fg": cdfx_path_foc_fg,
                "cdfx_pane_unfoc_border": cdfx_pane_unfoc_border,
                "cdfx_pane_foc_border": cdfx_pane_foc_border,
                "cdfx_sevs": cdfx_sevs,
                "cdfx_chip_sel": cdfx_chip_sel,
                "cdfx_chip_foc": cdfx_chip_foc,
                "cdfx_btn_unfoc": cdfx_btn_unfoc,
                "cdfx_btn_foc": cdfx_btn_foc,
                "rh_bg": rh.styles.background.hex.lower(),
                "rh_fg": rh.styles.color.hex.lower(),
                "rh_dest_unfoc_bg": rh_dest_unfoc_bg,
                "rh_dest_foc_bg": rh_dest_foc_bg,
                "rh_pane_unfoc_border": rh_pane_unfoc_border,
                "rh_pane_foc_border": rh_pane_foc_border,
                "rh_sevs": rh_sevs,
                "rh_fmt_sel": rh_fmt_sel,
                "rh_fmt_foc": rh_fmt_foc,
                "rh_btn_unfoc": rh_btn_unfoc,
                "rh_btn_foc": rh_btn_foc,
                "mac_search_unfoc_bg": mac_search_unfoc_bg,
                "mac_search_foc_bg": mac_search_foc_bg,
                "mac_narrow": mac_p.has_class("mac-cmp-narrow"),
                "mac_chip_pad": mac_chip.styles.padding,
                "mac_chip_min_w": mac_chip.styles.min_width.value if mac_chip.styles.min_width else None,
            }

    wide = asyncio.run(_probe_live((120, 34)))
    assert wide["cdfx_bg"] == "#0f1525" and wide["cdfx_fg"] == "#e9e9e9", wide
    assert wide["cdfx_path_unfoc_bg"] == "#131a2c" and wide["cdfx_path_foc_bg"] == "#1b233a", wide
    assert wide["cdfx_pane_unfoc_border"] == "#1b233a" and wide["cdfx_pane_foc_border"] == "#91abec", wide
    assert wide["cdfx_chip_sel"] == ("#91abec", "#1b233a"), wide
    assert wide["cdfx_chip_foc"] == ("#0a0e1b", "#e9e9e9"), wide
    assert wide["cdfx_btn_unfoc"] == ("#91abec", "#131a2c"), wide
    assert wide["cdfx_btn_foc"] == ("#0a0e1b", "#91abec"), wide
    assert wide["rh_bg"] == "#0f1525" and wide["rh_fg"] == "#e9e9e9", wide
    assert wide["rh_dest_unfoc_bg"] == "#131a2c" and wide["rh_dest_foc_bg"] == "#1b233a", wide
    assert wide["rh_pane_unfoc_border"] == "#1b233a" and wide["rh_pane_foc_border"] == "#91abec", wide
    assert wide["rh_fmt_sel"] == ("#91abec", "#1b233a"), wide
    assert wide["rh_fmt_foc"] == ("#0a0e1b", "#e9e9e9"), wide
    assert wide["rh_btn_unfoc"] == ("#91abec", "#131a2c"), wide
    assert wide["rh_btn_foc"] == ("#0a0e1b", "#91abec"), wide
    assert wide["mac_search_unfoc_bg"] == "#131a2c" and wide["mac_search_foc_bg"] == "#1b233a", wide

    # Verify all 5 severity status colors and WCAG AA >= 4.5:1 on both panels + focused/selected chips & buttons
    for key in ("cdfx_sevs", "rh_sevs"):
        sevs = wide[key]
        assert isinstance(sevs, dict)
        for cls, exp_fg in expected_sev.items():
            fg, bg = sevs[cls]
            assert fg == exp_fg and bg == "#131a2c", (key, cls, fg, bg)
            assert _wcag_contrast_ratio(fg, bg) >= 4.5, (key, cls, fg, bg)
    for fg, bg in (
        (str(wide["cdfx_fg"]), str(wide["cdfx_bg"])),
        (str(wide["cdfx_path_foc_fg"]), str(wide["cdfx_path_foc_bg"])),
        wide["cdfx_chip_sel"],  # type: ignore[list-item]
        wide["cdfx_chip_foc"],  # type: ignore[list-item]
        wide["cdfx_btn_unfoc"],  # type: ignore[list-item]
        wide["cdfx_btn_foc"],  # type: ignore[list-item]
        wide["rh_fmt_sel"],  # type: ignore[list-item]
        wide["rh_fmt_foc"],  # type: ignore[list-item]
        wide["rh_btn_unfoc"],  # type: ignore[list-item]
        wide["rh_btn_foc"],  # type: ignore[list-item]
    ):
        assert _wcag_contrast_ratio(fg, bg) >= 4.5, (fg, bg)

    # Verify narrow 80x24 MAC Compare filter chip rule promoted into styles.tcss (F-3c)
    narrow = asyncio.run(_probe_live((80, 24)))
    assert narrow["mac_narrow"] is True, narrow
    assert narrow["mac_chip_pad"] == Spacing(0, 0, 0, 0), narrow
    assert narrow["mac_chip_min_w"] == 3, narrow


# ---------------------------------------------------------------------------
# R-TB3.3 — Dead DiffHubHeader.on_input_changed removed; MacComparePanel filters live
# ---------------------------------------------------------------------------


def test_r_tb3_3_diff_hub_header_dead_handler_removed(tmp_path: Path) -> None:
    """R-TB3.3: ``DiffHubHeader`` carries no dead ``on_input_changed`` method while
    preserving mode-chip ``ModeSelected`` dispatch, and ``MacComparePanel.on_input_changed``
    live-filters both MAC comparison tables on ``#mac_cmp_search`` changes."""
    assert "on_input_changed" not in DiffHubHeader.__dict__, (
        "Dead DiffHubHeader.on_input_changed must be removed from mac_compare.py"
    )
    assert "on_input_changed" in MacComparePanel.__dict__, (
        "MacComparePanel.on_input_changed must remain as sole live filter handler"
    )

    mac_a = tmp_path / "a.mac"
    mac_b = tmp_path / "b.mac"
    mac_a.write_text(
        "ALPHA_TAG=0x80041000\nBETA_TAG=0x80042000\n",
        encoding="utf-8",
    )
    mac_b.write_text(
        "ALPHA_TAG=0x80041000\nBETA_TAG=0x80042010\n",
        encoding="utf-8",
    )

    async def _probe() -> tuple[str, int, int, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app.action_show_screen("diff")
            await pilot.pause(0.1)
            hdr = app.query_one("#diff_hub_header", DiffHubHeader)
            hdr.query_one("#diff_mode_mac", Button).press()
            await pilot.pause(0.15)
            active_mode = hdr.active_mode

            panel = app.query_one("#mac_compare_panel", MacComparePanel)
            panel.query_one("#mac_cmp_path_a", Input).value = str(mac_a)
            panel.query_one("#mac_cmp_path_b", Input).value = str(mac_b)
            panel.query_one("#mac_cmp_run_button", Button).press()
            await pilot.pause(0.25)
            tbl_a = panel.query_one("#mac_cmp_table_a", DataTable)
            tbl_b = panel.query_one("#mac_cmp_table_b", DataTable)
            before_rows = tbl_a.row_count

            search = panel.query_one("#mac_cmp_search", Input)
            search.value = "BETA"
            await pilot.pause(0.15)
            after_a = tbl_a.row_count
            after_b = tbl_b.row_count
            return active_mode, before_rows, after_a, after_b

    mode, before_rows, after_a, after_b = asyncio.run(_probe())
    assert mode == "mac", mode
    assert before_rows == 2, before_rows
    assert after_a == 1 and after_b == 1, (after_a, after_b)


# ---------------------------------------------------------------------------
# Helpers for B3-Inc 2 (A2B Diff + Full Cal Compare fixtures)
# ---------------------------------------------------------------------------


def _s19_line(addr: int, data: bytes) -> str:
    body = bytes([len(data) + 3, (addr >> 8) & 0xFF, addr & 0xFF]) + data
    chk = (~sum(body)) & 0xFF
    return "S1" + (body + bytes([chk])).hex().upper()


def _build_ab_diff_pair(root: Path, *, num_runs: int = 40) -> tuple[Path, Path]:
    lines_a: list[str] = []
    lines_b: list[str] = []
    for idx in range(num_runs):
        base = 0x1000 + idx * 0x40
        chunk_a = bytes([0x41 + (j % 26) for j in range(16)])
        chunk_b = bytearray(chunk_a)
        chunk_b[2] = 0x5B  # '[' in ASCII gutter (C-17 literal check)
        chunk_b[3] = 0x5D  # ']' in ASCII gutter
        lines_a.append(_s19_line(base, chunk_a))
        lines_b.append(_s19_line(base, bytes(chunk_b)))
    # Add an only-A run and an only-B run
    lines_a.append(_s19_line(0x4000, bytes([0x31] * 16)))
    lines_b.append(_s19_line(0x4040, bytes([0x32] * 16)))
    lines_a.append("S9030000FC")
    lines_b.append("S9030000FC")
    pa = root / "img_a.s19"
    pb = root / "img_b.s19"
    pa.write_text("\n".join(lines_a) + "\n", encoding="utf-8")
    pb.write_text("\n".join(lines_b) + "\n", encoding="utf-8")
    return pa, pb


def _build_fcc_sets(root: Path) -> dict[str, Path]:
    from tests.test_tui_full_cal_compare import _build_two_release_sets

    return _build_two_release_sets(root)


# ---------------------------------------------------------------------------
# R-TB3.4 — A2B Diff selects, unclipped capped inputs & -xwide run list
# ---------------------------------------------------------------------------


def test_r_tb3_4_ab_diff_selects_inputs_and_xwide_run_list(tmp_path: Path) -> None:
    """R-TB3.4: Across 80x24, 104x30, 120x34, and 200x44, #diff_select_a/#diff_select_b
    receive readable content width >= 14, #diff_path_a/#diff_path_b/#diff_report_dest
    stay inside their rows and cap <= 72 cols at 200x44, -xwide widens #diff_range_list
    to >= 33 scrollable cols at 160x40 & 200x44 without polluting diff-* regime classes,
    and _DIFF_WIDE_MIN=139 / _DIFF_MIN_W=94 / _DIFF_MIN_H=29 stay intact."""
    from textual.widgets import ListView, Select

    from s19_app.tui.screens_directionb.ab_diff import (
        _DIFF_MIN_H,
        _DIFF_MIN_W,
        _DIFF_WIDE_MIN,
        AbDiffPanel,
    )

    assert (_DIFF_WIDE_MIN, _DIFF_MIN_W, _DIFF_MIN_H) == (139, 94, 29)
    pa, pb = _build_ab_diff_pair(tmp_path, num_runs=40)

    async def _probe(size: tuple[int, int], *, run_compare: bool = False) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"ab_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.action_show_screen("diff")
            await pilot.pause(0.15)
            panel = app.query_one("#ab_diff_panel", AbDiffPanel)
            if run_compare:
                panel.query_one("#diff_path_a", Input).value = str(pa)
                panel.query_one("#diff_path_b", Input).value = str(pb)
                before_gen = app._diff_compare_generation
                panel.query_one("#diff_compare_button", Button).press()
                for _ in range(40):
                    if app._diff_compare_generation > before_gen:
                        break
                    await pilot.pause(0.05)
                await pilot.pause(0.1)

            row_a = panel.query_one("#diff_select_row_a")
            row_b = panel.query_one("#diff_select_row_b")
            act = panel.query_one("#diff_action_row")
            sel_a = panel.query_one("#diff_select_a", Select)
            sel_b = panel.query_one("#diff_select_b", Select)
            cur_a = sel_a.query_one("SelectCurrent")
            cur_b = sel_b.query_one("SelectCurrent")
            inp_a = panel.query_one("#diff_path_a", Input)
            inp_b = panel.query_one("#diff_path_b", Input)
            dest = panel.query_one("#diff_report_dest", Input)
            lst = panel.query_one("#diff_range_list", ListView)
            hx_a = panel.query_one("#diff_hex_a", Static)
            return {
                "diff_classes": sorted(c for c in panel.classes if c.startswith("diff-")),
                "xwide": panel.has_class("-xwide"),
                "sel_a_w": sel_a.region.width,
                "sel_b_w": sel_b.region.width,
                "sel_a_cw": cur_a.content_region.width,
                "sel_b_cw": cur_b.content_region.width,
                "inp_a_w": inp_a.region.width,
                "inp_b_w": inp_b.region.width,
                "dest_w": dest.region.width,
                "inp_a_in_row": inp_a.region.right <= row_a.region.right,
                "inp_b_in_row": inp_b.region.right <= row_b.region.right,
                "dest_in_row": dest.region.right <= act.region.right,
                "list_w": lst.region.width,
                "list_scroll_cw": lst.scrollable_content_region.width,
                "hex_a_cw": hx_a.content_region.width,
            }

    for sz in ((80, 24), (104, 30), (120, 34)):
        res = asyncio.run(_probe(sz))
        assert 16 <= int(res["sel_a_w"]) <= 28 and 16 <= int(res["sel_b_w"]) <= 28, (sz, res)
        assert int(res["sel_a_cw"]) >= 14 and int(res["sel_b_cw"]) >= 14, (sz, res)
        assert int(res["inp_a_w"]) >= 12 and int(res["inp_b_w"]) >= 12 and int(res["dest_w"]) >= 12, (sz, res)
        assert res["inp_a_in_row"] and res["inp_b_in_row"] and res["dest_in_row"], (sz, res)
        assert res["xwide"] is False, (sz, res)

    for pre_xwide_sz in ((139, 40), (151, 40)):
        at_pre = asyncio.run(_probe(pre_xwide_sz))
        assert at_pre["diff_classes"] == ["diff-wide"] and at_pre["xwide"] is False, (pre_xwide_sz, at_pre)
        assert int(at_pre["list_w"]) == 26 and int(at_pre["hex_a_cw"]) >= 79, (pre_xwide_sz, at_pre)

    at_152 = asyncio.run(_probe((152, 40)))
    assert at_152["diff_classes"] == ["diff-wide"] and at_152["xwide"] is True, at_152
    assert int(at_152["list_w"]) == 40 and int(at_152["hex_a_cw"]) >= 79, at_152

    for wide_sz in ((160, 40), (200, 44)):
        res = asyncio.run(_probe(wide_sz, run_compare=True))
        assert res["diff_classes"] == ["diff-wide"] and res["xwide"] is True, (wide_sz, res)
        assert 16 <= int(res["sel_a_w"]) <= 28 and 16 <= int(res["sel_b_w"]) <= 28, (wide_sz, res)
        assert int(res["sel_a_cw"]) >= 14 and int(res["sel_b_cw"]) >= 14, (wide_sz, res)
        assert res["inp_a_in_row"] and res["inp_b_in_row"] and res["dest_in_row"], (wide_sz, res)
        assert 12 <= int(res["inp_a_w"]) <= 72 and 12 <= int(res["inp_b_w"]) <= 72 and 12 <= int(res["dest_w"]) <= 72, (wide_sz, res)
        assert int(res["list_scroll_cw"]) >= 33, f"run labels clip under scrollbar at {wide_sz}: {res}"
        assert int(res["hex_a_cw"]) >= 79, (wide_sz, res)


# ---------------------------------------------------------------------------
# R-TB3.5 — A2B Diff differing-byte highlights & 79-cell plain-text parity
# ---------------------------------------------------------------------------


def test_r_tb3_5_ab_diff_hex_window_diff_byte_highlights(tmp_path: Path) -> None:
    """R-TB3.5: _highlight_diff_hex_text parses row addresses from emitted hex lines
    (staying aligned when notice lines precede hex rows and keeping [bold] ASCII bytes
    literal), and AbDiffPanel paints Rich highlight spans on hex + ASCII cells for
    changed / only_a / only_b runs while keeping exact 79-cell plain rows."""
    from rich.cells import cell_len
    from rich.text import Text

    from s19_app.render.hexview import render_hex_view
    from s19_app.tui.screens_directionb import ab_diff as ab_mod

    helper = getattr(ab_mod, "_highlight_diff_hex_text", None)
    assert callable(helper), "_highlight_diff_hex_text must exist in ab_diff.py"

    mem = {0x1000 + i: 0x41 + i for i in range(16)}
    for off, bval in enumerate(b"[bold]"):
        mem[0x1002 + off] = bval
    raw_hex = render_hex_view(mem, row_bases=[0x1000])
    assert cell_len(raw_hex.splitlines()[0]) == 79
    with_notice = "... window limited to 512 rows ...\n" + raw_hex
    styled = helper("Image A", "Run #0 0x00001000-0x00001008 changed", with_notice, 0x1002, 0x1008, "#d9a35b")
    assert isinstance(styled, Text)
    assert styled.plain == f"Image A — Run #0 0x00001000-0x00001008 changed\n{with_notice}"
    assert "[bold]" in styled.plain
    expected_slices = ["5B", "[", "62", "b", "6F", "o", "6C", "l", "64", "d", "5D", "]"]
    got_slices = [styled.plain[sp.start:sp.end] for sp in styled.spans]
    assert got_slices == expected_slices, f"span offset mismatch across notice line: {got_slices!r}"
    assert all("#d9a35b" in str(sp.style) for sp in styled.spans), styled.spans
    # Empty span produces 0 highlight spans cleanly
    empty_styled = helper("Image A", "Run #0", raw_hex, 0x1002, 0x1002, "#d9a35b")
    assert empty_styled.spans == []

    # Live panel verification across changed, only_a, and only_b runs
    pa, pb = _build_ab_diff_pair(tmp_path, num_runs=2)

    async def _probe_live() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / "ab_hl")
        async with app.run_test(size=(160, 40)) as pilot:
            await pilot.pause(0.1)
            app.action_show_screen("diff")
            await pilot.pause(0.15)
            panel = app.query_one("#ab_diff_panel", ab_mod.AbDiffPanel)
            panel.query_one("#diff_path_a", Input).value = str(pa)
            panel.query_one("#diff_path_b", Input).value = str(pb)
            before_gen = app._diff_compare_generation
            panel.query_one("#diff_compare_button", Button).press()
            for _ in range(40):
                if app._diff_compare_generation > before_gen:
                    break
                await pilot.pause(0.05)
            await pilot.pause(0.1)

            hx_a = panel.query_one("#diff_hex_a", Static)
            hx_b = panel.query_one("#diff_hex_b", Static)
            cont_a = hx_a.content
            cont_b = hx_b.content
            rend_a = hx_a.render()
            rend_b = hx_b.render()
            out: dict[str, object] = {
                "a_is_text": isinstance(cont_a, Text),
                "b_is_text": isinstance(cont_b, Text),
                "a_spans": [str(sp.style) for sp in cont_a.spans] if isinstance(cont_a, Text) else [],
                "b_spans": [str(sp.style) for sp in cont_b.spans] if isinstance(cont_b, Text) else [],
                "a_render_spans": len(getattr(rend_a, "spans", ())),
                "b_render_spans": len(getattr(rend_b, "spans", ())),
                "a_hex_widths": [cell_len(ln) for ln in str(rend_a).splitlines()[1:] if ln.startswith("0x")],
                "b_hex_widths": [cell_len(ln) for ln in str(rend_b).splitlines()[1:] if ln.startswith("0x")],
            }
            # Select the only_a run and only_b run (last two runs)
            for idx, key in ((len(panel._runs) - 2, "only_a"), (len(panel._runs) - 1, "only_b")):
                panel._render_run_windows(idx)
                await pilot.pause(0.05)
                ca = hx_a.content
                cb = hx_b.content
                out[f"{key}_a_spans"] = [str(sp.style) for sp in ca.spans] if isinstance(ca, Text) else []
                out[f"{key}_b_spans"] = [str(sp.style) for sp in cb.spans] if isinstance(cb, Text) else []
            return out

    live = asyncio.run(_probe_live())
    assert live["a_is_text"] and live["b_is_text"], live
    assert int(live["a_render_spans"]) > 0 and int(live["b_render_spans"]) > 0, live
    assert any("#d9a35b" in s for s in live["a_spans"]), live  # type: ignore[operator]
    assert any("#d9a35b" in s for s in live["b_spans"]), live  # type: ignore[operator]
    assert live["a_hex_widths"] and all(w == 79 for w in live["a_hex_widths"]), live  # type: ignore[arg-type]
    assert live["b_hex_widths"] and all(w == 79 for w in live["b_hex_widths"]), live  # type: ignore[arg-type]
    assert any("#e06c75" in s for s in live["only_a_a_spans"]), live  # type: ignore[operator]
    assert any("#4ec9d4" in s for s in live["only_b_b_spans"]), live  # type: ignore[operator]


# ---------------------------------------------------------------------------
# R-TB3.6 — Full Cal live chip counts, visible Export btn, scrollable deck & caps
# ---------------------------------------------------------------------------


def test_r_tb3_6_full_cal_live_chips_export_visibility_and_caps(tmp_path: Path) -> None:
    """R-TB3.6: Across 80x24, 104x30, 120x34, and 200x44, all 7 Full Cal filter chips
    display live counts on line 1, #fcc_filter_bar allows horizontal scroll,
    #fcc_export_json_btn sits inside #fcc_port_card (and inside screen viewport at
    120x34 & 200x44 alongside revealed #fcc_open_patch_btn & #fcc_report_dest),
    already-accented controls + deck scrolls have visible :focus deltas,
    #fcc_coverage_bar fits its interior width keeping A2L/MAC/Raw/100%, and wide
    inputs cap cleanly at 200x44."""
    from rich.cells import cell_len
    from textual.containers import VerticalScroll

    from s19_app.tui.os_clipboard_input import OsClipboardInput
    from s19_app.tui.screens_directionb.full_cal_compare import _FCC_FILTERS, FullCalComparePanel

    fx = _build_fcc_sets(tmp_path)

    async def _probe(size: tuple[int, int], *, reveal_open: bool = False) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"fcc_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.action_show_screen("diff")
            await pilot.pause(0.1)
            app._set_diff_hub_mode("full_cal")
            await pilot.pause(0.15)
            panel = app.query_one("#full_cal_compare_panel", FullCalComparePanel)
            panel.query_one("#fcc_img_a", OsClipboardInput).value = str(fx["s19_a"])
            panel.query_one("#fcc_a2l_a", OsClipboardInput).value = str(fx["a2l_a"])
            panel.query_one("#fcc_mac_a", OsClipboardInput).value = str(fx["mac_a"])
            panel.query_one("#fcc_img_b", OsClipboardInput).value = str(fx["s19_b"])
            panel.query_one("#fcc_a2l_b", OsClipboardInput).value = str(fx["a2l_b"])
            panel.query_one("#fcc_mac_b", OsClipboardInput).value = str(fx["mac_b"])

            panel.query_one("#fcc_run_btn", Button).press()
            await pilot.pause(0.05)
            await app.workers.wait_for_complete()
            for _ in range(80):
                if panel.has_comparison() and panel.query_one("#fcc_table", DataTable).row_count > 0:
                    break
                await pilot.pause(0.05)
            await pilot.pause(0.15)
            if reveal_open:
                panel.set_exported_patch(str(tmp_path / "exported.json"))
                await pilot.pause(0.1)

            fbar = panel.query_one("#fcc_filter_bar")
            chips_fit: dict[str, tuple[str, int, int]] = {}
            for _fkey, fid, _lbl in _FCC_FILTERS:
                ch = panel.query_one(f"#{fid}", Button)
                txt = str(ch.label)
                chips_fit[fid] = (txt, ch.content_region.width, cell_len(txt))

            cov = panel.query_one("#fcc_coverage_bar", Static)
            cov_plain = str(cov.render())
            cov_cw = cov.content_region.width
            port_card = panel.query_one("#fcc_port_card")
            exp_btn = panel.query_one("#fcc_export_json_btn", Button)
            open_btn = panel.query_one("#fcc_open_patch_btn", Button)
            dest_inp = panel.query_one("#fcc_report_dest", OsClipboardInput)
            aud_scroll = panel.query_one("#fcc_audit_scroll", VerticalScroll)
            ins_scroll = panel.query_one("#fcc_inspector_scroll", VerticalScroll)
            search_inp = panel.query_one("#fcc_search", Input)
            img_a_inp = panel.query_one("#fcc_img_a", OsClipboardInput)
            all_chip = panel.query_one("#fcc_f_all", Button)
            snap = {
                "fbar_overflow_x": str(fbar.styles.overflow_x),
                "fbar_hscroll": fbar.allow_horizontal_scroll,
                "fbar_fits_or_scrolls": (
                    fbar.allow_horizontal_scroll
                    or fbar.virtual_size.width <= fbar.content_region.width
                ),
                "cov_plain": cov_plain,
                "cov_len": cell_len(cov_plain),
                "cov_cw": cov_cw,
                "exp_in_card": (
                    exp_btn.region.y >= port_card.content_region.y
                    and exp_btn.region.bottom <= port_card.content_region.bottom
                    and exp_btn.region.right <= port_card.content_region.right
                ),
                "exp_in_screen": (
                    exp_btn.region.y >= 0
                    and exp_btn.region.bottom <= size[1]
                    and exp_btn.region.right <= size[0]
                ),
                "dest_in_card": dest_inp.region.right <= port_card.content_region.right and dest_inp.region.width >= 8,
                "open_in_card": (not reveal_open) or (open_btn.region.right <= port_card.content_region.right),
                "aud_in_scroll": aud_scroll in panel.query_one("#fcc_audit_body").ancestors,
                "ins_in_scroll": ins_scroll in panel.query_one("#fcc_inspector_body").ancestors,
                "search_w": search_inp.region.width,
                "img_a_w": img_a_inp.region.width,
            }

            # Focus visual delta checks on already-accented buttons/chips & scroll containers
            app.set_focus(None)
            await pilot.pause(0.03)
            exp_unfoc = (exp_btn.styles.background.hex.lower(), bool(exp_btn.styles.text_style.underline))
            chip_unfoc = (all_chip.styles.background.hex.lower(), bool(all_chip.styles.text_style.underline))
            scroll_unfoc = aud_scroll.styles.background.hex.lower()
            open_unfoc = (
                (open_btn.styles.background.hex.lower(), bool(open_btn.styles.text_style.underline))
                if reveal_open
                else None
            )

            exp_btn.focus()
            await pilot.pause(0.03)
            exp_foc = (exp_btn.styles.background.hex.lower(), bool(exp_btn.styles.text_style.underline))
            all_chip.focus()
            await pilot.pause(0.03)
            chip_foc = (all_chip.styles.background.hex.lower(), bool(all_chip.styles.text_style.underline))
            aud_scroll.focus()
            await pilot.pause(0.03)
            scroll_foc = aud_scroll.styles.background.hex.lower()
            open_foc = None
            if reveal_open:
                open_btn.focus()
                await pilot.pause(0.03)
                open_foc = (open_btn.styles.background.hex.lower(), bool(open_btn.styles.text_style.underline))

            resize_check = None
            if size == (120, 34):
                await pilot.resize_terminal(80, 24)
                await pilot.pause(0.15)
                cov_after = str(cov.render())
                resize_check = {
                    "narrow_after": panel.has_class("-narrow"),
                    "cov_len_after": cell_len(cov_after),
                    "cov_cw_after": cov.content_region.width,
                    "cov_plain_after": cov_after,
                }

            return {
                "chips_fit": chips_fit,
                **snap,
                "exp_unfoc": exp_unfoc,
                "exp_foc": exp_foc,
                "chip_unfoc": chip_unfoc,
                "chip_foc": chip_foc,
                "open_unfoc": open_unfoc,
                "open_foc": open_foc,
                "resize_check": resize_check,
                "scroll_unfoc": scroll_unfoc,
                "scroll_foc": scroll_foc,
            }

    for sz in ((80, 24), (104, 30), (120, 34), (200, 44)):
        res = asyncio.run(_probe(sz, reveal_open=(sz == (120, 34))))
        chips_fit = res["chips_fit"]
        assert isinstance(chips_fit, dict)
        for fid, (txt, cw, need) in chips_fit.items():
            assert any(ch.isdigit() for ch in txt), (sz, fid, txt)
            assert cw >= need, f"{sz} {fid} count wrapped: cw={cw} < need={need} ({txt!r})"
        assert res["fbar_overflow_x"] == "auto", (sz, res)
        assert res["fbar_fits_or_scrolls"] is True, (sz, res)
        assert res["exp_in_card"] is True, f"Export btn outside #fcc_port_card at {sz}: {res}"
        assert res["dest_in_card"] is True and res["open_in_card"] is True, (sz, res)
        assert res["aud_in_scroll"] is True and res["ins_in_scroll"] is True, (sz, res)
        assert res["exp_foc"][0] != res["exp_unfoc"][0] and res["exp_foc"][1] is True, (sz, res)
        assert res["chip_foc"][0] != res["chip_unfoc"][0] and res["chip_foc"][1] is True, (sz, res)
        assert res["scroll_foc"] != res["scroll_unfoc"], (sz, res)
        if sz == (120, 34):
            assert res["open_foc"][0] != res["open_unfoc"][0] and res["open_foc"][1] is True, res
            rc = res["resize_check"]
            assert isinstance(rc, dict) and rc["narrow_after"] is True, rc
            assert int(rc["cov_len_after"]) <= int(rc["cov_cw_after"]), rc
            assert all(tok in str(rc["cov_plain_after"]) for tok in ("A2L", "MAC", "Raw", "100%")), rc
        cov_plain = str(res["cov_plain"])
        assert all(tok in cov_plain for tok in ("A2L", "MAC", "Raw", "100%")), (sz, cov_plain)
        assert int(res["cov_len"]) <= int(res["cov_cw"]), f"Coverage ribbon clips at {sz}: {res['cov_len']} > {res['cov_cw']} ({cov_plain!r})"
        if sz in ((120, 34), (200, 44)):
            assert res["exp_in_screen"] is True, f"Export btn off-screen at {sz}: {res}"
        if sz == (200, 44):
            assert int(res["search_w"]) <= 48, res
            assert int(res["img_a_w"]) <= 52, res


# ---------------------------------------------------------------------------
# R-TB3.7 — No-project H2 report dest & off-UI-thread async compare/report
# ---------------------------------------------------------------------------


def test_r_tb3_7_full_cal_no_project_dest_and_async_workers(
    tmp_path: Path, monkeypatch
) -> None:
    """R-TB3.7: #fcc_report_dest drives no-project H2 report output, orphan .md is
    cleaned up if .html generation fails with bounded type(exc).__name__, and
    A2B Diff compare + Full Cal compare/report execute off the event-loop thread
    with stale-request superseding via _compare_seq."""
    import threading
    import time

    from s19_app.tui.app import checks_diff as cd_mod
    from s19_app.tui.app import deps as app_deps
    from s19_app.tui.os_clipboard_input import OsClipboardInput
    from s19_app.tui.screens_directionb.ab_diff import AbDiffPanel
    from s19_app.tui.screens_directionb.full_cal_compare import FullCalComparePanel

    fx = _build_fcc_sets(tmp_path)
    pa, pb = _build_ab_diff_pair(tmp_path, num_runs=2)
    out_dir = tmp_path / "custom_h2_out"
    out_dir.mkdir()
    orphan_dir = tmp_path / "orphan_h2_out"
    orphan_dir.mkdir()

    seen_threads: dict[str, list[int]] = {"ab": [], "fcc": [], "rpt": []}
    orig_ab = app_deps.compare_images
    orig_fcc = cd_mod.compare_full_calibration_sets
    orig_rpt_md = cd_mod.generate_full_cal_compare_report
    orig_rpt_html = cd_mod.generate_full_cal_compare_report_html

    def _wrapped_ab(*args, **kwargs):
        seen_threads["ab"].append(threading.get_ident())
        return orig_ab(*args, **kwargs)

    def _wrapped_fcc(*args, **kwargs):
        seen_threads["fcc"].append(threading.get_ident())
        return orig_fcc(*args, **kwargs)

    def _wrapped_rpt_md(*args, **kwargs):
        seen_threads["rpt"].append(threading.get_ident())
        return orig_rpt_md(*args, **kwargs)

    monkeypatch.setattr(app_deps, "compare_images", _wrapped_ab)
    monkeypatch.setattr(cd_mod, "compare_full_calibration_sets", _wrapped_fcc)
    monkeypatch.setattr(cd_mod, "generate_full_cal_compare_report", _wrapped_rpt_md)

    async def _drive() -> dict[str, object]:
        loop_tid = threading.get_ident()
        app = S19TuiApp(base_dir=tmp_path / "async_app")
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app._active_project_dir = lambda: None  # type: ignore[method-assign]
            app.action_show_screen("diff")
            await pilot.pause(0.1)

            # 1) A2B Diff off-thread compare + mid-flight invalidate_comparison drops stale result
            ab = app.query_one("#ab_diff_panel", AbDiffPanel)
            seq_before = ab._compare_seq
            ab.invalidate_comparison()
            seq_after_inv = ab._compare_seq
            ab.query_one("#diff_path_a", Input).value = str(pa)
            ab.query_one("#diff_path_b", Input).value = str(pb)

            ab_started = threading.Event()
            ab_release = threading.Event()

            def _gated_ab(*args, **kwargs):
                seen_threads["ab"].append(threading.get_ident())
                ab_started.set()
                ab_release.wait(timeout=2.0)
                return orig_ab(*args, **kwargs)

            monkeypatch.setattr(app_deps, "compare_images", _gated_ab)
            gen_stale0 = app._diff_compare_generation
            ab.query_one("#diff_compare_button", Button).press()
            for _ in range(40):
                if ab_started.is_set():
                    break
                await pilot.pause(0.02)
            assert ab_started.is_set(), "A2B compare did not start on worker thread"
            ab.invalidate_comparison()
            ab_release.set()
            for _ in range(40):
                if app._diff_compare_generation > gen_stale0:
                    break
                await pilot.pause(0.05)
            await pilot.pause(0.05)
            ab_dropped_stale = not ab.has_comparison()

            monkeypatch.setattr(app_deps, "compare_images", _wrapped_ab)
            gen0 = app._diff_compare_generation
            ab.query_one("#diff_compare_button", Button).press()
            for _ in range(40):
                if app._diff_compare_generation > gen0:
                    break
                await pilot.pause(0.05)
            ab_valid_after = ab.has_comparison()

            # 2) Full Cal off-thread compare + no-project H2 dest export
            app._set_diff_hub_mode("full_cal")
            await pilot.pause(0.1)
            fcc = app.query_one("#full_cal_compare_panel", FullCalComparePanel)
            fcc.query_one("#fcc_img_a", OsClipboardInput).value = str(fx["s19_a"])
            fcc.query_one("#fcc_a2l_a", OsClipboardInput).value = str(fx["a2l_a"])
            fcc.query_one("#fcc_mac_a", OsClipboardInput).value = str(fx["mac_a"])
            fcc.query_one("#fcc_img_b", OsClipboardInput).value = str(fx["s19_b"])
            fcc.query_one("#fcc_a2l_b", OsClipboardInput).value = str(fx["a2l_b"])
            fcc.query_one("#fcc_mac_b", OsClipboardInput).value = str(fx["mac_b"])

            fcc.query_one("#fcc_run_btn", Button).press()
            await pilot.pause(0.05)
            await app.workers.wait_for_complete()
            for _ in range(80):
                if fcc.has_comparison() and fcc.query_one("#fcc_table", DataTable).row_count > 0:
                    break
                await pilot.pause(0.05)
            await pilot.pause(0.1)
            fcc_rows = fcc.query_one("#fcc_table", DataTable).row_count

            fcc.query_one("#fcc_report_dest", OsClipboardInput).value = str(out_dir)
            fcc.query_one("#fcc_report_btn", Button).press()
            await pilot.pause(0.05)
            await app.workers.wait_for_complete()
            await pilot.pause(0.1)
            ok_status = str(fcc.query_one("#fcc_status", Static).render())

            # 3) Orphan .md cleanup & bounded C-17 error when HTML raises or refuses
            def _boom_html(*_a, **_kw):
                raise RuntimeError("/secret/host/path/\x1b[31mboom")

            monkeypatch.setattr(cd_mod, "generate_full_cal_compare_report_html", _boom_html)
            fcc.query_one("#fcc_report_dest", OsClipboardInput).value = str(orphan_dir)
            fcc.query_one("#fcc_report_btn", Button).press()
            await pilot.pause(0.05)
            await app.workers.wait_for_complete()
            await pilot.pause(0.1)
            err_status = str(fcc.query_one("#fcc_status", Static).render())

            refused_dir = tmp_path / "orphan_refused_out"
            refused_dir.mkdir()

            def _refused_html(*_a, **_kw):
                class _Refused:
                    refused = True
                    path = None
                    diagnostics = ("html write refused",)

                return _Refused()

            monkeypatch.setattr(cd_mod, "generate_full_cal_compare_report_html", _refused_html)
            fcc.query_one("#fcc_report_dest", OsClipboardInput).value = str(refused_dir)
            fcc.query_one("#fcc_report_btn", Button).press()
            await pilot.pause(0.05)
            await app.workers.wait_for_complete()
            await pilot.pause(0.1)
            refused_status = str(fcc.query_one("#fcc_status", Static).render())
            monkeypatch.setattr(cd_mod, "generate_full_cal_compare_report_html", orig_rpt_html)

            # 4) Stale Full Cal compare cancelled cleanly when superseded by a newer request
            calls: list[str] = []

            def _slow_then_fast(spec_a, spec_b, **kw):
                calls.append(spec_a.image_path)
                if "slow_marker" in spec_a.image_path:
                    time.sleep(0.15)
                return orig_fcc(spec_a, spec_b, **kw)

            monkeypatch.setattr(cd_mod, "compare_full_calibration_sets", _slow_then_fast)
            fcc.query_one("#fcc_img_a", OsClipboardInput).value = str(tmp_path / "slow_marker.s19")
            fcc.query_one("#fcc_run_btn", Button).press()
            await pilot.pause(0.02)
            fcc.query_one("#fcc_img_a", OsClipboardInput).value = str(fx["s19_a"])
            fcc.query_one("#fcc_run_btn", Button).press()
            worker_outcomes = await asyncio.gather(
                *[w.wait() for w in list(app.workers)],
                return_exceptions=True,
            )
            await pilot.pause(0.1)
            stale_status = str(fcc.query_one("#fcc_status", Static).render())

            return {
                "loop_tid": loop_tid,
                "seq_bumped": seq_after_inv == seq_before + 1,
                "ab_dropped_stale": ab_dropped_stale,
                "ab_valid_after": ab_valid_after,
                "worker_cancelled_count": sum(
                    1 for o in worker_outcomes if type(o).__name__ == "WorkerCancelled"
                ),
                "calls": list(calls),
                "fcc_rows": fcc_rows,
                "ok_status": ok_status,
                "err_status": err_status,
                "refused_status": refused_status,
                "stale_status": stale_status,
                "out_files": sorted(p.suffix for p in out_dir.glob("*full-cal-compare-report.*")),
                "orphan_files": list(orphan_dir.glob("*")),
                "refused_orphan_files": list(refused_dir.glob("*")),
            }

    res = asyncio.run(_drive())
    loop_tid = res["loop_tid"]
    assert res["seq_bumped"] is True, res
    assert res["ab_dropped_stale"] is True, res
    assert res["ab_valid_after"] is True, res
    assert int(res["worker_cancelled_count"]) >= 1, res
    assert any("slow_marker" in p for p in res["calls"]) and any(str(fx["s19_a"]) == p for p in res["calls"]), res  # type: ignore[operator]
    assert seen_threads["ab"] and all(t != loop_tid for t in seen_threads["ab"]), (loop_tid, seen_threads)
    assert seen_threads["fcc"] and all(t != loop_tid for t in seen_threads["fcc"]), (loop_tid, seen_threads)
    assert seen_threads["rpt"] and all(t != loop_tid for t in seen_threads["rpt"]), (loop_tid, seen_threads)
    assert int(res["fcc_rows"]) >= 12, res
    assert res["out_files"] == [".html", ".md"], res
    assert "written" in str(res["ok_status"]).lower(), res
    assert "RuntimeError" in str(res["err_status"]) and "/secret/host/path" not in str(res["err_status"]), res
    assert res["orphan_files"] == [], f"orphan .md not cleaned up on exception: {res['orphan_files']}"
    assert "refused" in str(res["refused_status"]).lower(), res
    assert res["refused_orphan_files"] == [], f"orphan .md not cleaned up on HTML refusal: {res['refused_orphan_files']}"
    assert "compared" in str(res["stale_status"]).lower(), f"stale slow refusal overwrote newer valid compare: {res}"



# ---------------------------------------------------------------------------
# Inc 3 fixtures & tests (R-TB3.8..11) — U3 Bank-Clustered ECU Minimap,
# MAC greyscale hero & responsive split, A2L synced mirrors & Delta, overflow/focus
# ---------------------------------------------------------------------------


def _build_flash_ram_a2l_pair(tmp_path: Path) -> tuple[Path, Path]:
    """Create A2L A/B pair spanning Flash (0x00800000..0x00800400) + RAM outlier (0x7FFF0030)."""
    base_head = """ASAP2_VERSION 1 71
/begin PROJECT ECU_U3 "U3 Minimap"
  /begin MODULE MOD_U3 "Mod"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_FIRST
    /end MOD_COMMON
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_ONE "One"
      IDENTICAL "%6.0" "cnt"
    /end COMPU_METHOD
"""
    chars_a = []
    chars_b = []
    for i in range(12):
        addr = 0x00800000 + i * 0x40
        addr_b = addr + (0x10 if i == 2 else 0)
        lo_lim = 0.0
        hi_lim_b = 500.0 if i != 3 else 600.0
        chars_a.append(
            f'    /begin CHARACTERISTIC FLASH_SYM_{i:02d} "Flash sym {i}"\n'
            f'      VALUE 0x{addr:08X} RL_U16 0 CM_ONE {lo_lim} 500.0\n'
            f'    /end CHARACTERISTIC\n'
        )
        chars_b.append(
            f'    /begin CHARACTERISTIC FLASH_SYM_{i:02d} "Flash sym {i}"\n'
            f'      VALUE 0x{addr_b:08X} RL_U16 0 CM_ONE {lo_lim} {hi_lim_b}\n'
            f'    /end CHARACTERISTIC\n'
        )
    # Removed in B
    chars_a.append(
        '    /begin CHARACTERISTIC FLASH_REMOVED "Removed flash"\n'
        '      VALUE 0x008003C0 RL_U16 0 CM_ONE 0.0 100.0\n'
        '    /end CHARACTERISTIC\n'
    )
    # Added in B
    chars_b.append(
        '    /begin CHARACTERISTIC FLASH_ADDED "Added flash"\n'
        '      VALUE 0x008003E0 RL_U16 0 CM_ONE 0.0 100.0\n'
        '    /end CHARACTERISTIC\n'
    )
    # RAM outlier at 0x7FFF0030
    chars_a.append(
        '    /begin MEASUREMENT RAM_OUTLIER_01 "RAM outlier"\n'
        '      UWORD CM_ONE 0 0 0 65535\n'
        '      ECU_ADDRESS 0x7FFF0030\n'
        '    /end MEASUREMENT\n'
    )
    chars_b.append(
        '    /begin MEASUREMENT RAM_OUTLIER_01 "RAM outlier"\n'
        '      UWORD CM_ONE 0 0 0 65535\n'
        '      ECU_ADDRESS 0x7FFF0040\n'
        '    /end MEASUREMENT\n'
    )
    tail = "  /end MODULE\n/end PROJECT\n"
    pa = tmp_path / "u3_a.a2l"
    pb = tmp_path / "u3_b.a2l"
    pa.write_text(base_head + "".join(chars_a) + tail, encoding="utf-8")
    pb.write_text(base_head + "".join(chars_b) + tail, encoding="utf-8")
    return pa, pb


def _build_six_class_mac_pair(tmp_path: Path) -> tuple[Path, Path]:
    """Create MAC A / MAC B files exercising all 6 MAC compare statuses."""
    mac_a = tmp_path / "six_a.mac"
    mac_b = tmp_path / "six_b.mac"
    mac_a.write_text(
        "\n".join(
            [
                "TAG_SAME=0x00800000",
                "TAG_MOVED=0x00800010",
                "TAG_REMOVED=0x00800020",
                "TAG_SHARED=0x00800030",
                "TAG_ALIAS_A=0x00800030",
                "TAG_SAME_2=0x00800040",
                "BAD_LINE_NO_EQUALS",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    mac_b.write_text(
        "\n".join(
            [
                "TAG_SAME=0x00800000",
                "TAG_MOVED=0x00800050",
                "TAG_SHARED=0x00800030",
                "TAG_ALIAS_B=0x00800030",
                "TAG_ADDED=0x00800060",
                "TAG_SAME_2=0x00800040",
                "BAD_LINE_NO_EQUALS",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return mac_a, mac_b


def test_r_tb3_8_u3_bank_clustered_ecu_minimap_and_nav(tmp_path: Path) -> None:
    """R-TB3.8: Upgrade U3 build_ecu_bank_minimap clusters Flash vs RAM without outlier
    collapse, classifies Aurix 0x80040000 as FLASH, disambiguates multi-Flash banks,
    renders strictly 1 line <= width, mounts cleanly on A2L & Full Cal across all 4 sizes,
    and supports real '[' / ']' bank navigation without breaking input typing."""
    from rich.cells import cell_len
    from textual.widgets import DataTable

    from s19_app.tui.os_clipboard_input import OsClipboardInput
    from s19_app.tui.screens_directionb import a2l_compare as a2l_mod
    from s19_app.tui.screens_directionb.full_cal_compare import FullCalComparePanel

    fn = getattr(a2l_mod, "build_ecu_bank_minimap", None)
    cluster_cls = getattr(a2l_mod, "EcuBankCluster", None)
    assert callable(fn) and cluster_cls is not None, "build_ecu_bank_minimap / EcuBankCluster missing"

    # 1) Pure unit tests: Flash + RAM outlier -> 2 banks, >= 4 Flash bins, strictly 1 line <= width
    entries = [(0x00800000 + i * 0x40, 0x00800000 + i * 0x40, "unchanged") for i in range(12)]
    entries[2] = (0x00800080, 0x00800090, "address")
    entries[5] = (0x00800140, 0x00800140, "breaking")
    entries.append((0x7FFF0030, 0x7FFF0040, "address"))

    for w in (76, 102, 116, 196):
        txt0, banks0 = fn(entries, width=w, active_bank=0, compact=(w < 85))
        assert "\n" not in txt0.plain, f"minimap must be strictly 1 line at width={w}: {txt0.plain!r}"
        assert cell_len(txt0.plain) <= w, f"minimap overflowed {w}: {cell_len(txt0.plain)} ({txt0.plain!r})"
        assert [b.label for b in banks0] == ["FLASH", "RAM"], banks0
        assert "*FLASH" in txt0.plain and "RAM" in txt0.plain, txt0.plain
        # Verify FLASH is NOT collapsed to 1 bin by RAM outlier
        flash_glyphs = sum(txt0.plain.split("RAM")[0].count(ch) for ch in "█▓▒▄·")
        assert flash_glyphs >= 4, f"FLASH collapsed beside RAM outlier at width={w}: {txt0.plain!r}"
        txt1, _ = fn(entries, width=w, active_bank=1, compact=(w < 85))
        assert "*RAM" in txt1.plain, txt1.plain

    # Tight width (< 16) still honors cell_len <= width (E5 F-11)
    tight_empty, _ = fn([], width=8, active_bank=0, compact=True)
    assert cell_len(tight_empty.plain) <= 8
    tight_full, _ = fn(entries, width=10, active_bank=0, compact=True)
    assert cell_len(tight_full.plain) <= 10

    # 2) Aurix 0x80040000 -> FLASH (F-3), and multi-Flash -> FLASH1 / FLASH2 / RAM
    aurix_txt, aurix_banks = fn([(0x80040000, 0x80040000, "unchanged"), (0x7FFF0010, 0x7FFF0010, "address")], width=100, active_bank=0, compact=False)
    assert [b.label for b in aurix_banks] == ["RAM", "FLASH"], aurix_banks
    assert "FLASH" in aurix_txt.plain and "RAM" in aurix_txt.plain
    multi_txt, multi_banks = fn(
        [(0x00013A00, 0x00013A00, "unchanged"), (0x00810000, 0x00810000, "address"), (0x7FFF0030, 0x7FFF0030, "breaking")],
        width=116,
        active_bank=0,
        compact=False,
    )
    assert [b.label for b in multi_banks] == ["FLASH1", "FLASH2", "RAM"], multi_banks
    assert cell_len(multi_txt.plain) <= 116

    # 3) Live A2L Compare + Full Cal Compare across all 4 breakpoints + real '['/']' key nav
    a2l_a, a2l_b = _build_flash_ram_a2l_pair(tmp_path)
    fx = _build_fcc_sets(tmp_path)
    # Inject a RAM CHARACTERISTIC at 0x7FFF0030 into the Full Cal A2L fixture so Full Cal also has FLASH + RAM
    ram_char = (
        '    /begin CHARACTERISTIC RAM_CAL_MON "RAM monitor"\n'
        '      VALUE 0x7FFF0030 RL_U16 0 CM_IDENT 0.0 65535.0\n'
        '    /end CHARACTERISTIC\n'
        '  /end MODULE'
    )
    for k in ("a2l_a", "a2l_b"):
        p = fx[k]
        p.write_text(p.read_text(encoding="utf-8").replace("  /end MODULE", ram_char, 1), encoding="utf-8")

    async def _probe_live(size: tuple[int, int], *, test_keys: bool = False) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"u3_{size[0]}x{size[1]}")
        copied: list[str] = []
        app.copy_to_clipboard = lambda text: copied.append(str(text))  # type: ignore[method-assign]
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.action_show_screen("diff")
            await pilot.pause(0.1)
            # A2L Compare mode
            app._set_diff_hub_mode("a2l")
            await pilot.pause(0.1)
            a2l_panel = app.query_one("#a2l_compare_panel", a2l_mod.A2lComparePanel)
            a2l_panel.query_one("#a2l_cmp_path_a", OsClipboardInput).value = str(a2l_a)
            a2l_panel.query_one("#a2l_cmp_path_b", OsClipboardInput).value = str(a2l_b)
            a2l_panel.query_one("#a2l_cmp_run_button", Button).press()
            for _ in range(60):
                if a2l_panel.has_comparison():
                    break
                await pilot.pause(0.05)
            await pilot.pause(0.1)
            map_w = a2l_panel.query_one("#a2l_cmp_map", Static)
            a2l_lines = str(map_w.render()).splitlines()
            a2l_cw = map_w.content_region.width

            a2l_key_seq: list[int] = []
            a2l_input_preserved = True
            a2l_modal_preserved = True
            if test_keys:
                from textual.screen import ModalScreen

                a2l_panel.query_one("#a2l_cmp_table", DataTable).focus()
                await pilot.pause(0.05)
                a2l_key_seq.append(a2l_panel._active_bank)
                await pilot.press("]")
                await pilot.pause(0.05)
                a2l_key_seq.append(a2l_panel._active_bank)
                await pilot.press("[")
                await pilot.pause(0.05)
                a2l_key_seq.append(a2l_panel._active_bank)
                # Typing ']' inside search input must NOT change bank
                search = a2l_panel.query_one("#a2l_cmp_search", Input)
                search.focus()
                await pilot.pause(0.05)
                bank_before = a2l_panel._active_bank
                await pilot.press("]")
                await pilot.pause(0.05)
                a2l_input_preserved = ("]" in search.value) and (a2l_panel._active_bank == bank_before)
                search.value = ""
                # Pushing a ModalScreen must block panel bank keys (screen_stack > 1)
                a2l_panel.query_one("#a2l_cmp_table", DataTable).focus()
                await pilot.pause(0.03)
                bank_modal_before = a2l_panel._active_bank
                app.push_screen(ModalScreen())
                await pilot.pause(0.05)
                await pilot.press("]")
                await pilot.pause(0.05)
                a2l_modal_preserved = a2l_panel._active_bank == bank_modal_before
                app.pop_screen()
                await pilot.pause(0.05)

            # Full Cal Compare mode
            app._set_diff_hub_mode("full_cal")
            await pilot.pause(0.1)
            fcc = app.query_one("#full_cal_compare_panel", FullCalComparePanel)
            fcc.query_one("#fcc_img_a", OsClipboardInput).value = str(fx["s19_a"])
            fcc.query_one("#fcc_a2l_a", OsClipboardInput).value = str(fx["a2l_a"])
            fcc.query_one("#fcc_mac_a", OsClipboardInput).value = str(fx["mac_a"])
            fcc.query_one("#fcc_img_b", OsClipboardInput).value = str(fx["s19_b"])
            fcc.query_one("#fcc_a2l_b", OsClipboardInput).value = str(fx["a2l_b"])
            fcc.query_one("#fcc_mac_b", OsClipboardInput).value = str(fx["mac_b"])
            fcc.query_one("#fcc_run_btn", Button).press()
            await pilot.pause(0.05)
            await app.workers.wait_for_complete()
            for _ in range(60):
                if fcc.has_comparison():
                    break
                await pilot.pause(0.05)
            await pilot.pause(0.1)
            mm = fcc.query_one("#fcc_bank_minimap", Static)
            fcc_mm_plain = str(mm.render())
            fcc_mm_cw = mm.content_region.width
            fcc_mm_vis = bool(mm.display)

            fcc_key_seq: list[int] = []
            fcc_input_preserved = True
            if test_keys:
                fcc.query_one("#fcc_table", DataTable).focus()
                await pilot.pause(0.05)
                fcc_key_seq.append(fcc._active_bank)
                await pilot.press("]")
                await pilot.pause(0.05)
                fcc_key_seq.append(fcc._active_bank)
                await pilot.press("[")
                await pilot.pause(0.05)
                fcc_key_seq.append(fcc._active_bank)
                await pilot.press("ctrl+c")
                await pilot.pause(0.05)
                fsearch = fcc.query_one("#fcc_search", Input)
                fsearch.focus()
                await pilot.pause(0.05)
                fbank_before = fcc._active_bank
                await pilot.press("]")
                await pilot.pause(0.05)
                fcc_input_preserved = ("]" in fsearch.value) and (fcc._active_bank == fbank_before)

            return {
                "a2l_lines": a2l_lines,
                "a2l_cw": a2l_cw,
                "a2l_key_seq": a2l_key_seq,
                "a2l_input_preserved": a2l_input_preserved,
                "a2l_modal_preserved": a2l_modal_preserved,
                "fcc_mm_plain": fcc_mm_plain,
                "fcc_mm_cw": fcc_mm_cw,
                "fcc_mm_vis": fcc_mm_vis,
                "fcc_key_seq": fcc_key_seq,
                "fcc_input_preserved": fcc_input_preserved,
                "copied": list(copied),
            }

    for sz in ((80, 24), (104, 30), (120, 34), (200, 44)):
        res = asyncio.run(_probe_live(sz, test_keys=(sz == (120, 34))))
        a2l_lines = res["a2l_lines"]
        assert isinstance(a2l_lines, list) and len(a2l_lines) == (1 if sz[0] < 85 else 2), (sz, a2l_lines)
        for ln in a2l_lines:
            assert cell_len(ln) <= int(res["a2l_cw"]), (sz, cell_len(ln), res["a2l_cw"], ln)
        assert "FLASH" in a2l_lines[0] and "RAM" in a2l_lines[0], (sz, a2l_lines)
        assert res["fcc_mm_vis"] is True, (sz, res)
        fcc_mm_plain = str(res["fcc_mm_plain"])
        assert "\n" not in fcc_mm_plain and cell_len(fcc_mm_plain) <= int(res["fcc_mm_cw"]), (sz, res)
        assert "FLASH" in fcc_mm_plain and "RAM" in fcc_mm_plain, (sz, fcc_mm_plain)
        if sz == (120, 34):
            assert res["a2l_key_seq"] == [0, 1, 0], res
            assert res["a2l_input_preserved"] is True, res
            assert res["a2l_modal_preserved"] is True, res
            assert res["fcc_key_seq"] == [0, 1, 0], res
            assert res["fcc_input_preserved"] is True, res
            assert len(res["copied"]) >= 1 and "\t" in str(res["copied"][0]), res


def test_r_tb3_9_mac_compare_greyscale_hero_and_responsive_split(tmp_path: Path) -> None:
    """R-TB3.9: MAC Compare uses 6 pairwise-distinct greyscale glyphs (█▀▓▒░·), fits hero
    within width at all 4 sizes (1 line at 80x24, 2 lines at >=104x30), stacks tables
    vertically under -compact-split (< 110) preserving mac-cmp-narrow (< 85) so Offset
    stays unclipped (max_scroll_x == 0), and caps desktop input widths."""
    from rich.cells import cell_len
    from textual.widgets import DataTable

    from s19_app.tui.os_clipboard_input import OsClipboardInput
    from s19_app.tui.screens_directionb.mac_compare import MacComparePanel

    mac_a, mac_b = _build_six_class_mac_pair(tmp_path)

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"mac_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.action_show_screen("diff")
            await pilot.pause(0.1)
            app._set_diff_hub_mode("mac")
            await pilot.pause(0.1)
            panel = app.query_one("#mac_compare_panel", MacComparePanel)
            panel.query_one("#mac_cmp_path_a", OsClipboardInput).value = str(mac_a)
            panel.query_one("#mac_cmp_path_b", OsClipboardInput).value = str(mac_b)
            panel.query_one("#mac_cmp_run_button", Button).press()
            for _ in range(60):
                if panel.has_comparison():
                    break
                await pilot.pause(0.05)
            await pilot.pause(0.1)
            hero = panel.query_one("#mac_cmp_hero", Static)
            hero_lines = str(hero.render()).splitlines()
            ta = panel.query_one("#mac_cmp_table_a", DataTable)
            tb = panel.query_one("#mac_cmp_table_b", DataTable)
            split = panel.query_one("#mac_cmp_split")
            return {
                "narrow": panel.has_class("mac-cmp-narrow"),
                "compact_split": panel.has_class("-compact-split"),
                "split_layout": str(split.styles.layout.name),
                "hero_lines": hero_lines,
                "hero_cw": hero.content_region.width,
                "ta_wh": (ta.region.width, ta.region.height),
                "tb_wh": (tb.region.width, tb.region.height),
                "tb_max_sx": tb.max_scroll_x,
                "path_a_w": panel.query_one("#mac_cmp_path_a", OsClipboardInput).region.width,
                "path_b_w": panel.query_one("#mac_cmp_path_b", OsClipboardInput).region.width,
                "search_w": panel.query_one("#mac_cmp_search", Input).region.width,
            }

    for sz in ((80, 24), (104, 30), (120, 34), (200, 44)):
        res = asyncio.run(_probe(sz))
        assert res["narrow"] is (sz[0] < 85), (sz, res)
        assert res["compact_split"] is (sz[0] < 110), (sz, res)
        assert res["split_layout"] == ("vertical" if sz[0] < 110 else "horizontal"), (sz, res)
        lines = res["hero_lines"]
        assert isinstance(lines, list) and len(lines) == (1 if sz[0] < 85 else 2), (sz, lines)
        for ln in lines:
            assert cell_len(ln) <= int(res["hero_cw"]), (sz, cell_len(ln), res["hero_cw"], ln)
        bar_line = lines[-1]
        for glyph in ("█", "▀", "▓", "▒", "░", "·"):
            assert glyph in bar_line, f"missing greyscale glyph {glyph!r} at {sz}: {bar_line!r}"
        assert res["ta_wh"][0] > 0 and res["ta_wh"][1] > 0, (sz, res)
        assert res["tb_wh"][0] > 0 and res["tb_wh"][1] > 0, (sz, res)
        assert int(res["tb_max_sx"]) == 0, f"MAC table B clips Offset at {sz}: {res}"
        if sz == (200, 44):
            assert int(res["path_a_w"]) <= 72 and int(res["path_b_w"]) <= 72, res
            assert int(res["search_w"]) <= 48, res


def test_r_tb3_10_a2l_compare_synced_mirrors_and_delta_visibility(tmp_path: Path) -> None:
    """R-TB3.10: A2L Compare mirrors align line-for-line across changed/added/removed/
    unmatched-block_diffs rows with nowrap body, stack picker above mirrors under
    -compact-split (< 110) preserving a2l-cmp-narrow (< 85), keep Delta unclipped
    (max_scroll_x == 0) across all 4 sizes with 23-char hostile symbols intact, and cap
    wide desktop inputs."""
    from types import SimpleNamespace
    from textual.widgets import DataTable

    from s19_app.tui.os_clipboard_input import OsClipboardInput
    from s19_app.tui.screens_directionb.a2l_compare import A2lComparePanel

    # 1) Direct unit check on _build_mirror_side vertical parity across all 4 row shapes + block_diffs
    panel_unit = A2lComparePanel()
    block_diff = SimpleNamespace(
        block_type="COMPU_METHOD",
        name="CM_UNMATCHED_BLK",
        status="changed",
        summary_a="COEFFS 0 1 0",
        summary_b="COEFFS 0 2 0",
    )
    panel_unit._result = SimpleNamespace(block_diffs=(block_diff,))

    test_rows = [
        SimpleNamespace(
            name="SYM_CHANGED",
            risk_tier="limits",
            addr_a=0x00800000,
            addr_b=0x00800000,
            addr_offset=0,
            attrs_a={"section": "CHARACTERISTIC", "address": "0x00800000", "upper_limit": "500.0"},
            attrs_b={"section": "CHARACTERISTIC", "address": "0x00800000", "upper_limit": "600.0"},
            changed_fields=(("upper_limit", "500.0", "600.0"),),
            note="Upper limit raised",
        ),
        SimpleNamespace(
            name="SYM_ADDED_ONLY_B",
            risk_tier="added",
            addr_a=None,
            addr_b=0x00800100,
            addr_offset=None,
            attrs_a={},
            attrs_b={"section": "CHARACTERISTIC", "address": "0x00800100", "datatype": "UWORD"},
            changed_fields=(),
            note="New in B",
        ),
        SimpleNamespace(
            name="SYM_REMOVED_ONLY_A",
            risk_tier="removed",
            addr_a=0x00800200,
            addr_b=None,
            addr_offset=None,
            attrs_a={"section": "CHARACTERISTIC", "address": "0x00800200", "datatype": "UWORD"},
            attrs_b={},
            changed_fields=(),
            note="Removed from B",
        ),
    ]
    for row in test_rows:
        la = panel_unit._build_mirror_side(row, side="a").plain.splitlines()
        lb = panel_unit._build_mirror_side(row, side="b").plain.splitlines()
        assert len(la) == len(lb), (row.name, len(la), len(lb), la, lb)
        for idx in range(1, len(la)):
            key_a = la[idx].lstrip("* ").split(" ")[0]
            key_b = lb[idx].lstrip("* ").split(" ")[0]
            assert key_a == key_b, f"Mirror drift on {row.name} line {idx}: {la[idx]!r} vs {lb[idx]!r}"
        assert any("CM_UNMATCHED_BLK" in ln for ln in la) and any("CM_UNMATCHED_BLK" in ln for ln in lb), (la, lb)

    # 2) Live 4-breakpoint verification with Flash + RAM A2L pair + 23-char hostile symbol
    a2l_a, a2l_b = _build_flash_ram_a2l_pair(tmp_path)
    hostile_char = (
        '    /begin CHARACTERISTIC [red]H[@click=app.quit] "Hostile"\n'
        '      VALUE 0x00800380 RL_U16 0 CM_ONE 0.0 100.0\n'
        '    /end CHARACTERISTIC\n'
        '  /end MODULE'
    )
    a2l_a.write_text(a2l_a.read_text(encoding="utf-8").replace("  /end MODULE", hostile_char, 1), encoding="utf-8")
    a2l_b.write_text(a2l_b.read_text(encoding="utf-8").replace("  /end MODULE", hostile_char, 1), encoding="utf-8")

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"a2l_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.action_show_screen("diff")
            await pilot.pause(0.1)
            app._set_diff_hub_mode("a2l")
            await pilot.pause(0.1)
            panel = app.query_one("#a2l_compare_panel", A2lComparePanel)
            panel.query_one("#a2l_cmp_path_a", OsClipboardInput).value = str(a2l_a)
            panel.query_one("#a2l_cmp_path_b", OsClipboardInput).value = str(a2l_b)
            panel.query_one("#a2l_cmp_run_button", Button).press()
            for _ in range(60):
                if panel.has_comparison():
                    break
                await pilot.pause(0.05)
            await pilot.pause(0.1)
            tbl = panel.query_one("#a2l_cmp_table", DataTable)
            ma = panel.query_one("#a2l_cmp_mirror_a", Static)
            mb = panel.query_one("#a2l_cmp_mirror_b", Static)
            split = panel.query_one("#a2l_cmp_split")
            return {
                "narrow": panel.has_class("a2l-cmp-narrow"),
                "compact_split": panel.has_class("-compact-split"),
                "split_layout": str(split.styles.layout.name),
                "tbl_wh": (tbl.region.width, tbl.region.height),
                "tbl_max_sx": tbl.max_scroll_x,
                "ma_wh": (ma.region.width, ma.region.height),
                "mb_wh": (mb.region.width, mb.region.height),
                "ma_wrap": str(ma.styles.text_wrap),
                "path_a_w": panel.query_one("#a2l_cmp_path_a", OsClipboardInput).region.width,
                "path_b_w": panel.query_one("#a2l_cmp_path_b", OsClipboardInput).region.width,
                "search_w": panel.query_one("#a2l_cmp_search", Input).region.width,
                "rows_text": [" ".join(str(c) for c in tbl.get_row_at(r)) for r in range(tbl.row_count)],
            }

    for sz in ((80, 24), (104, 30), (120, 34), (200, 44)):
        res = asyncio.run(_probe(sz))
        assert res["narrow"] is (sz[0] < 85), (sz, res)
        assert res["compact_split"] is (sz[0] < 110), (sz, res)
        assert res["split_layout"] == ("vertical" if sz[0] < 110 else "horizontal"), (sz, res)
        assert res["tbl_wh"][0] > 0 and res["tbl_wh"][1] > 0, (sz, res)
        assert res["ma_wh"][0] > 0 and res["ma_wh"][1] > 0, (sz, res)
        assert res["mb_wh"][0] > 0 and res["mb_wh"][1] > 0, (sz, res)
        assert int(res["tbl_max_sx"]) == 0, f"A2L picker clips Delta at {sz}: {res}"
        assert res["ma_wrap"] == "nowrap", (sz, res)
        assert any("[red]H[@click=app.quit]" in r for r in res["rows_text"]), (sz, res["rows_text"])  # type: ignore[operator]
        if sz == (200, 44):
            assert int(res["path_a_w"]) <= 56 and int(res["path_b_w"]) <= 56, res
            assert int(res["search_w"]) <= 48, res


def test_r_tb3_11_a2l_mac_fcc_overflow_focus_and_zero_hex(tmp_path: Path) -> None:
    """R-TB3.11: A2L & MAC filter bars scroll horizontally with search min-width >= 14,
    selected chips & mirror scroll show distinct :focus deltas, Full Cal Export button stays
    inside card/viewport even with #fcc_bank_minimap visible, and repo-wide tui_lint passes 0E/0W."""
    import subprocess
    import sys

    from textual.containers import VerticalScroll

    from s19_app.tui.os_clipboard_input import OsClipboardInput
    from s19_app.tui.screens_directionb.full_cal_compare import FullCalComparePanel

    fx = _build_fcc_sets(tmp_path)

    async def _probe() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / "ovf_app")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(0.1)
            app.action_show_screen("diff")
            await pilot.pause(0.1)

            app._set_diff_hub_mode("a2l")
            await pilot.pause(0.1)
            a2l_frow = app.query_one("#a2l_cmp_filter_row")
            a2l_search = app.query_one("#a2l_cmp_search", Input)
            a2l_ovx = str(a2l_frow.styles.overflow_x)
            a2l_sw = a2l_search.region.width
            a2l_chip = app.query_one("#a2l_cmp_f_all", Button)
            a2l_scroll = app.query_one("#a2l_cmp_scroll_a", VerticalScroll)
            app.set_focus(None)
            await pilot.pause(0.03)
            a2l_chip_u = (a2l_chip.styles.background.hex.lower(), bool(a2l_chip.styles.text_style.underline))
            a2l_scr_u = a2l_scroll.styles.background.hex.lower()
            a2l_chip.focus()
            await pilot.pause(0.03)
            a2l_chip_f = (a2l_chip.styles.background.hex.lower(), bool(a2l_chip.styles.text_style.underline))
            a2l_scroll.focus()
            await pilot.pause(0.03)
            a2l_scr_f = a2l_scroll.styles.background.hex.lower()
            a2l_scr_out = str(a2l_scroll.styles.outline_left)

            app._set_diff_hub_mode("mac")
            await pilot.pause(0.1)
            mac_frow = app.query_one("#mac_cmp_filter_row")
            mac_search = app.query_one("#mac_cmp_search", Input)
            mac_chip = app.query_one("#mac_cmp_f_all", Button)
            app.set_focus(None)
            await pilot.pause(0.03)
            mac_chip_u = (mac_chip.styles.background.hex.lower(), bool(mac_chip.styles.text_style.underline))
            mac_chip.focus()
            await pilot.pause(0.03)
            mac_chip_f = (mac_chip.styles.background.hex.lower(), bool(mac_chip.styles.text_style.underline))

            return {
                "a2l_ovx": a2l_ovx,
                "a2l_sw": a2l_sw,
                "a2l_chip_u": a2l_chip_u,
                "a2l_chip_f": a2l_chip_f,
                "a2l_scr_u": a2l_scr_u,
                "a2l_scr_f": a2l_scr_f,
                "a2l_scr_out": a2l_scr_out,
                "mac_ovx": str(mac_frow.styles.overflow_x),
                "mac_sw": mac_search.region.width,
                "mac_chip_u": mac_chip_u,
                "mac_chip_f": mac_chip_f,
            }

    res = asyncio.run(_probe())
    assert res["a2l_ovx"] == "auto" and int(res["a2l_sw"]) >= 14, res
    assert res["mac_ovx"] == "auto" and int(res["mac_sw"]) >= 14, res
    assert res["a2l_chip_f"][0] == "#e9e9e9" and res["a2l_chip_f"][0] != res["a2l_chip_u"][0] and res["a2l_chip_f"][1] is True, res
    assert res["mac_chip_f"][0] == "#e9e9e9" and res["mac_chip_f"][0] != res["mac_chip_u"][0] and res["mac_chip_f"][1] is True, res
    assert res["a2l_scr_f"] != res["a2l_scr_u"] and "thick" in str(res["a2l_scr_out"]), res

    # Full Cal Export button clearance at 120x34 and 200x44 with #fcc_bank_minimap visible
    for sz in ((120, 34), (200, 44)):
        async def _probe_fcc(size: tuple[int, int] = sz) -> tuple[bool, bool, bool]:
            app = S19TuiApp(base_dir=tmp_path / f"fcc_clr_{size[0]}")
            async with app.run_test(size=size) as pilot:
                await pilot.pause(0.1)
                app.action_show_screen("diff")
                await pilot.pause(0.1)
                app._set_diff_hub_mode("full_cal")
                await pilot.pause(0.1)
                fcc = app.query_one("#full_cal_compare_panel", FullCalComparePanel)
                fcc.query_one("#fcc_img_a", OsClipboardInput).value = str(fx["s19_a"])
                fcc.query_one("#fcc_a2l_a", OsClipboardInput).value = str(fx["a2l_a"])
                fcc.query_one("#fcc_mac_a", OsClipboardInput).value = str(fx["mac_a"])
                fcc.query_one("#fcc_img_b", OsClipboardInput).value = str(fx["s19_b"])
                fcc.query_one("#fcc_a2l_b", OsClipboardInput).value = str(fx["a2l_b"])
                fcc.query_one("#fcc_mac_b", OsClipboardInput).value = str(fx["mac_b"])
                fcc.query_one("#fcc_run_btn", Button).press()
                await pilot.pause(0.05)
                await app.workers.wait_for_complete()
                for _ in range(60):
                    if fcc.has_comparison():
                        break
                    await pilot.pause(0.05)
                await pilot.pause(0.1)
                mm = fcc.query_one("#fcc_bank_minimap", Static)
                card = fcc.query_one("#fcc_port_card")
                exp = fcc.query_one("#fcc_export_json_btn", Button)
                in_card = (
                    exp.region.y >= card.content_region.y
                    and exp.region.bottom <= card.content_region.bottom
                    and exp.region.right <= card.content_region.right
                )
                in_scr = exp.region.y >= 0 and exp.region.bottom <= size[1] and exp.region.right <= size[0]
                return bool(mm.display), in_card, in_scr

        mm_vis, in_card, in_scr = asyncio.run(_probe_fcc())
        assert mm_vis and in_card and in_scr, (sz, mm_vis, in_card, in_scr)

    # Unconditional CI-portable zero-hex gate across styles.tcss and inc-3 Python modules (E5 F-9)
    css_hex_hits = _find_css_raw_hexes(STYLES_PATH.read_text(encoding="utf-8"))
    assert css_hex_hits == [], f"Raw hex literal(s) in styles.tcss: {css_hex_hits}"
    for rel_py in (
        "s19_app/tui/screens_directionb/a2l_compare.py",
        "s19_app/tui/screens_directionb/mac_compare.py",
        "s19_app/tui/screens_directionb/full_cal_compare.py",
    ):
        py_src = (REPO_ROOT / rel_py).read_text(encoding="utf-8")
        py_hexes = _RAW_HEX_RE.findall(py_src)
        assert py_hexes == [], f"Raw hex literal(s) in {rel_py}: {py_hexes}"

    # Optional local tui_lint cross-check when ~/.agents is present
    lint_script = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"
    if lint_script.is_file():
        proc = subprocess.run(
            [sys.executable, str(lint_script), str(REPO_ROOT / "s19_app" / "tui"), "--strict"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "0 error(s), 0 warning(s)" in proc.stdout, proc.stdout


# ---------------------------------------------------------------------------
# Inc 4 fixtures & tests (R-TB3.12..15) — CDFX Import ergonomics, numeric
# limits bounds, async import, & CdfxExportPatchScreen < 110-col audit-green
# ---------------------------------------------------------------------------


def _build_cdfx_inc4_fixture(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Create self-contained A2L + S19 + CDFX fixture with ready, warning (above limit),
    blocked (missing A2L symbol), unchanged, and ASCII items."""
    import struct

    def _s3(addr: int, data: bytes) -> str:
        body = bytes([len(data) + 5]) + struct.pack(">I", addr) + data
        return "S3" + body.hex().upper() + f"{(~sum(body)) & 0xFF:02X}"

    a2l_text = """ASAP2_VERSION 1 71
/begin PROJECT VCDM_INC4 "Inc4"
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
    /begin CHARACTERISTIC FUEL_CUT_RPM "Fuel Cut RPM"
      VALUE 0x00800030 RL_U16 0 CM_RPM 4000.0 7000.0
      EXTENDED_LIMITS 3500.0 7500.0
    /end CHARACTERISTIC
    /begin CHARACTERISTIC CAL_VARIANT_ID "Variant"
      ASCII 0x00800060 RL_UBYTE 0 NO_COMPU_METHOD 0 255
      NUMBER 16
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    a2l_path = tmp_path / "inc4_ecu.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")

    s19_path = tmp_path / "inc4_ecu.s19"
    s19_path.write_text(
        "\n".join(
            [
                "S00600004844521B",
                _s3(0x00800000, struct.pack(">H", 640)),
                _s3(0x00800010, struct.pack(">H", 500)),
                _s3(0x00800030, struct.pack(">H", 620)),
                _s3(0x00800060, b"EU6_BASE_01\x00\x00\x00\x00\x00"),
                "S705008000007A",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    cdfx_text = """<?xml version="1.0" encoding="UTF-8"?>
<MSRSW>
  <SHORT-NAME>inc4_vcdm_delta</SHORT-NAME>
  <CATEGORY>CDF21</CATEGORY>
  <SW-SYSTEMS><SW-SYSTEM><SHORT-NAME>ECU_CAL</SHORT-NAME><SW-INSTANCE-SPEC><SW-INSTANCE-TREE>
    <SW-INSTANCE><SHORT-NAME>TRQ_MAX_LIM</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><SW-VALUES-PHYS><V>385.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>BOOST_GAIN</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><SW-VALUES-PHYS><V>500.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>FUEL_CUT_RPM</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><SW-VALUES-PHYS><V>7200.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>CAL_VARIANT_ID</SHORT-NAME><CATEGORY>ASCII</CATEGORY>
      <SW-VALUE-CONT><SW-VALUES-PHYS><VT>EU6_STAGE2_V3</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>ABSENT_SYM</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><SW-VALUES-PHYS><V>42.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
  </SW-INSTANCE-TREE></SW-INSTANCE-SPEC></SW-SYSTEM></SW-SYSTEMS>
</MSRSW>
"""
    cdfx_path = tmp_path / "inc4_delta.cdfx"
    cdfx_path.write_text(cdfx_text, encoding="utf-8")
    return a2l_path, s19_path, cdfx_path


def _seed_cdfx_app(app: S19TuiApp, a2l_path: Path, s19_path: Path) -> None:
    from s19_app.core import S19File
    from s19_app.tui.a2l import parse_a2l_file
    from s19_app.tui.services.load_service import build_loaded_s19

    a2l_data = parse_a2l_file(a2l_path)
    app.current_a2l_data = a2l_data
    app.current_a2l_path = a2l_path
    app.current_file = build_loaded_s19(s19_path, S19File(str(s19_path)), None, a2l_data)


def test_r_tb3_12_cdfx_primary_cta_more_status_pills_and_limits_bounds(tmp_path: Path) -> None:
    """R-TB3.12: CDFX Import highlights primary CTAs, toggles secondary action row via
    #cdfx_imp_more_button (staying expanded unloaded for R-U2.2, auto-collapsing below 110
    once loaded, re-expanding on set_exported_patch), intersects status filter pills with
    category/search/export (both narrowed modal export and search-empty 0-row refusal), and
    renders numeric [lo..hi] bounds + proportional ruler (skipping ASCII)."""
    from s19_app.tui.os_clipboard_input import OsClipboardInput
    from s19_app.tui.screens_directionb.cdfx_export_modal import CdfxExportPatchScreen

    a2l_path, s19_path, cdfx_path = _build_cdfx_inc4_fixture(tmp_path)

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"cdfx12_{size[0]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            _seed_cdfx_app(app, a2l_path, s19_path)
            app.action_open_cdfx_import()
            await pilot.pause(0.15)
            panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)
            sec_row = panel.query_one("#cdfx_imp_action_row_secondary")
            unloaded_sec_vis = bool(sec_row.display)

            load_btn = panel.query_one("#cdfx_imp_load_button", Button)
            patch_btn = panel.query_one("#cdfx_imp_apply_patch", Button)
            more_btn = panel.query_one("#cdfx_imp_more_button", Button)

            panel.query_one("#cdfx_imp_path", OsClipboardInput).value = str(cdfx_path)
            panel.query_one("#cdfx_imp_path", OsClipboardInput).focus()
            await pilot.pause(0.05)
            load_btn.press()
            for _ in range(60):
                if panel.has_plan():
                    break
                await pilot.pause(0.05)
            await pilot.pause(0.1)

            loaded_sec_vis = bool(sec_row.display)
            # Clicking #cdfx_imp_more_button while #cdfx_imp_path has focus must still toggle (E3 F-7)
            panel.query_one("#cdfx_imp_path", OsClipboardInput).focus()
            await pilot.pause(0.03)
            more_btn.press()
            await pilot.pause(0.05)
            toggled_sec_vis = bool(sec_row.display)
            more_btn.press()
            await pilot.pause(0.05)

            # Status pills live counts & filtering intersection (E5 F-13)
            st_all = panel.query_one("#cdfx_imp_st_all", Button)
            st_warn = panel.query_one("#cdfx_imp_st_warning", Button)
            st_blk = panel.query_one("#cdfx_imp_st_blocked", Button)
            st_rdy = panel.query_one("#cdfx_imp_st_ready", Button)
            cat_all = panel.query_one("#cdfx_imp_cat_all", Button)
            cat_val = panel.query_one("#cdfx_imp_cat_value", Button)
            cat_asc = panel.query_one("#cdfx_imp_cat_ascii", Button)
            pill_labels = {
                "all": str(st_all.label),
                "ready": str(st_rdy.label),
                "warning": str(st_warn.label),
                "blocked": str(st_blk.label),
            }
            tbl = panel.query_one("#cdfx_imp_table", DataTable)
            all_count = tbl.row_count

            # Status-only Ready filter -> 2 rows; Export JSON with EMPTY search narrows modal items (E5 F-13)
            st_rdy.press()
            await pilot.pause(0.05)
            rdy_count = tbl.row_count
            preview_rdy = str(panel.query_one("#cdfx_imp_preview", Static).render())

            panel.query_one("#cdfx_imp_export_json_button", Button).press()
            for _ in range(60):
                if isinstance(app.screen, CdfxExportPatchScreen) and app.screen.is_mounted:
                    break
                await pilot.pause(0.05)
            assert isinstance(app.screen, CdfxExportPatchScreen)
            ready_export_syms = [
                str(getattr(it, "short_name", "")) for it in getattr(app.screen, "_items", ())
            ]
            await pilot.press("escape")
            for _ in range(40):
                if not isinstance(app.screen, CdfxExportPatchScreen):
                    break
                await pilot.pause(0.03)

            # Category x status intersection: VALUE + Ready -> 1 row (TRQ_MAX_LIM)
            cat_val.press()
            await pilot.pause(0.05)
            val_rdy_count = tbl.row_count

            # ASCII + All -> CAL_VARIANT_ID preview must omit numeric [0..255] bounds (E5 F-13)
            cat_asc.press()
            st_all.press()
            await pilot.pause(0.05)
            preview_ascii = str(panel.query_one("#cdfx_imp_preview", Static).render())

            # Category x status 0-row intersection with EMPTY search: ASCII + Blocked -> 0 rows & Export refused
            st_blk.press()
            await pilot.pause(0.05)
            zero_cat_status_count = tbl.row_count
            panel.query_one("#cdfx_imp_export_json_button", Button).press()
            await pilot.pause(0.05)
            zero_export_status = str(panel.query_one("#cdfx_imp_status", Static).render())
            cat_all.press()
            await pilot.pause(0.05)
            blk_count = tbl.row_count

            # Inspect FUEL_CUT_RPM warning (7200 > 7000) -> [4000..7000] + right-rail ▲
            st_warn.press()
            await pilot.pause(0.05)
            warn_count = tbl.row_count
            preview_warn = str(panel.query_one("#cdfx_imp_preview", Static).render())

            st_all.press()
            await pilot.pause(0.05)

            # set_exported_patch re-expands secondary row at narrow width (E3 F-1)
            panel.set_exported_patch("exported_inc4.json", "VAR=01")
            await pilot.pause(0.05)
            handoff_sec_vis = bool(sec_row.display)

            return {
                "load_primary": load_btn.has_class("-primary"),
                "patch_primary": patch_btn.has_class("-primary"),
                "unloaded_sec_vis": unloaded_sec_vis,
                "loaded_sec_vis": loaded_sec_vis,
                "toggled_sec_vis": toggled_sec_vis,
                "handoff_sec_vis": handoff_sec_vis,
                "pill_labels": pill_labels,
                "all_count": all_count,
                "rdy_count": rdy_count,
                "val_rdy_count": val_rdy_count,
                "warn_count": warn_count,
                "blk_count": blk_count,
                "zero_cat_status_count": zero_cat_status_count,
                "ready_export_syms": ready_export_syms,
                "zero_export_status": zero_export_status,
                "preview_rdy": preview_rdy,
                "preview_warn": preview_warn,
                "preview_ascii": preview_ascii,
            }

    narrow = asyncio.run(_probe((80, 24)))
    assert narrow["load_primary"] and narrow["patch_primary"], narrow
    assert narrow["unloaded_sec_vis"] is True, "unloaded 80x24 must keep secondary row for test_r_u2_2"
    assert narrow["loaded_sec_vis"] is False, "loaded 80x24 must auto-collapse secondary row"
    assert narrow["toggled_sec_vis"] is True, "More button must expand secondary row even with input focus"
    assert narrow["handoff_sec_vis"] is True, "set_exported_patch must re-expand secondary row"
    assert narrow["pill_labels"] == {
        "all": "All 5",
        "ready": "Ready 2",
        "warning": "Warn 1",
        "blocked": "Blocked 1",
    }, narrow["pill_labels"]
    assert narrow["all_count"] == 5 and narrow["rdy_count"] == 2 and narrow["val_rdy_count"] == 1, narrow
    assert narrow["warn_count"] == 1 and narrow["blk_count"] == 1 and narrow["zero_cat_status_count"] == 0, narrow
    assert narrow["ready_export_syms"] == ["TRQ_MAX_LIM", "CAL_VARIANT_ID"], narrow["ready_export_syms"]
    assert "no visible" in str(narrow["zero_export_status"]).lower(), narrow
    assert "[0..500]" in str(narrow["preview_rdy"]) and "├─────────●───┤" in str(narrow["preview_rdy"]), narrow["preview_rdy"]
    assert "[4000..7000]" in str(narrow["preview_warn"]) and "├────────────┤▲" in str(narrow["preview_warn"]), narrow["preview_warn"]
    assert "CAL_VARIANT_ID" in str(narrow["preview_ascii"]) and "[0..255]" not in str(narrow["preview_ascii"]), narrow["preview_ascii"]

    wide = asyncio.run(_probe((120, 34)))
    assert wide["loaded_sec_vis"] is True and wide["toggled_sec_vis"] is False, wide


def test_r_tb3_13_cdfx_responsive_split_caps_and_async_import(tmp_path: Path, monkeypatch) -> None:
    """R-TB3.13: CdfxImportPanel stacks vertically under -compact-split (< 110) preserving
    cdfx-imp-narrow (< 85) and >0 pane sizes, caps desktop inputs at 200x44, runs CDFX
    parse+reconcile in a non-blocking exclusive worker off the event loop so UI Close and
    superseding Load preempt mid-flight without stalling the message pump, and reports
    bounded type(exc).__name__ without leaking host paths."""
    import threading

    from s19_app.tui.app import patch as patch_mod
    from s19_app.tui.os_clipboard_input import OsClipboardInput

    a2l_path, s19_path, cdfx_path = _build_cdfx_inc4_fixture(tmp_path)

    # 1) Responsive split & desktop input caps across all 4 sizes
    async def _probe_geo(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"cdfx13_{size[0]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            _seed_cdfx_app(app, a2l_path, s19_path)
            app.action_open_cdfx_import()
            await pilot.pause(0.15)
            panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)
            split = panel.query_one("#cdfx_imp_split")
            tbl = panel.query_one("#cdfx_imp_table", DataTable)
            prev = panel.query_one("#cdfx_imp_preview", Static)
            prov = panel.query_one("#cdfx_imp_provenance", Static)
            return {
                "narrow": panel.has_class("cdfx-imp-narrow"),
                "compact_split": panel.has_class("-compact-split"),
                "split_layout": str(split.styles.layout.name),
                "tbl_wh": (tbl.region.width, tbl.region.height),
                "prev_wh": (prev.region.width, prev.region.height),
                "prov_wh": (prov.region.width, prov.region.height),
                "path_w": panel.query_one("#cdfx_imp_path", OsClipboardInput).region.width,
                "search_w": panel.query_one("#cdfx_imp_search", OsClipboardInput).region.width,
                "dest_w": panel.query_one("#cdfx_imp_report_dest", OsClipboardInput).region.width,
            }

    for sz in ((80, 24), (104, 30), (120, 34), (200, 44)):
        g = asyncio.run(_probe_geo(sz))
        assert g["narrow"] is (sz[0] < 85), (sz, g)
        assert g["compact_split"] is (sz[0] < 110), (sz, g)
        assert g["split_layout"] == ("vertical" if sz[0] < 110 else "horizontal"), (sz, g)
        assert g["tbl_wh"][0] > 0 and g["tbl_wh"][1] > 0, (sz, g)
        assert g["prev_wh"][0] > 0 and g["prev_wh"][1] > 0, (sz, g)
        assert g["prov_wh"][0] > 0 and g["prov_wh"][1] > 0, (sz, g)
        if sz == (200, 44):
            assert 12 <= int(g["path_w"]) <= 72, g
            assert 14 <= int(g["search_w"]) <= 48, g
            assert 12 <= int(g["dest_w"]) <= 48, g

    # 2) Non-blocking off-UI-thread worker: real UI Close mid-flight cancels stale load (E5 F-12)
    orig_parse = patch_mod.parse_cdfx_file
    seen_tids: list[int] = []

    async def _probe_async() -> dict[str, object]:
        loop_tid = threading.get_ident()
        app = S19TuiApp(base_dir=tmp_path / "cdfx_async")
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            _seed_cdfx_app(app, a2l_path, s19_path)
            app.action_open_cdfx_import()
            await pilot.pause(0.1)
            panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)

            started = threading.Event()
            release = threading.Event()

            def _gated_parse(p):
                seen_tids.append(threading.get_ident())
                started.set()
                release.wait(timeout=3.0)
                return orig_parse(p)

            monkeypatch.setattr(patch_mod, "parse_cdfx_file", _gated_parse)
            panel.query_one("#cdfx_imp_path", OsClipboardInput).value = str(cdfx_path)
            panel.query_one("#cdfx_imp_load_button", Button).press()
            for _ in range(60):
                if started.is_set():
                    break
                await pilot.pause(0.02)
            assert started.is_set(), "parse_cdfx_file did not start on worker thread"
            seq_during_load = panel._load_seq

            # Real UI Close button press WHILE worker is blocked must process immediately (non-blocking pump)
            panel.query_one("#cdfx_imp_close_button", Button).press()
            for _ in range(40):
                if panel.has_class("hidden"):
                    break
                await pilot.pause(0.02)
            closed_mid_flight = panel.has_class("hidden") and panel._load_seq > seq_during_load
            release.set()
            await asyncio.gather(*[w.wait() for w in list(app.workers)], return_exceptions=True)
            await pilot.pause(0.1)
            stale_dropped_after_close = (not panel.has_plan()) and (app._cdfx_last_plan is None)

            # Re-open and run a valid off-thread load
            app.action_open_cdfx_import()
            await pilot.pause(0.1)

            def _wrapped_parse(p):
                seen_tids.append(threading.get_ident())
                return orig_parse(p)

            monkeypatch.setattr(patch_mod, "parse_cdfx_file", _wrapped_parse)
            panel.query_one("#cdfx_imp_load_button", Button).press()
            for _ in range(60):
                if panel.has_plan():
                    break
                await pilot.pause(0.05)
            loaded_ok = panel.has_plan()

            # Exception isolation (bounded type(exc).__name__, no host path leak, prior plan preserved)
            def _boom_parse(_p):
                raise RuntimeError("/secret/host/path/\x1b[31mboom")

            monkeypatch.setattr(patch_mod, "parse_cdfx_file", _boom_parse)
            panel.query_one("#cdfx_imp_load_button", Button).press()
            for _ in range(40):
                st_now = str(panel.query_one("#cdfx_imp_status", Static).render())
                if "RuntimeError" in st_now:
                    break
                await pilot.pause(0.03)
            err_status = str(panel.query_one("#cdfx_imp_status", Static).render())
            preserved_after_err = panel.has_plan()

            # Stale error after A2L swap mid-flight must NOT overwrite status (E5 F-12)
            err_started = threading.Event()
            err_release = threading.Event()

            def _gated_boom(_p):
                err_started.set()
                err_release.wait(timeout=3.0)
                raise ValueError("stale-a2l-boom")

            monkeypatch.setattr(patch_mod, "parse_cdfx_file", _gated_boom)
            panel.query_one("#cdfx_imp_load_button", Button).press()
            for _ in range(60):
                if err_started.is_set():
                    break
                await pilot.pause(0.02)
            assert err_started.is_set()
            app.current_a2l_data = {"tags": []}
            panel.set_status("Switched A2L cleanly.", "info")
            err_release.set()
            await asyncio.gather(*[w.wait() for w in list(app.workers)], return_exceptions=True)
            await pilot.pause(0.05)
            stale_err_ignored = "ValueError" not in str(panel.query_one("#cdfx_imp_status", Static).render())
            monkeypatch.setattr(patch_mod, "parse_cdfx_file", orig_parse)

            return {
                "loop_tid": loop_tid,
                "closed_mid_flight": closed_mid_flight,
                "stale_dropped_after_close": stale_dropped_after_close,
                "loaded_ok": loaded_ok,
                "err_status": err_status,
                "preserved_after_err": preserved_after_err,
                "stale_err_ignored": stale_err_ignored,
            }

    ares = asyncio.run(_probe_async())
    assert seen_tids and all(t != ares["loop_tid"] for t in seen_tids), (ares["loop_tid"], seen_tids)
    assert ares["closed_mid_flight"] is True and ares["stale_dropped_after_close"] is True, ares
    assert ares["loaded_ok"] is True and ares["stale_err_ignored"] is True, ares
    assert "RuntimeError" in str(ares["err_status"]) and "/secret/host/path" not in str(ares["err_status"]), ares
    assert ares["preserved_after_err"] is True, ares


def test_r_tb3_14_cdfx_export_modal_compact_stack_keys_and_keybar(tmp_path: Path) -> None:
    """R-TB3.14: CdfxExportPatchScreen stacks vertically under -compact (< 110) with
    #cdfx_exp_var_input and #cdfx_exp_file_input >= 12 cols and zero pane/footer clips
    across all 4 sizes, supports input-guarded direct keys (c/s/a/y/w), and renders
    markup=False #cdfx_exp_keybar (.modal-keybar)."""
    from s19_app.tui.os_clipboard_input import OsClipboardInput
    from s19_app.tui.screens_directionb.cdfx_export_modal import CdfxExportPatchScreen

    a2l_path, s19_path, cdfx_path = _build_cdfx_inc4_fixture(tmp_path)

    async def _probe(size: tuple[int, int], *, test_keys: bool = False) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"exp14_{size[0]}")
        copied: list[str] = []
        app.copy_to_clipboard = lambda t: copied.append(str(t))  # type: ignore[method-assign]
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            _seed_cdfx_app(app, a2l_path, s19_path)
            app.action_open_cdfx_import()
            await pilot.pause(0.1)
            panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)
            panel.query_one("#cdfx_imp_path", OsClipboardInput).value = str(cdfx_path)
            panel.query_one("#cdfx_imp_load_button", Button).press()
            for _ in range(60):
                if panel.has_plan():
                    break
                await pilot.pause(0.05)
            await pilot.pause(0.1)
            panel.query_one("#cdfx_imp_export_json_button", Button).press()
            # Deterministic mount + layout wait (E5 F-14)
            for _ in range(60):
                if isinstance(app.screen, CdfxExportPatchScreen) and app.screen.is_mounted:
                    try:
                        if app.screen.query_one("#cdfx_exp_var_input").region.width > 0:
                            break
                    except Exception:
                        pass
                await pilot.pause(0.05)
            await pilot.pause(0.05)
            modal = app.screen
            assert isinstance(modal, CdfxExportPatchScreen)

            dlg = modal.query_one("#cdfx_exp_dialog")
            cols = modal.query_one("#cdfx_exp_cols")
            left = modal.query_one("#cdfx_exp_left")
            right = modal.query_one("#cdfx_exp_right")
            tbl = modal.query_one("#cdfx_exp_table", DataTable)
            var_row = modal.query_one("#cdfx_exp_var_row")
            var_inp = modal.query_one("#cdfx_exp_var_input", OsClipboardInput)
            set_btn = modal.query_one("#cdfx_exp_set_var", Button)
            fun_scr = modal.query_one("#cdfx_exp_funnel_scroll")
            json_scr = modal.query_one("#cdfx_exp_json_scroll")
            foot = modal.query_one("#cdfx_exp_footer")
            file_inp = modal.query_one("#cdfx_exp_file_input", OsClipboardInput)
            copy_btn = modal.query_one("#cdfx_exp_copy_funnel", Button)
            write_btn = modal.query_one("#cdfx_exp_write_btn", Button)
            cancel_btn = modal.query_one("#cdfx_exp_cancel_btn", Button)
            keybar = modal.query_one("#cdfx_exp_keybar", Static)

            snap = {
                "compact": dlg.has_class("-compact"),
                "cols_layout": str(cols.styles.layout.name),
                "var_w": var_inp.region.width,
                "file_w": file_inp.region.width,
                "tbl_in_left": tbl.region.height > 0 and left.content_region.contains_region(tbl.region),
                "var_in_left": left.content_region.contains_region(var_row.region),
                "fun_in_left": left.content_region.contains_region(fun_scr.region),
                "json_in_right": json_scr.region.height > 0 and right.content_region.contains_region(json_scr.region),
                "set_in_var": var_row.content_region.contains_region(set_btn.region),
                "foot_all_in": (
                    foot.content_region.contains_region(copy_btn.region)
                    and foot.content_region.contains_region(write_btn.region)
                    and foot.content_region.contains_region(cancel_btn.region)
                ),
                "stacked_order": left.region.bottom <= right.region.y,
                "keybar_vis": keybar.region.height >= 1 and keybar.region.bottom <= dlg.region.bottom,
                "keybar_markup": getattr(keybar, "_render_markup", True),
                "keybar_cls": keybar.has_class("modal-keybar"),
                "keybar_text": str(keybar.render()),
            }

            if test_keys:
                tbl.focus()
                await pilot.pause(0.05)
                c0, s0, a0 = modal._changed_only, modal._strict_a2l, modal._addressing
                await pilot.press("c")
                await pilot.pause(0.05)
                await pilot.press("s")
                await pilot.pause(0.05)
                await pilot.press("a")
                await pilot.pause(0.05)
                c1, s1, a1 = modal._changed_only, modal._strict_a2l, modal._addressing
                # Restore strict + changed_only, bind Funnel var, copy with 'y'
                await pilot.press("c", "s", "a", "space", "y")
                await pilot.pause(0.05)
                # Input suppression: typing 'c' or invoking action_toggle_changed inside var_inp must NOT toggle _changed_only
                var_inp.focus()
                await pilot.pause(0.05)
                c_before_inp = modal._changed_only
                await pilot.press("c")
                await pilot.pause(0.05)
                modal.action_toggle_changed()
                inp_suppressed = modal._changed_only == c_before_inp
                # Direct 'w' shortcut writes Patch JSON and dismisses modal
                tbl.focus()
                await pilot.pause(0.05)
                file_inp.value = "inc4_key_write.json"
                await pilot.press("w")
                for _ in range(40):
                    if not isinstance(app.screen, CdfxExportPatchScreen):
                        break
                    await pilot.pause(0.05)
                dismissed_after_w = not isinstance(app.screen, CdfxExportPatchScreen)
                snap.update(
                    {
                        "toggled_csa": (c1 != c0) and (s1 != s0) and (a1 != a0),
                        "copied_len": len(copied),
                        "inp_suppressed": inp_suppressed,
                        "dismissed_after_w": dismissed_after_w,
                        "written_exists": (app.workarea / "patches" / "inc4_key_write.json").exists(),
                    }
                )
            return snap

    for sz in ((80, 24), (104, 30), (120, 34), (200, 44)):
        res = asyncio.run(_probe(sz, test_keys=(sz == (120, 34))))
        assert res["compact"] is (sz[0] < 110), (sz, res)
        assert res["cols_layout"] == ("vertical" if sz[0] < 110 else "horizontal"), (sz, res)
        if sz[0] < 110:
            assert res["stacked_order"] is True, (sz, res)
        assert int(res["var_w"]) >= 12 and int(res["file_w"]) >= 12, (sz, res)
        assert res["tbl_in_left"] and res["var_in_left"] and res["fun_in_left"] and res["json_in_right"], (sz, res)
        assert res["set_in_var"] and res["foot_all_in"], (sz, res)
        assert res["keybar_vis"] and res["keybar_cls"] and res["keybar_markup"] is False, (sz, res)
        assert "w Write" in str(res["keybar_text"]), res
        if sz == (120, 34):
            assert res["toggled_csa"] is True, res
            assert int(res["copied_len"]) >= 1, res
            assert res["inp_suppressed"] is True, res
            assert res["dismissed_after_w"] is True and res["written_exists"] is True, res


def test_r_tb3_15_cdfx_scroll_accent_focus_and_zero_hex(tmp_path: Path) -> None:
    """R-TB3.15: Both CdfxExportPatchScreen scroll containers (#cdfx_exp_funnel_scroll,
    #cdfx_exp_json_scroll) across all 4 sizes, detail scroll panes, and accented controls
    show distinct :focus deltas; narrow strips enable overflow-x: auto; zero raw hex literals."""
    import subprocess
    import sys
    from textual.containers import VerticalScroll

    from s19_app.tui.os_clipboard_input import OsClipboardInput
    from s19_app.tui.screens_directionb.cdfx_export_modal import CdfxExportPatchScreen

    a2l_path, s19_path, cdfx_path = _build_cdfx_inc4_fixture(tmp_path)

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"foc15_{size[0]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            _seed_cdfx_app(app, a2l_path, s19_path)
            app.action_open_cdfx_import()
            await pilot.pause(0.1)
            panel = app.query_one("#cdfx_import_panel", CdfxImportPanel)
            panel.query_one("#cdfx_imp_path", OsClipboardInput).value = str(cdfx_path)
            panel.query_one("#cdfx_imp_load_button", Button).press()
            for _ in range(60):
                if panel.has_plan():
                    break
                await pilot.pause(0.05)
            await pilot.pause(0.1)

            frow = panel.query_one("#cdfx_imp_filter_row")
            srow = panel.query_one("#cdfx_imp_status_row")
            patch_btn = panel.query_one("#cdfx_imp_apply_patch", Button)
            cat_all = panel.query_one("#cdfx_imp_cat_all", Button)
            det_scr = panel.query_one("#cdfx_imp_preview_scroll", VerticalScroll)

            app.set_focus(None)
            await pilot.pause(0.03)
            patch_u = patch_btn.styles.background.hex.lower()
            cat_u = cat_all.styles.background.hex.lower()
            det_u = det_scr.styles.background.hex.lower()
            patch_btn.focus()
            await pilot.pause(0.03)
            patch_f = (patch_btn.styles.background.hex.lower(), bool(patch_btn.styles.text_style.underline))
            cat_all.focus()
            await pilot.pause(0.03)
            cat_f = (cat_all.styles.background.hex.lower(), bool(cat_all.styles.text_style.underline))
            det_scr.focus()
            await pilot.pause(0.03)
            det_f = (det_scr.styles.background.hex.lower(), str(det_scr.styles.outline_left))

            # Open Export Patch JSON modal with deterministic layout wait (E5 F-14)
            panel.query_one("#cdfx_imp_export_json_button", Button).press()
            for _ in range(60):
                if isinstance(app.screen, CdfxExportPatchScreen) and app.screen.is_mounted:
                    try:
                        if app.screen.query_one("#cdfx_exp_var_input").region.width > 0:
                            break
                    except Exception:
                        pass
                await pilot.pause(0.05)
            await pilot.pause(0.05)
            modal = app.screen
            assert isinstance(modal, CdfxExportPatchScreen)
            fscr = modal.query_one("#cdfx_exp_funnel_scroll", VerticalScroll)
            jscr = modal.query_one("#cdfx_exp_json_scroll", VerticalScroll)
            opt_ch = modal.query_one("#cdfx_exp_opt_changed", Button)
            wbtn = modal.query_one("#cdfx_exp_write_btn", Button)

            modal.set_focus(None)
            await pilot.pause(0.03)
            fscr_u = fscr.styles.background.hex.lower()
            jscr_u = jscr.styles.background.hex.lower()
            opt_u = opt_ch.styles.background.hex.lower()
            wbtn_u = wbtn.styles.background.hex.lower()

            fscr.focus()
            await pilot.pause(0.03)
            fscr_f = (fscr.styles.background.hex.lower(), str(fscr.styles.outline_left))
            jscr.focus()
            await pilot.pause(0.03)
            jscr_f = (jscr.styles.background.hex.lower(), str(jscr.styles.outline_left), jscr.styles.padding.left)
            opt_ch.focus()
            await pilot.pause(0.03)
            opt_f = (opt_ch.styles.background.hex.lower(), bool(opt_ch.styles.text_style.underline))
            wbtn.focus()
            await pilot.pause(0.03)
            wbtn_f = (wbtn.styles.background.hex.lower(), bool(wbtn.styles.text_style.underline))

            return {
                "frow_ovx": str(frow.styles.overflow_x),
                "srow_ovx": str(srow.styles.overflow_x),
                "patch_u": patch_u,
                "patch_f": patch_f,
                "cat_u": cat_u,
                "cat_f": cat_f,
                "det_u": det_u,
                "det_f": det_f,
                "fscr_u": fscr_u,
                "fscr_f": fscr_f,
                "jscr_u": jscr_u,
                "jscr_f": jscr_f,
                "opt_u": opt_u,
                "opt_f": opt_f,
                "wbtn_u": wbtn_u,
                "wbtn_f": wbtn_f,
            }

    for sz in ((80, 24), (104, 30), (120, 34), (200, 44)):
        res = asyncio.run(_probe(sz))
        assert res["frow_ovx"] == "auto" and res["srow_ovx"] == "auto", (sz, res)
        assert res["patch_f"] == ("#e9e9e9", True) and res["patch_u"] != "#e9e9e9", (sz, res)
        assert res["cat_f"] == ("#e9e9e9", True) and res["cat_u"] != "#e9e9e9", (sz, res)
        assert res["det_f"][0] != res["det_u"] and "thick" in str(res["det_f"][1]), (sz, res)
        assert res["fscr_f"][0] != res["fscr_u"] and "thick" in str(res["fscr_f"][1]), (sz, res)
        assert res["jscr_f"][0] != res["jscr_u"] and "thick" in str(res["jscr_f"][1]) and res["jscr_f"][2] >= 1, (sz, res)
        assert res["opt_f"] == ("#e9e9e9", True) and res["opt_u"] != "#e9e9e9", (sz, res)
        assert res["wbtn_f"] == ("#e9e9e9", True) and res["wbtn_u"] != "#e9e9e9", (sz, res)

    # CI-portable unconditional zero-hex gate across styles.tcss + all 3 touched Python files (E5 F-15)
    css_hex_hits = _find_css_raw_hexes(STYLES_PATH.read_text(encoding="utf-8"))
    assert css_hex_hits == [], css_hex_hits
    for rel_py in (
        "s19_app/tui/screens_directionb/cdfx_import.py",
        "s19_app/tui/screens_directionb/cdfx_export_modal.py",
        "s19_app/tui/app/patch.py",
    ):
        py_hexes = _RAW_HEX_RE.findall((REPO_ROOT / rel_py).read_text(encoding="utf-8"))
        assert py_hexes == [], (rel_py, py_hexes)

    # Optional local tui_lint --strict cross-check when skill script is installed
    lint_script = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"
    if lint_script.is_file():
        proc = subprocess.run(
            [sys.executable, str(lint_script), str(REPO_ROOT / "s19_app" / "tui"), "--strict"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr


# ---------------------------------------------------------------------------
# Batch 3, Increment 5 (US-TB3-5, R-TB3.16..19)
# ---------------------------------------------------------------------------


def _seed_reports_hub_mac_fixture(tmp_path: Path) -> object:
    from s19_app.tui.services.mac_compare_service import compare_mac_files

    mac_a = tmp_path / "rh_base.mac"
    mac_b = tmp_path / "rh_cand.mac"
    mac_a.write_text("CAL_GAIN=0x80001000\nCAL_LIM=0x80002000\n", encoding="utf-8")
    mac_b.write_text("CAL_GAIN=0x80001040\nCAL_ADD=0x80004000\n", encoding="utf-8")
    res = compare_mac_files(mac_a, mac_b, base_dir=tmp_path)
    assert res.refused is False, res.diagnostics
    return res


def test_r_tb3_16_reports_hub_responsive_columns_cta_and_caps(tmp_path: Path) -> None:
    """R-TB3.16: Reports Hub toggles -compact-split (< 110, preserving rpt-hub-narrow < 85),
    keeps #rpt_hub_table.max_scroll_x == 0 across 80x24/104x30/110x30/120x34/200x44 so
    Status/Fmt never clip, keeps detail & recent uncollapsed side by side in compact mode,
    highlights #rpt_hub_gen_selected_button (-primary), and caps #rpt_hub_dest at 200x44."""
    from s19_app.tui.os_clipboard_input import OsClipboardInput
    from s19_app.tui.screens_directionb.report_hub import ReportHubPanel

    mac_res = _seed_reports_hub_mac_fixture(tmp_path)

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"rh16_{size[0]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app._mac_diff_last_result = mac_res
            app.action_open_reports_hub()
            await pilot.pause(0.15)
            panel = app.query_one("#report_hub_panel", ReportHubPanel)
            split = panel.query_one("#rpt_hub_split")
            cat_pane = panel.query_one("#rpt_hub_catalog_pane")
            det_pane = panel.query_one("#rpt_hub_detail_pane")
            tbl = panel.query_one("#rpt_hub_table", DataTable)
            det = panel.query_one("#rpt_hub_detail", Static)
            rec = panel.query_one("#rpt_hub_recent", Static)
            rec_scr = panel.query_one("#rpt_hub_recent_scroll")
            gen_btn = panel.query_one("#rpt_hub_gen_selected_button", Button)
            dest = panel.query_one("#rpt_hub_dest", OsClipboardInput)
            app.set_focus(None)
            await pilot.pause(0.03)
            gen_unfoc = (
                gen_btn.styles.color.hex.lower(),
                gen_btn.styles.background.hex.lower(),
                bool(gen_btn.styles.text_style.bold),
            )
            return {
                "narrow": panel.has_class("rpt-hub-narrow"),
                "compact_split": panel.has_class("-compact-split"),
                "wide": panel.has_class("-wide"),
                "split_layout": str(split.styles.layout.name),
                "det_layout": str(det_pane.styles.layout.name),
                "max_scroll_x": tbl.max_scroll_x,
                "cat_bottom_le_det_y": cat_pane.region.bottom <= det_pane.region.y,
                "cat_right_le_det_x": cat_pane.region.right <= det_pane.region.x,
                "det_wh": (det.region.width, det.region.height),
                "rec_wh": (rec.region.width, rec.region.height),
                "rec_border_top": rec_scr.styles.border_top[0],
                "gen_primary": gen_btn.has_class("-primary"),
                "gen_unfoc": gen_unfoc,
                "dest_w": dest.region.width,
            }

    for sz in ((80, 24), (104, 30), (110, 30), (120, 34), (200, 44)):
        g = asyncio.run(_probe(sz))
        assert g["narrow"] is (sz[0] < 85), (sz, g)
        assert g["compact_split"] is (sz[0] < 110), (sz, g)
        assert g["wide"] is (sz[0] >= 120), (sz, g)
        assert g["split_layout"] == ("vertical" if sz[0] < 110 else "horizontal"), (sz, g)
        assert int(g["max_scroll_x"]) == 0, f"Status/Fmt clipped at {sz}: {g}"
        assert g["det_wh"][0] > 0 and g["det_wh"][1] > 0, (sz, g)
        assert g["rec_wh"][0] > 0 and g["rec_wh"][1] > 0, (sz, g)
        assert g["gen_primary"] is True and g["gen_unfoc"] == ("#0a0e1b", "#91abec", True), (sz, g)
        if sz[0] < 110:
            assert g["det_layout"] == "horizontal" and g["cat_bottom_le_det_y"] is True, (sz, g)
            assert g["rec_border_top"] in ("", "none"), (sz, g)
        else:
            assert g["cat_right_le_det_x"] is True, (sz, g)
        if sz == (200, 44):
            assert 14 <= int(g["dest_w"]) <= 72, g


def test_r_tb3_17_reports_hub_single_line_recents_dock_and_enter_open(tmp_path: Path) -> None:
    """R-TB3.17: Recent Reports renders strictly 1 non-wrapping line per filename (no trailing
    blank line, C-17 safe), docks beside catalog at >= 120 cols, moves selection with Down/Up
    stopping scroll fights, opens valid non-symlink .md/.html via Enter in ReportViewerScreen,
    and refuses symlinks or hostile bracket filenames without pushing the viewer."""
    from s19_app.tui.screens import ReportViewerScreen
    from s19_app.tui.screens_directionb.report_hub import ReportHubPanel

    exp_dir = tmp_path / "rec_dir"
    exp_dir.mkdir()
    r1 = exp_dir / "20261217T120001Z-mac-diff-report.md"
    r2 = exp_dir / "20261217T120002Z-a2l-diff-report.html"
    r1.write_text("# MAC Diff Report\n\nAll good.\n", encoding="utf-8")
    r2.write_text("<html><body>ok</body></html>", encoding="utf-8")

    ext_file = tmp_path / "outside.md"
    ext_file.write_text("# Outside\n", encoding="utf-8")
    sym_file = exp_dir / "20261217T120003Z-report.md"
    sym_file.symlink_to(ext_file)

    # Regular file inside a symlinked parent dir (E5 F-11)
    ext_dir = tmp_path / "outside_rec_dir"
    ext_dir.mkdir()
    (ext_dir / "20261217T120004Z-parent-sym.md").write_text("# Parent sym\n", encoding="utf-8")
    sym_dir = exp_dir / "link_sub"
    sym_dir.symlink_to(ext_dir)
    sym_parent_file = sym_dir / "20261217T120004Z-parent-sym.md"

    hostile_file = exp_dir / "[red]evil[@click=app.quit]-report.md"
    hostile_file.write_text("# Hostile\n", encoding="utf-8")

    # C1 control-byte filename (U+009B single-byte CSI, E5 F-8)
    c1_file = exp_dir / "20261217T120005Z-\x9b31m-report.md"
    c1_file.write_text("# C1 CSI\n", encoding="utf-8")

    extra_files = []
    for i in range(10):
        ef = exp_dir / f"20261217T1201{i:02d}Z-extra-report.md"
        ef.write_text(f"# Extra {i}\n", encoding="utf-8")
        extra_files.append(ef)
    all_recents = (r1, r2, sym_file, sym_parent_file, hostile_file, c1_file, *extra_files)

    async def _probe(size: tuple[int, int], *, drive_open: bool = False) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            app.current_project = "[red]proj\x9b31m[/]"
            app.action_open_reports_hub()
            await pilot.pause(0.1)
            panel = app.query_one("#report_hub_panel", ReportHubPanel)
            panel.render_catalog((), recent_reports=all_recents)
            await pilot.pause(0.1)

            rec = panel.query_one("#rpt_hub_recent", Static)
            rec_scr = panel.query_one("#rpt_hub_recent_scroll")
            cat_pane = panel.query_one("#rpt_hub_catalog_pane")
            det_pane = panel.query_one("#rpt_hub_detail_pane")
            rendered = str(rec.render())
            lines = rendered.split("\n")

            snap: dict[str, object] = {
                "rendered": rendered,
                "line_count": len(lines),
                "rec_h": rec.region.height,
                "nowrap": str(rec.styles.text_wrap) == "nowrap",
                "rec_ovx": str(rec_scr.styles.overflow_x),
                "docked_right": cat_pane.region.right <= det_pane.region.x,
            }

            if drive_open:
                rec_scr.focus()
                await pilot.pause(0.05)
                idx0 = panel._recent_index
                # Move down to r2 (.html) and press Enter -> opens ReportViewerScreen with escaped/scrubbed project label
                await pilot.press("down")
                await pilot.pause(0.05)
                idx1 = panel._recent_index
                await pilot.press("enter")
                for _ in range(40):
                    if isinstance(app.screen, ReportViewerScreen):
                        break
                    await pilot.pause(0.05)
                opened_r2 = isinstance(app.screen, ReportViewerScreen)
                viewer_first = app.screen.reports[0] if opened_r2 else None
                viewer_list = list(app.screen.reports) if opened_r2 else []
                viewer_proj_label = str(app.screen.project_name) if opened_r2 else ""
                if opened_r2:
                    await pilot.press("escape")
                    for _ in range(30):
                        if not isinstance(app.screen, ReportViewerScreen):
                            break
                        await pilot.pause(0.03)

                # Move down to sym_file -> Enter must refuse without pushing viewer
                rec_scr.focus()
                await pilot.pause(0.05)
                await pilot.press("down")
                await pilot.pause(0.05)
                await pilot.press("enter")
                await pilot.pause(0.1)
                sym_opened = isinstance(app.screen, ReportViewerScreen)
                sym_status = str(panel.query_one("#rpt_hub_status", Static).render())

                # Move down to sym_parent_file -> Enter must refuse symlinked parent (E5 F-11)
                await pilot.press("down")
                await pilot.pause(0.05)
                await pilot.press("enter")
                await pilot.pause(0.1)
                sym_parent_opened = isinstance(app.screen, ReportViewerScreen)

                # Move down to hostile_file -> Enter must refuse '[' filename without pushing viewer
                await pilot.press("down")
                await pilot.pause(0.05)
                await pilot.press("enter")
                await pilot.pause(0.1)
                hostile_opened = isinstance(app.screen, ReportViewerScreen)
                hostile_status = str(panel.query_one("#rpt_hub_status", Static).render())

                # Move down to c1_file -> Enter must refuse C1 0x9B CSI byte (E5 F-8)
                await pilot.press("down")
                await pilot.pause(0.05)
                await pilot.press("enter")
                await pilot.pause(0.1)
                c1_opened = isinstance(app.screen, ReportViewerScreen)

                # Walk further down to exercise scroll-into-view when max_scroll_y > 0 (E5 F-11)
                for _ in range(8):
                    await pilot.press("down")
                    await pilot.pause(0.02)
                scrolled_down_y = rec_scr.scroll_y
                rec_max_y = rec_scr.max_scroll_y

                # Up arrow returns index back cleanly
                await pilot.press("up")
                await pilot.pause(0.05)
                idx_after_up = panel._recent_index

                snap.update(
                    {
                        "idx0": idx0,
                        "idx1": idx1,
                        "idx_after_up": idx_after_up,
                        "opened_r2": opened_r2,
                        "viewer_first": viewer_first,
                        "viewer_proj_label": viewer_proj_label,
                        "viewer_excludes_bad": (
                            sym_file not in viewer_list
                            and sym_parent_file not in viewer_list
                            and hostile_file not in viewer_list
                            and c1_file not in viewer_list
                        ),
                        "sym_opened": sym_opened,
                        "sym_parent_opened": sym_parent_opened,
                        "sym_status": sym_status,
                        "hostile_opened": hostile_opened,
                        "hostile_status": hostile_status,
                        "c1_opened": c1_opened,
                        "scrolled_down_y": scrolled_down_y,
                        "rec_max_y": rec_max_y,
                    }
                )
            return snap

    for sz in ((80, 24), (120, 34), (200, 44)):
        res = asyncio.run(_probe(sz, drive_open=(sz == (120, 34))))
        assert res["nowrap"] is True and res["rec_ovx"] == "auto", (sz, res)
        assert res["line_count"] == 17 and res["rec_h"] == 17, (sz, res)
        assert r1.name in str(res["rendered"]) and r2.name in str(res["rendered"]), res
        assert hostile_file.name in str(res["rendered"]), res
        if sz[0] >= 120:
            assert res["docked_right"] is True, (sz, res)
        if sz == (120, 34):
            assert res["idx0"] == 0 and res["idx1"] == 1 and res["idx_after_up"] == 12, res
            assert res["opened_r2"] is True and res["viewer_first"] == r2, res
            assert "\x9b" not in str(res["viewer_proj_label"]) and "\\[red]" in str(res["viewer_proj_label"]), res
            assert res["viewer_excludes_bad"] is True, res
            assert res["sym_opened"] is False and "refused" in str(res["sym_status"]).lower(), res
            assert res["sym_parent_opened"] is False, res
            assert res["hostile_opened"] is False and "refused" in str(res["hostile_status"]).lower(), res
            assert res["c1_opened"] is False, res
            assert int(res["rec_max_y"]) > 0 and float(res["scrolled_down_y"]) > 0, res


def test_r_tb3_18_reports_hub_base_dir_rel_dest_and_async_worker(
    tmp_path: Path, monkeypatch
) -> None:
    """R-TB3.18: Relative dest resolves unconditionally against app.base_dir (no CWD fallback),
    symlink target AND symlink parent dir (link_dir/sub) are refused fail-closed without
    project fallthrough or writes, batch generation runs in a non-blocking exclusive worker
    off the event loop dropping stale completions on UI Close or Escape, and generator
    exceptions emit bounded type(exc).__name__ with zero path/message leakage."""
    import threading

    from s19_app.tui.app import reports as reports_mod
    from s19_app.tui.os_clipboard_input import OsClipboardInput
    from s19_app.tui.screens_directionb import AbDiffPanel
    from s19_app.tui.screens_directionb.report_hub import ReportHubPanel

    base_dir = tmp_path / "app_base"
    base_dir.mkdir()
    rel_dest = base_dir / "rel_exports"
    rel_dest.mkdir()

    # Decoy CWD directory with same name to prove zero CWD fallback (E3 F-3)
    decoy_cwd = tmp_path / "other_cwd"
    decoy_cwd.mkdir()
    decoy_only = decoy_cwd / "cwd_only_dir"
    decoy_only.mkdir()
    monkeypatch.chdir(decoy_cwd)

    # Symlink parent traversal trap: base_dir/link_parent -> outside/real_dir/sub (E3 F-3)
    outside_dir = tmp_path / "outside_target"
    outside_sub = outside_dir / "sub"
    outside_sub.mkdir(parents=True)
    link_parent = base_dir / "link_parent"
    link_parent.symlink_to(outside_dir)

    # Project directory with its own report to verify scan refuses symlink without project fallthrough
    fake_proj = tmp_path / "proj_dir"
    (fake_proj / "reports").mkdir(parents=True)

    mac_res = _seed_reports_hub_mac_fixture(tmp_path)
    orig_gen = reports_mod.generate_selected_reports
    seen_tids: list[int] = []

    async def _probe() -> dict[str, object]:
        loop_tid = threading.get_ident()
        app = S19TuiApp(base_dir=base_dir)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app._mac_diff_last_result = mac_res
            app.action_open_reports_hub()
            await pilot.pause(0.1)
            panel = app.query_one("#report_hub_panel", ReportHubPanel)
            dest_inp = panel.query_one("#rpt_hub_dest", OsClipboardInput)

            # 1) Relative path resolution against base_dir (no CWD fallback), expanduser before is_absolute,
            #    dest="." under symlinked ancestor of base_dir (E5 F-10), & scan_dir symlink refusal
            scan_rel = app._resolve_reports_hub_scan_dir("rel_exports", fake_proj)
            scan_cwd_only = app._resolve_reports_hub_scan_dir("cwd_only_dir", fake_proj)
            scan_sym_parent = app._resolve_reports_hub_scan_dir("link_parent/sub", fake_proj)
            home_resolved = app._resolve_reports_hub_dest_input("~/some_dir")
            sym_anc_root = tmp_path / "real_anc_root"
            (sym_anc_root / "ws").mkdir(parents=True)
            sym_anc_link = tmp_path / "sym_anc_link"
            sym_anc_link.symlink_to(sym_anc_root)
            orig_base_dir = app.base_dir
            app.base_dir = sym_anc_link / "ws"
            dot_under_sym_anc_refused = app._is_reports_hub_symlink_or_reparse(
                Path(str(app._resolve_reports_hub_dest_input(".")))
            )
            app.base_dir = orig_base_dir

            # Shallow-copied ab_panel.mem_map_a/b in snapshot (E5 F-11)
            ab_panel = app.query_one("#ab_diff_panel", AbDiffPanel)
            ab_orig_a = {0x100: 0xAA}
            ab_orig_b = {0x100: 0xBB}
            ab_panel._mem_map_a = ab_orig_a
            ab_panel._mem_map_b = ab_orig_b
            ab_panel._has_result = True
            snap_copy = app._build_report_session_snapshot(dest_input="rel_exports")
            ab_maps_copied = (
                snap_copy.ab_diff_mem_map_a == ab_orig_a
                and snap_copy.ab_diff_mem_map_a is not ab_orig_a
                and snap_copy.ab_diff_mem_map_b == ab_orig_b
                and snap_copy.ab_diff_mem_map_b is not ab_orig_b
            )
            ab_panel._mem_map_a = {}
            ab_panel._mem_map_b = {}
            ab_panel._has_result = False

            # 2) Pre-dispatch symlink parent refusal on batch generate (0 files written outside)
            dest_inp.value = "link_parent/sub"
            await pilot.pause(0.03)
            panel.query_one("#rpt_hub_gen_all_button", Button).press()
            await pilot.pause(0.15)
            sym_gen_status = str(panel.query_one("#rpt_hub_status", Static).render())
            outside_files = list(outside_sub.iterdir())

            # 3) Non-blocking off-thread worker: UI Close mid-flight closes immediately & drops stale update
            started = threading.Event()
            release = threading.Event()

            def _gated_gen(snap, ids, **kw):
                seen_tids.append(threading.get_ident())
                started.set()
                release.wait(timeout=3.0)
                return orig_gen(snap, ids, **kw)

            monkeypatch.setattr(reports_mod, "generate_selected_reports", _gated_gen)
            dest_inp.value = "rel_exports"
            await pilot.pause(0.03)
            panel.query_one("#rpt_hub_gen_all_button", Button).press()
            for _ in range(60):
                if started.is_set():
                    break
                await pilot.pause(0.02)
            assert started.is_set(), "generate_selected_reports did not start off-thread"
            seq_before_close = panel._gen_seq
            panel.query_one("#rpt_hub_close_button", Button).press()
            for _ in range(40):
                if app.query_one("#screen_reports_hub").has_class("hidden"):
                    break
                await pilot.pause(0.02)
            closed_mid_flight = (
                app.query_one("#screen_reports_hub").has_class("hidden")
                and panel._gen_seq > seq_before_close
            )
            release.set()
            await asyncio.gather(*[w.wait() for w in list(app.workers)], return_exceptions=True)
            await pilot.pause(0.1)
            stale_status_after_close = str(panel.query_one("#rpt_hub_status", Static).render())

            # 4) Escape mid-flight closes #screen_reports_hub immediately & drops stale update (E3 F-6)
            app.action_open_reports_hub()
            await pilot.pause(0.1)
            started.clear()
            release.clear()
            panel.set_status("Before escape run.", "info")
            panel.query_one("#rpt_hub_gen_all_button", Button).press()
            for _ in range(60):
                if started.is_set():
                    break
                await pilot.pause(0.02)
            assert started.is_set()
            await pilot.press("escape")
            for _ in range(40):
                if app.query_one("#screen_reports_hub").has_class("hidden"):
                    break
                await pilot.pause(0.02)
            escaped_mid_flight = app.query_one("#screen_reports_hub").has_class("hidden")
            release.set()
            await asyncio.gather(*[w.wait() for w in list(app.workers)], return_exceptions=True)
            await pilot.pause(0.1)
            stale_status_after_esc = str(panel.query_one("#rpt_hub_status", Static).render())

            # 4b) Escape -> immediate reopen BEFORE worker completion drops stale update via _from_gen=False (E5 F-11)
            app.action_open_reports_hub()
            await pilot.pause(0.1)
            started.clear()
            release.clear()
            panel.query_one("#rpt_hub_gen_all_button", Button).press()
            for _ in range(60):
                if started.is_set():
                    break
                await pilot.pause(0.02)
            assert started.is_set()
            await pilot.press("escape")
            await pilot.pause(0.05)
            app.action_open_reports_hub()
            await pilot.pause(0.08)
            panel.set_status("Reopened clean.", "info")
            release.set()
            await asyncio.gather(*[w.wait() for w in list(app.workers)], return_exceptions=True)
            await pilot.pause(0.1)
            stale_after_reopen = str(panel.query_one("#rpt_hub_status", Static).render())

            # 4c) Pre-dispatch symlink refusal mid-flight invalidates earlier in-flight worker (E5 F-9)
            started.clear()
            release.clear()
            dest_inp.value = "rel_exports"
            await pilot.pause(0.03)
            panel.query_one("#rpt_hub_gen_all_button", Button).press()
            for _ in range(60):
                if started.is_set():
                    break
                await pilot.pause(0.02)
            assert started.is_set()
            dest_inp.value = "link_parent/sub"
            await pilot.pause(0.03)
            panel.query_one("#rpt_hub_gen_all_button", Button).press()
            await pilot.pause(0.08)
            release.set()
            await asyncio.gather(*[w.wait() for w in list(app.workers)], return_exceptions=True)
            await pilot.pause(0.1)
            mid_flight_refusal_preserved = str(panel.query_one("#rpt_hub_status", Static).render())

            # 4d) Superseding valid request mid-flight drops earlier completion (E5 F-11)
            rel_dest2 = base_dir / "rel_exports_2"
            rel_dest2.mkdir()
            first_started = threading.Event()
            first_release = threading.Event()
            call_count = 0

            def _supersede_gen(snap, ids, **kw):
                nonlocal call_count
                call_count += 1
                if call_count == 1:
                    first_started.set()
                    first_release.wait(timeout=3.0)
                return orig_gen(snap, ids, **kw)

            monkeypatch.setattr(reports_mod, "generate_selected_reports", _supersede_gen)
            dest_inp.value = "rel_exports"
            await pilot.pause(0.03)
            panel.query_one("#rpt_hub_gen_all_button", Button).press()
            for _ in range(60):
                if first_started.is_set():
                    break
                await pilot.pause(0.02)
            assert first_started.is_set()
            dest_inp.value = "rel_exports_2"
            await pilot.pause(0.03)
            panel.query_one("#rpt_hub_gen_all_button", Button).press()
            for _ in range(60):
                if "wrote" in str(panel.query_one("#rpt_hub_status", Static).render()).lower():
                    break
                await pilot.pause(0.05)
            first_release.set()
            await asyncio.gather(*[w.wait() for w in list(app.workers)], return_exceptions=True)
            await pilot.pause(0.08)
            superseded_dest2_files = sorted(p.name for p in rel_dest2.iterdir() if p.is_file())

            # 5) Clean off-thread generation into relative base_dir/rel_exports
            def _wrapped_gen(snap, ids, **kw):
                seen_tids.append(threading.get_ident())
                return orig_gen(snap, ids, **kw)

            monkeypatch.setattr(reports_mod, "generate_selected_reports", _wrapped_gen)
            dest_inp.value = "rel_exports"
            await pilot.pause(0.03)
            panel.query_one("#rpt_hub_gen_all_button", Button).press()
            for _ in range(60):
                if "wrote" in str(panel.query_one("#rpt_hub_status", Static).render()).lower():
                    break
                await pilot.pause(0.05)
            ok_status = str(panel.query_one("#rpt_hub_status", Static).render())
            rel_written = sorted(p.name for p in rel_dest.iterdir() if p.is_file())

            # 6) Unexpected generator exception reports bounded type(exc).__name__ without leaking path
            def _boom_gen(*_a, **_kw):
                raise RuntimeError("/secret/hub/path/\x1b[31mleak")

            monkeypatch.setattr(reports_mod, "generate_selected_reports", _boom_gen)
            panel.query_one("#rpt_hub_gen_all_button", Button).press()
            for _ in range(40):
                if "RuntimeError" in str(panel.query_one("#rpt_hub_status", Static).render()):
                    break
                await pilot.pause(0.05)
            err_status = str(panel.query_one("#rpt_hub_status", Static).render())

            # 6b) Stale exception after Close mid-flight must NOT overwrite status (E5 F-11)
            boom_started = threading.Event()
            boom_release = threading.Event()

            def _gated_boom(*_a, **_kw):
                boom_started.set()
                boom_release.wait(timeout=3.0)
                raise ValueError("stale-boom")

            monkeypatch.setattr(reports_mod, "generate_selected_reports", _gated_boom)
            panel.set_status("Clean before boom.", "info")
            panel.query_one("#rpt_hub_gen_all_button", Button).press()
            for _ in range(60):
                if boom_started.is_set():
                    break
                await pilot.pause(0.02)
            assert boom_started.is_set()
            panel.query_one("#rpt_hub_close_button", Button).press()
            await pilot.pause(0.06)
            boom_release.set()
            await asyncio.gather(*[w.wait() for w in list(app.workers)], return_exceptions=True)
            await pilot.pause(0.08)
            stale_boom_status = str(panel.query_one("#rpt_hub_status", Static).render())
            monkeypatch.setattr(reports_mod, "generate_selected_reports", orig_gen)

            return {
                "loop_tid": loop_tid,
                "scan_rel": scan_rel,
                "scan_cwd_only": scan_cwd_only,
                "scan_sym_parent": scan_sym_parent,
                "home_resolved": home_resolved,
                "dot_under_sym_anc_refused": dot_under_sym_anc_refused,
                "ab_maps_copied": ab_maps_copied,
                "sym_gen_status": sym_gen_status,
                "outside_files": outside_files,
                "closed_mid_flight": closed_mid_flight,
                "stale_status_after_close": stale_status_after_close,
                "escaped_mid_flight": escaped_mid_flight,
                "stale_status_after_esc": stale_status_after_esc,
                "stale_after_reopen": stale_after_reopen,
                "mid_flight_refusal_preserved": mid_flight_refusal_preserved,
                "superseded_dest2_files": superseded_dest2_files,
                "ok_status": ok_status,
                "rel_written": rel_written,
                "err_status": err_status,
                "stale_boom_status": stale_boom_status,
            }

    res = asyncio.run(_probe())
    assert res["scan_rel"] == rel_dest, res
    assert res["scan_cwd_only"] is None, f"CWD fallback must not happen: {res['scan_cwd_only']}"
    assert res["scan_sym_parent"] is None, f"Symlink parent must not fall through to project: {res['scan_sym_parent']}"
    assert str(res["home_resolved"]).startswith(str(Path.home())) and str(base_dir) not in str(res["home_resolved"]), res
    assert res["dot_under_sym_anc_refused"] is False, res
    assert res["ab_maps_copied"] is True, res
    assert "refused" in str(res["sym_gen_status"]).lower() and res["outside_files"] == [], res
    assert seen_tids and all(t != res["loop_tid"] for t in seen_tids), (res["loop_tid"], seen_tids)
    assert res["closed_mid_flight"] is True and "wrote" not in str(res["stale_status_after_close"]).lower(), res
    assert res["escaped_mid_flight"] is True and "wrote" not in str(res["stale_status_after_esc"]).lower(), res
    assert "wrote" not in str(res["stale_after_reopen"]).lower(), res
    assert "refused" in str(res["mid_flight_refusal_preserved"]).lower(), res
    assert len(res["superseded_dest2_files"]) >= 2, res
    assert "wrote" in str(res["ok_status"]).lower() and len(res["rel_written"]) >= 2, res
    assert "RuntimeError" in str(res["err_status"]) and "/secret/hub/path" not in str(res["err_status"]), res
    assert "ValueError" not in str(res["stale_boom_status"]), res


def test_r_tb3_19_reports_hub_help_cdfx_keybar_focus_and_zero_hex(tmp_path: Path) -> None:
    """R-TB3.19: WINDOW_HELP_SECTIONS['reports_hub'] exists with >= 10 steps & overflow scroll
    at 80x24 and HELP_KEY_WINDOW['reports_hub'] is None; SUBVIEW_KEYS['patch_cdfx'] resolves
    live CdfxImportPanel bindings painted on KeyBar Row 2 with dropped == 0 at 80x24; Reports
    Hub scroll panes and accented controls show distinct :focus deltas; zero raw hex literals."""
    import subprocess
    import sys
    from textual.containers import VerticalScroll

    from s19_app.tui.screens_directionb.report_hub import ReportHubPanel
    from s19_app.tui.window_help import (
        HELP_KEY_WINDOW,
        KeyRow,
        SUBVIEW_KEYS,
        WINDOW_HELP_SECTIONS,
        WindowHelpScreen,
        open_window_help,
    )

    assert "reports_hub" in WINDOW_HELP_SECTIONS
    rh_sec = WINDOW_HELP_SECTIONS["reports_hub"]
    assert rh_sec["title"] == "Reports Hub"
    assert len(rh_sec["steps"]) >= 10
    assert "reports_hub" in HELP_KEY_WINDOW and HELP_KEY_WINDOW["reports_hub"] is None
    assert set(HELP_KEY_WINDOW) == set(WINDOW_HELP_SECTIONS)
    assert [e.key for e in SUBVIEW_KEYS["patch_cdfx"]] == ["ctrl+e", "m", "ctrl+c"]

    async def _probe() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / "rh19")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(0.1)

            # 1) Open reports_hub help at 80x24 -> exercises overflow scroll
            opened_help = open_window_help(app, "reports_hub")
            await pilot.pause(0.1)
            help_ok = isinstance(app.screen, WindowHelpScreen) and app.screen.section_key == "reports_hub"
            help_max_y = app.screen.query_one("#window_help_scroll").max_scroll_y if help_ok else -1
            if help_ok:
                await pilot.press("escape")
                await pilot.pause(0.08)

            # 2) KeyBar Row 2 on patch_cdfx at 80x24 shows live CdfxImportPanel bindings with 0 drops
            app.action_show_screen("patch")
            await pilot.pause(0.08)
            app._set_patch_cdfx_mode(True)
            await pilot.pause(0.1)
            row2 = app.query_one("#key_bar_window", KeyRow)
            cdfx_row2_plain = row2._packed.text.plain
            cdfx_row2_dropped = row2._packed.dropped
            app._set_patch_cdfx_mode(False)
            await pilot.pause(0.08)

            # 3) Reports Hub scroll + accented control focus deltas & horizontal overflow strips
            app.action_open_reports_hub()
            await pilot.pause(0.12)
            panel = app.query_one("#report_hub_panel", ReportHubPanel)
            drow = panel.query_one("#rpt_hub_dest_row")
            arow = panel.query_one("#rpt_hub_action_row")
            dscr = panel.query_one("#rpt_hub_detail_scroll", VerticalScroll)
            rscr = panel.query_one("#rpt_hub_recent_scroll", VerticalScroll)
            fmt_both = panel.query_one("#rpt_hub_fmt_both", Button)
            gen_btn = panel.query_one("#rpt_hub_gen_selected_button", Button)

            app.set_focus(None)
            await pilot.pause(0.03)
            dscr_u = dscr.styles.background.hex.lower()
            rscr_u = rscr.styles.background.hex.lower()
            fmt_u = fmt_both.styles.background.hex.lower()
            gen_u = gen_btn.styles.background.hex.lower()

            dscr.focus()
            await pilot.pause(0.03)
            dscr_f = (dscr.styles.background.hex.lower(), str(dscr.styles.outline_left))
            rscr.focus()
            await pilot.pause(0.03)
            rscr_f = (rscr.styles.background.hex.lower(), str(rscr.styles.outline_left))
            fmt_both.focus()
            await pilot.pause(0.03)
            fmt_f = (fmt_both.styles.background.hex.lower(), bool(fmt_both.styles.text_style.underline))
            gen_btn.focus()
            await pilot.pause(0.03)
            gen_f = (gen_btn.styles.background.hex.lower(), bool(gen_btn.styles.text_style.underline))

            return {
                "opened_help": opened_help,
                "help_ok": help_ok,
                "help_max_y": help_max_y,
                "cdfx_row2_plain": cdfx_row2_plain,
                "cdfx_row2_dropped": cdfx_row2_dropped,
                "drow_ovx": str(drow.styles.overflow_x),
                "arow_ovx": str(arow.styles.overflow_x),
                "dscr_u": dscr_u,
                "dscr_f": dscr_f,
                "rscr_u": rscr_u,
                "rscr_f": rscr_f,
                "fmt_u": fmt_u,
                "fmt_f": fmt_f,
                "gen_u": gen_u,
                "gen_f": gen_f,
            }

    res = asyncio.run(_probe())
    assert res["opened_help"] is True and res["help_ok"] is True and int(res["help_max_y"]) >= 2, res
    row2_txt = str(res["cdfx_row2_plain"])
    assert "Import CDFX" in row2_txt and "^e Export JSON" in row2_txt, res
    assert "m More actions" in row2_txt and "^c Copy row" in row2_txt, res
    assert res["cdfx_row2_dropped"] == 0, res
    assert res["drow_ovx"] == "auto" and res["arow_ovx"] == "auto", res
    assert res["dscr_f"][0] != res["dscr_u"] and "thick" in str(res["dscr_f"][1]), res
    assert res["rscr_f"][0] != res["rscr_u"] and "thick" in str(res["rscr_f"][1]), res
    assert res["fmt_f"] == ("#e9e9e9", True) and res["fmt_u"] != "#e9e9e9", res
    assert res["gen_f"] == ("#e9e9e9", True) and res["gen_u"] != "#e9e9e9", res

    # CI-portable unconditional zero-hex gate across styles.tcss + all 3 touched Python files
    css_hex_hits = _find_css_raw_hexes(STYLES_PATH.read_text(encoding="utf-8"))
    assert css_hex_hits == [], css_hex_hits
    for rel_py in (
        "s19_app/tui/screens_directionb/report_hub.py",
        "s19_app/tui/app/reports.py",
        "s19_app/tui/window_help.py",
    ):
        py_hexes = _RAW_HEX_RE.findall((REPO_ROOT / rel_py).read_text(encoding="utf-8"))
        assert py_hexes == [], (rel_py, py_hexes)

    # Optional local tui_lint --strict cross-check when skill script is installed
    lint_script = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"
    if lint_script.is_file():
        proc = subprocess.run(
            [sys.executable, str(lint_script), str(REPO_ROOT / "s19_app" / "tui"), "--strict"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr


# ---------------------------------------------------------------------------
# Batch 3, Increment 6 (US-TB3-6, R-TB3.20..23)
# ---------------------------------------------------------------------------


def test_r_tb3_20_min_size_guard_subminimum_activation_and_deltas(tmp_path: Path) -> None:
    """R-TB3.20: Below 80x24 (64x19, 79x24, 80x23), #min_size_guard activates on layer 'guard'
    with dock: top, can_focus=False, exact Region(0, 0, w, h) coverage, zero root vertical
    scrollbar, zero #workspace_body width shrink, positive regions on all 4 markup=False Static
    labels, exact singular/plural expand deltas, welcome-expansion copy, zero ANSI resize
    escapes, and safe pre-mount update_dimensions() tolerance."""
    from s19_app.tui.screens_directionb import shared as shared_mod

    assert getattr(shared_mod, "MIN_TERMINAL_WIDTH", None) == 80
    assert getattr(shared_mod, "MIN_TERMINAL_HEIGHT", None) == 24
    guard_cls = getattr(shared_mod, "MinSizeGuard", None)
    assert guard_cls is not None, "MinSizeGuard missing from screens_directionb/shared.py"

    # Pre-mount call must never raise NoMatches (E3 F-7)
    unmounted_guard = guard_cls()
    assert unmounted_guard.update_dimensions(64, 19) is True
    assert unmounted_guard.update_dimensions(80, 24) is False
    assert unmounted_guard.update_dimensions(0, 0) is False

    # Zero ANSI terminal resize escapes (\x1b[8;) in shared.py/core.py/navigation.py
    for rel in (
        "s19_app/tui/screens_directionb/shared.py",
        "s19_app/tui/app/core.py",
        "s19_app/tui/app/navigation.py",
    ):
        txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "\x1b[8;" not in txt and "\\x1b[8;" not in txt and "8;{h}" not in txt, rel

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / f"guard20_{size[0]}x{size[1]}")
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.12)
            guard = app.query_one("#min_size_guard", guard_cls)
            card = guard.query_one(".min-size-guard-card")
            scr = app.screen
            wb = app.query_one("#workspace_body")
            title = guard.query_one("#min_size_guard_title", Static)
            dims = guard.query_one("#min_size_guard_dims", Static)
            delta = guard.query_one("#min_size_guard_delta", Static)
            hint = guard.query_one("#min_size_guard_hint", Static)
            return {
                "active": guard.has_class("-active"),
                "tight": guard.has_class("-tight"),
                "display": bool(guard.display),
                "can_focus": bool(guard.can_focus),
                "layer": str(guard.styles.layer),
                "dock": str(guard.styles.dock),
                "guard_reg": (guard.region.x, guard.region.y, guard.region.width, guard.region.height),
                "card_reg": (card.region.x, card.region.y, card.region.width, card.region.height),
                "scr_size": (scr.size.width, scr.size.height),
                "scr_virtual": (scr.virtual_size.width, scr.virtual_size.height),
                "wb_mounted": wb.is_mounted,
                "wb_w": wb.region.width,
                "label_whs": [
                    (w.region.width, w.region.height) for w in (title, dims, delta, hint)
                ],
                "label_bottoms": [w.region.bottom for w in (title, dims, delta, hint)],
                "markups": [getattr(w, "_render_markup", True) for w in (title, dims, delta, hint)],
                "title_txt": str(title.render()),
                "dims_txt": str(dims.render()),
                "delta_txt": str(delta.render()),
                "hint_txt": str(hint.render()),
            }

    for sz, expected_delta in (
        ((64, 19), "+16 cols, +5 rows"),
        ((79, 24), "+1 col"),
        ((80, 23), "+1 row"),
        ((40, 12), "+40 cols, +12 rows"),
    ):
        g = asyncio.run(_probe(sz))
        assert g["active"] is True and g["display"] is True, (sz, g)
        assert g["tight"] is (sz == (40, 12)), (sz, g)
        assert g["can_focus"] is False and g["layer"] == "guard" and g["dock"] == "top", (sz, g)
        assert g["guard_reg"] == (0, 0, sz[0], sz[1]), (sz, g)
        cx, cy, cw, ch = g["card_reg"]  # type: ignore[misc]
        assert cx >= 0 and cy >= 0 and cx + cw <= sz[0] and cy + ch <= sz[1], (sz, g)
        assert all(b <= cy + ch for b in g["label_bottoms"]), (sz, g)  # type: ignore[misc]
        assert g["scr_virtual"] == g["scr_size"], f"root scrollbar spawned at {sz}: {g}"
        assert g["wb_mounted"] is True and int(g["wb_w"]) == sz[0], (sz, g)
        assert all(w > 0 and h > 0 for w, h in g["label_whs"]), (sz, g)  # type: ignore[misc]
        assert g["markups"] == [False, False, False, False], (sz, g)
        assert f"{sz[0]} x {sz[1]}" in str(g["dims_txt"]) and "80 x 24" in str(g["dims_txt"]), g
        assert expected_delta in str(g["delta_txt"]), (sz, g["delta_txt"])
        assert "larger" in str(g["hint_txt"]).lower() and "welcome" in str(g["hint_txt"]).lower(), g


def test_r_tb3_21_min_size_guard_deactivation_expansion_and_state_preservation(
    tmp_path: Path,
) -> None:
    """R-TB3.21: At >= 80x24 (80x24, 104x30, 120x34, 200x44, ultrawide 320x90) #min_size_guard
    stays hidden with zero upper cap; shrinking 120x34 -> 64x19 activates the guard and
    expanding back to 80x24 / 200x44 dismisses it immediately with zero session state loss;
    standing 80x13/80x14/80x18 viewport widths stay unshrunk (80 cols)."""
    from s19_app.tui.os_clipboard_input import OsClipboardInput
    from s19_app.tui.screens_directionb import shared as shared_mod

    guard_cls = getattr(shared_mod, "MinSizeGuard", None)
    assert guard_cls is not None, "MinSizeGuard missing from screens_directionb/shared.py"

    async def _probe_sizes() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / "guard21")
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            guard = app.query_one("#min_size_guard", guard_cls)
            app.action_open_reports_hub()
            await pilot.pause(0.1)
            dest = app.query_one("#rpt_hub_dest", OsClipboardInput)
            dest.value = "my_preserved_folder"
            dest.focus()
            await pilot.pause(0.05)

            at_120 = (guard.has_class("-active"), bool(guard.display))
            foc_before = getattr(app.focused, "id", None)

            # Shrink below 80x24 -> activates guard
            await pilot.resize_terminal(64, 19)
            await pilot.pause(0.1)
            at_64 = (
                guard.has_class("-active"),
                bool(guard.display),
                str(guard.query_one("#min_size_guard_delta", Static).render()),
            )

            # Standing compact A2L heights (80x13, 80x14, 80x18) keep #workspace_body at exact 80 cols
            wb_widths: dict[str, int] = {}
            for compact_h in (13, 14, 18):
                await pilot.resize_terminal(80, compact_h)
                await pilot.pause(0.06)
                wb_widths[f"80x{compact_h}"] = app.query_one("#workspace_body").region.width

            # Expand to exact floor 80x24 -> guard deactivates & session state + focus preserved
            await pilot.resize_terminal(80, 24)
            await pilot.pause(0.1)
            at_80 = (guard.has_class("-active"), bool(guard.display))
            foc_after_80 = getattr(app.focused, "id", None)

            # 104x30 split desktop -> stays hidden
            await pilot.resize_terminal(104, 30)
            await pilot.pause(0.06)
            at_104 = (guard.has_class("-active"), bool(guard.display))

            # Expand to large desktop 200x44 and ultrawide 320x90 -> zero upper cap
            await pilot.resize_terminal(200, 44)
            await pilot.pause(0.08)
            at_200 = (guard.has_class("-active"), bool(guard.display))

            await pilot.resize_terminal(320, 90)
            await pilot.pause(0.08)
            at_320 = (guard.has_class("-active"), bool(guard.display))

            hub_still_open = not app.query_one("#screen_reports_hub").has_class("hidden")
            dest_preserved = dest.value
            return {
                "at_120": at_120,
                "foc_before": foc_before,
                "at_64": at_64,
                "wb_widths": wb_widths,
                "at_80": at_80,
                "foc_after_80": foc_after_80,
                "at_104": at_104,
                "at_200": at_200,
                "at_320": at_320,
                "hub_still_open": hub_still_open,
                "dest_preserved": dest_preserved,
            }

    res = asyncio.run(_probe_sizes())
    assert res["at_120"] == (False, False), res
    assert res["foc_before"] == "rpt_hub_dest", res
    assert res["at_64"][0] is True and res["at_64"][1] is True and "+16 cols, +5 rows" in str(res["at_64"][2]), res
    assert res["wb_widths"] == {"80x13": 80, "80x14": 80, "80x18": 80}, res
    assert res["at_80"] == (False, False), res
    assert res["foc_after_80"] == "rpt_hub_dest", res
    assert res["at_104"] == (False, False), res
    assert res["at_200"] == (False, False), res
    assert res["at_320"] == (False, False), res
    assert res["hub_still_open"] is True and res["dest_preserved"] == "my_preserved_folder", res


def test_r_tb3_22_reports_hub_help_wiring_and_full_cal_landing_focus(tmp_path: Path) -> None:
    """R-TB3.22: Reports Hub #n1_help and focused '?' open WindowHelpScreen('reports_hub')
    while ReportViewerScreen's '?' chip still opens 'reports'; entering Full Cal Compare via
    action_open_full_cal_compare (cross-screen and same-screen from #diff_mode_images) OR
    clicking #diff_mode_full_cal lands focus on #fcc_run_btn (or #fcc_table when populated)
    and never on #fcc_swap_btn, while direct _set_diff_hub_mode leaves header focus stationary."""
    from s19_app.tui.screens import ReportViewerScreen
    from s19_app.tui.screens_directionb.full_cal_compare import FullCalComparePanel
    from s19_app.tui.window_help import WindowHelpChip, WindowHelpScreen

    async def _probe() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path / "wired22")
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)

            # 1) Reports Hub #n1_help -> 'reports_hub'
            app.action_open_reports_hub()
            await pilot.pause(0.1)
            help_key = app._active_window_help_key()
            app.query_one("#n1_help", Button).press()
            await pilot.pause(0.1)
            n1_sec = getattr(app.screen, "section_key", None) if isinstance(app.screen, WindowHelpScreen) else None
            if isinstance(app.screen, WindowHelpScreen):
                await pilot.press("escape")
                await pilot.pause(0.06)

            # 2) Reports Hub focused '?' -> 'reports_hub'
            app.query_one("#rpt_hub_table").focus()
            await pilot.pause(0.05)
            await pilot.press("question_mark")
            await pilot.pause(0.1)
            q_sec = getattr(app.screen, "section_key", None) if isinstance(app.screen, WindowHelpScreen) else None
            if isinstance(app.screen, WindowHelpScreen):
                await pilot.press("escape")
                await pilot.pause(0.06)

            # 3) Legacy ReportViewerScreen '?' chip still opens 'reports'
            app.push_screen(ReportViewerScreen("proj", []))
            await pilot.pause(0.1)
            app.screen.query_one("#window_help_reports", WindowHelpChip).press()
            await pilot.pause(0.1)
            legacy_sec = getattr(app.screen, "section_key", None) if isinstance(app.screen, WindowHelpScreen) else None
            while len(app.screen_stack) > 1:
                await pilot.press("escape")
                await pilot.pause(0.05)

            # 4) Cross-screen action_open_full_cal_compare() -> lands on #fcc_run_btn (not #fcc_swap_btn)
            app.action_show_screen("workspace")
            await pilot.pause(0.08)
            app.action_open_full_cal_compare()
            await pilot.pause(0.15)
            foc_cross = getattr(app.focused, "id", None)

            # 5) Same-screen action_open_full_cal_compare() while focused on #diff_mode_images -> #fcc_run_btn
            app._set_diff_hub_mode("images")
            await pilot.pause(0.08)
            app.query_one("#diff_mode_images", Button).focus()
            await pilot.pause(0.05)
            app.action_open_full_cal_compare()
            await pilot.pause(0.15)
            foc_same_screen = getattr(app.focused, "id", None)

            # 6) Clicking #diff_mode_full_cal chip -> lands on #fcc_run_btn
            app._set_diff_hub_mode("images")
            await pilot.pause(0.08)
            await pilot.click("#diff_mode_full_cal")
            await pilot.pause(0.15)
            foc_chip = getattr(app.focused, "id", None)

            # 6b) Keyboard Enter on #diff_mode_full_cal -> lands on #fcc_run_btn (E5 F-9)
            app._set_diff_hub_mode("images")
            await pilot.pause(0.08)
            app.query_one("#diff_mode_full_cal", Button).focus()
            await pilot.pause(0.05)
            await pilot.press("enter")
            await pilot.pause(0.15)
            foc_enter = getattr(app.focused, "id", None)

            # 6c) Even when #fcc_run_btn is disabled, fallback never selects #fcc_swap_btn (E5 F-11)
            run_btn = app.query_one("#fcc_run_btn", Button)
            run_btn.disabled = True
            await pilot.pause(0.05)
            fallback_target = app._resolve_subview_focus_target()
            foc_disabled_run = getattr(fallback_target, "id", None)
            run_btn.disabled = False
            await pilot.pause(0.05)

            # 7) Direct _set_diff_hub_mode("full_cal") keeps header focus stationary (U1 contract)
            app._set_diff_hub_mode("images")
            await pilot.pause(0.08)
            app.query_one("#diff_mode_images", Button).focus()
            await pilot.pause(0.05)
            app._set_diff_hub_mode("full_cal")
            await pilot.pause(0.1)
            foc_direct = getattr(app.focused, "id", None)

            # 8) When #fcc_table has real comparison rows, Full Cal landing prefers #fcc_table
            from s19_app.tui.os_clipboard_input import OsClipboardInput

            fx = _build_fcc_sets(tmp_path)
            fcc = app.query_one("#full_cal_compare_panel", FullCalComparePanel)
            fcc.query_one("#fcc_img_a", OsClipboardInput).value = str(fx["s19_a"])
            fcc.query_one("#fcc_a2l_a", OsClipboardInput).value = str(fx["a2l_a"])
            fcc.query_one("#fcc_mac_a", OsClipboardInput).value = str(fx["mac_a"])
            fcc.query_one("#fcc_img_b", OsClipboardInput).value = str(fx["s19_b"])
            fcc.query_one("#fcc_a2l_b", OsClipboardInput).value = str(fx["a2l_b"])
            fcc.query_one("#fcc_mac_b", OsClipboardInput).value = str(fx["mac_b"])
            fcc.query_one("#fcc_run_btn", Button).press()
            for _ in range(60):
                if fcc.has_comparison() and fcc.query_one("#fcc_table", DataTable).row_count > 0:
                    break
                await pilot.pause(0.05)
            await pilot.pause(0.1)
            app._set_diff_hub_mode("images")
            await pilot.pause(0.08)
            await pilot.click("#diff_mode_full_cal")
            await pilot.pause(0.15)
            foc_populated = getattr(app.focused, "id", None)

            return {
                "help_key": help_key,
                "n1_sec": n1_sec,
                "q_sec": q_sec,
                "legacy_sec": legacy_sec,
                "foc_cross": foc_cross,
                "foc_same_screen": foc_same_screen,
                "foc_chip": foc_chip,
                "foc_enter": foc_enter,
                "foc_disabled_run": foc_disabled_run,
                "foc_direct": foc_direct,
                "foc_populated": foc_populated,
            }

    res = asyncio.run(_probe())
    assert res["help_key"] == "reports_hub", res
    assert res["n1_sec"] == "reports_hub" and res["q_sec"] == "reports_hub", res
    assert res["legacy_sec"] == "reports", res
    assert res["foc_cross"] == "fcc_run_btn", res
    assert res["foc_same_screen"] == "fcc_run_btn", res
    assert res["foc_chip"] == "fcc_run_btn", res
    assert res["foc_enter"] == "fcc_run_btn", res
    assert res["foc_disabled_run"] is not None and res["foc_disabled_run"] != "fcc_swap_btn", res
    assert res["foc_direct"] == "diff_mode_images", res
    assert res["foc_populated"] == "fcc_table", res


def test_r_tb3_23_contextual_empty_state_card_and_zero_hex(tmp_path: Path) -> None:
    """R-TB3.23: Zero-arg EmptyStatePanel preserves defaults & child_ids == [];
    EmptyStatePanel.for_context mounts framed (id=None), strips ANSI OSC/CSI/C0/DEL/C1,
    renders literal brackets via markup=False and Button(Text(...)) with zero spans, omits
    .empty-state-actions when actions == (), dispatches EmptyStatePanel.ActionSelected on
    press, and introduces zero new raw hex literals across all 4 touched files."""
    import ast
    import subprocess
    import sys
    from textual.app import App, ComposeResult

    from s19_app.tui.app.core import CALM_DARK_THEME
    from s19_app.tui.screens_directionb.shared import EmptyStatePanel

    assert hasattr(EmptyStatePanel, "for_context"), "EmptyStatePanel.for_context missing"
    assert hasattr(EmptyStatePanel, "ActionSelected"), "EmptyStatePanel.ActionSelected missing"

    captured: list[str] = []
    bubbled_presses: list[str] = []

    class _EmptyHostApp(App):
        CSS_PATH = str(STYLES_PATH)

        def __init__(self) -> None:
            super().__init__()
            self.register_theme(CALM_DARK_THEME)
            self.theme = CALM_DARK_THEME.name

        def compose(self) -> ComposeResult:
            yield EmptyStatePanel()
            yield EmptyStatePanel.for_context(
                "[red]No Matches\x1b]0;pwn\x07\x9d0;pwn2\x9c\x9b31m\x00\x07\x7f\x80\x9f",
                "Reset filters [@click=app.quit]x[/].\x1b[31m\x00\x7f\x9f",
                actions=(("[Clear] \x1b[31m\x9d0;btn\x9c\x07\x80", "clear_filters"),),
            )
            yield EmptyStatePanel.for_context("Quiet Card", "No buttons here.", actions=())

        def on_empty_state_panel_action_selected(
            self, event: EmptyStatePanel.ActionSelected
        ) -> None:
            captured.append(event.action_id)

        def on_button_pressed(self, event: Button.Pressed) -> None:
            bubbled_presses.append(str(event.button.name or event.button.id or ""))

    async def _probe() -> dict[str, object]:
        app = _EmptyHostApp()
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause(0.1)
            panels = list(app.query(EmptyStatePanel))
            p_def, p_ctx, p_noact = panels
            def_child_ids = [w.id for w in p_def.query("*") if w.id is not None]
            ctx_child_ids = [w.id for w in p_ctx.query("*") if w.id is not None]
            ctx_title = p_ctx.query_one(".empty-state-title", Static)
            ctx_body = p_ctx.query_one(".empty-state-body", Static)
            ctx_btn = p_ctx.query_one(".empty-cta-custom", Button)
            ctx_btn.press()
            await pilot.pause(0.05)
            return {
                "def_id": p_def.id,
                "def_child_ids": def_child_ids,
                "def_has_load_proj": bool(p_def.query(".empty-cta-load")) and bool(p_def.query(".empty-cta-project")),
                "ctx_id": p_ctx.id,
                "ctx_child_ids": ctx_child_ids,
                "ctx_border": p_ctx.styles.border_top[0],
                "ctx_bg": p_ctx.styles.background.hex.lower(),
                "ctx_title_plain": str(ctx_title.render()),
                "ctx_title_markup": getattr(ctx_title, "_render_markup", True),
                "ctx_body_plain": str(ctx_body.render()),
                "ctx_body_markup": getattr(ctx_body, "_render_markup", True),
                "ctx_btn_plain": ctx_btn.label.plain if hasattr(ctx_btn.label, "plain") else str(ctx_btn.label),
                "ctx_btn_spans": list(getattr(ctx_btn.label, "spans", ())),
                "noact_rows": len(p_noact.query(".empty-state-actions")),
                "captured": list(captured),
                "bubbled_presses": list(bubbled_presses),
            }

    res = asyncio.run(_probe())
    assert res["def_id"] == "empty_state_panel" and res["def_child_ids"] == [], res
    assert res["def_has_load_proj"] is True, res
    assert res["ctx_id"] is None and res["ctx_child_ids"] == [], res
    assert res["ctx_border"] == "round" and res["ctx_bg"] == "#0f1525", res
    assert res["ctx_title_markup"] is False and res["ctx_body_markup"] is False, res
    assert res["ctx_title_plain"] == "[red]No Matches", res
    assert res["ctx_body_plain"] == "Reset filters [@click=app.quit]x[/].", res
    assert res["ctx_btn_plain"] == "[Clear] " and res["ctx_btn_spans"] == [], res
    assert res["noact_rows"] == 0, res
    assert res["captured"] == ["clear_filters"], res
    assert res["bubbled_presses"] == [], res

    # CI-portable zero-new-hex gate (E3 F-6): styles.tcss, navigation.py, added/modified symbols in shared.py & core.py
    css_hex_hits = _find_css_raw_hexes(STYLES_PATH.read_text(encoding="utf-8"))
    assert css_hex_hits == [], css_hex_hits
    nav_hexes = _RAW_HEX_RE.findall((REPO_ROOT / "s19_app/tui/app/navigation.py").read_text(encoding="utf-8"))
    assert nav_hexes == [], nav_hexes

    shared_src = (REPO_ROOT / "s19_app/tui/screens_directionb/shared.py").read_text(encoding="utf-8")
    shared_lines = shared_src.splitlines()
    for node in ast.parse(shared_src).body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in (
            "MinSizeGuard",
            "EmptyStatePanel",
            "_scrub_plain",
        ):
            snippet = "\n".join(shared_lines[node.lineno - 1 : node.end_lineno])
            assert _RAW_HEX_RE.findall(snippet) == [], (node.name, _RAW_HEX_RE.findall(snippet))

    core_src = (REPO_ROOT / "s19_app/tui/app/core.py").read_text(encoding="utf-8")
    core_lines = core_src.splitlines()
    for node in ast.parse(core_src).body:
        if isinstance(node, ast.ClassDef) and node.name == "S19TuiApp":
            snippet = "\n".join(core_lines[node.lineno - 1 : node.end_lineno])
            assert _RAW_HEX_RE.findall(snippet) == [], _RAW_HEX_RE.findall(snippet)

    # Optional local tui_lint --strict cross-check when skill script is installed
    lint_script = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"
    if lint_script.is_file():
        proc = subprocess.run(
            [sys.executable, str(lint_script), str(REPO_ROOT / "s19_app" / "tui"), "--strict"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
