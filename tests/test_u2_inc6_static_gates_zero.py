"""Batch B U2 Inc 6 — Final 1-Cell Glyphs & Repo-Wide tui_lint --strict 0E/0W (UX-17 part 3).

Verifies R-U2.29 through R-U2.33 (US-U2-4):
- R-U2.29: All 6 U+26A0 ('⚠') occurrences in s19_app/tui/legend.py replaced with
  1-cell '!', reconciling Legend cards with Inc 5 live screens.
- R-U2.30: Checks entry in s19_app/tui/rail.py uses 1-cell '▪' (U+25AA) matching
  top_menu.SCREEN_BY_KEY['checks'].glyph, keeping all 12 RAIL_ENTRIES_B94 glyphs
  pairwise distinct and 0 U+2611 in rail.py.
- R-U2.31: All 3 warning branches of SplitJoinWindow._state_text() (conflict,
  guard, empty files) in s19_app/tui/segment_split_view.py use 1-cell '!',
  preserving priority order, _armed=False/True, singular/plural empty files,
  S_WARN_B/S_DIM spans, and 0 U+26A0 across segment_split_view.py.
- R-U2.32: _STATUS_GLYPH[BLOCK_STATUS_ERROR] in flow_report_service.py uses
  1-cell '✗' (U+2717), matching flow_screens._BLOCK_STATUS_GLYPH, shared by
  object identity with flow_fused_report_service._STATUS_GLYPH, rendered in both
  compose_flow_report() and compose_flow_report_html() with 0 U+2716.
- R-U2.33: Unconditional pure CRLF/LF checks + test_id_registry >= 419, followed
  by repo-wide tui_lint.py --strict s19_app/tui == 0 errors, 0 warnings
  ({'errors': 0, 'warnings': 0, 'findings': []}).
"""

from __future__ import annotations

import ast
import asyncio
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from textual.app import App, ComposeResult

import s19_app.tui.flow_screens as flow_screens_mod
import s19_app.tui.services.flow_fused_report_service as fused_rpt_mod
import s19_app.tui.services.flow_report_service as flow_rpt_mod
import s19_app.tui.top_menu as top_menu_mod
from s19_app.tui.app.core import RAIL_ENTRIES_B94
from s19_app.tui.legend import LEGEND_EXAMPLES, ROLE_WARNING_SAMPLE
from s19_app.tui.rail import RAIL_ENTRIES, Rail, RailEntry, RailItem
from s19_app.tui.segment_split_view import Plan, S_DIM, S_WARN_B, SplitJoinWindow
from s19_app.tui.services.flow_model import (
    BLOCK_STATUS_ERROR,
    BLOCK_STATUS_NOTICES,
    BLOCK_STATUS_OK,
    BLOCK_STATUS_SKIPPED,
    BLOCK_STATUS_WAITING,
    BlockResult,
)
from s19_app.tui.services.flow_report_service import (
    FlowReportState,
    _STATUS_GLYPH,
    compose_flow_report,
    compose_flow_report_html,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
TUI_LINT = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"

INC6_CRLF_FILES = (
    REPO_ROOT / "s19_app" / "tui" / "legend.py",
    REPO_ROOT / "s19_app" / "tui" / "rail.py",
    REPO_ROOT / "s19_app" / "tui" / "segment_split_view.py",
)
INC6_LF_FILE = REPO_ROOT / "s19_app" / "tui" / "services" / "flow_report_service.py"


def _has_single_consistent_eol(path: Path) -> bool:
    raw = path.read_bytes()
    crlf_count = raw.count(b"\r\n")
    bare_lf_count = raw.count(b"\n") - crlf_count
    bare_cr_count = raw.count(b"\r") - crlf_count
    if bare_cr_count > 0:
        return False
    return (crlf_count > 0) ^ (bare_lf_count > 0)


def _has_pure_lf(path: Path) -> bool:
    raw = path.read_bytes()
    return b"\n" in raw and b"\r" not in raw


# ---------------------------------------------------------------------------
# R-U2.29 — legend.py 1-cell "!" examples across workspace / mac / issues
# ---------------------------------------------------------------------------


def test_r_u2_29_legend_cards_use_single_cell_bang() -> None:
    """R-U2.29/1: All 4 LEGEND_EXAMPLES cards contain 0 U+26A0, workspace/mac/issues
    cards reflect Inc 5 '!' examples, single ROLE_WARNING_SAMPLE starts with
    '! VVT_TEMP', and legend.py contains 0 U+26A0."""
    assert set(LEGEND_EXAMPLES) == {"workspace", "a2l", "mac", "issues"}
    for key, lines in LEGEND_EXAMPLES.items():
        joined = "\n".join(line.text for line in lines)
        assert "\u26a0" not in joined, (key, joined)

    ws_text = "\n".join(line.text for line in LEGEND_EXAMPLES["workspace"])
    assert "Loader 0 err · !4 OOO · Entry 0x00000000" in ws_text

    mac_lines = LEGEND_EXAMPLES["mac"]
    mac_text = "\n".join(line.text for line in mac_lines)
    assert "! out-of-image(orange)" in mac_text
    assert "the MAC cue: !" in mac_text
    assert "trust the glyph (✗ ! ✓ ·)" in mac_text
    warn_samples = [line for line in mac_lines if line.role == ROLE_WARNING_SAMPLE]
    assert len(warn_samples) == 1 and warn_samples[0].text.startswith("! VVT_TEMP"), warn_samples

    issues_text = "\n".join(line.text for line in LEGEND_EXAMPLES["issues"])
    assert "!/• head W/I groups" in issues_text

    legend_src = (REPO_ROOT / "s19_app" / "tui" / "legend.py").read_text(encoding="utf-8")
    assert "\u26a0" not in legend_src


# ---------------------------------------------------------------------------
# R-U2.30 — rail.py Checks entry 1-cell "▪" (U+25AA)
# ---------------------------------------------------------------------------


def test_r_u2_30_rail_checks_entry_uses_single_cell_square() -> None:
    """R-U2.30/1: RAIL_ENTRIES 'checks' entry uses '▪' matching top_menu,
    all 12 RAIL_ENTRIES_B94 glyphs are pairwise distinct, mounted #rail_item_checks
    renders '▪' (Unicode) / 'C' (ASCII), and rail.py has 0 U+2611."""
    assert len(RAIL_ENTRIES) == 10
    checks_entries = [e for e in RAIL_ENTRIES if e.key == "checks"]
    assert checks_entries == [RailEntry("checks", "▪", "C", "Checks")], checks_entries
    assert top_menu_mod.SCREEN_BY_KEY["checks"].glyph == "▪"

    assert len(RAIL_ENTRIES_B94) == 12
    b94_glyphs = [e.glyph for e in RAIL_ENTRIES_B94]
    assert len(set(b94_glyphs)) == 12, b94_glyphs
    assert "\u2611" not in b94_glyphs

    class _RailHost(App):
        def __init__(self, ascii_mode: bool) -> None:
            super().__init__()
            self._ascii_mode = ascii_mode

        def compose(self) -> ComposeResult:
            yield Rail(entries=RAIL_ENTRIES_B94, active="workspace", ascii_mode=self._ascii_mode)

    async def _drive(ascii_mode: bool) -> tuple[str, str]:
        app = _RailHost(ascii_mode)
        async with app.run_test(size=(60, 24)) as pilot:
            await pilot.pause(0.05)
            item = app.query_one("#rail_item_checks", RailItem)
            return item.current_glyph, str(item.render())

    uni_glyph, uni_rendered = asyncio.run(_drive(False))
    asc_glyph, asc_rendered = asyncio.run(_drive(True))
    assert uni_glyph == "▪" and "▪" in uni_rendered, (uni_glyph, uni_rendered)
    assert asc_glyph == "C" and "C" in asc_rendered, (asc_glyph, asc_rendered)

    rail_src = (REPO_ROOT / "s19_app" / "tui" / "rail.py").read_text(encoding="utf-8")
    assert "\u2611" not in rail_src


# ---------------------------------------------------------------------------
# R-U2.31 — segment_split_view.py _state_text() 1-cell "!" prefixes
# ---------------------------------------------------------------------------


def _make_plan(
    *,
    conflicts: int = 0,
    guard: bool = False,
    span: int = 1024 * 1024,
    empty_files: int = 0,
) -> Plan:
    return Plan(
        files=[],
        map_blocks=[],
        band_lo=0,
        band_hi=span,
        packed=0,
        span=span,
        fill=0,
        conflicts=conflicts,
        empty_files=empty_files,
        address_preserving=True,
        nothing_selected=False,
        guard=guard,
    )


def test_r_u2_31_segment_split_state_text_uses_single_cell_bang() -> None:
    """R-U2.31/1: SplitJoinWindow._state_text() prefixes conflict, guard, and
    empty-file lines with 1-cell '!', preserves priority overlap, _armed=False/True,
    singular/plural empty files, S_WARN_B/S_DIM spans, and 0 U+26A0 in source."""
    win = SplitJoinWindow()
    win._armed = False

    # 1. Priority overlap: conflict wins over guard and empty_files (E3 R3).
    c_text, c_confirm = win._state_text(_make_plan(conflicts=4, guard=True, empty_files=2))
    assert c_text.plain == "! 4 B would clobber source — abort on export", c_text.plain
    assert c_confirm is False
    assert [(c_text.plain[s.start:s.end], s.style) for s in c_text.spans] == [
        (c_text.plain, S_WARN_B)
    ], c_text.spans

    # 2. Priority overlap: guard wins over empty_files, unarmed then armed.
    g_text, g_confirm = win._state_text(_make_plan(conflicts=0, guard=True, empty_files=2))
    assert g_text.plain == "! GUARD  1.00 MiB span — e will ask", g_text.plain
    assert g_confirm is True
    assert [(g_text.plain[s.start:s.end], s.style) for s in g_text.spans] == [
        ("! GUARD  1.00 MiB span", S_WARN_B),
        (" — e will ask", S_DIM),
    ]

    win._armed = True
    ga_text, ga_confirm = win._state_text(_make_plan(conflicts=0, guard=True, empty_files=0))
    assert ga_text.plain == "! GUARD  1.00 MiB span — e again to confirm", ga_text.plain
    assert ga_confirm is True
    assert [(ga_text.plain[s.start:s.end], s.style) for s in ga_text.spans] == [
        ("! GUARD  1.00 MiB span", S_WARN_B),
        (" — e again to confirm", S_DIM),
    ]

    # 3. Empty files: singular vs plural, unarmed & armed.
    win._armed = False
    e1_text, e1_confirm = win._state_text(_make_plan(empty_files=1))
    assert e1_text.plain == "! 1 empty file — 0 B of source — e will ask", e1_text.plain
    assert e1_confirm is True
    assert [(e1_text.plain[s.start:s.end], s.style) for s in e1_text.spans] == [
        ("! 1 empty file — 0 B of source", S_WARN_B),
        (" — e will ask", S_DIM),
    ]

    e2_text, e2_confirm = win._state_text(_make_plan(empty_files=2))
    assert e2_text.plain == "! 2 empty files — 0 B of source — e will ask", e2_text.plain
    assert e2_confirm is True

    win._armed = True
    e2a_text, e2a_confirm = win._state_text(_make_plan(empty_files=2))
    assert e2a_text.plain == "! 2 empty files — 0 B of source — e again to confirm", e2a_text.plain
    assert e2a_confirm is True

    # 4. Clean ready branch.
    r_text, r_confirm = win._state_text(_make_plan())
    assert r_text.plain == "ready — e exports", r_text.plain
    assert r_confirm is False

    seg_src = (REPO_ROOT / "s19_app" / "tui" / "segment_split_view.py").read_text(encoding="utf-8")
    assert "\u26a0" not in seg_src


# ---------------------------------------------------------------------------
# R-U2.32 — flow_report_service.py _STATUS_GLYPH[BLOCK_STATUS_ERROR] == "✗"
# ---------------------------------------------------------------------------


def test_r_u2_32_flow_report_error_glyph_is_single_cell_ballot_x() -> None:
    """R-U2.32/1: Full 5-key _STATUS_GLYPH maps BLOCK_STATUS_ERROR to '✗' (U+2717),
    matches flow_screens._BLOCK_STATUS_GLYPH, shares object identity with
    flow_fused_report_service._STATUS_GLYPH, renders '✗ error' in Markdown and HTML
    with 0 U+2716, and leaves 0 U+2716 in flow_report_service.py."""
    assert _STATUS_GLYPH == {
        BLOCK_STATUS_OK: "●",
        BLOCK_STATUS_NOTICES: "◈",
        BLOCK_STATUS_ERROR: "✗",
        BLOCK_STATUS_SKIPPED: "○",
        BLOCK_STATUS_WAITING: "◌",
    }
    assert _STATUS_GLYPH[BLOCK_STATUS_ERROR] == flow_screens_mod._BLOCK_STATUS_GLYPH[BLOCK_STATUS_ERROR]
    assert fused_rpt_mod._STATUS_GLYPH is flow_rpt_mod._STATUS_GLYPH

    state = FlowReportState(
        flow_name="test_flow",
        block_results=[
            BlockResult(index=0, kind="source", status=BLOCK_STATUS_ERROR, summary="missing image")
        ],
        aborted=True,
    )
    ts = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    md = compose_flow_report(state, ts)
    html_out = compose_flow_report_html(state, ts)

    assert "| 1 | SOURCE | ✗ error | missing image |" in md, md
    assert '<td><span class="pill pill-err">✗ error</span></td>' in html_out, html_out
    assert "\u2716" not in md and "\u2716" not in html_out

    rpt_src = INC6_LF_FILE.read_text(encoding="utf-8")
    assert "\u2716" not in rpt_src


# ---------------------------------------------------------------------------
# R-U2.33 — Pure EOLs, test_id_registry >= 419, and repo-wide tui_lint 0E/0W
# ---------------------------------------------------------------------------


def test_r_u2_33_repo_wide_tui_lint_strict_zero_and_eols() -> None:
    """R-U2.33/1: Unconditional pure CRLF/LF and test_id_registry >= 419 checks,
    followed by repo-wide tui_lint --strict s19_app/tui == 0 errors, 0 warnings."""
    # 1. Single consistent EOLs (unconditional, CI-portable; Batch D Inc 3 R-BD.9b).
    for path in INC6_CRLF_FILES:
        assert _has_single_consistent_eol(path), f"Expected single consistent EOL on {path}"
    if sys.platform != "win32":
        assert _has_pure_lf(INC6_LF_FILE), f"Expected pure LF on {INC6_LF_FILE}"
    else:
        assert _has_single_consistent_eol(INC6_LF_FILE), f"Mixed EOLs on {INC6_LF_FILE}"

    # 2. test_id_registry tracks the new Inc 6 test module (unconditional).
    reg_tree = ast.parse((REPO_ROOT / "tests" / "test_id_registry.py").read_text(encoding="utf-8"))
    expected_val = None
    for node in reg_tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "EXPECTED_SCANNED_TEST_FILES":
                    expected_val = ast.literal_eval(node.value)
    assert isinstance(expected_val, int) and expected_val >= 419, expected_val

    # 3. Repo-wide tui_lint --strict s19_app/tui == 0 errors, 0 warnings (E3 R4).
    if TUI_LINT.is_file():
        proc_strict = subprocess.run(
            [sys.executable, str(TUI_LINT), "--strict", str(REPO_ROOT / "s19_app" / "tui")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_strict.returncode == 0, proc_strict.stdout + proc_strict.stderr

        proc_json = subprocess.run(
            [sys.executable, str(TUI_LINT), "--json", str(REPO_ROOT / "s19_app" / "tui")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_json.returncode == 0, proc_json.stdout + proc_json.stderr
        payload = json.loads(proc_json.stdout)
        assert payload == {"errors": 0, "warnings": 0, "findings": []}, payload
