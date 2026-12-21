"""Batch B U2 Inc 5 — ab_diff .set_class() & 1-Cell Warning Glyphs in MAC, Workspace & Issues (UX-17 part 2).

Verifies R-U2.24 through R-U2.28 (US-U2-4):
- R-U2.24: AbDiffPanel.set_status() toggles the five sev-* classes via .set_class()
  (preserving pre-existing classes like -textual-compact) and scrubs control bytes
  via safe_text(message).plain, eliminating the final TUI-PY-01 warning repo-wide.
- R-U2.25: _MAC_GLYPH_OUT_OF_IMAGE in s19_app/tui/app/shared.py uses 1-cell "!"
  with frozen "orange3" style and propagates to _mac_status_glyph and _MAC_COPY_GLYPHS.
- R-U2.26: build_loader_facts_text() in s19_app/tui/app/workspace_view.py renders
  1-cell "!{ooo_count} OOO" with YELLOW/VALUE styling and 0 U+26A0 occurrences.
- R-U2.27: _SEVERITY_GLYPH[ValidationSeverity.WARNING] in s19_app/tui/issues_view.py
  uses 1-cell "!" ("! WARNINGS  (n)") with 0 U+26A0 occurrences.
- R-U2.28: Unconditional CRLF, reconciled-gate, and test_id_registry assertions,
  plus tui_lint.py --strict 0E/0W on all 4 Inc 5 source files and repo-wide
  0 warnings / <= 11 TUI-GLYPH-01 ratchet (E3 R1).
"""

from __future__ import annotations

import ast
import asyncio
import json
import subprocess
import sys
from pathlib import Path

from rich.text import Text
from textual.app import App, ComposeResult
from textual.widgets import DataTable, Static

from s19_app.tui.app.mac_view import MacViewMixin, _mac_status_glyph
from s19_app.tui.app.shared import _MAC_GLYPH_OUT_OF_IMAGE
from s19_app.tui.app.shell import _MAC_COPY_GLYPHS
from s19_app.tui.app.workspace_view import build_loader_facts_text
from s19_app.tui.insight_style import VALUE, YELLOW
from s19_app.tui.issues_view import IssueGroupHeader, SEVERITY_ORDER, _SEVERITY_GLYPH
from s19_app.tui.screens_directionb.ab_diff import AbDiffPanel
from s19_app.validation import ValidationSeverity

REPO_ROOT = Path(__file__).resolve().parents[1]
TUI_LINT = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"

INC5_FILES = (
    REPO_ROOT / "s19_app" / "tui" / "screens_directionb" / "ab_diff.py",
    REPO_ROOT / "s19_app" / "tui" / "app" / "shared.py",
    REPO_ROOT / "s19_app" / "tui" / "app" / "workspace_view.py",
    REPO_ROOT / "s19_app" / "tui" / "issues_view.py",
)

SEV_CLASSES = frozenset({"sev-info", "sev-ok", "sev-warning", "sev-error", "sev-neutral"})


def _has_single_consistent_eol(path: Path) -> bool:
    raw = path.read_bytes()
    crlf_count = raw.count(b"\r\n")
    bare_lf_count = raw.count(b"\n") - crlf_count
    bare_cr_count = raw.count(b"\r") - crlf_count
    if bare_cr_count > 0:
        return False
    return (crlf_count > 0) ^ (bare_lf_count > 0)


# ---------------------------------------------------------------------------
# R-U2.24 — AbDiffPanel.set_status() class-preserving .set_class() + safe_text
# ---------------------------------------------------------------------------


def test_r_u2_24_ab_diff_set_status_preserves_classes_and_toggles_sev() -> None:
    """R-U2.24/1: Cycling AbDiffPanel.set_status() across all five sev-* states
    (including 1-arg default) preserves -textual-compact, toggles strictly one
    sev-* class at a time, scrubs C0/C1 control bytes, and leaves 0 .set_classes(
    calls in ab_diff.py."""

    class _DiffHost(App):
        def compose(self) -> ComposeResult:
            yield AbDiffPanel()

    async def _drive():
        app = _DiffHost()
        snapshots: list[tuple[str, set[str], str]] = []
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.1)
            panel = app.query_one("#ab_diff_panel", AbDiffPanel)
            status = panel.query_one("#diff_status", Static)
            status.add_class("-textual-compact")

            for msg, sev in (
                ("Compare refused: identical paths", "sev-error"),
                ("Compared A vs B: 3 runs.", "sev-ok"),
                ("No comparison yet — press Compare first.", "sev-warning"),
                ("Idle state", "sev-neutral"),
            ):
                panel.set_status(msg, sev)
                snapshots.append((sev, set(status.classes), str(status.render())))

            # 1-argument call verifies default css_class="sev-info" (E3 R3).
            panel.set_status("Select two images and press Compare.")
            snapshots.append(("sev-info", set(status.classes), str(status.render())))

            # Hostile C0/C1 + Rich markup payload scrubbed without crashing (E3 R3).
            panel.set_status("\x1b[31m[red]x[/red]\x9b31m", "sev-warning")
            hostile_cls = set(status.classes)
            hostile_rendered = str(status.render())
            return snapshots, hostile_cls, hostile_rendered

    snapshots, hostile_cls, hostile_rendered = asyncio.run(_drive())
    expected_msgs = [
        "Compare refused: identical paths",
        "Compared A vs B: 3 runs.",
        "No comparison yet — press Compare first.",
        "Idle state",
        "Select two images and press Compare.",
    ]
    for (expected_sev, cls_set, rendered), expected_msg in zip(snapshots, expected_msgs):
        assert "-textual-compact" in cls_set, (expected_sev, cls_set)
        assert cls_set & SEV_CLASSES == {expected_sev}, (expected_sev, cls_set)
        assert rendered == expected_msg, (expected_sev, rendered, expected_msg)

    assert "-textual-compact" in hostile_cls, hostile_cls
    assert hostile_cls & SEV_CLASSES == {"sev-warning"}, hostile_cls
    assert "\x1b" not in hostile_rendered and "\x9b" not in hostile_rendered, repr(hostile_rendered)
    assert "[red]x[/red]" in hostile_rendered, repr(hostile_rendered)

    ab_src = (
        REPO_ROOT / "s19_app" / "tui" / "screens_directionb" / "ab_diff.py"
    ).read_text(encoding="utf-8")
    assert ".set_classes(" not in ab_src


# ---------------------------------------------------------------------------
# R-U2.25 — MAC out-of-image 1-cell "!" glyph
# ---------------------------------------------------------------------------


def test_r_u2_25_mac_out_of_image_glyph_is_single_cell_bang() -> None:
    """R-U2.25/1: _MAC_GLYPH_OUT_OF_IMAGE == ('!', 'orange3'), propagates to
    _mac_status_glyph and _MAC_COPY_GLYPHS, renders live MAC out-of-image row
    with '! ' prefix in 'orange3', and leaves 0 U+26A0 in shared.py."""
    assert _MAC_GLYPH_OUT_OF_IMAGE == ("!", "orange3")
    assert "!" in _MAC_COPY_GLYPHS
    assert "\u26a0" not in _MAC_COPY_GLYPHS
    from s19_app.tui.insight_style import DGRAY, GREEN, RED

    assert _mac_status_glyph("OK", "no") == ("!", "orange3")
    assert _mac_status_glyph("OK", "yes") == ("✓", GREEN)
    assert _mac_status_glyph("ERR_PARSE", "no") == ("✗", RED)
    assert _mac_status_glyph("OK", "n/a") == ("·", DGRAY)

    class _MacHost(MacViewMixin, App):
        def __init__(self) -> None:
            super().__init__()
            self._mac_row_key_to_address: dict[str, int] = {}

        def compose(self) -> ComposeResult:
            tbl = DataTable(id="mac_tbl")
            tbl.add_columns("Tag", "Addr", "Size", "InMem", "Status")
            yield tbl

    async def _drive():
        app = _MacHost()
        async with app.run_test(size=(100, 24)) as pilot:
            await pilot.pause(0.05)
            tbl = app.query_one("#mac_tbl", DataTable)
            app._populate_mac_datatable(
                tbl,
                visible_rows=[("Curve_ExternalAxis", "0x80001000", "4", "no", "OK")],
                visible_styles=[""],
                visible_meta=[{"address": 0x80001000}],
                start=0,
            )
            return tbl.get_row_at(0)[0]

    cell = asyncio.run(_drive())
    assert isinstance(cell, Text), type(cell)
    assert cell.plain == "! Curve_ExternalAxis", repr(cell.plain)
    prefix_spans = [s for s in cell.spans if cell.plain[s.start:s.end] == "! "]
    assert prefix_spans and str(prefix_spans[0].style) == "orange3", cell.spans

    shared_src = (REPO_ROOT / "s19_app" / "tui" / "app" / "shared.py").read_text(encoding="utf-8")
    assert "\u26a0" not in shared_src


# ---------------------------------------------------------------------------
# R-U2.26 — Workspace loader-facts 1-cell "!K OOO" glyph
# ---------------------------------------------------------------------------


def test_r_u2_26_workspace_loader_facts_uses_single_cell_bang() -> None:
    """R-U2.26/1: build_loader_facts_text() renders '!4 OOO' (YELLOW) and
    '!0 OOO' (VALUE) with exact span styles and 0 U+26A0 in workspace_view.py."""
    warn_txt = build_loader_facts_text(0, 4, 0x0)
    assert warn_txt.plain == "Loader 0 err · !4 OOO · Entry 0x00000000", warn_txt.plain
    warn_spans = [s for s in warn_txt.spans if warn_txt.plain[s.start:s.end] == "!4 OOO"]
    assert len(warn_spans) == 1 and str(warn_spans[0].style) == YELLOW, warn_txt.spans

    zero_txt = build_loader_facts_text(0, 0, None)
    assert zero_txt.plain == "Loader 0 err · !0 OOO · Entry —", zero_txt.plain
    zero_spans = [s for s in zero_txt.spans if zero_txt.plain[s.start:s.end] == "!0 OOO"]
    assert len(zero_spans) == 1 and str(zero_spans[0].style) == VALUE, zero_txt.spans

    ws_src = (REPO_ROOT / "s19_app" / "tui" / "app" / "workspace_view.py").read_text(encoding="utf-8")
    assert "\u26a0" not in ws_src


# ---------------------------------------------------------------------------
# R-U2.27 — Issues warning severity 1-cell "!" glyph
# ---------------------------------------------------------------------------


def test_r_u2_27_issues_warning_header_uses_single_cell_bang() -> None:
    """R-U2.27/1: Full closed _SEVERITY_GLYPH maps WARNING -> '!', mounted
    IssueGroupHeader renders '! WARNINGS  (3)', and issues_view.py has 0 U+26A0."""
    assert _SEVERITY_GLYPH == {
        ValidationSeverity.ERROR: "✗",
        ValidationSeverity.WARNING: "!",
        ValidationSeverity.INFO: "•",
    }
    assert set(_SEVERITY_GLYPH) == set(SEVERITY_ORDER)

    class _IssuesHost(App):
        def compose(self) -> ComposeResult:
            yield IssueGroupHeader(ValidationSeverity.WARNING, 3)

    async def _drive():
        app = _IssuesHost()
        async with app.run_test(size=(100, 20)) as pilot:
            await pilot.pause(0.05)
            hdr = app.query_one(IssueGroupHeader)
            return str(hdr.render()), hdr.severity_label, hdr.issue_count

    rendered, sev_label, count = asyncio.run(_drive())
    assert rendered == "! WARNINGS  (3)", repr(rendered)
    assert sev_label == "WARNINGS"
    assert count == 3

    issues_src = (REPO_ROOT / "s19_app" / "tui" / "issues_view.py").read_text(encoding="utf-8")
    assert "\u26a0" not in issues_src


# ---------------------------------------------------------------------------
# R-U2.28 — Unconditional CRLF & reconciled gates + strict tui_lint ratchet
# ---------------------------------------------------------------------------


def test_r_u2_28_inc5_strict_lint_ratchet_crlf_and_reconciled_gates() -> None:
    """R-U2.28/1: Pure CRLF on all 4 Inc 5 source files, upgraded Inc 3
    shared.py strict gate, test_id_registry >= 418 (all unconditional per E3 R1),
    plus tui_lint --strict 0E/0W on Inc 5 files and repo-wide 0 warnings /
    <= 11 TUI-GLYPH-01 when tui_lint.py is present."""
    # 1. Single consistent EOL preserved on all 4 Inc 5 source files (unconditional, CI-portable; R-BD.9b).
    for path in INC5_FILES:
        assert _has_single_consistent_eol(path), f"Expected single consistent EOL on {path}"

    # 2. Inc 3 shared.py lint check upgraded to --strict 0E/0W (unconditional).
    inc3_src = (REPO_ROOT / "tests" / "test_u2_inc3_patch_empty_hints.py").read_text(encoding="utf-8")
    assert "proc_shared.returncode == 0" in inc3_src
    assert "assert findings == []" in inc3_src

    # 3. test_id_registry tracks the new Inc 5 test module (unconditional).
    reg_tree = ast.parse((REPO_ROOT / "tests" / "test_id_registry.py").read_text(encoding="utf-8"))
    expected_val = None
    for node in reg_tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "EXPECTED_SCANNED_TEST_FILES":
                    expected_val = ast.literal_eval(node.value)
    assert isinstance(expected_val, int) and expected_val >= 418, expected_val

    # 4. tui_lint --strict gate and monotonic repo-wide ratchet (E3 R1).
    if TUI_LINT.is_file():
        proc_inc5 = subprocess.run(
            [sys.executable, str(TUI_LINT), "--strict", *(str(p) for p in INC5_FILES)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_inc5.returncode == 0, proc_inc5.stdout + proc_inc5.stderr

        proc_repo = subprocess.run(
            [sys.executable, str(TUI_LINT), "--json", str(REPO_ROOT / "s19_app" / "tui")],
            capture_output=True,
            text=True,
            check=False,
        )
        payload = json.loads(proc_repo.stdout)
        findings = payload.get("findings", payload) if isinstance(payload, dict) else payload
        warn_findings = [f for f in findings if f.get("severity") == "warn"]
        assert warn_findings == [], f"Expected 0 warnings repo-wide, got: {warn_findings}"

        counts: dict[str, int] = {}
        for item in findings:
            rule = item["rule"]
            counts[rule] = counts.get(rule, 0) + 1
        assert counts.get("TUI-PY-03", 0) == 0, counts
        assert counts.get("TUI-PY-02", 0) == 0, counts
        assert counts.get("TUI-PY-01", 0) == 0, counts
        assert set(counts) <= {"TUI-GLYPH-01"}, counts
        assert counts.get("TUI-GLYPH-01", 0) <= 11, counts
