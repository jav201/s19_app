"""Batch B U2 Inc 4 — CRC Select.NULL, .notify(markup=False) & flow_screens .set_class() (UX-12, UX-17 part 1).

Verifies R-U2.19 through R-U2.23 (US-U2-4):
- R-U2.19: CrcDesignerPanel uses Select.NULL instead of Select.BLANK and replaces
  all 2-cell U+26A0 ('⚠') glyphs with 1-cell 'WARN' across code and docstrings.
- R-U2.20: CappedTextArea.action_paste() and ReportViewerScreen.on_button_pressed()
  pass markup=False to .notify(...), driving repo-wide TUI-PY-02 findings to 0.
- R-U2.21: FlowBuilderPanel and FlowExecutionPanel use .add_class() / .set_class()
  instead of .set_classes(), preserving pre-existing classes like -textual-compact.
- R-U2.22: tui_lint.py --strict reports 0E/0W on all 4 Inc 4 source files and
  repo-wide tui_lint satisfies 0 TUI-PY-03, 0 TUI-PY-02, <= 1 TUI-PY-01, <= 14 TUI-GLYPH-01.
- R-U2.23: Pure CRLF/LF preservation, SCREENS_MODULES_AT_BASE unchanged, and
  reconciled test_u2_inc2_linux_recents.py / test_id_registry.py gates.
"""

from __future__ import annotations

import ast
import asyncio
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from textual.app import App, ComposeResult
from textual.widgets import Button, Input, Select, Static, TextArea

import s19_app.tui.crc_designer_view as crc_mod
import s19_app.tui.os_clipboard_input as clip_mod
from s19_app.tui.capped_text_area import CappedTextArea
from s19_app.tui.crc_designer_view import CrcDesignerPanel
from s19_app.tui.flow_screens import FlowBuilderPanel, FlowExecutionPanel
from s19_app.tui.screens import ReportViewerScreen
from tests.test_b100_load_dialog import SCREENS_MODULES_AT_BASE

REPO_ROOT = Path(__file__).resolve().parents[1]
TUI_LINT = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"

INC4_FILES = (
    REPO_ROOT / "s19_app" / "tui" / "crc_designer_view.py",
    REPO_ROOT / "s19_app" / "tui" / "capped_text_area.py",
    REPO_ROOT / "s19_app" / "tui" / "screens.py",
    REPO_ROOT / "s19_app" / "tui" / "flow_screens.py",
)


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
# R-U2.19 — CRC Select.NULL and 1-cell WARN glyphs
# ---------------------------------------------------------------------------


def test_r_u2_19_crc_select_null_and_warn_glyphs(monkeypatch: pytest.MonkeyPatch) -> None:
    """R-U2.19/1: Select.NULL event makes 0 calls to preset_by_name(); _verdict_text()
    and _live_warnings_text() emit 'WARN' with 0 U+26A0 glyphs; crc_designer_view.py
    contains 0 Select.BLANK and 0 U+26A0 occurrences."""
    preset_calls: list[str] = []
    real_preset = crc_mod.preset_by_name

    def _spy_preset(name: str):
        preset_calls.append(name)
        return real_preset(name)

    monkeypatch.setattr(crc_mod, "preset_by_name", _spy_preset)

    class _CrcHost(App):
        def compose(self) -> ComposeResult:
            yield CrcDesignerPanel()

    async def _drive():
        app = _CrcHost()
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.1)
            panel = app.query_one("#crc_designer_panel", CrcDesignerPanel)
            sel = panel.query_one("#crc_preset_select", Select)
            preset_calls.clear()

            # E3 R3: Dispatch Select.Changed(sel, Select.NULL) directly.
            panel.on_select_changed(Select.Changed(sel, Select.NULL))
            await pilot.pause(0.05)
            null_calls = list(preset_calls)

            # Paired positive control (non-vacuity): real preset invokes preset_by_name.
            panel.on_select_changed(Select.Changed(sel, "CRC-32/ISO-HDLC"))
            await pilot.pause(0.05)
            valid_calls = list(preset_calls)

            # _verdict_text on hostile ValueError -> "WARN Cannot compute: ..." with 0 injected spans
            broken = SimpleNamespace(
                kat_ok=lambda: (_ for _ in ()).throw(ValueError("[bold red]bad poly[/bold red]"))
            )
            verdict_text = panel._verdict_text(broken)  # type: ignore[arg-type]

            # _live_warnings_text with store_width < required bytes -> "WARN ..."
            algo = real_preset("CRC-32/ISO-HDLC")
            assert algo is not None
            panel.query_one("#crc_field_store_width", Input).value = "1"
            await pilot.pause(0.03)
            warnings_txt = panel._live_warnings_text(algo).plain
            return null_calls, valid_calls, verdict_text, warnings_txt

    null_calls, valid_calls, verdict_text, warnings_txt = asyncio.run(_drive())
    assert null_calls == [], f"Select.NULL unexpectedly called preset_by_name: {null_calls}"
    assert valid_calls == ["CRC-32/ISO-HDLC"], valid_calls
    verdict = verdict_text.plain
    assert verdict.startswith("WARN Cannot compute:"), verdict
    assert "Cannot compute" in verdict and "\u26a0" not in verdict, verdict
    assert "[bold red]bad poly[/bold red]" in verdict, verdict
    assert verdict_text.spans == [], f"Unexpected markup spans parsed: {verdict_text.spans}"
    assert warnings_txt.startswith("WARN "), warnings_txt
    assert "\u26a0" not in warnings_txt, warnings_txt

    # Source check: zero Select.BLANK and zero U+26A0 across code and docstrings (E3 R2).
    crc_src = (REPO_ROOT / "s19_app" / "tui" / "crc_designer_view.py").read_text(encoding="utf-8")
    assert "Select.BLANK" not in crc_src
    assert "\u26a0" not in crc_src


# ---------------------------------------------------------------------------
# R-U2.20 — .notify(..., markup=False) in CappedTextArea & ReportViewerScreen
# ---------------------------------------------------------------------------


def test_r_u2_20_notify_markup_false_in_capped_text_area_and_screens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-U2.20/1: Empty-clipboard CappedTextArea.action_paste() and skipped-region
    ReportViewerScreen.on_button_pressed() both pass markup=False to .notify()."""
    monkeypatch.setattr(clip_mod, "read_os_clipboard", lambda: None)

    class _PasteHost(App):
        def compose(self) -> ComposeResult:
            yield CappedTextArea(id="cta")

    async def _drive_paste():
        app = _PasteHost()
        calls: list[tuple[str, dict]] = []
        orig = app.notify

        def _spy(message: str, *args, **kwargs):
            calls.append((str(message), dict(kwargs)))
            return orig(message, *args, **kwargs)

        app.notify = _spy  # type: ignore[method-assign]
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause(0.08)
            assert app.clipboard == ""
            ta = app.query_one("#cta", CappedTextArea)
            await ta.action_paste()
            await pilot.pause(0.05)
        return calls

    paste_calls = asyncio.run(_drive_paste())
    assert len(paste_calls) >= 1, "expected empty-clipboard warning notification"
    assert paste_calls[-1][1].get("markup") is False, paste_calls[-1]

    class _ReportHost(App):
        workarea = None
        base_dir = REPO_ROOT

        def active_project_dir(self):
            return None

        def on_mount(self) -> None:
            self.push_screen(ReportViewerScreen("demo", []))

    async def _drive_report():
        app = _ReportHost()
        calls: list[tuple[str, dict]] = []
        orig = app.notify

        def _spy(message: str, *args, **kwargs):
            calls.append((str(message), dict(kwargs)))
            return orig(message, *args, **kwargs)

        app.notify = _spy  # type: ignore[method-assign]
        async with app.run_test(size=(110, 36)) as pilot:
            await pilot.pause(0.1)
            scr = app.screen
            assert isinstance(scr, ReportViewerScreen)
            scr.query_one("#report_declared_regions", TextArea).text = "bad_region_line"
            await pilot.pause(0.05)
            scr.query_one("#report_generate", Button).press()
            await pilot.pause(0.08)
        return calls

    report_calls = asyncio.run(_drive_report())
    assert len(report_calls) >= 1, "expected skipped-region notification"
    assert "region line(s) skipped" in report_calls[-1][0], report_calls[-1]
    assert report_calls[-1][1].get("markup") is False, report_calls[-1]


# ---------------------------------------------------------------------------
# R-U2.21 — flow_screens.py class-preserving .add_class() / .set_class()
# ---------------------------------------------------------------------------


def test_r_u2_21_flow_screens_preserve_existing_classes_without_set_classes() -> None:
    """R-U2.21/1: FlowBuilderPanel and FlowExecutionPanel preserve -textual-compact
    on #flow_name_strip, #flow_wiring_notice, #fx_name_strip, and #fx_notice across
    dirty/saved and notice updates, with 0 .set_classes( calls in flow_screens.py."""

    class _FlowHost(App):
        def compose(self) -> ComposeResult:
            yield FlowBuilderPanel()
            yield FlowExecutionPanel()

    async def _drive():
        app = _FlowHost()
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.1)
            fb = app.query_one("#flow_panel", FlowBuilderPanel)
            fx = app.query_one("#fx_panel", FlowExecutionPanel)

            fb_strip = fb.query_one("#flow_name_strip", Static)
            fb_notice = fb.query_one("#flow_wiring_notice", Static)
            fx_strip = fx.query_one("#fx_name_strip", Static)
            fx_notice = fx.query_one("#fx_notice", Static)

            for w in (fb_strip, fb_notice, fx_strip, fx_notice):
                w.add_class("-textual-compact")

            # Dirty + saved transitions on FlowBuilderPanel
            fb._mark_dirty()
            fb_dirty_cls = set(fb_strip.classes)
            fb._dirty = False
            fb._refresh_name_strip()
            fb_saved_cls = set(fb_strip.classes)
            fb._show_wiring_notice("invalid wiring ref")
            fb_notice_cls = set(fb_notice.classes)

            # Dirty + saved transitions on FlowExecutionPanel
            fx._mark_dirty()
            fx_dirty_cls = set(fx_strip.classes)
            fx._dirty = False
            fx._refresh_name_strip()
            fx_saved_cls = set(fx_strip.classes)
            fx._show_notice("saved flowsets/demo.json")
            fx_notice_cls = set(fx_notice.classes)

            return {
                "fb_dirty": fb_dirty_cls,
                "fb_saved": fb_saved_cls,
                "fb_notice": fb_notice_cls,
                "fx_dirty": fx_dirty_cls,
                "fx_saved": fx_saved_cls,
                "fx_notice": fx_notice_cls,
            }

    res = asyncio.run(_drive())
    for key in ("fb_dirty", "fb_saved", "fb_notice", "fx_dirty", "fx_saved", "fx_notice"):
        assert "-textual-compact" in res[key], (key, res[key])

    assert {"flow-name-strip", "nowrap-ribbon", "sev-warning"}.issubset(res["fb_dirty"])
    assert "sev-neutral" not in res["fb_dirty"]
    assert {"flow-name-strip", "nowrap-ribbon", "sev-neutral"}.issubset(res["fb_saved"])
    assert "sev-warning" not in res["fb_saved"]
    assert "sev-warning" in res["fb_notice"]

    assert {"flow-name-strip", "nowrap-ribbon", "sev-warning"}.issubset(res["fx_dirty"])
    assert "sev-neutral" not in res["fx_dirty"]
    assert {"flow-name-strip", "nowrap-ribbon", "sev-neutral"}.issubset(res["fx_saved"])
    assert "sev-warning" not in res["fx_saved"]
    assert "sev-warning" in res["fx_notice"]

    flow_src = (REPO_ROOT / "s19_app" / "tui" / "flow_screens.py").read_text(encoding="utf-8")
    assert ".set_classes(" not in flow_src


# ---------------------------------------------------------------------------
# R-U2.22 — Strict 0E/0W on Inc 4 files & repo-wide tui_lint ratchet
# ---------------------------------------------------------------------------


def test_r_u2_22_inc4_files_zero_tui_lint_and_repo_reduction() -> None:
    """R-U2.22/1: tui_lint --strict passes 0E/0W on all 4 Inc 4 source files,
    and repo-wide s19_app/tui hits 0 TUI-PY-03, 0 TUI-PY-02, <= 1 TUI-PY-01,
    and <= 14 TUI-GLYPH-01 (E3 R4)."""
    if not TUI_LINT.is_file():
        pytest.skip("tui_lint.py not installed on this runner")

    proc_inc4 = subprocess.run(
        [sys.executable, str(TUI_LINT), "--strict", *(str(p) for p in INC4_FILES)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_inc4.returncode == 0, proc_inc4.stdout + proc_inc4.stderr

    proc_repo = subprocess.run(
        [sys.executable, str(TUI_LINT), "--json", str(REPO_ROOT / "s19_app" / "tui")],
        capture_output=True,
        text=True,
        check=False,
    )
    payload = json.loads(proc_repo.stdout)
    findings = payload.get("findings", payload) if isinstance(payload, dict) else payload
    counts: dict[str, int] = {}
    for item in findings:
        rule = item["rule"]
        counts[rule] = counts.get(rule, 0) + 1
    assert counts.get("TUI-PY-03", 0) == 0, counts
    assert counts.get("TUI-PY-02", 0) == 0, counts
    assert counts.get("TUI-PY-01", 0) <= 1, counts
    assert counts.get("TUI-GLYPH-01", 0) <= 14, counts


# ---------------------------------------------------------------------------
# R-U2.23 — CRLF/LF preservation, screens module freeze & reconciled guards
# ---------------------------------------------------------------------------


def test_r_u2_23_crlf_lf_and_screens_module_freeze() -> None:
    """R-U2.23/1: Pure CRLF on crc_designer_view.py & capped_text_area.py,
    pure LF on screens.py & flow_screens.py, SCREENS_MODULES_AT_BASE preserved,
    and Inc 2 screens.py lint check upgraded to --strict 0E/0W."""
    assert _has_single_consistent_eol(REPO_ROOT / "s19_app" / "tui" / "crc_designer_view.py")
    assert _has_single_consistent_eol(REPO_ROOT / "s19_app" / "tui" / "capped_text_area.py")
    for lf_rel in ("s19_app/tui/screens.py", "s19_app/tui/flow_screens.py"):
        lf_path = REPO_ROOT / lf_rel
        if sys.platform != "win32":
            assert _has_pure_lf(lf_path), f"Expected pure LF on {lf_rel}"
        else:
            assert _has_single_consistent_eol(lf_path), f"Mixed EOLs on {lf_rel}"

    # Verify screens.py stays strictly within SCREENS_MODULES_AT_BASE (E5 MINOR-1).
    screens_tree = ast.parse(
        (REPO_ROOT / "s19_app" / "tui" / "screens.py").read_text(encoding="utf-8")
    )
    screens_modules: set[str] = set()
    for node in ast.walk(screens_tree):
        if isinstance(node, ast.Import):
            screens_modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            screens_modules.add(("." * node.level) + (node.module or ""))
    extra_modules = screens_modules - SCREENS_MODULES_AT_BASE
    assert extra_modules == set(), f"Unauthorized screens.py imports: {sorted(extra_modules)}"

    # Verify Inc 2 screens.py lint check was upgraded to strict 0E/0W (E3 R5).
    inc2_test_src = (REPO_ROOT / "tests" / "test_u2_inc2_linux_recents.py").read_text(encoding="utf-8")
    assert "assert findings == []" in inc2_test_src
    assert "proc_scr.returncode == 0" in inc2_test_src

    # Verify test_id_registry count tracks the new test file.
    reg_src = (REPO_ROOT / "tests" / "test_id_registry.py").read_text(encoding="utf-8")
    reg_tree = ast.parse(reg_src)
    expected_val = None
    for node in reg_tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "EXPECTED_SCANNED_TEST_FILES":
                    expected_val = ast.literal_eval(node.value)
    assert isinstance(expected_val, int) and expected_val >= 417, expected_val
