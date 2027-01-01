"""Acceptance tests for Batch A Inc 1 (`2026-12-10-hygiene-debt-cleanup`).

Covers strict EARS requirements ``R-HYG.1`` through ``R-HYG.6`` (`US-HYG-1`).
"""

from __future__ import annotations

import ast
import asyncio
import re
import subprocess
import sys
from pathlib import Path

from textual.app import ComposeResult
from textual.screen import ModalScreen
from textual.widgets import Button, Input

from s19_app.tui.app import S19TuiApp
from s19_app.tui.app.core import RAIL_ENTRIES_B94
from s19_app.tui.app.project_load import _SESSION_SNAPSHOT_NAMES
from s19_app.tui.os_clipboard_input import OsClipboardInput
from s19_app.tui.screens_directionb.memory_map import MemoryMapPanel, RegionRow
from s19_app.tui.window_help import WINDOW_KEYS

REPO_ROOT = Path(__file__).resolve().parents[1]
TUI_LINT = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"

_REWRITTEN_CANON_IDS = (
    "R-NAV-N1.5",
    "R-NAV-N1.10",
    "R-CDFX-EXP.2",
    "R-CDFX-EXP.7",
    "R-CDFX-EXP.9",
    "R-CDFX-EXP.10",
    "R-CDFX-EXP.11",
    "R-CDFX-EXP.12",
    "R-CDFX-EXP.13",
    "R-CDFX-EXP.14",
    "R-CDFX-EXP.15",
    "R-CDFX-EXP.16",
    "R-CDFX-EXP.17",
    "R-CDFX-EXP.18",
)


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


class _OverlayProbeModal(ModalScreen[None]):
    """Minimal modal screen used to test owning-screen focus isolation (R-HYG.5)."""

    def compose(self) -> ComposeResult:
        yield Button("Close probe", id="probe_modal_btn")

    def on_mount(self) -> None:
        self.query_one("#probe_modal_btn", Button).focus()


# ---------------------------------------------------------------------------
# R-HYG.1 — Strict EARS canon compliance across REQUIREMENTS.md
# ---------------------------------------------------------------------------


def test_r_hyg_1_requirements_canon_zero_offenders() -> None:
    """R-HYG.1/1: all 14 rewritten prior-batch rows and the entire REQUIREMENTS.md
    canon satisfy R-DOC-CANON.2, .3, .4, and .11 with 0 offenders."""
    from tests import test_requirements_canon as canon_mod

    text = canon_mod.canon_text()
    parsed = canon_mod.parse_canon(text)
    rows = parsed.rows
    assert len(rows) >= canon_mod.MIN_ROWS

    by_id = {r.id: r for r in rows}
    missing = [rid for rid in _REWRITTEN_CANON_IDS if rid not in by_id]
    assert not missing, f"missing rewritten canon IDs: {missing}"

    bad_open: list[str] = []
    bad_shall: list[str] = []
    bad_shape: list[str] = []
    for r in rows:
        if r.cells != 3 or r.form not in canon_mod.FORMS:
            bad_shape.append(f"line {r.line} {r.id}: cells={r.cells} form={r.form!r}")
        opening = canon_mod.OPENING.get(r.form)
        if opening is not None and not opening.match(r.sentence):
            bad_open.append(f"line {r.line} {r.id} ({r.form}): {r.sentence[:70]!r}")
        shalls = len(re.findall(r"\bshall\b", r.sentence))
        if shalls != 1:
            bad_shall.append(f"line {r.line} {r.id}: shalls={shalls}")

    assert not bad_shape, bad_shape[:10]
    assert not bad_open, f"R-DOC-CANON.3 offenders ({len(bad_open)}): {bad_open[:10]}"
    assert not bad_shall, f"R-DOC-CANON.4 offenders ({len(bad_shall)}): {bad_shall[:10]}"


# ---------------------------------------------------------------------------
# R-HYG.2 — Full Cal Compare reset & session census classification
# ---------------------------------------------------------------------------


def test_r_hyg_2_full_cal_reset_and_census_classification(tmp_path: Path, monkeypatch) -> None:
    """R-HYG.2/1: class-level default is None, _SESSION_SNAPSHOT_NAMES tracks
    _full_cal_compare_last_result, SNAPSHOT_EXCLUSIONS classifies _n1_open_group,
    0 unclassified census names, and project load-over resets seeded state."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    from tests import test_b100_session_reset as sr

    assert hasattr(S19TuiApp, "_full_cal_compare_last_result")
    assert S19TuiApp._full_cal_compare_last_result is None
    assert "_full_cal_compare_last_result" in _SESSION_SNAPSHOT_NAMES
    assert "_n1_open_group" in sr.SNAPSHOT_EXCLUSIONS
    assert sr.SNAPSHOT_EXCLUSIONS["_n1_open_group"].strip()

    census = sr._source_census()
    covered = set(_SESSION_SNAPSHOT_NAMES) | set(sr.SNAPSHOT_EXCLUSIONS)
    unclassified = census - covered
    assert not unclassified, f"unclassified census names: {sorted(unclassified)}"
    assert census - sr._CENSUS_AT_12B_BASE == {"_quit_pending", "theme"}, sorted(
        census - sr._CENSUS_AT_12B_BASE
    )

    cold_dir = tmp_path / "cold"
    over_dir = tmp_path / "over"
    sr._seed_project_p2(sr._workarea(cold_dir))
    sr._seed_project_p1(sr._workarea(over_dir))
    sr._seed_project_p2(sr._workarea(over_dir))

    async def _drive() -> tuple[dict, dict, object]:
        cold_app = S19TuiApp(base_dir=cold_dir)
        assert cold_app._full_cal_compare_last_result is None
        async with cold_app.run_test() as pilot:
            await pilot.pause()
            cold_app._handle_load_project(sr.P2_NAME)
            await sr._flush(pilot)
            cold_snap = cold_app._session_snapshot()

        over_app = S19TuiApp(base_dir=over_dir)
        async with over_app.run_test() as pilot:
            await pilot.pause()
            over_app._handle_load_project(sr.P1_NAME)
            await sr._flush(pilot)
            sr._seed_p1_derived_state(over_app, sr._workarea(over_dir))
            over_app._full_cal_compare_last_result = ("p1-full-cal-compare", 99)
            over_app._handle_load_project(sr.P2_NAME)
            await sr._flush(pilot)
            leaked = over_app._full_cal_compare_last_result
            over_snap = over_app._session_snapshot()
        return cold_snap, over_snap, leaked

    cold_snap, over_snap, leaked = asyncio.run(_drive())
    assert leaked is None, f"LEAK _full_cal_compare_last_result={leaked!r}"
    assert cold_snap["_full_cal_compare_last_result"] is None
    assert over_snap["_full_cal_compare_last_result"] is None


# ---------------------------------------------------------------------------
# R-HYG.3 — Patch Editor V2 base inputs upgraded to OsClipboardInput
# ---------------------------------------------------------------------------


def test_r_hyg_3_patch_v2_base_inputs_are_os_clipboard_with_ctrl_a(
    tmp_path: Path, monkeypatch
) -> None:
    """R-HYG.3/1: #v2_inp_dec, #v2_inp_hex, #v2_inp_utf are live OsClipboardInput
    widgets supporting Ctrl+A select-all, and repository AST census has Input == 0."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    from tests.test_b103_clipboard_core import OS_CLIPBOARD_BOXES, _census_text_box_constructions
    from tests.test_patch_v2_workbench import _ascii_def, _make_def, _mem
    import struct
    from s19_app.tui.screens_directionb.patch_editor.sheet import StagingSheet

    counts = _census_text_box_constructions()
    assert counts["Input"] == 0, counts
    assert counts["OsClipboardInput"] == OS_CLIPBOARD_BOXES, counts

    async def _drive() -> dict[str, tuple[bool, bool, bool, str, str]]:
        app = S19TuiApp(base_dir=tmp_path)
        results: dict[str, tuple[bool, bool, bool, str, str]] = {}
        d_num = _make_def()
        d_txt = _ascii_def()
        img: dict[int, int] = {}
        img.update(_mem(0x14, struct.pack("<H", 34719)))
        img.update(_mem(0x100, b"SERIAL=0000\x00\x00\x00\x00\x00"))
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            sheet = app.query_one("#patch_sheet", StagingSheet)
            sheet.show_page(
                ["VALUE_0002", "ASCII_0001"],
                {"VALUE_0002": d_num, "ASCII_0001": d_txt},
                {},
                img,
            )
            await pilot.pause()
            # Row 0 (numeric): #v2_inp_dec and #v2_inp_hex are enabled.
            for wid in ("v2_inp_dec", "v2_inp_hex"):
                inp = sheet.query_one(f"#{wid}", Input)
                inp.focus()
                await pilot.pause()
                inp.cursor_position = 1
                await pilot.press("ctrl+a")
                await pilot.pause()
                results[wid] = (
                    isinstance(inp, OsClipboardInput),
                    inp.compact,
                    app.focused is inp,
                    inp.value,
                    inp.selected_text,
                )
            # Row 1 (ASCII): #v2_inp_utf is enabled.
            sheet.action_move(1)
            await pilot.pause()
            inp = sheet.query_one("#v2_inp_utf", Input)
            inp.focus()
            await pilot.pause()
            inp.cursor_position = 1
            await pilot.press("ctrl+a")
            await pilot.pause()
            results["v2_inp_utf"] = (
                isinstance(inp, OsClipboardInput),
                inp.compact,
                app.focused is inp,
                inp.value,
                inp.selected_text,
            )
        return results

    res = asyncio.run(_drive())
    for wid, (is_os, is_compact, focused_ok, val, selected) in res.items():
        assert is_os, f"#{wid} is not OsClipboardInput"
        assert is_compact, f"#{wid} lost compact=True"
        assert focused_ok, f"#{wid} failed to receive live focus"
        assert val, f"#{wid} had empty live value"
        assert selected == val, f"#{wid} Ctrl+A selected {selected!r}, want {val!r}"


# ---------------------------------------------------------------------------
# R-HYG.4 — 1-cell '✓' glyph in core.py RAIL_ENTRIES_B94 & tui_lint clean
# ---------------------------------------------------------------------------


def test_r_hyg_4_core_rail_glyph_single_cell_and_tui_lint_clean() -> None:
    """R-HYG.4/1: RAIL_ENTRIES_B94 check_editor uses 1-cell '✓' (U+2713) with
    ASCII fallback 'K', EXPECTED_RAIL matches, and tui_lint passes on core.py."""
    from tests.test_tui_directionb import EXPECTED_RAIL

    by_key = {entry.key: entry for entry in RAIL_ENTRIES_B94}
    ce = by_key["check_editor"]
    assert ce.glyph == "✓", f"expected U+2713 '✓', got {ce.glyph!r}"
    assert ce.ascii_glyph == "K", ce
    assert ce.label == "Check Editor", ce
    assert len(RAIL_ENTRIES_B94) == 12

    expected_by_key = {k: (g, a) for k, g, a in EXPECTED_RAIL}
    assert expected_by_key["check_editor"] == ("✓", "K")

    if TUI_LINT.is_file():
        proc = subprocess.run(
            [
                sys.executable,
                str(TUI_LINT),
                "--strict",
                str(REPO_ROOT / "s19_app/tui/app/core.py"),
                str(REPO_ROOT / "s19_app/tui/styles.tcss"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"tui_lint failed on core.py:\n{proc.stdout}\n{proc.stderr}"


# ---------------------------------------------------------------------------
# R-HYG.5 — MemoryMapPanel._apply_auto_selection targets owning screen
# ---------------------------------------------------------------------------


def test_r_hyg_5_memory_map_auto_select_focuses_owning_screen_under_modal(
    tmp_path: Path, monkeypatch
) -> None:
    """R-HYG.5/1 (E3 F4): when a ModalScreen overlays visible #screen_map and
    default_screen.focused is off the row, _apply_auto_selection sets focus on
    default_screen without stealing modal focus, and dismissing the modal lands
    live keyboard focus on the auto-selected RegionRow (down walks next row)."""
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    from tests.test_b100_focus import CASE02_DIR, _flush, _wait_for

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("4")
            await _flush(pilot)
            app.load_selected_file(CASE02_DIR / "firmware.s19")
            await _wait_for(
                pilot,
                lambda: len(list(app.query_one("#memory_map_panel", MemoryMapPanel).query(RegionRow))) >= 2,
                "MemoryMapPanel to render at least 2 RegionRow widgets",
            )
            await _flush(pilot, 6)

            panel = app.query_one("#memory_map_panel", MemoryMapPanel)
            rows = list(panel.query(RegionRow))
            expected_row = rows[0]

            # E3 F4 non-vacuity precondition: move owning screen focus OFF row0.
            app.default_screen.set_focus(panel)
            await pilot.pause()
            assert app.default_screen.focused is panel
            assert app.default_screen.focused is not expected_row

            modal = _OverlayProbeModal()
            app.push_screen(modal)
            await pilot.pause()
            await pilot.pause()
            modal_btn = modal.query_one("#probe_modal_btn", Button)
            assert app.screen is modal
            assert app.focused is modal_btn

            # Simulate load completion auto-selection arriving while modal is still open.
            panel._apply_auto_selection(None, False, panel._render_generation)
            await pilot.pause()

            modal_focus_while_open = app.focused
            default_focus_while_open = app.default_screen.focused

            # Dismiss modal — owning screen must immediately expose expected_row.
            app.pop_screen()
            await pilot.pause()
            await pilot.pause()

            focus_after_pop = app.focused
            first_start = getattr(focus_after_pop, "region_start", None)

            await pilot.press("down")
            await pilot.pause()
            await pilot.pause()
            focus_after_down = app.focused
            second_start = getattr(focus_after_down, "region_start", None)

            # Arm (b) — deterministic pre-layout 0x0 _rehome_focus_after_load clobber
            # recovery (M5b): reset map to empty, rebuild rows, and trigger
            # _rehome_focus_after_load immediately when _apply_auto_selection focuses
            # the freshly mounted 0x0 RegionRow before layout paints its geometry.
            panel.render_ranges([], [], [], [], [])
            await _flush(pilot, 4)

            rehomed_mid_layout = False
            orig_auto = panel._apply_auto_selection

            def _hooked_auto(prev, retry=False, gen=None):
                nonlocal rehomed_mid_layout
                orig_auto(prev, retry, gen)
                cur = app.default_screen.focused
                if isinstance(cur, RegionRow) and cur.region.area <= 0:
                    app._rehome_focus_after_load()
                    rehomed_mid_layout = app.default_screen.focused is panel

            panel._apply_auto_selection = _hooked_auto
            try:
                app.update_memory_map()
                for _ in range(12):
                    await pilot.pause()
            finally:
                panel._apply_auto_selection = orig_auto

            focus_after_rehome_race = app.focused

            return {
                "modal_btn_preserved": modal_focus_while_open is modal_btn,
                "default_row_set_under_modal": default_focus_while_open is expected_row,
                "focus_after_pop_is_expected": focus_after_pop is expected_row,
                "down_walked_next_row": (
                    isinstance(focus_after_down, RegionRow)
                    and first_start is not None
                    and second_start is not None
                    and second_start > first_start
                ),
                "rehomed_mid_layout": rehomed_mid_layout,
                "recovered_after_rehome_race": (
                    isinstance(focus_after_rehome_race, RegionRow)
                    and focus_after_rehome_race.region.area > 0
                ),
            }

    out = asyncio.run(_drive())
    assert out["modal_btn_preserved"], out
    assert out["default_row_set_under_modal"], out
    assert out["focus_after_pop_is_expected"], out
    assert out["down_walked_next_row"], out
    assert out["rehomed_mid_layout"], out
    assert out["recovered_after_rehome_race"], out


# ---------------------------------------------------------------------------
# R-HYG.6 — Law guards, C-7 purity, zero new core.py self.* attrs, tui_lint 0E/0W
# ---------------------------------------------------------------------------


def test_r_hyg_6_law_guards_zero_tui_lint_and_frozen_surfaces() -> None:
    """R-HYG.6/1: frozen surfaces preserved, sheet.py C-7 & zero-hex pure,
    single _reset_project_session caller, 0 new self.* attrs in core.py, and
    tui_lint --strict exits 0 across all 4 modified source files."""
    # Frozen surfaces & exact AST parity against base main @ c55c1b2e2 (E5 M-2)
    assert S19TuiApp.ENABLE_COMMAND_PALETTE is True
    assert set(WINDOW_KEYS) == set(S19TuiApp.SCREEN_CONTAINER_IDS) | {"split_join"}
    assert len(S19TuiApp.SCREEN_CONTAINER_IDS) == 12

    base_core = subprocess.check_output(
        ["git", "show", "c55c1b2e2:s19_app/tui/app/core.py"],
        cwd=str(REPO_ROOT),
        text=True,
    )
    cur_core = (REPO_ROOT / "s19_app/tui/app/core.py").read_text(encoding="utf-8")

    def _class_attr_dump(src: str, attr_name: str) -> str:
        tree = ast.parse(src)
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == "S19TuiApp":
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign):
                        for tgt in stmt.targets:
                            if isinstance(tgt, ast.Name) and tgt.id == attr_name:
                                return ast.dump(stmt.value)
                    elif isinstance(stmt, ast.AnnAssign):
                        if isinstance(stmt.target, ast.Name) and stmt.target.id == attr_name and stmt.value is not None:
                            return ast.dump(stmt.value)
        raise AssertionError(f"S19TuiApp.{attr_name} not found")

    for frozen_attr in ("BINDINGS", "SCREEN_CONTAINER_IDS", "_FOCUS_TARGETS"):
        assert _class_attr_dump(cur_core, frozen_attr) == _class_attr_dump(
            base_core, frozen_attr
        ), f"frozen S19TuiApp.{frozen_attr} changed"

    # Zero new self.* attribute assignments in core.py relative to main @ c55c1b2e2 (E3 F1;
    # B1 Inc 1 R-TB1.1 / E3 F-5 admits Textual's active `theme` reactive in core.py).
    added_core_attrs = _self_attr_assignments(cur_core) - _self_attr_assignments(base_core)
    assert added_core_attrs <= {"theme"}, f"new self.* assignments in core.py: {sorted(added_core_attrs - {'theme'})}"

    # sheet.py C-7 (absolute s19_app.*, relative, and plain imports) & zero raw #RRGGBB purity (E5 M-2)
    sheet_src = (REPO_ROOT / "s19_app/tui/screens_directionb/patch_editor/sheet.py").read_text(
        encoding="utf-8"
    )
    sheet_tree = ast.parse(sheet_src)
    forbidden_roots = ("services", "app")
    for node in ast.walk(sheet_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("s19_app."):
                    parts = alias.name.split(".")
                    assert not any(p in forbidden_roots for p in parts), alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if node.level > 0 or mod.startswith("s19_app"):
                parts = [p for p in mod.split(".") if p]
                assert not any(p in forbidden_roots for p in parts), f"level={node.level} mod={mod!r}"
                if node.level > 0:
                    for alias in node.names:
                        assert alias.name not in forbidden_roots, f"relative import of {alias.name!r}"
    raw_hex = re.findall(r"#[0-9a-fA-F]{6}\b", sheet_src)
    assert raw_hex == [], f"raw hex literals in sheet.py: {raw_hex}"

    # Single _reset_project_session caller across s19_app/
    callers: list[str] = []
    for py_path in sorted((REPO_ROOT / "s19_app").rglob("*.py")):
        tree = ast.parse(py_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                for sub in ast.walk(node):
                    if (
                        isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Attribute)
                        and sub.func.attr == "_reset_project_session"
                    ):
                        callers.append(f"{py_path.relative_to(REPO_ROOT).as_posix()}:{node.name}")
    assert callers == ["s19_app/tui/app/project_load.py:_install_prepared_project"], callers

    # tui_lint --strict exits 0 across all 4 modified source files (CI-safe guard per E5 M-1)
    if TUI_LINT.is_file():
        target_files = [
            str(REPO_ROOT / "s19_app/tui/app/project_load.py"),
            str(REPO_ROOT / "s19_app/tui/app/core.py"),
            str(REPO_ROOT / "s19_app/tui/screens_directionb/patch_editor/sheet.py"),
            str(REPO_ROOT / "s19_app/tui/screens_directionb/memory_map.py"),
            str(REPO_ROOT / "s19_app/tui/styles.tcss"),
        ]
        proc = subprocess.run(
            [sys.executable, str(TUI_LINT), "--strict", *target_files],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"tui_lint --strict failed:\n{proc.stdout}\n{proc.stderr}"
