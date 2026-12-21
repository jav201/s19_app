"""8-mutant battery for Variant F inc-2 (R-PF2-001..R-PF2-008) executed in an isolated temp clone."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


REPO = Path(__file__).resolve().parents[4]
OUT = Path(__file__).resolve().parent / "mutants.txt"

MUTANTS = (
    (
        "R-PF2-001",
        "s19_app/tui/screens_directionb/patch_editor/layout.py",
        'with Container(id="patch_workspace_split"):',
        'with Container(id="patch_workspace_split_broken"):',
        "tests/test_patch_f_inc2.py::test_pf2_001_workspace_split_default_stack_and_height",
    ),
    (
        "R-PF2-002",
        "s19_app/tui/styles.tcss",
        "#patch_editor_panel #patch_workspace_split.-drawer-open StagingSheet > #v2_right_pane {\n    display: none;\n}",
        "#patch_editor_panel #patch_workspace_split.-drawer-open StagingSheet > #v2_right_pane {\n    display: block;\n}",
        "tests/test_patch_f_inc2.py::test_pf2_002_right_drawer_geometry_zero_overflow_and_lands_in_title",
    ),
    (
        "R-PF2-003",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        'if self.has_class("-overlay-open"):\n                self._show_tab("patch_tab_script")\n            raw_panes',
        'if False and self.has_class("-overlay-open"):\n                self._show_tab("patch_tab_script")\n            raw_panes',
        "tests/test_patch_f_inc2.py::test_pf2_003_focus_overlay_geometry_focus_rehome_and_mode_switches",
    ),
    (
        "R-PF2-004",
        "s19_app/tui/styles.tcss",
        "#patch_editor_panel #patch_workspace_split {\n    height: 1fr;\n    width: 100%;\n    layout: vertical;\n    min-height: 18;\n}",
        "#patch_editor_panel #patch_workspace_split {\n    height: 1fr;\n    width: 100%;\n    layout: vertical;\n    min-height: 18;\n}\n#patch_editor_panel.-compact-height #patch_inspector {\n    height: 3;\n}",
        "tests/test_patch_f_inc2.py::test_pf2_004_default_script_tab_keeps_6_row_ledger_and_sheet_height",
    ),
    (
        "R-PF2-005",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        "if self._raw_target_active() and (\n            self._has_a2l_loaded() or not self._is_workbench_drawer_or_overlay_open()\n        ):",
        "if self._raw_target_active():",
        "tests/test_patch_f_inc2.py::test_pf2_005_breadcrumb_escape_priority_click_return_and_narrow_drawer_tabs",
    ),
    (
        "R-PF2-006",
        "s19_app/tui/screens_directionb/patch_editor/entries.py",
        "per_row = self._live_strip_bytes()",
        "per_row = self._widths().strip_bytes",
        "tests/test_patch_f_inc2.py::test_pf2_006_inspector_zero_scroll_adaptive_card_and_ledger_protection",
    ),
    (
        "R-PF2-007",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        '"Validate" if self._drawer_compact else "Validate & Refresh"',
        '"Validate & Refresh"',
        "tests/test_patch_f_inc2.py::test_pf2_007_json_drawer_dom_parents_verdict_scope_zero_clip_and_height",
    ),
    (
        "R-PF2-008",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        'scrubbed = _matrix_scrub("" if raw is None else str(raw), max_cells=max(128, max_cells * 4))',
        'return "" if raw is None else str(raw)',
        "tests/test_patch_f_inc2.py::test_pf2_008_breadcrumb_hostile_symbol_and_address_scrub",
    ),
)


def main() -> int:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["DISPLAY"] = ""
    env["WAYLAND_DISPLAY"] = ""
    env.pop("NO_COLOR", None)
    lines = [f"mutant-run: {len(MUTANTS)} mutant(s)"]
    killed = 0
    with tempfile.TemporaryDirectory(prefix="mut-inc2-") as tmp:
        root = Path(tmp) / "repo"
        shutil.copytree(REPO / "s19_app", root / "s19_app")
        shutil.copytree(REPO / "tests", root / "tests")
        for fname in ("pyproject.toml", "pytest.ini", "setup.cfg"):
            src = REPO / fname
            if src.exists():
                shutil.copy2(src, root / fname)
        env["PYTHONPATH"] = str(root)
        for req_id, rel_path, old, new, target in MUTANTS:
            fpath = root / rel_path
            orig = fpath.read_text(encoding="utf-8")
            assert old in orig, f"{req_id}: target snippet missing in {rel_path}"
            fpath.write_text(orig.replace(old, new, 1), encoding="utf-8")
            try:
                proc = subprocess.run(
                    [sys.executable, "-m", "pytest", target, "-q", "--tb=no", "--no-header"],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=90,
                )
            finally:
                fpath.write_text(orig, encoding="utf-8")
            status = "KILLED" if proc.returncode != 0 else "SURVIVED"
            if status == "KILLED":
                killed += 1
            summary = next(
                (ln.strip() for ln in reversed(proc.stdout.splitlines()) if ln.strip()),
                f"rc={proc.returncode}",
            )
            lines.append(f"{req_id}: {status}")
            lines.append(f"    {summary}")
            lines.append("")
            print(f"{req_id}: {status} ({summary})", flush=True)
    OUT.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    print(f"TOTAL: {killed}/{len(MUTANTS)} KILLED")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
