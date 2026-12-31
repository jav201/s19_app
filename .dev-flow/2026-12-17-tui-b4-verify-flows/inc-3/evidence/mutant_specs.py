"""Auditable behavioral mutant catalog and runner for Batch 4, Increment 3 (R-TB4.9..12)."""
from __future__ import annotations

import concurrent.futures
import os
import pathlib
import shutil
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[4]
OUT = REPO / ".dev-flow/2026-12-17-tui-b4-verify-flows/inc-3/evidence/mutants.txt"

# (mutant_id, rel_path, original_snippet, substituted_snippet, pytest_k_expr)
MUTANTS: list[tuple[str, str, str, str, str]] = [
    ("R-TB4.9/1", "s19_app/tui/app/issues_checks.py",
     "is_current = self._change_service.checks_view_is_current()",
     "is_current = self._change_service.check_run_is_current()",
     "test_r_tb4_9"),
    ("R-TB4.9/2", "s19_app/tui/app/issues_checks.py",
     "rows = self._change_service.checks_view_display_rows()",
     "rows = self._change_service.check_display_rows()",
     "test_r_tb4_9"),
    ("R-TB4.9/3", "s19_app/tui/app/issues_checks.py",
     "aggregates = self._change_service.checks_view_aggregates()",
     "aggregates = self._change_service.check_aggregates()",
     "test_r_tb4_9"),
    ("R-TB4.9/4", "s19_app/tui/checks_view.py",
     'yield Static(safe_text(linkage), classes="check-linkage")',
     'yield Static(linkage, classes="check-linkage")',
     "test_r_tb4_9"),
    ("R-TB4.10/1", "s19_app/render/hexview.py",
     "if interior_width < HEX_8_MIN_INTERIOR_COLS:",
     "if interior_width < HEX_8_MIN_INTERIOR_COLS - 1:",
     "test_r_tb4_10"),
    ("R-TB4.10/2", "s19_app/render/hexview.py",
     "bytes_per_row if bytes_per_row in (HEX_WIDTH_NARROW, HEX_WIDTH_COMPACT) else 0",
     "bytes_per_row if bytes_per_row == HEX_WIDTH_COMPACT else 0",
     "test_r_tb4_10"),
    ("R-TB4.10/3", "s19_app/tui/app/issues_checks.py",
     "context_rows = max(0, min(6, ((inner_h - rows_per_16) // 2) // rows_per_16))",
     "context_rows = 6",
     "test_r_tb4_10"),
    ("R-TB4.10/4", "s19_app/tui/checks_view.py",
     "wide = cols_w >= _CHECKS_WIDE_MIN_COLS",
     "wide = cols_w >= 999",
     "test_r_tb4_10"),
    ("R-TB4.10/5", "s19_app/tui/checks_view.py",
     'cols.toggle_class("checks-peek-open")',
     "pass",
     "test_r_tb4_10"),
    ("R-TB4.10/6", "s19_app/tui/checks_view.py",
     'if key in ("up", "down", "j", "k"):',
     'if key in ("up", "down", "j"):',
     "test_r_tb4_10"),
    ("R-TB4.10/7", "s19_app/tui/checks_view.py",
     "        self.post_message(self.Selected(self.address))\n\n    def on_key",
     "        pass\n\n    def on_key",
     "test_r_tb4_10"),
    ("R-TB4.10/8", "s19_app/tui/checks_view.py",
     'if key in ("up", "down", "j", "k"):',
     'if key in ("j", "k"):',
     "test_r_tb4_10"),
    ("R-TB4.10/9", "s19_app/tui/checks_view.py",
     "sig = (cols_w, pane_inner_w, pane_inner_h)",
     "sig = (cols_w, pane_inner_w, 0)",
     "test_r_tb4_10"),
    ("R-TB4.10/10", "s19_app/tui/checks_view.py",
     'self.border_subtitle = "i: peek · g: hex" if (compact and self._has_rows) else "grouped"',
     'self.border_subtitle = "i: peek · g: hex" if (compact and any(isinstance(c, CheckRow) for c in self.children)) else "grouped"',
     "test_r_tb4_10"),
    ("R-TB4.10/11", "s19_app/tui/checks_view.py",
     "                if not has_first_row:\n                    self._selected_address = _valid_address(row.address)\n                    has_first_row = True",
     "                self._selected_address = _valid_address(row.address)\n                has_first_row = True",
     "test_r_tb4_10"),
    ("R-TB4.11/1", "s19_app/tui/app/issues_checks.py",
     '            if cols is not None:\n                cols.add_class("checks-pane-collapsed")',
     "            if cols is not None:\n                pass",
     "test_r_tb4_11"),
    ("R-TB4.11/2", "s19_app/tui/checks_view.py",
     'self.post_message(self.OpenScreenRequested("check_editor"))',
     "pass",
     "test_r_tb4_11"),
    ("R-TB4.11/3", "s19_app/tui/app/issues_checks.py",
     'if event.screen_key not in ("check_editor", "patch"):\n            return',
     "pass",
     "test_r_tb4_11"),
    ("R-TB4.11/4", "s19_app/tui/checks_view.py",
     'if not body.has_class("width-compact") or cols.has_class("checks-pane-collapsed"):',
     'if not body.has_class("width-compact"):',
     "test_r_tb4_11"),
    ("R-TB4.12/1", "s19_app/tui/checks_view.py",
     "if type(value) is int and 0 <= value <= 0xFFFFFFFF:",
     "if isinstance(value, int):",
     "test_r_tb4_12"),
    ("R-TB4.12/2", "s19_app/tui/app/issues_checks.py",
     'self._record_nav_origin("checks")',
     "pass",
     "test_r_tb4_12"),
    ("R-TB4.12/3", "s19_app/tui/app/issues_checks.py",
     '    def on_grouped_checks_panel_jump_to_address_requested(\n        self, event: GroupedChecksPanel.JumpToAddressRequested\n    ) -> None:\n        """Jump from Checks to Workspace hex focused on ``event.address`` (R-TB4.12)."""\n        event.stop()\n        if len(self.screen_stack) > 1:\n            return',
     '    def on_grouped_checks_panel_jump_to_address_requested(\n        self, event: GroupedChecksPanel.JumpToAddressRequested\n    ) -> None:\n        """Jump from Checks to Workspace hex focused on ``event.address`` (R-TB4.12)."""\n        event.stop()',
     "test_r_tb4_12"),
    ("R-TB4.12/4", "s19_app/tui/app/issues_checks.py",
     '        if self.current_file is None:\n            self.set_status("Checks: load a firmware image before jumping to hex.")\n            return',
     "        if False:\n            return",
     "test_r_tb4_12"),
]


def main() -> int:
    scratch_root = pathlib.Path(os.environ.get("S19_MUTANT_TMP", os.environ.get("TMPDIR", "/tmp"))) / "mut-inc3-v2"
    scratch_root.mkdir(parents=True, exist_ok=True)

    def run_one(spec: tuple[str, str, str, str, str]) -> tuple[str, str, str]:
        mid, rel, old, new, kexpr = spec
        work = scratch_root / mid.replace("/", "_").replace(".", "_")
        if work.exists():
            shutil.rmtree(work)
        shutil.copytree(REPO / "s19_app", work / "s19_app", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for name in ("tests", "pyproject.toml"):
            os.symlink(REPO / name, work / name)
        target = work / rel
        src = target.read_text(encoding="utf-8")
        if old not in src:
            return (mid, "ANCHOR-MISSING", f"snippet not found in {rel}")
        target.write_text(src.replace(old, new, 1), encoding="utf-8")
        env = dict(os.environ)
        env["PYTHONPATH"] = str(work)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["DISPLAY"] = ""
        env["WAYLAND_DISPLAY"] = ""
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider",
             "tests/test_tui_b4_verify_flows.py", "-k", kexpr],
            cwd=str(work), env=env, capture_output=True, text=True, check=False,
        )
        shutil.rmtree(work, ignore_errors=True)
        tail = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()][-1] if proc.stdout.strip() else f"rc={proc.returncode}"
        status = "KILLED" if proc.returncode != 0 else "SURVIVED"
        return (mid, status, tail)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(run_one, MUTANTS))

    lines = [f"mutant-run: {len(results)} mutant(s)"]
    for mid, st, detail in results:
        lines.append(f"{mid}: {st}")
        lines.append(f"    {detail}")
        lines.append("")
    OUT.write_text("\n".join(lines), encoding="utf-8")
    killed = sum(1 for _, st, _ in results if st == "KILLED")
    print(f"MUTANTS: {killed}/{len(results)} KILLED")
    for mid, st, detail in results:
        if st != "KILLED":
            print(f"  NON-KILL {mid}: {st} ({detail})")
    return 0 if killed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
