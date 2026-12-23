"""Mutation runner for TUI Design 0.8.0 Batch 3, increment 4 (R-TB3.12..15)."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]

MUTANTS: list[tuple[str, str, str, str, str]] = [
    (
        "R-TB3.12/1",
        "s19_app/tui/screens_directionb/cdfx_import.py",
        '        if self._status_filter != "all":\n            matched = [\n                it\n                for it in matched\n                if str(getattr(it, "status", "") or "") == self._status_filter\n            ]',
        "        if False:\n            matched = []",
        "test_r_tb3_12_cdfx_primary_cta_more_status_pills_and_limits_bounds",
    ),
    (
        "R-TB3.12/2",
        "s19_app/tui/screens_directionb/cdfx_import.py",
        '            if cat != "ASCII" and (lo_val is not None or hi_val is not None):\n                lo_s = f"{lo_val:g}" if lo_val is not None else "-inf"\n                hi_s = f"{hi_val:g}" if hi_val is not None else "+inf"\n                out.append(f"[{lo_s}..{hi_s}] ", style=LABEL)',
        "            if False:\n                pass",
        "test_r_tb3_12_cdfx_primary_cta_more_status_pills_and_limits_bounds",
    ),
    (
        "R-TB3.12/3",
        "s19_app/tui/screens_directionb/cdfx_import.py",
        "            width = self._panel_width or self.size.width or 120\n            show_sec = width >= _CDFX_IMPORT_COMPACT_SPLIT_COLS",
        "            width = self._panel_width or self.size.width or 120\n            show_sec = True",
        "test_r_tb3_12_cdfx_primary_cta_more_status_pills_and_limits_bounds",
    ),
    (
        "R-TB3.12/4",
        "s19_app/tui/app/patch.py",
        "        limits_map = self._extract_a2l_limits_map(a2l_data)",
        "        limits_map = {}",
        "test_r_tb3_12_cdfx_primary_cta_more_status_pills_and_limits_bounds",
    ),
    (
        "R-TB3.12/5",
        "s19_app/tui/screens_directionb/cdfx_import.py",
        '            self._category_filter != "all"\n            or self._status_filter != "all"\n            or bool(self._search_query.strip())',
        '            self._category_filter != "all"\n            or bool(self._search_query.strip())',
        "test_r_tb3_12_cdfx_primary_cta_more_status_pills_and_limits_bounds",
    ),
    (
        "R-TB3.12/6",
        "s19_app/tui/screens_directionb/cdfx_import.py",
        "                    pos = max(0, min(12, int(round(((scalar_num - lo_val) / (hi_val - lo_val)) * 12))))",
        "                    pos = 6",
        "test_r_tb3_12_cdfx_primary_cta_more_status_pills_and_limits_bounds",
    ),
    (
        "R-TB3.12/7",
        "s19_app/tui/screens_directionb/cdfx_import.py",
        '            if cat != "ASCII" and (lo_val is not None or hi_val is not None):',
        "            if lo_val is not None or hi_val is not None:",
        "test_r_tb3_12_cdfx_primary_cta_more_status_pills_and_limits_bounds",
    ),
    (
        "R-TB3.13/1",
        "s19_app/tui/screens_directionb/cdfx_import.py",
        '        self.set_class(width < _CDFX_IMPORT_COMPACT_SPLIT_COLS, "-compact-split")',
        '        self.set_class(False, "-compact-split")',
        "test_r_tb3_13_cdfx_responsive_split_caps_and_async_import",
    ),
    (
        "R-TB3.13/2",
        "s19_app/tui/app/patch.py",
        "                doc, plan = await asyncio.to_thread(_load_and_reconcile)",
        "                doc, plan = _load_and_reconcile()",
        "test_r_tb3_13_cdfx_responsive_split_caps_and_async_import",
    ),
    (
        "R-TB3.13/3",
        "s19_app/tui/app/patch.py",
        "            if (\n                not panel.is_mounted\n                or panel._load_seq != seq\n                or self.current_a2l_data is not a2l_data\n            ):\n                return",
        "            if not panel.is_mounted:\n                return",
        "test_r_tb3_13_cdfx_responsive_split_caps_and_async_import",
    ),
    (
        "R-TB3.13/4",
        "s19_app/tui/app/patch.py",
        '                    panel.set_status(f"CDFX load failed: {type(exc).__name__}", "error")',
        '                    panel.set_status(f"CDFX load failed: {type(exc).__name__}: {exc}", "error")',
        "test_r_tb3_13_cdfx_responsive_split_caps_and_async_import",
    ),
    (
        "R-TB3.13/5",
        "s19_app/tui/app/patch.py",
        "                if (\n                    panel.is_mounted\n                    and panel._load_seq == seq\n                    and self.current_a2l_data is a2l_data\n                ):",
        "                if panel.is_mounted and panel._load_seq == seq:",
        "test_r_tb3_13_cdfx_responsive_split_caps_and_async_import",
    ),
    (
        "R-TB3.14/1",
        "s19_app/tui/screens_directionb/cdfx_export_modal.py",
        '        self.query_one("#cdfx_exp_dialog").set_class(\n            width < _CDFX_EXP_COMPACT_COLS, "-compact"\n        )',
        '        self.query_one("#cdfx_exp_dialog").set_class(\n            False, "-compact"\n        )',
        "test_r_tb3_14_cdfx_export_modal_compact_stack_keys_and_keybar",
    ),
    (
        "R-TB3.14/2",
        "s19_app/tui/screens_directionb/cdfx_export_modal.py",
        '    def action_toggle_changed(self) -> None:\n        """Direct `c` key toggling Changed-only filter (suppressed in text inputs)."""\n        if isinstance(self.focused, Input):\n            return\n        self._toggle_changed()',
        '    def action_toggle_changed(self) -> None:\n        """Direct `c` key toggling Changed-only filter (mutated: no input guard)."""\n        self._toggle_changed()',
        "test_r_tb3_14_cdfx_export_modal_compact_stack_keys_and_keybar",
    ),
    (
        "R-TB3.14/3",
        "s19_app/tui/screens_directionb/cdfx_export_modal.py",
        '        if not self.query_one("#cdfx_exp_write_btn", Button).disabled:\n            self._perform_write()',
        "        return",
        "test_r_tb3_14_cdfx_export_modal_compact_stack_keys_and_keybar",
    ),
    (
        "R-TB3.15/1",
        "s19_app/tui/styles.tcss",
        "#cdfx_exp_funnel_scroll:focus,\n#cdfx_exp_json_scroll:focus {\n    background: $rule;\n    border-left: none;\n    outline-left: thick $accent-calm;\n}",
        "/* mutated: modal scroll focus dropped */",
        "test_r_tb3_15_cdfx_scroll_accent_focus_and_zero_hex",
    ),
    (
        "R-TB3.15/2",
        "s19_app/tui/styles.tcss",
        "#cdfx_exp_opts Button.cdfx-exp-chip.-on:focus,\n#cdfx_exp_footer Button.cdfx-exp-foot-btn.-primary:focus {\n    background: $fg-base;\n    color: $bg-base;\n    text-style: bold underline;\n}",
        "/* mutated: modal accent focus dropped */",
        "test_r_tb3_15_cdfx_scroll_accent_focus_and_zero_hex",
    ),
    (
        "R-TB3.15/3",
        "s19_app/tui/styles.tcss",
        "#cdfx_exp_keybar.modal-keybar {\n    height: 1;\n    width: 100%;\n    background: $bg-base;",
        "#cdfx_exp_keybar.modal-keybar {\n    height: 1;\n    width: 100%;\n    background: #223050;",
        "test_r_tb3_15_cdfx_scroll_accent_focus_and_zero_hex",
    ),
]


def _run_one(work: Path, rel_path: str, old: str, new: str, node: str) -> tuple[str, str]:
    target = work / rel_path
    src = target.read_text(encoding="utf-8")
    if old not in src:
        return "ANCHOR-MISSING", f"anchor not found in {rel_path}"
    target.write_text(src.replace(old, new, 1), encoding="utf-8")
    try:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(work)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["DISPLAY"] = ""
        env["WAYLAND_DISPLAY"] = ""
        for k in ("NO_COLOR", "CI"):
            env.pop(k, None)
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                f"{work / 'tests' / 'test_tui_b3_compare_reports.py'}::{node}",
            ],
            cwd=str(work),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        tail = [ln for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if ln.strip()]
        summary = tail[-1] if tail else ""
        if proc.returncode != 0:
            return "KILLED", summary
        return "SURVIVED", summary
    except subprocess.TimeoutExpired:
        return "TIMEOUT", "timed out after 120s"
    finally:
        target.write_text(src, encoding="utf-8")


def main() -> int:
    out_path = Path(sys.argv[1])
    lines = [f"mutant-run: {len(MUTANTS)} mutant(s)"]
    failed = False
    with tempfile.TemporaryDirectory(prefix="b3_inc4_mut_") as tmp_str:
        work = Path(tmp_str) / "repo"
        shutil.copytree(
            REPO,
            work,
            ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", ".dev-flow"),
        )
        for name, rel_path, old, new, node in MUTANTS:
            verdict, detail = _run_one(work, rel_path, old, new, node)
            lines.append(f"{name}: {verdict}")
            if detail:
                lines.append(f"    {detail}")
            lines.append("")
            if verdict != "KILLED":
                failed = True
    out_path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
