"""Mutation runner for TUI Design 0.8.0 Batch 3, increment 5 (R-TB3.16..19)."""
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
        "R-TB3.16/1",
        "s19_app/tui/screens_directionb/report_hub.py",
        '        self.set_class(width < _REPORT_HUB_COMPACT_SPLIT_COLS, "-compact-split")',
        '        self.set_class(False, "-compact-split")',
        "test_r_tb3_16_reports_hub_responsive_columns_cta_and_caps",
    ),
    (
        "R-TB3.16/2",
        "s19_app/tui/styles.tcss",
        "#report_hub_panel .rpt-hub-catalog-pane {\n    min-width: 70;\n}",
        "/* mutated: catalog min-width dropped */",
        "test_r_tb3_16_reports_hub_responsive_columns_cta_and_caps",
    ),
    (
        "R-TB3.16/3",
        "s19_app/tui/styles.tcss",
        "#report_hub_panel #rpt_hub_dest {\n    min-width: 14;\n    max-width: 72;\n}",
        "/* mutated: dest max-width cap dropped */",
        "test_r_tb3_16_reports_hub_responsive_columns_cta_and_caps",
    ),
    (
        "R-TB3.16/4",
        "s19_app/tui/screens_directionb/report_hub.py",
        '                id="rpt_hub_gen_selected_button",\n                classes="rpt-hub-action-btn -primary",',
        '                id="rpt_hub_gen_selected_button",\n                classes="rpt-hub-action-btn",',
        "test_r_tb3_16_reports_hub_responsive_columns_cta_and_caps",
    ),
    (
        "R-TB3.16/5",
        "s19_app/tui/styles.tcss",
        "#report_hub_panel .rpt-hub-action-btn.-primary {\n    background: $accent-calm;\n    color: $bg-base;\n    text-style: bold;\n}",
        "/* mutated: primary unfocused fill dropped */",
        "test_r_tb3_16_reports_hub_responsive_columns_cta_and_caps",
    ),
    (
        "R-TB3.17/1",
        "s19_app/tui/styles.tcss",
        "#report_hub_panel #rpt_hub_recent {\n    width: auto;\n    min-width: 100%;\n    height: auto;\n    text-wrap: nowrap;\n}",
        "/* mutated: recent nowrap dropped */",
        "test_r_tb3_17_reports_hub_single_line_recents_dock_and_enter_open",
    ),
    (
        "R-TB3.17/2",
        "s19_app/tui/screens_directionb/report_hub.py",
        '        if event.key == "enter":\n            event.stop()\n            event.prevent_default()\n            idx = max(0, min(self._recent_index, len(visible) - 1))\n            self.post_message(self.OpenRecentRequested(visible[idx]))\n            return',
        '        if event.key == "enter":\n            return',
        "test_r_tb3_17_reports_hub_single_line_recents_dock_and_enter_open",
    ),
    (
        "R-TB3.17/3",
        "s19_app/tui/app/reports.py",
        '        if not name or "[" in name or any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in name):\n            return None',
        "        if not name:\n            return None",
        "test_r_tb3_17_reports_hub_single_line_recents_dock_and_enter_open",
    ),
    (
        "R-TB3.17/4",
        "s19_app/tui/app/reports.py",
        "        if self._is_reports_hub_symlink_or_reparse(path):\n            return None",
        "        if False:\n            return None",
        "test_r_tb3_17_reports_hub_single_line_recents_dock_and_enter_open",
    ),
    (
        "R-TB3.17/5",
        "s19_app/tui/app/reports.py",
        '        if not name or "[" in name or any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in name):',
        '        if not name or "[" in name or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):',
        "test_r_tb3_17_reports_hub_single_line_recents_dock_and_enter_open",
    ),
    (
        "R-TB3.18/1",
        "s19_app/tui/app/reports.py",
        "        if not path_obj.is_absolute():\n            return str(self.base_dir / path_obj)",
        "        if not path_obj.is_absolute():\n            return str(path_obj)",
        "test_r_tb3_18_reports_hub_base_dir_rel_dest_and_async_worker",
    ),
    (
        "R-TB3.18/2",
        "s19_app/tui/app/reports.py",
        "                if self._is_reports_hub_symlink_or_reparse(dest_path):",
        "                if False:",
        "test_r_tb3_18_reports_hub_base_dir_rel_dest_and_async_worker",
    ),
    (
        "R-TB3.18/3",
        "s19_app/tui/app/reports.py",
        "                outcome = await asyncio.to_thread(\n                    generate_selected_reports,\n                    snapshot,\n                    report_ids,\n                    fmt=fmt,\n                    dest_input=resolved_dest,\n                )",
        "                outcome = generate_selected_reports(\n                    snapshot,\n                    report_ids,\n                    fmt=fmt,\n                    dest_input=resolved_dest,\n                )",
        "test_r_tb3_18_reports_hub_base_dir_rel_dest_and_async_worker",
    ),
    (
        "R-TB3.18/4",
        "s19_app/tui/app/reports.py",
        "                    not panel.is_mounted\n                    or panel._gen_seq != seq\n                    or not self._reports_hub_is_visible()",
        "                    not panel.is_mounted\n                    or panel._gen_seq != seq",
        "test_r_tb3_18_reports_hub_base_dir_rel_dest_and_async_worker",
    ),
    (
        "R-TB3.18/5",
        "s19_app/tui/app/reports.py",
        '                    panel.set_status(\n                        f"Reports Hub failed: {type(exc).__name__}",\n                        "error",\n                    )',
        '                    panel.set_status(\n                        f"Reports Hub failed: {type(exc).__name__}: {exc}",\n                        "error",\n                    )',
        "test_r_tb3_18_reports_hub_base_dir_rel_dest_and_async_worker",
    ),
    (
        "R-TB3.18/6",
        "s19_app/tui/app/reports.py",
        '                if self._is_reports_hub_symlink_or_reparse(dest_path):\n                    if panel is not None:\n                        panel.invalidate_gen()\n                    self.workers.cancel_group(self, "reports_hub_gen")',
        '                if self._is_reports_hub_symlink_or_reparse(dest_path):\n                    pass',
        "test_r_tb3_18_reports_hub_base_dir_rel_dest_and_async_worker",
    ),
    (
        "R-TB3.18/7",
        "s19_app/tui/app/reports.py",
        "        if not _from_gen:\n            panel.invalidate_gen()",
        "        if False:\n            panel.invalidate_gen()",
        "test_r_tb3_18_reports_hub_base_dir_rel_dest_and_async_worker",
    ),
    (
        "R-TB3.19/1",
        "s19_app/tui/window_help.py",
        '    "patch_cdfx": (\n        KeyEntry("ctrl+e", owner="#cdfx_import_panel"),\n        KeyEntry("m", owner="#cdfx_import_panel"),\n        KeyEntry("ctrl+c", owner="#cdfx_import_panel"),\n    ),',
        '    "patch_cdfx": (),',
        "test_r_tb3_19_reports_hub_help_cdfx_keybar_focus_and_zero_hex",
    ),
    (
        "R-TB3.19/2",
        "s19_app/tui/styles.tcss",
        "#report_hub_panel .rpt-hub-detail-scroll:focus {\n    background: $odd-row;\n    outline-left: thick $accent-calm;\n}",
        "/* mutated: detail/recent scroll focus dropped */",
        "test_r_tb3_19_reports_hub_help_cdfx_keybar_focus_and_zero_hex",
    ),
    (
        "R-TB3.19/3",
        "s19_app/tui/styles.tcss",
        "#report_hub_panel .rpt-hub-action-btn.-primary {\n    background: $accent-calm;",
        "#report_hub_panel .rpt-hub-action-btn.-primary {\n    background: #223050;",
        "test_r_tb3_19_reports_hub_help_cdfx_keybar_focus_and_zero_hex",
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
        combined = proc.stdout + "\n" + proc.stderr
        if "ModuleNotFoundError" in combined or "ImportError" in combined or "INTERNALERROR" in combined:
            return "ERROR", summary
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
    mut_tmp = os.environ.get("S19_MUTANT_TMP") or None
    if mut_tmp:
        Path(mut_tmp).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="b3_inc5_mut_", dir=mut_tmp) as tmp_str:
        work = Path(tmp_str) / "repo"
        work.mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            REPO / "s19_app",
            work / "s19_app",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        (work / "tests").mkdir(parents=True, exist_ok=True)
        if (REPO / "tests" / "support").is_dir():
            shutil.copytree(
                REPO / "tests" / "support",
                work / "tests" / "support",
                ignore=shutil.ignore_patterns("__pycache__"),
            )
        for rel in (
            "pyproject.toml",
            "tests/__init__.py",
            "tests/conftest.py",
            "tests/test_tui_b3_compare_reports.py",
        ):
            src_f = REPO / rel
            if src_f.is_file():
                shutil.copy2(src_f, work / rel)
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
