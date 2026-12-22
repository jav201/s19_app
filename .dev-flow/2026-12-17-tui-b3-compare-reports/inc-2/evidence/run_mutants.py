"""Mutation runner for TUI Design 0.8.0 Batch 3, increment 2 (R-TB3.4..7)."""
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
        "R-TB3.4/1",
        "s19_app/tui/styles.tcss",
        "#ab_diff_panel #diff_select_a,\n#ab_diff_panel #diff_select_b {\n    width: 24;\n    min-width: 16;\n    max-width: 28;\n}",
        "/* mutated: select widths dropped */",
        "test_r_tb3_4_ab_diff_selects_inputs_and_xwide_run_list",
    ),
    (
        "R-TB3.4/2",
        "s19_app/tui/styles.tcss",
        "#ab_diff_panel #diff_path_a,\n#ab_diff_panel #diff_path_b,\n#ab_diff_panel #diff_report_dest {\n    width: 1fr;\n    min-width: 12;\n    max-width: 72;\n}",
        "/* mutated: path/dest 1fr and cap dropped */",
        "test_r_tb3_4_ab_diff_selects_inputs_and_xwide_run_list",
    ),
    (
        "R-TB3.4/3",
        "s19_app/tui/screens_directionb/ab_diff.py",
        "        self.set_class(\n            regime == self._REGIME_WIDE and width >= _DIFF_XWIDE_MIN,\n            self._XWIDE_CLASS,\n        )",
        "        self.set_class(False, self._XWIDE_CLASS)",
        "test_r_tb3_4_ab_diff_selects_inputs_and_xwide_run_list",
    ),
    (
        "R-TB3.5/1",
        "s19_app/tui/screens_directionb/ab_diff.py",
        '        self.query_one("#diff_hex_a", Static).update(\n            _highlight_diff_hex_text("Image A", header, text_a, start, end, hl_style)\n        )',
        '        self.query_one("#diff_hex_a", Static).update(f"Image A — {header}\\n{text_a}")',
        "test_r_tb3_5_ab_diff_hex_window_diff_byte_highlights",
    ),
    (
        "R-TB3.5/2",
        "s19_app/tui/screens_directionb/ab_diff.py",
        "                        text.stylize(style, hex_pos, hex_pos + 2)\n                        text.stylize(style, asc_pos, asc_pos + 1)",
        "                        text.stylize(style, hex_pos, hex_pos + 2)",
        "test_r_tb3_5_ab_diff_hex_window_diff_byte_highlights",
    ),
    (
        "R-TB3.6/1",
        "s19_app/tui/screens_directionb/full_cal_compare.py",
        '            chip.label = f"{base_lbl} {counts[fkey]}"\n            chip.set_class(fkey == self._active_filter, "chip-selected")\n            chip.refresh(layout=True)',
        '            chip.label = Text(f"{base_lbl} {counts[fkey]}")\n            chip.set_class(fkey == self._active_filter, "chip-selected")',
        "test_r_tb3_6_full_cal_live_chips_export_visibility_and_caps",
    ),
    (
        "R-TB3.6/2",
        "s19_app/tui/styles.tcss",
        "#full_cal_compare_panel .fcc-chip.chip-selected:focus,\n#full_cal_compare_panel .fcc-btn.-primary:focus,\n#full_cal_compare_panel .fcc-btn.-ok:focus {\n    background: $fg-base;\n    color: $bg-base;\n    text-style: bold underline;\n}",
        "/* mutated: accented focus dropped */",
        "test_r_tb3_6_full_cal_live_chips_export_visibility_and_caps",
    ),
    (
        "R-TB3.6/3",
        "s19_app/tui/styles.tcss",
        "#full_cal_compare_panel .fcc-filter-row {\n    margin-top: 0;\n    margin-bottom: 0;\n    overflow-x: auto;\n    scrollbar-size-horizontal: 0;\n}",
        "#full_cal_compare_panel .fcc-filter-row {\n    margin-top: 0;\n    margin-bottom: 0;\n}",
        "test_r_tb3_6_full_cal_live_chips_export_visibility_and_caps",
    ),
    (
        "R-TB3.7/1",
        "s19_app/tui/screens_directionb/full_cal_compare.py",
        '            dest_val = self.query_one("#fcc_report_dest", OsClipboardInput).value.strip() or None\n            self.post_message(self.ReportRequested(dest_input=dest_val))',
        "            self.post_message(self.ReportRequested())",
        "test_r_tb3_7_full_cal_no_project_dest_and_async_workers",
    ),
    (
        "R-TB3.7/2",
        "s19_app/tui/app/checks_diff.py",
        "                result = await asyncio.to_thread(\n                    compare_full_calibration_sets,\n                    spec_a,\n                    spec_b,\n                    base_dir=base_dir,\n                )",
        "                result = compare_full_calibration_sets(spec_a, spec_b, base_dir=base_dir)",
        "test_r_tb3_7_full_cal_no_project_dest_and_async_workers",
    ),
    (
        "R-TB3.7/3",
        "s19_app/tui/app/checks_diff.py",
        "            except Exception:\n                try:\n                    Path(md_out.path).unlink(missing_ok=True)\n                except OSError:\n                    pass\n                raise",
        "            except Exception:\n                raise",
        "test_r_tb3_7_full_cal_no_project_dest_and_async_workers",
    ),
    (
        "R-TB3.7/4",
        "s19_app/tui/screens_directionb/ab_diff.py",
        "        self._compare_seq += 1\n        self._has_result = False",
        "        self._has_result = False",
        "test_r_tb3_7_full_cal_no_project_dest_and_async_workers",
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
    with tempfile.TemporaryDirectory(prefix="b3_inc2_mut_") as tmp_str:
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
