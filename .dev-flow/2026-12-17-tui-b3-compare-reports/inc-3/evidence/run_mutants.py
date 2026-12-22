"""Mutation runner for TUI Design 0.8.0 Batch 3, increment 3 (R-TB3.8..11)."""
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
        "R-TB3.8/1",
        "s19_app/tui/screens_directionb/a2l_compare.py",
        "    for addr in sorted_addrs[1:]:\n        if addr - raw_spans[-1][1] > _ECU_BANK_GAP_THRESHOLD:\n            raw_spans.append([addr, addr])",
        "    for addr in sorted_addrs[1:]:\n        if False:\n            raw_spans.append([addr, addr])",
        "test_r_tb3_8_u3_bank_clustered_ecu_minimap_and_nav",
    ),
    (
        "R-TB3.8/2",
        "s19_app/tui/screens_directionb/a2l_compare.py",
        '    if base < 0x10000000 or 0x80000000 <= base <= 0xAFFFFFFF:\n        return "FLASH"',
        '    if base < 0x10000000:\n        return "FLASH"',
        "test_r_tb3_8_u3_bank_clustered_ecu_minimap_and_nav",
    ),
    (
        "R-TB3.8/3",
        "s19_app/tui/screens_directionb/a2l_compare.py",
        '        elif event.key == "right_square_bracket":\n            event.stop()\n            event.prevent_default()\n            self.action_next_bank()',
        '        elif event.key == "right_square_bracket":\n            return',
        "test_r_tb3_8_u3_bank_clustered_ecu_minimap_and_nav",
    ),
    (
        "R-TB3.8/4",
        "s19_app/tui/screens_directionb/full_cal_compare.py",
        '        elif event.key == "right_square_bracket":\n            event.stop()\n            event.prevent_default()\n            self.action_next_bank()',
        '        elif event.key == "right_square_bracket":\n            return',
        "test_r_tb3_8_u3_bank_clustered_ecu_minimap_and_nav",
    ),
    (
        "R-TB3.9/1",
        "s19_app/tui/screens_directionb/mac_compare.py",
        '    "parse_error": "█",\n    "removed": "▀",\n    "moved": "▓",\n    "alias_changed": "▒",\n    "added": "░",\n    "unchanged": "·",',
        '    "parse_error": "█",\n    "removed": "█",\n    "moved": "█",\n    "alias_changed": "█",\n    "added": "█",\n    "unchanged": "█",',
        "test_r_tb3_9_mac_compare_greyscale_hero_and_responsive_split",
    ),
    (
        "R-TB3.9/2",
        "s19_app/tui/screens_directionb/mac_compare.py",
        '        self.set_class(width < _MAC_COMPARE_COMPACT_SPLIT_COLS, "-compact-split")',
        '        self.set_class(False, "-compact-split")',
        "test_r_tb3_9_mac_compare_greyscale_hero_and_responsive_split",
    ),
    (
        "R-TB3.9/3",
        "s19_app/tui/screens_directionb/mac_compare.py",
        "        if narrow:\n            return _pick_bar_line(prefer_short=True)",
        "        if False:\n            return _pick_bar_line(prefer_short=True)",
        "test_r_tb3_9_mac_compare_greyscale_hero_and_responsive_split",
    ),
    (
        "R-TB3.10/1",
        "s19_app/tui/screens_directionb/a2l_compare.py",
        "            shown_blocks = matched_blocks[:3] if matched_blocks else list(block_diffs[:3])",
        '            shown_blocks = matched_blocks[:3] if matched_blocks else (list(block_diffs[:3]) if side == "b" else [])',
        "test_r_tb3_10_a2l_compare_synced_mirrors_and_delta_visibility",
    ),
    (
        "R-TB3.10/2",
        "s19_app/tui/screens_directionb/a2l_compare.py",
        '        self.set_class(width < _A2L_COMPARE_COMPACT_SPLIT_COLS, "-compact-split")',
        '        self.set_class(False, "-compact-split")',
        "test_r_tb3_10_a2l_compare_synced_mirrors_and_delta_visibility",
    ),
    (
        "R-TB3.10/3",
        "s19_app/tui/styles.tcss",
        "#a2l_compare_panel #a2l_cmp_picker_pane {\n    width: 4fr;\n    min-width: 60;\n}",
        "/* mutated: picker min-width dropped */",
        "test_r_tb3_10_a2l_compare_synced_mirrors_and_delta_visibility",
    ),
    (
        "R-TB3.11/1",
        "s19_app/tui/styles.tcss",
        "#a2l_compare_panel #a2l_cmp_filter_row {\n    overflow-x: auto;\n    scrollbar-size-horizontal: 0;\n}",
        "/* mutated: a2l filter overflow dropped */",
        "test_r_tb3_11_a2l_mac_fcc_overflow_focus_and_zero_hex",
    ),
    (
        "R-TB3.11/2",
        "s19_app/tui/styles.tcss",
        "#a2l_compare_panel .a2l-cmp-filter-chip.-selected:focus {\n    background: $fg-base;\n    color: $bg-base;\n    text-style: bold underline;\n}",
        "/* mutated: a2l selected chip focus dropped */",
        "test_r_tb3_11_a2l_mac_fcc_overflow_focus_and_zero_hex",
    ),
    (
        "R-TB3.11/3",
        "s19_app/tui/styles.tcss",
        "#full_cal_compare_panel #fcc_bank_minimap {\n    height: 1;\n    width: 100%;\n    background: $bg-panel;",
        "#full_cal_compare_panel #fcc_bank_minimap {\n    height: 1;\n    width: 100%;\n    background: #223050;",
        "test_r_tb3_11_a2l_mac_fcc_overflow_focus_and_zero_hex",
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
    with tempfile.TemporaryDirectory(prefix="b3_inc3_mut_") as tmp_str:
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
