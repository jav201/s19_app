#!/usr/bin/env python3
"""Mutant battery for Inc 2b (R-MAC-CMP.9..14) — generated evidence."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
PY = "/home/javiergranados/miniforge3/envs/deskenv/bin/python"
OUT = REPO / ".dev-flow/2026-12-07-compare-cdfx-reports/inc-2b/evidence/mutant-run.txt"
SCRATCH = Path(tempfile.gettempdir()) / "s19-inc2b-mutants"
TREE = SCRATCH / "tree"

MUTANTS = [
    (
        "R-MAC-CMP.9-header-height-3",
        Path("s19_app/tui/styles.tcss"),
        [(
            "#diff_hub_header {\n    height: 1;",
            "#diff_hub_header {\n    height: 3;",
        )],
        "test_compare_hub_tabs_switch_modes_and_preserve_ab_diff_row_budget",
        "tests/test_tui_mac_compare.py",
    ),
    (
        "R-MAC-CMP.10-break-lockstep-sync",
        Path("s19_app/tui/screens_directionb/mac_compare.py"),
        [(
            "other.move_cursor(row=idx)",
            "pass",
        )],
        "test_mac_compare_m3_end_to_end_lockstep_filter_report_and_copy",
        "tests/test_tui_mac_compare.py",
    ),
    (
        "R-MAC-CMP.11-ignore-filter-chip",
        Path("s19_app/tui/screens_directionb/mac_compare.py"),
        [(
            'if self._filter_key == "all":',
            "if True:",
        )],
        "test_mac_compare_m3_end_to_end_lockstep_filter_report_and_copy",
        "tests/test_tui_mac_compare.py",
    ),
    (
        "R-MAC-CMP.12-drop-copy-post",
        Path("s19_app/tui/screens_directionb/mac_compare.py"),
        [(
            "self.post_message(self.CopyRequested(payload))",
            "pass",
        )],
        "test_mac_compare_m3_end_to_end_lockstep_filter_report_and_copy",
        "tests/test_tui_mac_compare.py",
    ),
    (
        "R-MAC-CMP.13-drop-refusal-status",
        Path("s19_app/tui/app/checks_diff.py"),
        [(
            'panel.set_status(f"MAC compare refused: {detail}", "sev-warning")',
            "pass",
        )],
        "test_mac_compare_m3_end_to_end_lockstep_filter_report_and_copy",
        "tests/test_tui_mac_compare.py",
    ),
    (
        "R-MAC-CMP.14-wrong-narrow-breakpoint",
        Path("s19_app/tui/screens_directionb/mac_compare.py"),
        [(
            "_MAC_COMPARE_NARROW_COLS = 85",
            "_MAC_COMPARE_NARROW_COLS = 200",
        )],
        "test_mac_compare_c17_hostile_markup_and_multi_width_geometry",
        "tests/test_tui_mac_compare.py",
    ),
    (
        "R-MAC-CMP.14-raw-border-title-markup",
        Path("s19_app/tui/screens_directionb/mac_compare.py"),
        [(
            'pane_a.border_title = Text(f"MAC A: {_clip(result.mac_a.label, 28)}")',
            'pane_a.border_title = f"MAC A: {_clip(result.mac_a.label, 28)}"',
        )],
        "test_mac_compare_c17_hostile_markup_and_multi_width_geometry",
        "tests/test_tui_mac_compare.py",
    ),
]


def main() -> int:
    missing = []
    for name, rel, reps, _k, _tf in MUTANTS:
        text = (REPO / rel).read_text(encoding="utf-8")
        for old, _new in reps:
            if text.count(old) != 1:
                missing.append(f"{name}: count={text.count(old)} in {rel} for {old[:60]!r}")
    if missing:
        print("ANCHOR-INVALID:\n" + "\n".join(missing))
        return 2
    if TREE.exists():
        shutil.rmtree(TREE)
    TREE.mkdir(parents=True)
    for d in ("s19_app", "tests"):
        shutil.copytree(REPO / d, TREE / d, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copy2(REPO / "pyproject.toml", TREE / "pyproject.toml")

    lines = [f"mutant-run inc-2b: {len(MUTANTS)} negative controls", ""]
    survived = 0
    for name, rel, reps, k, tf in MUTANTS:
        source = TREE / rel
        pristine = source.read_text(encoding="utf-8")
        mutated = pristine
        for old, new in reps:
            mutated = mutated.replace(old, new, 1)
        source.write_text(mutated, encoding="utf-8")
        try:
            proc = subprocess.run(
                [PY, "-m", "pytest", "-p", "no:cacheprovider", "-q", tf, "-k", k],
                cwd=TREE,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
        finally:
            source.write_text(pristine, encoding="utf-8")
        verdict = "KILLED" if proc.returncode != 0 else "SURVIVED"
        if verdict != "KILLED":
            survived += 1
        lines.append(f"{name}: {verdict} (exit {proc.returncode}) -k {k}")
        for tl in proc.stdout.strip().splitlines()[-2:]:
            lines.append(f"    {tl}")
        lines.append("")
    shutil.rmtree(SCRATCH, ignore_errors=True)
    lines.append(f"Summary: {len(MUTANTS) - survived}/{len(MUTANTS)} KILLED, {survived} SURVIVED")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 1 if survived else 0


if __name__ == "__main__":
    raise SystemExit(main())
