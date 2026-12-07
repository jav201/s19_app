#!/usr/bin/env python3
"""Mutant battery for Inc 4 (R-A2L-CMP.12..18) — generated evidence."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
PY = "/home/javiergranados/miniforge3/envs/deskenv/bin/python"
OUT = REPO / ".dev-flow/2026-12-07-compare-cdfx-reports/inc-4/evidence/mutant-run.txt"
SCRATCH = Path(tempfile.gettempdir()) / "s19-inc4-mutants"
TREE = SCRATCH / "tree"

MUTANTS = [
    (
        "R-A2L-CMP.12-keep-a2l-hidden",
        Path("s19_app/tui/app/checks_diff.py"),
        [(
            '            "a2l": "#a2l_compare_panel",',
            '            "a2l": "#nonexistent_panel",',
        )],
        "test_r_a2l_cmp_12_13_14_15_16_a3_end_to_end",
        "tests/test_tui_a2l_compare.py",
    ),
    (
        "R-A2L-CMP.13-skip-mirror-b",
        Path("s19_app/tui/screens_directionb/a2l_compare.py"),
        [(
            '        mirror_b.update(self._build_mirror_side(row, side="b"))',
            "        pass",
        )],
        "test_r_a2l_cmp_12_13_14_15_16_a3_end_to_end",
        "tests/test_tui_a2l_compare.py",
    ),
    (
        "R-A2L-CMP.14-ignore-filter-key",
        Path("s19_app/tui/screens_directionb/a2l_compare.py"),
        [(
            '        if self._filter_key == "all":',
            "        if True:",
        )],
        "test_r_a2l_cmp_12_13_14_15_16_a3_end_to_end",
        "tests/test_tui_a2l_compare.py",
    ),
    (
        "R-A2L-CMP.15-drop-copy-post",
        Path("s19_app/tui/screens_directionb/a2l_compare.py"),
        [(
            "self.post_message(self.CopyRequested(payload))",
            "pass",
        )],
        "test_r_a2l_cmp_12_13_14_15_16_a3_end_to_end",
        "tests/test_tui_a2l_compare.py",
    ),
    (
        "R-A2L-CMP.16-drop-refusal-status",
        Path("s19_app/tui/app/checks_diff.py"),
        [(
            '            panel.set_status(f"A2L compare refused: {detail}", "sev-warning")',
            "            pass",
        )],
        "test_r_a2l_cmp_12_13_14_15_16_a3_end_to_end",
        "tests/test_tui_a2l_compare.py",
    ),
    (
        "R-A2L-CMP.17-wrong-narrow-breakpoint",
        Path("s19_app/tui/screens_directionb/a2l_compare.py"),
        [(
            "_A2L_COMPARE_NARROW_COLS: int = 85",
            "_A2L_COMPARE_NARROW_COLS: int = 200",
        )],
        "test_r_a2l_cmp_17_c17_and_multi_width_geometry",
        "tests/test_tui_a2l_compare.py",
    ),
    (
        "R-A2L-CMP.17-raw-border-title",
        Path("s19_app/tui/screens_directionb/a2l_compare.py"),
        [(
            '        pane_a.border_title = Text(f"A: {_clip(result.a2l_a.label, 30)}")',
            '        pane_a.border_title = f"A: {_clip(result.a2l_a.label, 30)}"',
        )],
        "test_r_a2l_cmp_17_c17_and_multi_width_geometry",
        "tests/test_tui_a2l_compare.py",
    ),
    (
        "R-A2L-CMP.18-inject-service-import",
        Path("s19_app/tui/screens_directionb/a2l_compare.py"),
        [(
            "from ..os_clipboard_input import OsClipboardInput",
            "from ..os_clipboard_input import OsClipboardInput\nfrom ..services import a2l_compare_service",
        )],
        "test_r_a2l_cmp_18_c7_purity_and_clipboard_inputs",
        "tests/test_tui_a2l_compare.py",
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
    for d in ("s19_app", "tests", "examples"):
        shutil.copytree(REPO / d, TREE / d, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copy2(REPO / "pyproject.toml", TREE / "pyproject.toml")

    lines = [f"mutant-run inc-4: {len(MUTANTS)} negative controls", ""]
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
