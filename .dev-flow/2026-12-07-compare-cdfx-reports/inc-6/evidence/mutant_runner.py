#!/usr/bin/env python3
"""Mutant battery for Inc 6 (R-CDFX.17..22) — generated evidence."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
PY = "/home/javiergranados/miniforge3/envs/deskenv/bin/python"
OUT = REPO / ".dev-flow/2026-12-07-compare-cdfx-reports/inc-6/evidence/mutant-run.txt"
SCRATCH = Path(tempfile.gettempdir()) / "s19-inc6-mutants"
TREE = SCRATCH / "tree"

MUTANTS = [
    (
        "R-CDFX.17-keep-cdfx-hidden",
        Path("s19_app/tui/app/patch.py"),
        [(
            '            cdfx_panel.remove_class("hidden")',
            "            pass",
        )],
        "test_r_cdfx_17_18_19_20_21_c2_end_to_end",
        "tests/test_tui_cdfx_import.py",
    ),
    (
        "R-CDFX.18-ignore-category-filter",
        Path("s19_app/tui/screens_directionb/cdfx_import.py"),
        [(
            "        matched = [it for it in items if _matches_category(it, self._category_filter)]",
            "        matched = list(items)",
        )],
        "test_r_cdfx_17_18_19_20_21_c2_end_to_end",
        "tests/test_tui_cdfx_import.py",
    ),
    (
        "R-CDFX.19-skip-watchlist-target",
        Path("s19_app/tui/app/patch.py"),
        [(
            '        if target == "watchlist":',
            '        if target == "__disabled__":',
        )],
        "test_r_cdfx_17_18_19_20_21_c2_end_to_end",
        "tests/test_tui_cdfx_import.py",
    ),
    (
        "R-CDFX.20-drop-copy-post",
        Path("s19_app/tui/screens_directionb/cdfx_import.py"),
        [(
            "        self.post_message(self.CopyRequested(payload))",
            "        pass",
        )],
        "test_r_cdfx_17_18_19_20_21_c2_end_to_end",
        "tests/test_tui_cdfx_import.py",
    ),
    (
        "R-CDFX.21-drop-xxe-refusal-status",
        Path("s19_app/tui/app/patch.py"),
        [(
            '        if doc.refused:\n            detail = "; ".join(doc.diagnostics) or "CDFX file refused."\n            panel.set_status(f"CDFX load refused: {detail}", "warning")\n            return',
            '        if doc.refused:\n            return',
        )],
        "test_r_cdfx_17_18_19_20_21_c2_end_to_end",
        "tests/test_tui_cdfx_import.py",
    ),
    (
        "R-CDFX.22-wrong-narrow-breakpoint",
        Path("s19_app/tui/screens_directionb/cdfx_import.py"),
        [(
            "_CDFX_IMPORT_NARROW_COLS: int = 85",
            "_CDFX_IMPORT_NARROW_COLS: int = 200",
        )],
        "test_r_cdfx_22_c17_geometry_and_c7_purity",
        "tests/test_tui_cdfx_import.py",
    ),
    (
        "R-CDFX.22-raw-border-subtitle",
        Path("s19_app/tui/screens_directionb/cdfx_import.py"),
        [(
            "        list_pane.border_subtitle = Text(_clip(label, 48))",
            "        list_pane.border_subtitle = _clip(label, 48)",
        )],
        "test_r_cdfx_22_c17_geometry_and_c7_purity",
        "tests/test_tui_cdfx_import.py",
    ),
    (
        "R-CDFX.22-inject-service-import",
        Path("s19_app/tui/screens_directionb/cdfx_import.py"),
        [(
            "from ..os_clipboard_input import OsClipboardInput",
            "from ..os_clipboard_input import OsClipboardInput\nfrom ..services import cdfx_import_service",
        )],
        "test_r_cdfx_22_c17_geometry_and_c7_purity",
        "tests/test_tui_cdfx_import.py",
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

    lines = [f"mutant-run inc-6: {len(MUTANTS)} negative controls", ""]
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
