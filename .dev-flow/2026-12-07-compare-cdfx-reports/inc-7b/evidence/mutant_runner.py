#!/usr/bin/env python3
"""Mutant battery for Inc 7b (R-RPT-HUB.8..13) — generated evidence."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
PY = "/home/javiergranados/miniforge3/envs/deskenv/bin/python"
OUT = REPO / ".dev-flow/2026-12-07-compare-cdfx-reports/inc-7b/evidence/mutant-run.txt"
SCRATCH = Path(tempfile.gettempdir()) / "s19-inc7b-mutants"
TREE = SCRATCH / "tree"

MUTANTS = [
    (
        "R-RPT-HUB.8-keep-hub-visible-on-switch",
        Path("s19_app/tui/app/navigation.py"),
        [(
            '        try:\n            self.query_one("#screen_reports_hub").add_class("hidden")\n        except Exception:\n            pass\n        self.query_one(Rail).set_active(screen_key)',
            '        self.query_one(Rail).set_active(screen_key)',
        )],
        "test_r_rpt_hub_8_9_10_11_end_to_end",
        "tests/test_tui_report_hub.py",
    ),
    (
        "R-RPT-HUB.9-skip-toggle-selection",
        Path("s19_app/tui/screens_directionb/report_hub.py"),
        [(
            "        if rid in self._selected_ids:\n            self._selected_ids.remove(rid)",
            "        if False:\n            self._selected_ids.remove(rid)",
        )],
        "test_r_rpt_hub_8_9_10_11_end_to_end",
        "tests/test_tui_report_hub.py",
    ),
    (
        "R-RPT-HUB.10-skip-generate-call",
        Path("s19_app/tui/app/reports.py"),
        [(
            "            outcome = generate_selected_reports(\n                snapshot,\n                event.report_ids,\n                fmt=event.fmt,\n                dest_input=dest_clean,\n            )",
            "            return",
        )],
        "test_r_rpt_hub_8_9_10_11_end_to_end",
        "tests/test_tui_report_hub.py",
    ),
    (
        "R-RPT-HUB.11-drop-refusal-status",
        Path("s19_app/tui/app/reports.py"),
        [(
            '            if panel is not None:\n                panel.set_status(f"Reports Hub refused: {detail}", "warning")',
            "            pass",
        )],
        "test_r_rpt_hub_8_9_10_11_end_to_end",
        "tests/test_tui_report_hub.py",
    ),
    (
        "R-RPT-HUB.12-wrong-narrow-breakpoint",
        Path("s19_app/tui/screens_directionb/report_hub.py"),
        [(
            "_REPORT_HUB_NARROW_COLS: int = 85",
            "_REPORT_HUB_NARROW_COLS: int = 200",
        )],
        "test_r_rpt_hub_12_13_c17_geometry_and_c7_purity",
        "tests/test_tui_report_hub.py",
    ),
    (
        "R-RPT-HUB.12-raw-border-title",
        Path("s19_app/tui/screens_directionb/report_hub.py"),
        [(
            '        detail_pane.border_title = Text(f"DETAIL: {_clip(title, 26)}")',
            '        detail_pane.border_title = f"DETAIL: {_clip(title, 26)}"',
        )],
        "test_r_rpt_hub_12_13_c17_geometry_and_c7_purity",
        "tests/test_tui_report_hub.py",
    ),
    (
        "R-RPT-HUB.13-inject-service-import",
        Path("s19_app/tui/screens_directionb/report_hub.py"),
        [(
            "from ..os_clipboard_input import OsClipboardInput",
            "from ..os_clipboard_input import OsClipboardInput\nfrom ..services import report_hub_service",
        )],
        "test_r_rpt_hub_12_13_c17_geometry_and_c7_purity",
        "tests/test_tui_report_hub.py",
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

    lines = [f"mutant-run inc-7b: {len(MUTANTS)} negative controls", ""]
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
