#!/usr/bin/env python3
"""Mutant battery for Inc 7a (R-RPT-HUB.1..7) — generated evidence."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
PY = "/home/javiergranados/miniforge3/envs/deskenv/bin/python"
OUT = REPO / ".dev-flow/2026-12-07-compare-cdfx-reports/inc-7a/evidence/mutant-run.txt"
SCRATCH = Path(tempfile.gettempdir()) / "s19-inc7a-mutants"
TREE = SCRATCH / "tree"

MUTANTS = [
    (
        "R-RPT-HUB.1-mac-always-available",
        Path("s19_app/tui/services/report_hub_service.py"),
        [(
            '    if result is None:\n        reason = "No MAC comparison result in current session."',
            '    if result is None:\n        available = True\n        reason = "No MAC comparison result in current session."',
        )],
        "test_r_rpt_hub_1_catalog_availability_and_reasons",
        "tests/test_report_hub_service.py",
    ),
    (
        "R-RPT-HUB.2-ignore-md-only-format",
        Path("s19_app/tui/services/report_hub_service.py"),
        [(
            '    if fmt in ("html", "both"):',
            "    if True:",
        )],
        "test_r_rpt_hub_2_batch_generation_formats_and_no_overwrite",
        "tests/test_report_hub_service.py",
    ),
    (
        "R-RPT-HUB.3-abort-on-unavailable",
        Path("s19_app/tui/services/report_hub_service.py"),
        [(
            '        if not entry.available:\n            item = ReportBatchItemOutcome(',
            '        if not entry.available:\n            break\n            item = ReportBatchItemOutcome(',
        )],
        "test_r_rpt_hub_3_6_skips_unavailable_and_isolates_writer_errors",
        "tests/test_report_hub_service.py",
    ),
    (
        "R-RPT-HUB.4-allow-empty-selection",
        Path("s19_app/tui/services/report_hub_service.py"),
        [(
            "    if not report_ids or isinstance(report_ids, (str, bytes)):\n        return BatchReportOutcome(\n            refused=True,",
            "    if not report_ids or isinstance(report_ids, (str, bytes)):\n        return BatchReportOutcome(\n            refused=False,",
        )],
        "test_r_rpt_hub_4_refuses_empty_invalid_format_and_bad_dest",
        "tests/test_report_hub_service.py",
    ),
    (
        "R-RPT-HUB.5-include-symlinks",
        Path("s19_app/tui/services/report_hub_service.py"),
        [(
            "        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):",
            "        if False:",
        )],
        "test_r_rpt_hub_5_7_recent_reports_and_ast_purity",
        "tests/test_report_hub_service.py",
    ),
    (
        "R-RPT-HUB.6-drop-exception-isolation",
        Path("s19_app/tui/services/report_hub_service.py"),
        [(
            "        except Exception as exc:  # noqa: BLE001 — R-RPT-HUB.6 per-item isolation",
            "        except ZeroDivisionError as exc:",
        )],
        "test_r_rpt_hub_3_6_skips_unavailable_and_isolates_writer_errors",
        "tests/test_report_hub_service.py",
    ),
    (
        "R-RPT-HUB.7-inject-textual-import",
        Path("s19_app/tui/services/report_hub_service.py"),
        [(
            "from __future__ import annotations",
            "from __future__ import annotations\nimport textual",
        )],
        "test_r_rpt_hub_5_7_recent_reports_and_ast_purity",
        "tests/test_report_hub_service.py",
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

    lines = [f"mutant-run inc-7a: {len(MUTANTS)} negative controls", ""]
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
                timeout=60,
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
