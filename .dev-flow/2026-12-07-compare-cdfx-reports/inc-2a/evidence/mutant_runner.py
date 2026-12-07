#!/usr/bin/env python3
"""Mutant battery for Inc 2a (R-MAC-CMP.1..8) — generated evidence."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
PY = "/home/javiergranados/miniforge3/envs/deskenv/bin/python"
OUT = REPO / ".dev-flow/2026-12-07-compare-cdfx-reports/inc-2a/evidence/mutant-run.txt"
SCRATCH = Path(tempfile.gettempdir()) / "s19-inc2a-mutants"
TREE = SCRATCH / "tree"

# (name, rel_product_path, [(old, new)], pytest_k, test_file)
MUTANTS = [
    (
        "R-MAC-CMP.1-reverse-triage-sort",
        Path("s19_app/tui/services/mac_compare_service.py"),
        [(
            "_STATUS_RANK.get(r.status, 99),",
            "-_STATUS_RANK.get(r.status, 99),",
        )],
        "test_compare_mac_classifies_all_states_and_orders_by_triage_risk",
        "tests/test_mac_compare_service.py",
    ),
    (
        "R-MAC-CMP.2-flip-signed-offset",
        Path("s19_app/tui/services/mac_compare_service.py"),
        [(
            "return self.addr_b - self.addr_a",
            "return self.addr_a - self.addr_b",
        )],
        "test_compare_mac_classifies_all_states_and_orders_by_triage_risk",
        "tests/test_mac_compare_service.py",
    ),
    (
        "R-MAC-CMP.3-drop-duplicate-diag",
        Path("s19_app/tui/services/mac_compare_service.py"),
        [(
            'if dups_a:\n        notes.append(f"MAC A contains duplicate tag names (last wins): {\', \'.join(dups_a)}")',
            "if False:\n        pass",
        )],
        "test_compare_mac_flags_duplicate_names_within_single_file",
        "tests/test_mac_compare_service.py",
    ),
    (
        "R-MAC-CMP.4-drop-mem-range-check",
        Path("s19_app/tui/services/mac_compare_service.py"),
        [(
            "address_in_sorted_ranges(addr_a, range_index)",
            "False",
        )],
        "test_compare_mac_cross_checks_a2l_and_memory_ranges",
        "tests/test_mac_compare_service.py",
    ),
    (
        "R-MAC-CMP.5-drop-same-file-guard",
        Path("s19_app/tui/services/mac_compare_service.py"),
        [(
            "same_file = not allow_same_file and path_a.resolve() == path_b.resolve()",
            "same_file = False",
        )],
        "test_compare_mac_refuses_missing_and_same_file_and_parser_error",
        "tests/test_mac_compare_service.py",
    ),
    (
        "R-MAC-CMP.6-overwrite-same-second",
        Path("s19_app/tui/services/artifact_diff_report_service.py"),
        [(
            "if not target.exists() and not target.is_symlink():\n        return candidate",
            "return candidate",
        )],
        "test_mac_diff_reports_complete_and_no_overwrite_and_listing_order",
        "tests/test_mac_compare_service.py",
    ),
    (
        "R-MAC-CMP.7-allow-refused-md",
        Path("s19_app/tui/services/artifact_diff_report_service.py"),
        [(
            'if comparison.refused:\n        return ArtifactReportOutcome(\n            path=None,\n            diagnostics=("Cannot write a MAC diff report for a refused comparison.",),\n            refused=True,\n        )',
            "if False:\n        pass",
        )],
        "test_mac_diff_reports_refuse_invalid_dest_and_refused_compare",
        "tests/test_mac_compare_service.py",
    ),
    (
        "R-MAC-CMP.8-disable-html-escape",
        Path("s19_app/tui/services/artifact_diff_report_service.py"),
        [(
            "return html.escape(_normalise(str(value)), quote=True)",
            "return str(value)",
        )],
        "test_mac_diff_reports_escape_hostile_markdown_and_html_payloads",
        "tests/test_mac_compare_service.py",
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

    lines = [f"mutant-run inc-2a: {len(MUTANTS)} negative controls", ""]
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
