#!/usr/bin/env python3
"""Mutant battery for Inc 3 (R-A2L-CMP.1..11) — generated evidence."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
PY = "/home/javiergranados/miniforge3/envs/deskenv/bin/python"
OUT = REPO / ".dev-flow/2026-12-07-compare-cdfx-reports/inc-3/evidence/mutant-run.txt"
SCRATCH = Path(tempfile.gettempdir()) / "s19-inc3-mutants"
TREE = SCRATCH / "tree"

MUTANTS = [
    (
        "R-A2L-CMP.1-reverse-risk-sort",
        Path("s19_app/tui/services/a2l_compare_service.py"),
        [(
            "rows.sort(key=lambda row: (_RISK_RANK.get(row.risk_tier, 99), row.name, row.kind))",
            "rows.sort(key=lambda row: (-_RISK_RANK.get(row.risk_tier, 99), row.name, row.kind))",
        )],
        "test_r_a2l_cmp_1_2_3_4_classifies_all_tiers_and_precedence",
        "tests/test_a2l_compare_service.py",
    ),
    (
        "R-A2L-CMP.2-address-before-breaking",
        Path("s19_app/tui/services/a2l_compare_service.py"),
        [(
            '    elif any(f in changed_names for f in _BREAKING_FIELDS):\n        risk_tier = A2L_RISK_BREAKING',
            '    elif "address" in changed_names:\n        risk_tier = A2L_RISK_ADDRESS\n    elif any(f in changed_names for f in _BREAKING_FIELDS):\n        risk_tier = A2L_RISK_BREAKING',
        )],
        "test_r_a2l_cmp_1_2_3_4_classifies_all_tiers_and_precedence",
        "tests/test_a2l_compare_service.py",
    ),
    (
        "R-A2L-CMP.3-flip-signed-offset",
        Path("s19_app/tui/services/a2l_compare_service.py"),
        [(
            "        addr_b - addr_a",
            "        addr_a - addr_b",
        )],
        "test_r_a2l_cmp_1_2_3_4_classifies_all_tiers_and_precedence",
        "tests/test_a2l_compare_service.py",
    ),
    (
        "R-A2L-CMP.4-limits-as-meta",
        Path("s19_app/tui/services/a2l_compare_service.py"),
        [(
            "        risk_tier = A2L_RISK_LIMITS",
            "        risk_tier = A2L_RISK_META",
        )],
        "test_r_a2l_cmp_1_2_3_4_classifies_all_tiers_and_precedence",
        "tests/test_a2l_compare_service.py",
    ),
    (
        "R-A2L-CMP.5-skip-axis-pts",
        Path("s19_app/tui/services/a2l_compare_service.py"),
        [(
            "    axis_a = _extract_axis_pts_symbols(sections_a, cm_a, rl_a)\n    axis_b = _extract_axis_pts_symbols(sections_b, cm_b, rl_b)",
            "    axis_a = []\n    axis_b = []",
        )],
        "test_r_a2l_cmp_5_real_asam_v161_vs_v171",
        "tests/test_a2l_compare_service.py",
    ),
    (
        "R-A2L-CMP.6-skip-memory-segment",
        Path("s19_app/tui/services/a2l_compare_service.py"),
        [(
            '            "MEMORY_SEGMENT",\n            _index_memory_segments(sections_a),\n            _index_memory_segments(sections_b),',
            '            "MEMORY_SEGMENT",\n            {},\n            {},',
        )],
        "test_r_a2l_cmp_6_block_diffs_added_removed_changed",
        "tests/test_a2l_compare_service.py",
    ),
    (
        "R-A2L-CMP.7-drop-duplicate-names",
        Path("s19_app/tui/services/a2l_compare_service.py"),
        [(
            "    by_name_a, dups_a = _index_symbols(all_syms_a)\n    by_name_b, dups_b = _index_symbols(all_syms_b)",
            "    by_name_a, _da = _index_symbols(all_syms_a)\n    by_name_b, _db = _index_symbols(all_syms_b)\n    dups_a, dups_b = (), ()",
        )],
        "test_r_a2l_cmp_7_duplicate_symbol_names_both_sides",
        "tests/test_a2l_compare_service.py",
    ),
    (
        "R-A2L-CMP.8-drop-preread-size-cap",
        Path("s19_app/tui/services/a2l_compare_service.py"),
        [(
            "    if st.st_size > max_bytes:",
            "    if False:",
        )],
        "test_r_a2l_cmp_8_refuses_invalid_inputs_and_enforces_preread_cap",
        "tests/test_a2l_compare_service.py",
    ),
    (
        "R-A2L-CMP.9-truncate-rows-at-50",
        Path("s19_app/tui/services/artifact_diff_report_service.py"),
        [(
            '    lines.append("| Risk | Kind | Symbol | Addr A | Addr B | Offset | Changed Fields | Note |")\n    lines.append("|---|---|---|---|---|---|---|---|")\n    for row in comparison.rows:',
            '    lines.append("| Risk | Kind | Symbol | Addr A | Addr B | Offset | Changed Fields | Note |")\n    lines.append("|---|---|---|---|---|---|---|---|")\n    for row in comparison.rows[:50]:',
        )],
        "test_r_a2l_cmp_9_reports_complete_no_overwrite_and_listing",
        "tests/test_a2l_compare_service.py",
    ),
    (
        "R-A2L-CMP.10-allow-refused-a2l-report",
        Path("s19_app/tui/services/artifact_diff_report_service.py"),
        [(
            '    if comparison.refused:\n        return ArtifactReportOutcome(\n            path=None,\n            diagnostics=("Cannot write an A2L diff report for a refused comparison.",),\n            refused=True,\n        )',
            "    if False:\n        pass",
        )],
        "test_r_a2l_cmp_10_reports_refuse_invalid_dest_and_refused_compare",
        "tests/test_a2l_compare_service.py",
    ),
    (
        "R-A2L-CMP.11-raw-symbol-name-in-md",
        Path("s19_app/tui/services/artifact_diff_report_service.py"),
        [(
            '            _A2L_RISK_LABEL.get(row.risk_tier, md_safe(row.risk_tier, limit=_MD_CELL_LIMIT)),\n            md_safe(row.kind, limit=_MD_CELL_LIMIT),\n            md_safe(row.name, limit=_MD_CELL_LIMIT),',
            '            _A2L_RISK_LABEL.get(row.risk_tier, md_safe(row.risk_tier, limit=_MD_CELL_LIMIT)),\n            md_safe(row.kind, limit=_MD_CELL_LIMIT),\n            row.name,',
        )],
        "test_r_a2l_cmp_11_reports_escape_and_normalise_hostile_payloads",
        "tests/test_a2l_compare_service.py",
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

    lines = [f"mutant-run inc-3: {len(MUTANTS)} negative controls", ""]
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
