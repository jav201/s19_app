#!/usr/bin/env python3
"""Mutant battery for Inc 5 (R-CDFX.1..16) — generated evidence."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
PY = "/home/javiergranados/miniforge3/envs/deskenv/bin/python"
OUT = REPO / ".dev-flow/2026-12-07-compare-cdfx-reports/inc-5/evidence/mutant-run.txt"
SCRATCH = Path(tempfile.gettempdir()) / "s19-inc5-mutants"
TREE = SCRATCH / "tree"

MUTANTS = [
    (
        "R-CDFX.1-drop-doctype-handler",
        Path("s19_app/tui/services/cdfx_reader.py"),
        [(
            "    parser.StartDoctypeDeclHandler = _reject_doctype",
            "    pass",
        )],
        "test_r_cdfx_1_rejects_doctype_xxe_param_and_utf16",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.2-drop-depth-guard",
        Path("s19_app/tui/services/cdfx_reader.py"),
        [(
            "        if depth > max_depth:",
            "        if False:",
        )],
        "test_r_cdfx_2_refuses_missing_symlink_dir_size_depth_malformed_root",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.3-drop-namespace-strip",
        Path("s19_app/tui/services/cdfx_reader.py"),
        [(
            '    if "}" in tag:\n        return tag.rsplit("}", 1)[1]',
            "    if False:\n        return tag",
        )],
        "test_r_cdfx_3_4_5_parses_all_categories_namespaces_origin_and_diagnostics",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.4-bypass-origin-norm",
        Path("s19_app/tui/services/cdfx_reader.py"),
        [(
            '    slash_norm = cleaned.replace("\\\\", "/")\n    trailing_slash = slash_norm.endswith("/")',
            "    return cleaned, cleaned, False",
        )],
        "test_r_cdfx_3_4_5_parses_all_categories_namespaces_origin_and_diagnostics",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.5-ignore-unsupported-category",
        Path("s19_app/tui/services/cdfx_reader.py"),
        [(
            "    if raw_category in CDFX_SUPPORTED_CATEGORIES:",
            "    if True:",
        )],
        "test_r_cdfx_3_4_5_parses_all_categories_namespaces_origin_and_diagnostics",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.6-empty-encoded-bytes",
        Path("s19_app/tui/services/cdfx_import_service.py"),
        [(
            "        encoded_bytes=encoded_bytes,",
            "        encoded_bytes=(),",
        )],
        "test_r_cdfx_6_7_8_12_reconciles_encodes_warnings_blocks_and_unchanged",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.7-drop-locked-flag",
        Path("s19_app/tui/services/cdfx_import_service.py"),
        [(
            '    if any(flag.strip().upper() == "LOCKED" for flag in inst.flags):\n        warnings.append("CDFX instance carries LOCKED calibration flag")',
            "    if False:\n        pass",
        )],
        "test_r_cdfx_6_7_8_12_reconciles_encodes_warnings_blocks_and_unchanged",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.8-mark-blocked-as-warning",
        Path("s19_app/tui/services/cdfx_import_service.py"),
        [(
            "        status=CDFX_STATUS_BLOCKED,",
            "        status=CDFX_STATUS_WARNING,",
        )],
        "test_r_cdfx_6_7_8_12_reconciles_encodes_warnings_blocks_and_unchanged",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.9-stamp-unsafe-symbol",
        Path("s19_app/tui/services/cdfx_import_service.py"),
        [(
            "symbol=item.short_name if item.can_stamp_symbol else None,",
            "symbol=item.short_name,",
        )],
        "test_r_cdfx_9_10_11_target_adapters_patch_check_watchlist",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.10-check-emits-change-kind",
        Path("s19_app/tui/services/cdfx_import_service.py"),
        [(
            '    return _build_change_document(plan, kind="check", selected_names=selected_names)',
            '    return _build_change_document(plan, kind="change", selected_names=selected_names)',
        )],
        "test_r_cdfx_9_10_11_target_adapters_patch_check_watchlist",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.11-include-absent-in-watchlist",
        Path("s19_app/tui/services/cdfx_import_service.py"),
        [(
            "        if not item.a2l_present or not item.short_name:",
            "        if not item.short_name:",
        )],
        "test_r_cdfx_9_10_11_target_adapters_patch_check_watchlist",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.12-drop-unchanged-status",
        Path("s19_app/tui/services/cdfx_import_service.py"),
        [(
            "            CDFX_STATUS_UNCHANGED\n            if encoded_bytes == current_bytes",
            "            CDFX_STATUS_READY\n            if encoded_bytes == current_bytes",
        )],
        "test_r_cdfx_6_7_8_12_reconciles_encodes_warnings_blocks_and_unchanged",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.13-truncate-items-at-20",
        Path("s19_app/tui/services/artifact_diff_report_service.py"),
        [(
            '    detail_rows = "\\n".join(_render_cdfx_html_row(item) for item in plan.items)\n    detail_cards = "\\n".join(_render_cdfx_html_detail(item) for item in plan.items)',
            '    detail_rows = "\\n".join(_render_cdfx_html_row(item) for item in plan.items[:20])\n    detail_cards = "\\n".join(_render_cdfx_html_detail(item) for item in plan.items[:20])',
        )],
        "test_r_cdfx_13_14_15_16_reports_safety_and_purity",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.14-allow-refused-cdfx-report",
        Path("s19_app/tui/services/artifact_diff_report_service.py"),
        [(
            '    if plan.refused:\n        return ArtifactReportOutcome(\n            path=None,\n            diagnostics=("Cannot write a CDFX import report for a refused import plan.",),\n            refused=True,\n        )',
            "    if False:\n        pass",
        )],
        "test_r_cdfx_13_14_15_16_reports_safety_and_purity",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.15-raw-short-name-in-html",
        Path("s19_app/tui/services/artifact_diff_report_service.py"),
        [(
            "        f\"<td>{_esc(item.short_name or '-')}</td>\",",
            "        f\"<td>{item.short_name or '-'}</td>\",",
        )],
        "test_r_cdfx_13_14_15_16_reports_safety_and_purity",
        "tests/test_cdfx_service.py",
    ),
    (
        "R-CDFX.16-inject-textual-import",
        Path("s19_app/tui/services/cdfx_reader.py"),
        [(
            "import os\n",
            "import os\nimport textual\n",
        )],
        "test_r_cdfx_13_14_15_16_reports_safety_and_purity",
        "tests/test_cdfx_service.py",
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

    lines = [f"mutant-run inc-5: {len(MUTANTS)} negative controls", ""]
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
