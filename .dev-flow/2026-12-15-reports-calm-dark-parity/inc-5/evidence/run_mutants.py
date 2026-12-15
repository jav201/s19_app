#!/usr/bin/env python3
"""Adversarial mutant battery for inc-5 (R-RPT-THEME.34..40) in dev-flow closed format."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parents[4]
EVIDENCE_OUT = Path(__file__).resolve().parent / "mutants.txt"

RSVC = "s19_app/tui/services/report_service.py"
RHUB = "s19_app/tui/services/report_hub_service.py"
RAPP = "s19_app/tui/app/reports.py"

MUTANTS: List[Tuple[str, str, str, str, str]] = [
    (
        "R-RPT-THEME.34/1",
        RSVC,
        '    candidate = f"{base}-report{ext}"\n    if not os.path.lexists(reports_dir / candidate):',
        '    candidate = f"{base}-report{ext}"\n    if not (reports_dir / candidate).exists():',
        "tests/test_report_service.py::test_r_rpt_theme_34_project_html_theme_filter_budget_xss_and_symlink",
    ),
    (
        "R-RPT-THEME.34/2",
        RSVC,
        "                                safe_hex = escape_html(rendered, preserve_newlines=True)",
        "                                safe_hex = rendered",
        "tests/test_report_service.py::test_r_rpt_theme_34_project_html_theme_filter_budget_xss_and_symlink",
    ),
    (
        "R-RPT-THEME.34/3",
        RSVC,
        "    # S-F6 filter audit callout placed FIRST after header, BEFORE TOC, excluded from TOC\n    if options.report_filter is not None:",
        "    # S-F6 filter audit callout placed FIRST after header, BEFORE TOC, excluded from TOC\n    if False and options.report_filter is not None:",
        "tests/test_report_service.py::test_r_rpt_theme_34_project_html_theme_filter_budget_xss_and_symlink",
    ),
    (
        "R-RPT-THEME.34/4",
        RSVC,
        "    budget = _ByteBudget(\n        limit=max(\n            0,\n            REPORT_MAX_TOTAL_BYTES\n            - shell_overhead\n            - max_toc_bytes\n            - footer_bytes\n            - trunc_reserve\n            - variants_close_reserve,\n        )\n    )",
        "    budget = _ByteBudget(limit=REPORT_MAX_TOTAL_BYTES)",
        "tests/test_report_service.py::test_r_rpt_theme_34_project_html_theme_filter_budget_xss_and_symlink",
    ),
    (
        "R-RPT-THEME.34/5",
        RSVC,
        '    if norm == "pass":\n        return render_pill("PASS", "ok", glyph="✓")',
        '    if "pass" in norm:\n        return render_pill("PASS", "ok", glyph="✓")',
        "tests/test_report_service.py::test_r_rpt_theme_34_project_html_theme_filter_budget_xss_and_symlink",
    ),
    (
        "R-RPT-THEME.34/6",
        RSVC,
        '        for artifact, rows in LEGEND_TABLE.items():\n            for classification, (colour, meaning) in rows.items():',
        '        for artifact in LEGEND_TABLE:\n            for classification, (colour, meaning) in [(artifact[0], (artifact[0], " — ".join(artifact[1:])))]:',
        "tests/test_report_service.py::test_r_rpt_theme_34_project_html_theme_filter_budget_xss_and_symlink",
    ),
    (
        "R-RPT-THEME.34/7",
        RSVC,
        '                                f\'<td class="mono">{escape_html(bef_s, limit=None)}</td>\'\n                                f\'<td class="mono">{escape_html(aft_s, limit=None)}</td></tr>\'',
        '                                f\'<td class="mono">{escape_html(bef_s, limit=REPORT_CELL_CHARS)}</td>\'\n                                f\'<td class="mono">{escape_html(aft_s, limit=REPORT_CELL_CHARS)}</td></tr>\'',
        "tests/test_report_service.py::test_r_rpt_theme_34_project_html_theme_filter_budget_xss_and_symlink",
    ),
    (
        "R-RPT-THEME.34/8",
        RSVC,
        '    issue_variants = sum(1 for r in variant_results if _project_status_tone(r.status) == "warn")',
        '    issue_variants = sum(1 for r in variant_results if str(r.status).lower() in ("issues", "notices", "warning", "partial"))',
        "tests/test_report_service.py::test_r_rpt_theme_34_project_html_theme_filter_budget_xss_and_symlink",
    ),
    (
        "R-RPT-THEME.35/1",
        RHUB,
        '    if snapshot.a2l_data is not None:\n        kwargs["a2l_data"] = snapshot.a2l_data\n    if snapshot.a2l_records is not None:',
        '    if False and snapshot.a2l_data is not None:\n        kwargs["a2l_data"] = snapshot.a2l_data\n    if snapshot.a2l_records is not None:',
        "tests/test_report_hub_service.py::test_r_rpt_theme_35_hub_forwards_a2l_data_for_diff_ba_and_cdfx",
    ),
    (
        "R-RPT-THEME.35/2",
        RHUB,
        '        "check_spec_name": snapshot.ab_diff_check_spec_name,\n    }\n    if snapshot.a2l_data is not None:\n        kwargs["a2l_data"] = snapshot.a2l_data',
        '        "check_spec_name": snapshot.ab_diff_check_spec_name,\n    }\n    if False and snapshot.a2l_data is not None:\n        kwargs["a2l_data"] = snapshot.a2l_data',
        "tests/test_report_hub_service.py::test_r_rpt_theme_35_hub_forwards_a2l_data_for_diff_ba_and_cdfx",
    ),
    (
        "R-RPT-THEME.35/3",
        RHUB,
        '        cdfx_html_extra = (\n            {"a2l_data": snapshot.a2l_data}\n            if snapshot.a2l_data is not None\n            else None\n        )',
        "        cdfx_html_extra = None",
        "tests/test_report_hub_service.py::test_r_rpt_theme_35_hub_forwards_a2l_data_for_diff_ba_and_cdfx",
    ),
    (
        "R-RPT-THEME.36/1",
        RHUB,
        "        paused=status_val == FLOW_STATUS_PAUSED,\n        a2l_data=snapshot.a2l_data,",
        "        paused=status_val == FLOW_STATUS_PAUSED,\n        a2l_data=None,",
        "tests/test_report_hub_service.py::test_r_rpt_theme_36_hub_flow_state_forwards_a2l_immutably",
    ),
    (
        "R-RPT-THEME.36/2",
        RHUB,
        "        if res.a2l_data is None and snapshot.a2l_data is not None:\n            return replace(res, a2l_data=snapshot.a2l_data)",
        "        if res.a2l_data is None and snapshot.a2l_data is not None:\n            res.a2l_data = snapshot.a2l_data\n            return res",
        "tests/test_report_hub_service.py::test_r_rpt_theme_36_hub_flow_state_forwards_a2l_immutably",
    ),
    (
        "R-RPT-THEME.37/1",
        RHUB,
        '        report_id="project",\n        title="Project Summary Report",\n        category="Session",\n        available=extracted is not None,\n        reason=reason,\n        supports_md=True,\n        supports_html=True,',
        '        report_id="project",\n        title="Project Summary Report",\n        category="Session",\n        available=extracted is not None,\n        reason=reason,\n        supports_md=True,\n        supports_html=False,',
        "tests/test_report_hub_service.py::test_r_rpt_theme_37_hub_9_reports_check_project_html_regex_and_snapshot",
    ),
    (
        "R-RPT-THEME.37/2",
        RHUB,
        '    elif getattr(result, "run_blocked_reason", None) or getattr(\n        result, "run_blocked_reason_code", None\n    ):',
        '    elif getattr(result, "run_blocked_reason", None):',
        "tests/test_report_hub_service.py::test_r_rpt_theme_37_hub_9_reports_check_project_html_regex_and_snapshot",
    ),
    (
        "R-RPT-THEME.37/3",
        RHUB,
        '    r"flow-report|flow-a2b|chain-set-report)"',
        '    r"flow-report|chain-set-report)"',
        "tests/test_report_hub_service.py::test_r_rpt_theme_37_hub_9_reports_check_project_html_regex_and_snapshot",
    ),
    (
        "R-RPT-THEME.37/4",
        RAPP,
        "            if callable(is_current_fn) and is_current_fn():",
        "            if True:",
        "tests/test_report_hub_service.py::test_r_rpt_theme_37_hub_9_reports_check_project_html_regex_and_snapshot",
    ),
    (
        "R-RPT-THEME.37/5",
        RHUB,
        "        if (\n            not isinstance(agg, AbcMapping)\n            or not isinstance(entries, AbcSequence)\n            or isinstance(entries, (str, bytes))\n        ):",
        "        if not hasattr(result, \"aggregates\") or not hasattr(result, \"entries\"):",
        "tests/test_report_hub_service.py::test_r_rpt_theme_37_hub_9_reports_check_project_html_regex_and_snapshot",
    ),
    (
        "R-RPT-THEME.37/6",
        RAPP,
        '                src_path = getattr(check_document, "source_path", None) or getattr(\n                    check_run_result, "source_path", None\n                )',
        '                src_path = getattr(change_service, "source_path", None)',
        "tests/test_report_hub_service.py::test_r_rpt_theme_37_hub_9_reports_check_project_html_regex_and_snapshot",
    ),
    (
        "R-RPT-THEME.38",
        RSVC,
        "    final_chunks.append(footer_html)\n    html_doc = render_html_document(",
        '    final_chunks.append("<script>bad</script>")\n    final_chunks.append(footer_html)\n    html_doc = render_html_document(',
        "tests/test_report_markup_safety.py::test_r_rpt_theme_38_all_12_reports_theme_print_html5_security_and_widgets",
    ),
    (
        "R-RPT-THEME.39",
        RSVC,
        '    doc_title = f"Project summary — {raw_proj}"\n    utc_str = format_report_utc(generated_at)',
        '    doc_title = f"Project summary — {raw_proj}"\n    utc_str = generated_at.strftime("%Y-%m-%dT%H:%M:%SZ")',
        "tests/test_report_markup_safety.py::test_r_rpt_theme_39_all_12_reports_canonical_utc_and_ste100_copy",
    ),
    (
        "R-RPT-THEME.40",
        RHUB,
        "import inspect\nimport os",
        "import inspect\nimport logging\nimport os",
        "tests/test_report_markup_safety.py::test_r_rpt_theme_40_whole_batch_invariants_purity_and_allowlist",
    ),
]


def _run_test(test_node: str, scratch: Path) -> Tuple[int, str]:
    env = os.environ.copy()
    for k in ("NO_COLOR", "S19_TEST_SHARD", "CI"):
        env.pop(k, None)
    env["HOME"] = str(scratch)
    env["XDG_CONFIG_HOME"] = str(scratch / "cfg")
    env["XDG_CACHE_HOME"] = str(scratch / "cache")
    env["XDG_DATA_HOME"] = str(scratch / "data")
    env["DISPLAY"] = ""
    env["WAYLAND_DISPLAY"] = ""
    env["PYTHONPATH"] = str(ROOT)
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "pytest", "-q", "--tb=no", "-p", "no:cacheprovider", test_node],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
    )
    summary = [ln.strip() for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if ln.strip()]
    return proc.returncode, summary[-1] if summary else ""


def main() -> int:
    scratch = Path(tempfile.mkdtemp(prefix="s19_inc5_mut_"))
    lines: List[str] = [f"mutant-run: {len(MUTANTS)} mutant(s)"]
    survived = 0
    try:
        for mid, rel_path, target, replacement, test_node in MUTANTS:
            fpath = ROOT / rel_path
            orig = fpath.read_text(encoding="utf-8")
            if orig.count(target) != 1:
                lines.append(f"{mid}: ANCHOR-MISSING")
                lines.append(f"    anchor count {orig.count(target)} in {rel_path}")
                lines.append("")
                survived += 1
                continue
            try:
                fpath.write_text(orig.replace(target, replacement, 1), encoding="utf-8")
                rc, summary = _run_test(test_node, scratch)
                verdict = "KILLED" if rc != 0 else "SURVIVED"
                if rc == 0:
                    survived += 1
                lines.append(f"{mid}: {verdict}")
                lines.append(f"    {summary}")
                lines.append("")
            finally:
                fpath.write_text(orig, encoding="utf-8")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    report = "\n".join(lines).rstrip() + "\n"
    EVIDENCE_OUT.write_text(report, encoding="utf-8")
    print(report, end="")
    return 0 if survived == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
