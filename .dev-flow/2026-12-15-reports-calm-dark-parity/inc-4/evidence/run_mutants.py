#!/usr/bin/env python3
"""Adversarial mutant battery for inc-4 (R-RPT-THEME.27..33) in dev-flow closed format."""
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

FRS = "s19_app/tui/services/flow_report_service.py"
FFRS = "s19_app/tui/services/flow_fused_report_service.py"
FES = "s19_app/tui/services/flow_execution_service.py"

# (mutant_name, rel_path, target, replacement, test_node)
MUTANTS: List[Tuple[str, str, str, str, str]] = [
    (
        "R-RPT-THEME.27/1",
        FRS,
        "    return escape_html(text, limit=None)",
        "    return text",
        "tests/test_flow_report_service.py::test_r_rpt_theme_27_flow_html_theme_budget_pills_and_escaping",
    ),
    (
        "R-RPT-THEME.27/2",
        FRS,
        "    budget = _ByteBudget(\n        limit=max(0, FLOW_REPORT_MAX_TOTAL_BYTES - shell_overhead - footer_bytes - trunc_reserve)\n    )",
        "    budget = _ByteBudget(limit=FLOW_REPORT_MAX_TOTAL_BYTES)",
        "tests/test_flow_report_service.py::test_r_rpt_theme_27_flow_html_theme_budget_pills_and_escaping",
    ),
    (
        "R-RPT-THEME.28/1",
        FRS,
        '    put_html(na_html, "Not applied")',
        '    pass  # mutant drops Not applied',
        "tests/test_flow_report_service.py::test_r_rpt_theme_28_flow_html_bug1_and_md_parity",
    ),
    (
        "R-RPT-THEME.28/2",
        FRS,
        "    excluded_saved = {\n        rec.saved_name\n        for rec in state.write_records\n        if not is_included(rec.block_index)\n    } | {\n        rec.copied_output_name\n        for rec in state.external_records\n        if rec.copied_output_name and not is_included(rec.block_index)\n    }",
        "    excluded_saved = {\n        rec.saved_name\n        for rec in state.write_records\n        if not is_included(rec.block_index)\n    }",
        "tests/test_flow_report_service.py::test_r_rpt_theme_28_flow_html_bug1_and_md_parity",
    ),
    (
        "R-RPT-THEME.28/3",
        FRS,
        '                f"<td>{_h(_redact_absolute_paths(ref.message))}</td></tr>"',
        '                f"<td>{_h(ref.message)}</td></tr>"',
        "tests/test_flow_report_service.py::test_r_rpt_theme_28_flow_html_bug1_and_md_parity",
    ),
    (
        "R-RPT-THEME.29/1",
        FFRS,
        '        if sec.written_paths:\n            detail_lines.append("<p><strong>Written files:</strong></p><ul>")',
        '        if False and sec.written_paths:\n            detail_lines.append("<p><strong>Written files:</strong></p><ul>")',
        "tests/test_flow_report_fusion.py::test_r_rpt_theme_29_fused_flow_html_theme_parity_and_strict_budget",
    ),
    (
        "R-RPT-THEME.29/2",
        FFRS,
        '        if cut_notes:\n            cut_html = render_callout(',
        '        if False and cut_notes:\n            cut_html = render_callout(',
        "tests/test_flow_report_fusion.py::test_r_rpt_theme_29_fused_flow_html_theme_parity_and_strict_budget",
    ),
    (
        "R-RPT-THEME.29/3",
        FFRS,
        '        if not put_html(stub_lines, f"variant[{sec.variant_id}]"):\n            continue',
        '        chunks.extend(stub_lines)',
        "tests/test_flow_report_fusion.py::test_r_rpt_theme_29_fused_flow_html_theme_parity_and_strict_budget",
    ),
    (
        "R-RPT-THEME.29/4",
        FFRS,
        '            pill = render_pill(_raw_cell(lbl, limit=32), _flow_status_tone(lbl), glyph=glyph)',
        '            pill = _h(lbl)',
        "tests/test_flow_report_fusion.py::test_r_rpt_theme_29_fused_flow_html_theme_parity_and_strict_budget",
    ),
    (
        "R-RPT-THEME.30/1",
        FES,
        "                    report_format=fused_fmt,",
        "                    report_format=REPORT_FMT_MD,",
        "tests/test_flow_report_fusion.py::test_r_rpt_theme_30_run_flow_over_variants_honors_report_format",
    ),
    (
        "R-RPT-THEME.30/2",
        FES,
        "        raw_fmt = report_blocks[-1].report_format if report_blocks else REPORT_FMT_MD",
        "        raw_fmt = report_blocks[0].report_format if report_blocks else REPORT_FMT_MD",
        "tests/test_flow_report_fusion.py::test_r_rpt_theme_30_run_flow_over_variants_honors_report_format",
    ),
    (
        "R-RPT-THEME.31/1",
        FES,
        '    candidate = f"{base}-{CHAIN_SET_REPORT_STEM}{ext}"\n    if not os.path.lexists(dest_dir / candidate):',
        '    candidate = f"{base}-{CHAIN_SET_REPORT_STEM}{ext}"\n    if not (dest_dir / candidate).exists():',
        "tests/test_flow_chainset_b94.py::test_r_rpt_theme_31_chain_set_html_symlink_safety_and_flow_a2b_html",
    ),
    (
        "R-RPT-THEME.31/2",
        FRS,
        '    if norm == "pass":',
        '    if "pass" in norm:',
        "tests/test_flow_chainset_b94.py::test_r_rpt_theme_31_chain_set_html_symlink_safety_and_flow_a2b_html",
    ),
    (
        "R-RPT-THEME.31/3",
        FES,
        "                            if emit_a2b_html:",
        "                            if False and emit_a2b_html:",
        "tests/test_flow_chainset_b94.py::test_r_rpt_theme_31_chain_set_html_symlink_safety_and_flow_a2b_html",
    ),
    (
        "R-RPT-THEME.31/4",
        FES,
        "                report_format=REPORT_FMT_HTML,\n                now_fn=lambda: captured_ts,",
        "                report_format=REPORT_FMT_MD,\n                now_fn=lambda: captured_ts,",
        "tests/test_flow_chainset_b94.py::test_r_rpt_theme_31_chain_set_html_symlink_safety_and_flow_a2b_html",
    ),
    (
        "R-RPT-THEME.31/5",
        FES,
        "        compact_css=False,",
        "        compact_css=True,",
        "tests/test_flow_chainset_b94.py::test_r_rpt_theme_31_chain_set_html_symlink_safety_and_flow_a2b_html",
    ),
    (
        "R-RPT-THEME.31/6",
        FES,
        '    elif n_paused:\n        stamp_text, stamp_tone = "PAUSED", "info"',
        '    elif False and n_paused:\n        stamp_text, stamp_tone = "PAUSED", "info"',
        "tests/test_flow_chainset_b94.py::test_r_rpt_theme_31_chain_set_html_symlink_safety_and_flow_a2b_html",
    ),
    (
        "R-RPT-THEME.32",
        FES,
        "    utc_str = format_report_utc(generated_at)",
        '    utc_str = generated_at.strftime("%Y-%m-%dT%H:%M:%SZ")',
        "tests/test_flow_report_service.py::test_r_rpt_theme_32_flow_utc_ste100_and_ac6_golden",
    ),
    (
        "R-RPT-THEME.33",
        FRS,
        '    """Compose a self-contained, XSS-safe, byte-bounded HTML5 flow report (R-FLOW-RPTB.12)."""',
        '    """Compose a self-contained HTML5 flow report (#ff6b6b)."""',
        "tests/test_flow_report_service.py::test_r_rpt_theme_33_flow_retired_hexes_and_invariants",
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
    scratch = Path(tempfile.mkdtemp(prefix="s19_inc4_mut_"))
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
