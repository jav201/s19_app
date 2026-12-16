# Rulings, increment 2

All 10 E3 design and security review findings (3 BLOCKER, 4 MAJOR, 3 MINOR) folded into `inc-2/01-requirements.md` and `inc-2/graph.md` before E4 implementation.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` Slice, `inc-2/graph.md` compose_before_after_report |
| F-2 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-RPT-THEME.12/18, `inc-2/graph.md` _html_header / _html_run_rows / generate_diff_report_html |
| F-3 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-RPT-THEME.12/13/16/17, `inc-2/graph.md` _html_hex_row / _html_hex_windows / generate_check_report_html |
| F-4 | E3 | MAJOR | fixed | `inc-2/01-requirements.md` R-RPT-THEME.14, `inc-2/graph.md` _html_a2l_run_breakdown |
| F-5 | E3 | MAJOR | fixed | `inc-2/01-requirements.md` R-RPT-THEME.12, `inc-2/graph.md` _html_stats |
| F-6 | E3 | MAJOR | fixed | `inc-2/01-requirements.md` Slice, `inc-2/graph.md` _html_audit_header / _html_provenance / _html_linkage / _html_flow_change_attribution |
| F-7 | E3 | MAJOR | fixed | `inc-2/01-requirements.md` R-RPT-THEME.16/17, `inc-2/graph.md` generate_check_report_html |
| F-8 | E3 | MINOR | fixed | `inc-2/graph.md` generate_check_report_md / generate_check_report_html |
| F-9 | E3 | MINOR | fixed | `inc-2/01-requirements.md` R-RPT-THEME.18 |
| F-10 | E3 | MINOR | fixed | `inc-2/01-requirements.md` R-RPT-THEME.19, `inc-2/graph.md` |
| F-11 | E5 | MAJOR | fixed | `s19_app/tui/services/diff_report_service.py` (`_extract_field_value`, `_format_scalar_delta_html`): stop scanning at `Text:` and guard `TAB_VERB` enum labels |
| F-12 | E5 | MINOR | fixed | `s19_app/tui/services/diff_report_service.py` (`_HTML_KIND_TONE`, `_html_a2l_run_breakdown`): map display labels `"only in A"` / `"only in B"` to `err` / `info` pills |
| F-13 | E5 | MAJOR | fixed | `tests/test_diff_report_service.py`, `tests/test_before_after_report.py`, `tests/test_batch_e_inc4_check_reports.py`: strengthened all 7 inc-2 tests (including Check HTML `run_blocked_reason` and `result.issues`) to achieve verified `full` coverage |
| F-14 | E5 | MINOR | fixed | `s19_app/tui/services/check_report_service.py`: removed dead `_html_esc` and unused `import html` |
| F-15 | E5 | MINOR | fixed | `inc-2/graph.md`: removed `tool version` from `_html_header` description (emitted in `render_footer`) |
