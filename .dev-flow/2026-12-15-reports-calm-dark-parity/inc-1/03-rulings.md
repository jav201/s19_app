# Rulings, increment 1

All 11 E3 design and security review findings (3 BLOCKER, 6 MAJOR, 2 MINOR) folded into `inc-1/01-requirements.md`, `inc-1/interfaces.md`, and `inc-1/graph.md` before E4 implementation.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `inc-1/interfaces.md`, `inc-1/graph.md` |
| F-2 | E3 | BLOCKER | fixed | `inc-1/01-requirements.md` R-RPT-THEME.9, `inc-1/graph.md` render_status_filter / render_details_card |
| F-3 | E3 | BLOCKER | fixed | `inc-1/01-requirements.md` R-RPT-THEME.2/5/7/8/9, `inc-1/graph.md` sanitize_extra_css / SVG / heatmap / filter |
| F-4 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` R-RPT-THEME.11, `inc-1/interfaces.md`, `inc-1/graph.md` render_html_document |
| F-5 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` R-RPT-THEME.1 |
| F-6 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` R-RPT-THEME.2/3, `inc-1/graph.md` render_html_document |
| F-7 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` R-RPT-THEME.7, `inc-1/graph.md` render_limit_gauge_svg / render_stacked_bar_svg |
| F-8 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` R-RPT-THEME.8, `inc-1/graph.md` render_diverging_heatmap |
| F-9 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` R-RPT-THEME.5, `inc-1/graph.md` escape_html |
| F-10 | E3 | MINOR | fixed | `inc-1/01-requirements.md` R-RPT-THEME.6, `inc-1/graph.md` render_toc |
| F-11 | E3 | MINOR | fixed | `inc-1/01-requirements.md` R-RPT-THEME.4/10, `inc-1/interfaces.md`, `inc-1/graph.md` format_report_utc |
| F-12 | E5 | MAJOR | fixed | `s19_app/tui/services/report_style.py` sanitize_extra_css, `inc-1/01-requirements.md` R-RPT-THEME.5, `inc-1/graph.md` |
| F-13 | E5 | MAJOR | fixed | `s19_app/tui/services/report_style.py` render_html_document / REPORT_MINIMAL_CSS |
| F-14 | E5 | MAJOR | fixed | `s19_app/tui/services/report_style.py` render_status_filter |
| F-15 | E5 | MAJOR | fixed | `tests/test_report_markup_safety.py` heatmap test, `inc-1/evidence/run_mutants.py` |
| F-16 | E5 | MINOR | fixed | `s19_app/tui/services/report_style.py` _norm_ratio |
| F-17 | E5 | MINOR | fixed | `s19_app/tui/services/report_style.py` _safe_nonneg_count |
| F-18 | E5 | MINOR | fixed | `s19_app/tui/services/report_style.py` REPORT_BASE_CSS / REPORT_MINIMAL_CSS, `inc-1/interfaces.md` |
