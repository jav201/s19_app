# Rulings, increment 3

All 6 E3 design and security review findings (2 BLOCKER, 3 MAJOR, 1 MINOR) folded into `inc-3/01-requirements.md` and `inc-3/graph.md` before E4 implementation.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `inc-3/01-requirements.md` R-RPT-THEME.23, `inc-3/graph.md` `_render_cdfx_limit_gauge` / `_render_cdfx_html` |
| F-2 | E3 | BLOCKER | fixed | `inc-3/01-requirements.md` R-RPT-THEME.23, `inc-3/graph.md` `_render_cdfx_map_heatmap` (T-10) |
| F-3 | E3 | MAJOR | fixed | `inc-3/01-requirements.md` R-RPT-THEME.20 / R-RPT-THEME.21, `inc-3/graph.md` `_render_mac_html_row` / `_render_mac_html` / `_render_a2l_html_row` / `_render_a2l_html` |
| F-4 | E3 | MAJOR | fixed | `inc-3/01-requirements.md` R-RPT-THEME.24, `inc-3/graph.md` `_render_full_cal_html` |
| F-5 | E3 | MAJOR | fixed | `inc-3/01-requirements.md` R-RPT-THEME.25, `inc-3/graph.md` `_render_full_cal_html` |
| F-6 | E3 | MINOR | fixed | `inc-3/graph.md` `_render_mac_html_row` / `_render_cdfx_html_detail` / `_render_cdfx_html` / `generate_cdfx_import_report_html` |
| F-7 | E5 | MAJOR | fixed | `s19_app/tui/services/artifact_diff_report_service.py` (`_render_mac_html`): emit `<span>` lines joined by `\n` inside `<pre>` instead of invalid `<div>` inside `<pre>` |
| F-8 | E5 | MAJOR | fixed | `tests/test_full_cal_compare_report.py` (`test_r_rpt_theme_24`): assert single-escaped `<title>` on hostile labels and verify CSS cascade order and no `:root` in extra CSS |
| F-9 | E5 | MAJOR | fixed | `tests/test_cdfx_service.py` (`test_r_rpt_theme_23`): add `TAB_VERB` enum, `BOOLEAN` scalar, `Below min`, `NaN`, inverted bounds, extreme float64 MAP mean, and 4-byte hex assertions |
| F-10 | E5 | MAJOR | fixed | `tests/test_mac_compare_service.py`, `tests/test_a2l_compare_service.py`, `tests/test_cdfx_service.py`: assert normalized filter counts on mismatched counts and add `block_diffs` pills/escaping |
| F-11 | E5 | MINOR | fixed | `s19_app/tui/services/artifact_diff_report_service.py` (`_render_cdfx_limit_gauge`, `_resolve_cdfx_a2l_limits`): return plain value on inverted `a2l_limits` and sentinel non-numeric A2L symbols |
| F-12 | E5 | MINOR | fixed | `s19_app/tui/services/artifact_diff_report_service.py`, `tests/test_cdfx_service.py`: align A2L MD empty prose, drop 3 unused imports, add STE100 word-count and deleted-helper checks |
