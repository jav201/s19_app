# Cases, shared report style

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-RPT-THEME.1/1 | AST scan of shared style module imports | test_r_rpt_theme_1_pure_stdlib_leaf_no_logging_or_tui | full |
| R-RPT-THEME.2/1 | standard Calm Dark HTML document + print light tokens | test_r_rpt_theme_2_calm_dark_screen_and_print_paper_light | full |
| R-RPT-THEME.3/1 | light_default document emits screen Paper Light root outside print | test_r_rpt_theme_3_light_default_screen_paper_light | full |
| R-RPT-THEME.4/1 | aware offset, UTC, naive, and None timestamp normalization | test_r_rpt_theme_4_canonical_utc_timestamp | full |
| R-RPT-THEME.5/1 | XSS markup, dropped Unicode categories, preserve_newlines, limits | test_r_rpt_theme_5_escape_html_and_limits | full |
| R-RPT-THEME.5/2 | nested style breakout and external CSS directives | test_r_rpt_theme_5_sanitize_extra_css_blocks_breakout_and_urls | full |
| R-RPT-THEME.6/1 | header, TOC, KPI strip, pill, callout, footer escaping and defaults | test_r_rpt_theme_6_chrome_builders_escape_and_normalize | full |
| R-RPT-THEME.7/1 | stacked SVG bar proportions, class whitelist, zero/negative/NaN | test_r_rpt_theme_7_stacked_bar_svg_and_edge_cases | full |
| R-RPT-THEME.7/2 | limit gauge overflow, single-value, huge float span, NaN/equal limits | test_r_rpt_theme_7_limit_gauge_svg_overflow_and_edges | full |
| R-RPT-THEME.8/1 | diverging 2D heatmap classes, missing deltas, ragged/NaN matrices | test_r_rpt_theme_8_diverging_heatmap_and_edge_cases | full |
| R-RPT-THEME.9/1 | details disclosure open state, underscore status tokens, filter print CSS | test_r_rpt_theme_9_details_and_css_status_filter | full |
| R-RPT-THEME.10/1 | browser-surface hex tokens accounted in hue census | test_r_rpt_theme_10_hue_census_excludes_new_browser_hexes | full |
| R-RPT-THEME.11/1 | minimal and base CSS UTF-8 byte ceilings and LF-only line endings | test_r_rpt_theme_11_css_byte_budgets_and_lf_only | full |
