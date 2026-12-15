# Cases, project summary HTML, Reports Hub parity, and 12-report cross-cutting audit

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-RPT-THEME.34/1 | Project Summary HTML Calm Dark, print CSS, pre.hex CSS vars, 240-char title from project_name, S-F6 filter callout, post-budgeted TOC, 4 KPIs, exact verdict pills, escaped hexdump XSS, 16 KiB cap, lexists symlink guard, untouched MD | test_r_rpt_theme_34_project_html_theme_filter_budget_xss_and_symlink | full |
| R-RPT-THEME.35/1 | Reports Hub a2l_data forwarding (non-None only) into before_after, ab_diff, and cdfx_import HTML | test_r_rpt_theme_35_hub_forwards_a2l_data_for_diff_ba_and_cdfx | full |
| R-RPT-THEME.36/1 | Reports Hub FlowReportState a2l_data forwarding with non-mutating copy and empty-dict preservation | test_r_rpt_theme_36_hub_flow_state_forwards_a2l_immutably | full |
| R-RPT-THEME.37/1 | Reports Hub 9-entry catalog, fail-closed check_report, atomic MD/HTML check & project dispatch, symlink-safe staging, check-report & flow-a2b discovery, check_run_is_current snapshot gating | test_r_rpt_theme_37_hub_9_reports_check_project_html_regex_and_snapshot | full |
| R-RPT-THEME.38/1 | Cross-cutting all 11 report families + flow-a2b: Calm Dark vs H2 Print-First, @media print, version strings, strict HTML5 nesting, zero scripts/handlers/URLs/bidi, CSS radio filters & details | test_r_rpt_theme_38_all_12_reports_theme_print_html5_security_and_widgets | full |
| R-RPT-THEME.39/1 | Cross-cutting all 11 report families + flow-a2b: canonical YYYY-MM-DD HH:MM:SS UTC generated body stamps, zero ISO generated stamps, ASD-STE100 <= 20 words/sentence | test_r_rpt_theme_39_all_12_reports_canonical_utc_and_ste100_copy | full |
| R-RPT-THEME.40/1 | Whole-batch invariants: staging allowlist, binary-only writes, hub AST purity, report_style stdlib purity, hue census | test_r_rpt_theme_40_whole_batch_invariants_purity_and_allowlist | full |
| R-RPT-THEME.40/2 | TUI deps seam law across s19_app/tui/app/reports.py | test_product_modules_reach_seam_names_only_through_deps | full |
| R-RPT-THEME.40/3 | Import census and format shim purity | test_tc654_format_census_and_shim_identity | full |
| R-RPT-THEME.40/4 | Engine-frozen path integrity | test_tc027_engine_modules_unchanged_vs_main | full |
| R-RPT-THEME.40/5 | Report service Markdown field-census and column-0 safety | test_no_escaped_field_is_emitted_at_the_head_of_its_line | full |
| R-RPT-THEME.40/6 | Hue completeness census across s19_app/tui | test_tc079_5c_hue_census_is_complete | full |
