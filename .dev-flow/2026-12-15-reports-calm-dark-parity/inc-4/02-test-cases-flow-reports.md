# Cases, flow, fused flow, chain-set, and flow-a2b reports

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-RPT-THEME.27/1 | Flow HTML compact Calm Dark, print CSS, bounded title, 4 KPIs, exact verdict pills, 16 KiB cap, U+FFFD scrub, untouched MD | test_r_rpt_theme_27_flow_html_theme_budget_pills_and_escaping | full |
| R-RPT-THEME.28/1 | Flow HTML Bug #1 Not applied, Refusals, Written files metadata + external exclusion, plus 6 residual MD parity items | test_r_rpt_theme_28_flow_html_bug1_and_md_parity | full |
| R-RPT-THEME.29/1 | Fused Flow HTML compact Calm Dark, print CSS, filled pills, Check/CRC, Written files, islice Findings, cut_notes, 30-variant 16 KiB cap | test_r_rpt_theme_29_fused_flow_html_theme_parity_and_strict_budget | full |
| R-RPT-THEME.30/1 | Variant-scoped flow report format wiring for md, html, both, last-block-wins, auto_report, unknown fallback, and lock check | test_r_rpt_theme_30_run_flow_over_variants_honors_report_format | full |
| R-RPT-THEME.31/1 | Chain-Set HTML full CSS, 4 KPIs, bounded title, dynamic TOC, PAUSED/non-applied stamp, lexists symlink guard, isolated HTML failure, locked flow-a2b HTML | test_r_rpt_theme_31_chain_set_html_symlink_safety_and_flow_a2b_html | full |
| R-RPT-THEME.32/1 | Canonical YYYY-MM-DD HH:MM:SS UTC body stamps, STE100 copy <= 20 words, and byte-identical AC-6 Flow MD golden | test_r_rpt_theme_32_flow_utc_ste100_and_ac6_golden | full |
| R-RPT-THEME.33/1 | Legacy inline flow CSS, _status_css_class, unused html import, 8 retired hexes removed, pure LF, staging allowlist | test_r_rpt_theme_33_flow_retired_hexes_and_invariants | full |
| R-RPT-THEME.33/2 | Hue completeness census with zero unaccounted or stale literals after retiring 8 Flow CSS hexes | test_tc079_5c_hue_census_is_complete | full |
| R-RPT-THEME.33/3 | Binary-only report writes across all accounting modules | test_at193_no_accounting_module_writes_in_text_mode | full |
| R-RPT-THEME.33/4 | Staging allowlist guard for write_chain_set_report_outputs | test_tc_b99_13_no_final_name_replace_outside_placement | full |
| R-RPT-THEME.33/5 | Flow HTML pill rendering, U+2717, zero U+2716, and pure LF static gate | test_r_u2_32_flow_report_error_glyph_unified_and_zero_u2716 | full |
| R-RPT-THEME.33/6 | Chain-Set paired HTML discovery and per-lane HTML separation in Flow Execution F2 | test_r_flow_rptb_27_parallel_chain_set_report_excludes_unchecked_lane | full |
