# Cases, flow, fused flow, chain-set, and flow-a2b reports

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-RPT-THEME.27/1 | Flow HTML compact Calm Dark, print CSS, bounded title, 4 KPIs, exact verdict pills, 16 KiB cap, U+FFFD scrub, untouched MD | test_r_rpt_theme_27_flow_html_theme_budget_pills_and_escaping | full |
| R-RPT-THEME.28/1 | Flow HTML Bug #1 Not applied, Refusals, Written files metadata + external exclusion, plus 6 residual MD parity items | test_r_rpt_theme_28_flow_html_bug1_and_md_parity | full |
| R-RPT-THEME.29/1 | Fused Flow HTML compact Calm Dark, print CSS, Written files, islice redacted Findings, cut_notes, 30-variant 16 KiB ceiling | test_r_rpt_theme_29_fused_flow_html_theme_parity_and_strict_budget | full |
| R-RPT-THEME.30/1 | Variant-scoped flow report format wiring for md, html, both, auto_report, and unknown fallback under lock | test_r_rpt_theme_30_run_flow_over_variants_honors_report_format | full |
| R-RPT-THEME.31/1 | Chain-Set HTML full CSS, dynamic TOC, lexists symlink guard, paired binary writer, isolated HTML failure, flow-a2b HTML | test_r_rpt_theme_31_chain_set_html_symlink_safety_and_flow_a2b_html | full |
| R-RPT-THEME.32/1 | Canonical YYYY-MM-DD HH:MM:SS UTC body stamps, STE100 copy <= 20 words, and byte-identical AC-6 Flow MD golden | test_r_rpt_theme_32_flow_utc_ste100_and_ac6_golden | full |
| R-RPT-THEME.33/1 | Legacy inline flow CSS, _status_css_class, unused html import, and all 8 retired hex literals removed with pure LF | test_r_rpt_theme_33_flow_retired_hexes_and_invariants | full |
