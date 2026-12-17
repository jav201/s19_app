# Cases, TUI Design 0.8.0 Batch 2, increment 2

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-TB2.5/1 | Map all 5 validation severities, unknown-severity fallback (`""`), and all 4 `_mac_status_glyph` outcomes against `#0a0e1b`, `#0f1525`, `#131a2c`, and `#1b233a`; verify CR >= 4.5:1 on every pair, `INFO == VALUE` matching legend White, and `WARNING` + out-of-image MAC keeping `orange3` | tests/test_tui_b2_core_inspection.py::test_r_tb2_5_severity_and_mac_glyph_wcag_aa_contrast | full |
| R-TB2.5/2 | Mount live `#mac_records_list` and `#a2l_tags_list` (including `fixed_columns=2` cells) under `CALM_DARK_THEME`; verify rendered fg/bg cells on both tables (including `.datatable--fixed`) achieve CR >= 4.5:1 and propagate the Calm Dark tokens | tests/test_tui_b2_core_inspection.py::test_r_tb2_5_live_tables_and_fixed_columns_wcag_aa | full |
| R-TB2.6/1 | Render `build_mac_coverage_strip` across `coverage=None`, `0 of 0`, `0 of 100`, `1 of 100` (green `█░░░░`), `1 of 2` (`██░░░`), `100 of 100` (`█████`), `bar_width=0`, `15 of 10` clamped, `mac_total=0, mac_in_s19=5` (`░░░░░`), plus live Pilot `#mac_coverage_strip` with 1 of 100 in-image MAC records | tests/test_tui_b2_core_inspection.py::test_r_tb2_6_mac_coverage_strip_honest_nonzero_floor | full |
