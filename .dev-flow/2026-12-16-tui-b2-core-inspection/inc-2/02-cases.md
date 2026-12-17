# Cases, TUI Design 0.8.0 Batch 2, increment 2

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-TB2.5/1 | Map all five validation severities and all four MAC status glyphs against `#0a0e1b`, `#0f1525`, `#131a2c`, and `#1b233a` Calm Dark table surfaces; every pair resolves via `rich.color.Color` to CR >= 4.5:1 while `WARNING` and out-of-image MAC keep `orange3` | tests/test_tui_b2_core_inspection.py::test_r_tb2_5_severity_and_mac_glyph_wcag_aa_contrast | full |
| R-TB2.6/1 | Render `build_mac_coverage_strip` for `0 of 0`, `0 of 100`, `1 of 100`, `1 of 2`, and `100 of 100`; zero coverage renders 5 empty cells, `1 of 100` paints at least 1 filled `█` cell in `GREEN`, and `100 of 100` paints 5 filled cells | tests/test_tui_b2_core_inspection.py::test_r_tb2_6_mac_coverage_strip_honest_nonzero_floor | full |
