# Rulings, TUI Design 0.8.0 Batch 2, increment 2

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | MAJOR | fixed | `inc-2/01-requirements.md`, `inc-2/graph.md`, `s19_app/tui/styles.tcss`: appended `DataTable > .datatable--fixed { background: $odd-row; }` in the Batch 2 CSS tail so fixed columns clear WCAG AA (`>= 5.42:1` unfocused/focused) without touching any of the 794 baseline rules |
| F-2 | E3 | MAJOR | fixed | `inc-2/graph.md`, `s19_app/tui/app/shared.py`: mapped `ValidationSeverity.INFO` to Calm Dark `VALUE` (`#e9e9e9`, 12.83-15.85:1) preserving the A2L/MAC Legend White contract and keeping the `CYAN` Address column accent distinct on `OUT_OF_IMAGE` MAC rows |
| F-3 | E3 | MAJOR | fixed | `inc-2/02-test-cases.md`, `inc-2/graph.md`: expanded test cases to cover live `#mac_records_list`, `#a2l_tags_list` (including `fixed_columns=2`), and `#mac_coverage_strip` propagation plus `coverage=None`, `bar_width=0`, `mac_in_s19 > mac_total`, `mac_total == 0`, and unknown-severity fallback boundaries |
| F-4 | E3 | MINOR | fixed | `inc-2/01-requirements.md`: updated `R-TB2.5` to preserve both warning rows and out-of-image MAC glyphs plus white info legend parity, and aligned pass-threshold counts (`9/9` and `8/8`) |
| F-5 | E3 | MINOR | fixed | `inc-2/graph.md`: documented `from ..insight_style import CYAN, DGRAY, GREEN, LABEL, RED, VALUE` (`test_import_census.py` invariant) and `_mac_status_glyph` / `_MAC_COPY_GLYPHS` callers |
| F-6 | E5 | MAJOR | fixed | `tests/test_tui_b2_core_inspection.py`, `inc-2/evidence/run_mutants.py`: measured non-cursor `.datatable--fixed` (`render_line(2)`) and cursor (`render_line(1)`) across both unfocused and focused states (`fixed_bgs` 4-state dict) and added `R-TB2.5/4` focus-only CSS mutant (`5/5 KILLED`, pass-1 archived to `mutants-pass1.txt`) |
| F-7 | E5 | MINOR | fixed | `tests/test_tui_b2_core_inspection.py`: split `GREEN` and `"orange3"` MAC glyph checks into separate assertions and added live `CAL_OK` `GREEN` assertion on `#a2l_tags_list` |
