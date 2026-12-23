# Rulings, TUI Design 0.8.0 Batch 3, increment 1

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `inc-1/graph.md`, `inc-1/02-test-cases-inc1.md` (drop `#223050` from `tests/test_tui_patch_json.py::_EXCLUDED_LITERALS`) |
| F-2 | E3 | BLOCKER | fixed | `inc-1/graph.md`, `inc-1/02-test-cases-inc1.md` (bump `EXPECTED_SCANNED_TEST_FILES` `443 -> 444` in `tests/test_id_registry.py`) |
| F-3 | E3 | MAJOR | fixed | `inc-1/graph.md`, `inc-1/02-test-cases-inc1.md` (unconditional in-repo AST+CSS 86-site sweep, focused/unfocused & 5-severity & WCAG AA probes, `80x24` `.mac-cmp-filter-chip` narrow check) |
| F-4 | E3 | MINOR | fixed | `inc-1/graph.md` (documented two verified benign App-CSS cascade-promotion deltas and pure LF constraint on `styles.tcss`) |
| F-5 | E5 | MAJOR | fixed | `tests/test_tui_b3_compare_reports.py`, `inc-1/evidence/run_mutants.py` (added unfocused/focused + WCAG AA probes for `#cdfx_imp_load_button`, `#rpt_hub_gen_selected_button`, `#rpt_hub_fmt_both` and button-focus drop mutants `R-TB3.2/4`, `R-TB3.2/5`) |
| F-6 | E5 | MINOR | fixed | `tests/test_tui_b3_compare_reports.py`, `inc-1/evidence/run_mutants.py` (removed unused `import os`; scan property/var values after `:` so top-level `$var: #hex` leaks fail unconditionally + mutant `R-TB3.1/3`) |
