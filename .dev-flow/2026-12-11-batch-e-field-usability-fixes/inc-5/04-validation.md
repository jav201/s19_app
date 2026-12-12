# Batch E Increment 5 (`inc-5`) — Validation & E5 Evidence (US-BE-5)

- **Batch:** `2026-12-11-batch-e-field-usability-fixes`
- **Increment:** `inc-5` (`US-BE-5`: `R-BE.12`, `R-BE.13`, `R-BE.14`)
- **Design baseline:** `37aca4e19`
- **Runtime source files modified (`4/4`):**
  1. `s19_app/tui/screens_directionb/ab_diff.py` (pure LF)
  2. `s19_app/tui/app/checks_diff.py` (pure LF)
  3. `s19_app/tui/services/diff_report_service.py` (pure CRLF)
  4. `s19_app/tui/services/flow_report_service.py` (pure LF)
- **Test files touched:**
  - `tests/test_batch_e_inc5_ab_diff_and_reports.py` (new acceptance suite — 3 tests covering `R-BE.12`, `R-BE.13`, `R-BE.14` including end-to-end TUI `Report` wiring and strict HTML nesting parser)
  - `tests/test_batch_e_inc1_flow_usability.py` (1-line selector-census fix: bind `second_item = items[1]` before `pilot.click(second_item)`)
  - `tests/test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES = 429`)

## Verification Scorecard

| Gate | Command / Evidence | Result |
|---|---|---|
| RED capture | `.dev-flow/2026-12-11-batch-e-field-usability-fixes/inc-5/evidence/red.txt` | **3 FAILED** (genuine `AssertionError` on `R-BE.12`, `TypeError` on missing `a2l_data` kwarg on `R-BE.13`/`R-BE.14`) |
| GREEN capture | `.dev-flow/2026-12-11-batch-e-field-usability-fixes/inc-5/evidence/green.txt` | **3/3 PASSED** |
| Semantic mutations | `.dev-flow/2026-12-11-batch-e-field-usability-fixes/inc-5/evidence/mutants.txt` | **10/10 KILLED** (all `rc=1`, 0 survived) |
| Regression + Law guards | `test_diff_report_service`, `test_tui_check_chain_b94`, `test_tui_diff_compare_realpath`, `test_flow_report_composer_f2`, `test_flow_report_fusion`, `test_before_after_report`, `test_changes_symbol_entries`, `test_report_off_ui_thread`, `test_report_field_census`, `test_address_census`, `test_deps_seam_law`, `test_id_registry`, `test_u2_inc6_static_gates_zero`, `test_no_private_tokens`, `test_engine_unchanged`, `test_tui_check_editor`, `test_tui_directionb` | **PASS** (160 passed post-polish; 460 passed in E5 reviewer's 16-suite audit; 2 pre-existing unrelated failures in `test_tui_diff_screen.py` confirmed from pre-U1/batch-78 layout/palette premises) |
| Static lint | `tui_lint.py --strict s19_app/tui` | **0 error(s), 0 warning(s)** |
| Python 3.11 AST | `ast.parse(..., feature_version=(3, 11))` on all 5 files | **PASS** |
| EOL hygiene | Pure CRLF on `diff_report_service.py` (3311 CRLF, 0 LF-only); pure LF on `ab_diff.py`, `checks_diff.py`, `flow_report_service.py` | **PASS** |
| Independent E5 review | `eb563036-f156-441b-b0dd-4a0f32259152` (`research`) | **PASS** (`0 BLOCKER, 0 MAJOR, 5 MINOR`); folded MINOR-1..4 dead-code / `islice` / `_normalise` / `bool`-guard cleanups and re-verified 160 passed + `tui_lint` `0E/0W` |
