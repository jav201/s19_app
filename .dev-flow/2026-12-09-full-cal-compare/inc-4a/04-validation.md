# Inc 4a Validation — Option C2 Full Calibration Set Compare TUI Workbench

- **Batch:** `2026-12-09-full-cal-compare`
- **Increment:** `inc-4a`
- **Branch:** `feat/full-cal-compare` (base `main @ 62661e616`)
- **Source file budget:** `4/4` (`s19_app/tui/screens_directionb/full_cal_compare.py`, `s19_app/tui/app/compose_screens.py`, `s19_app/tui/app/checks_diff.py`, `s19_app/tui/styles.tcss`)

## Requirement Coverage Matrix

| Req ID | Story | Test Function | Status | Negative Control |
| --- | --- | --- | --- | --- |
| `R-FULL-CMP.19` | `US-FULL-CMP-4` | `tests/test_tui_full_cal_compare.py::test_r_full_cmp_19_compare_hub_full_cal_mode_exclusive_and_crumb_sync` | PASS | `M19` KILLED |
| `R-FULL-CMP.20` | `US-FULL-CMP-4` | `tests/test_tui_full_cal_compare.py::test_r_full_cmp_20_c2_compare_coverage_filters_search_swap_and_inspector` | PASS | `M20` KILLED |
| `R-FULL-CMP.21` | `US-FULL-CMP-4` | `tests/test_tui_full_cal_compare.py::test_r_full_cmp_21_bidirectional_export_open_patch_handoff_h2_report_and_copy` | PASS | `M21` KILLED |
| `R-FULL-CMP.22` | `US-FULL-CMP-4` | `tests/test_tui_full_cal_compare.py::test_r_full_cmp_22_c7_purity_zero_raw_hex_os_clipboard_and_c17_escaping` | PASS | `M22` KILLED |

## Verification Summary
- **TDD RED -> GREEN:** `4 failed` -> `4 passed` (`12.44s`).
- **Negative-Control Mutants (`M19`..`M22`):** `4/4 KILLED` (`22/22` batch cumulative).
- **Combined Regression Sweep & Law Guards:** `34 passed` (`54.07s` across Full Cal Compare, Nav Reconciliation, MAC Compare, A2L Compare, N1 Cutover, `test_id_registry.py` `407`, and hue census) + `1 passed` (`test_tc_b99_13_no_final_name_replace_outside_placement`) + `8 passed` (`test_cdfx_patch_export.py`).
- **Static Lint:** `tui_lint: 0 error(s), 0 warning(s)`.
- **Evidence:** `.dev-flow/2026-12-09-full-cal-compare/inc-4a/evidence/inc4a-verification.txt`
- **Trace Check (Inc 1..4a):** `trace_check: 4 US, 22 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)`
