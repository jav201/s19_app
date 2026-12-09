# Inc 3 Validation — Navigation Reconciliation & Compare Hub Restoration

- **Batch:** `2026-12-09-full-cal-compare`
- **Increment:** `inc-3`
- **Branch:** `feat/full-cal-compare` (base `main @ 62661e616`)
- **Source file budget:** `4/4` (`s19_app/tui/top_menu.py`, `s19_app/tui/screens_directionb/mac_compare.py`, `s19_app/tui/app/navigation.py`, `s19_app/tui/styles.tcss`)

## Requirement Coverage Matrix

| Req ID | Story | Test Function | Status | Negative Control |
| --- | --- | --- | --- | --- |
| `R-FULL-CMP.14` | `US-FULL-CMP-4` | `tests/test_nav_reconciliation_and_compare_hub.py::test_r_full_cmp_14_dropdown_quick_actions_and_1to1_taxonomy` | PASS | `M14` KILLED |
| `R-FULL-CMP.15` | `US-FULL-CMP-4` | `tests/test_nav_reconciliation_and_compare_hub.py::test_r_full_cmp_15_menubar_subview_breadcrumb_and_c17_scrub` | PASS | `M15` KILLED |
| `R-FULL-CMP.16` | `US-FULL-CMP-4` | `tests/test_nav_reconciliation_and_compare_hub.py::test_r_full_cmp_16_calibrate_dropdown_import_cdfx_roundtrip` | PASS | `M16` KILLED |
| `R-FULL-CMP.17` | `US-FULL-CMP-4` | `tests/test_nav_reconciliation_and_compare_hub.py::test_r_full_cmp_17_compare_hub_restored_with_four_modes_and_inspect_jump` | PASS | `M17` KILLED |
| `R-FULL-CMP.18` | `US-FULL-CMP-4` | `tests/test_nav_reconciliation_and_compare_hub.py::test_r_full_cmp_18_c7_purity_and_zero_raw_hex_nav_widgets` | PASS | `M18` KILLED |

## Verification Summary
- **TDD RED -> GREEN:** `5 failed` -> `5 passed` (`4.05s`).
- **Negative-Control Mutants (`M14`..`M18`):** `5/5 KILLED` (`18/18` batch cumulative).
- **Combined Regression Sweep:** `36 passed` (`38.64s`) across `test_nav_reconciliation_and_compare_hub.py`, `test_top_menu.py`, `test_nav_n1_cutover.py`, `test_tui_mac_compare.py`, `test_tui_a2l_compare.py`, `test_id_registry.py` (`406`), and `test_tc079_5c_hue_census_is_complete`, plus `13 passed` (`21.59s`) in `test_open_folder_chips.py`.
- **Static Lint:** `tui_lint: 0 error(s), 0 warning(s)`.
- **Evidence:** `.dev-flow/2026-12-09-full-cal-compare/inc-3/evidence/inc3-verification.txt`
- **Trace Check (Inc 1..3):** `trace_check: 4 US, 18 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)`
