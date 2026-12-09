# Inc 1 Validation — Headless Full Calibration Set Compare Engine & Validated Delta Export

- **Batch:** `2026-12-09-full-cal-compare`
- **Increment:** `inc-1`
- **Branch:** `feat/full-cal-compare` (base `main @ 62661e616`)
- **Source file budget:** `1/4` (`s19_app/tui/services/full_calibration_compare_service.py`)

## Requirement Coverage Matrix

| Req ID | Story | Test Function | Status | Negative Control |
| --- | --- | --- | --- | --- |
| `R-FULL-CMP.1` | `US-FULL-CMP-1` | `tests/test_full_calibration_compare.py::test_r_full_cmp_1_paired_set_assembly_s19_hex_and_refusals` | PASS | `M1` KILLED |
| `R-FULL-CMP.2` | `US-FULL-CMP-1` | `tests/test_full_calibration_compare.py::test_r_full_cmp_2_relocation_aware_scalar_enum_ascii_value_diff` | PASS | `M2` KILLED |
| `R-FULL-CMP.3` | `US-FULL-CMP-1` | `tests/test_full_calibration_compare.py::test_r_full_cmp_3_multi_element_val_blk_curve_and_map_deltas` | PASS | `M3` KILLED |
| `R-FULL-CMP.4` | `US-FULL-CMP-1` | `tests/test_full_calibration_compare.py::test_r_full_cmp_4_a2l_definition_and_breaking_schema_diff` | PASS | `M4` KILLED |
| `R-FULL-CMP.5` | `US-FULL-CMP-2` | `tests/test_full_calibration_compare.py::test_r_full_cmp_5_mac_a2l_reconciliation_and_drift_detection` | PASS | `M5` KILLED |
| `R-FULL-CMP.6` | `US-FULL-CMP-2` | `tests/test_full_calibration_compare.py::test_r_full_cmp_6_unattributed_raw_byte_census_and_coverage` | PASS | `M6` KILLED |
| `R-FULL-CMP.7` | `US-FULL-CMP-2` | `tests/test_full_calibration_compare.py::test_r_full_cmp_7_deterministic_order_and_validated_bidirectional_patch_export` | PASS | `M7` KILLED |
| `R-FULL-CMP.8` | `US-FULL-CMP-1` | `tests/test_full_calibration_compare.py::test_r_full_cmp_8_c7_purity_zero_ui_imports` | PASS | `M8` KILLED |

## Verification Summary
- **TDD RED -> GREEN:** `8 failed` -> `8 passed` (`0.33s`).
- **Negative-Control Mutants:** `8/8 KILLED`.
- **Combined Regression Sweep:** `60 passed` (`29.30s`) across `test_full_calibration_compare.py`, `test_a2l_compare_service.py`, `test_mac_compare_service.py`, `test_cdfx_patch_export.py`, `test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES=404`), and `test_tui_patch_json.py` (including `test_tc079_5c_hue_census_is_complete`).
- **Static Lint:** `tui_lint: 0 error(s), 0 warning(s)`.
- **Evidence:** `.dev-flow/2026-12-09-full-cal-compare/inc-1/evidence/inc1-verification.txt`
- **Trace Check:** `trace_check: 2 US, 8 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)`
