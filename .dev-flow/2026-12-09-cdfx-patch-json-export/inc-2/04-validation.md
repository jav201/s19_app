# Inc 2 Validation Record — Flow Execution Runtime Funnel A2L & Cross-Symbol Overlap Guard

- **Batch:** `2026-12-09-cdfx-patch-json-export`
- **Increment:** `inc-2`
- **Branch / Base:** `feat/cdfx-patch-json-export` (`7461db7fa`, Inc 1 `a1cedfc9d`)
- **Source Files Modified (`2/4` budget):**
  - `s19_app/tui/services/flow_execution_service.py` *(C-7 pure)*
  - `s19_app/tui/services/cdfx_import_service.py` *(C-7 pure — exact-span address-only A2L rule lookup)*
- **Test Files Modified (uncapped):**
  - `tests/test_flow_funnel_a2l_guard.py` *(new — 4 tests covering `R-CDFX-EXP.9`..`R-CDFX-EXP.12`)*
  - `tests/test_id_registry.py` *(bumped `EXPECTED_SCANNED_TEST_FILES` `401 -> 402`)*
- **Evidence Log:** `.dev-flow/2026-12-09-cdfx-patch-json-export/inc-2/evidence/inc2-verification.txt`

## Requirement Verification Matrix

| Req ID | Test Function | TDD RED | TDD GREEN | Mutant ID | Mutant Verdict |
| --- | --- | --- | --- | --- | --- |
| `R-CDFX-EXP.9` | `test_r_cdfx_exp_9_funnel_a2l_calibration_rule_blocks_execution` | FAILED | PASSED | `M9a`, `M9b` | KILLED |
| `R-CDFX-EXP.10` | `test_r_cdfx_exp_10_funnel_cross_symbol_overlap_blocks_and_deduplicates_collisions` | FAILED | PASSED | `M10` | KILLED |
| `R-CDFX-EXP.11` | `test_r_cdfx_exp_11_multi_variant_funnel_and_patch_a2l_override_parity` | FAILED | PASSED | `M11` | KILLED |
| `R-CDFX-EXP.12` | `test_r_cdfx_exp_12_non_funnel_no_a2l_regression_and_c7_purity` | PASSED (baseline guard) | PASSED | `M12` | KILLED |

## Gate Summary

- **Inc 2 + Inc 1 Unit Suite:** `12 passed in 0.35s` (`0` skipped, `0` failed).
- **Negative-Control Mutants:** `5/5 KILLED` (`M9a`, `M9b`, `M10`, `M11`, `M12`).
- **Flow / Funnel / Patch-Truth / Symbol-Entry / Law-Guard Regressions:**
  - `test_flow_funnel_a2l_guard.py` + `test_cdfx_patch_export.py` + `test_flow_funnel_b96.py` + `test_b99_patch_truth.py` + `test_changes_symbol_entries.py` + `test_b101_flow_ext_copy.py` + `test_id_registry.py` + `test_tc079_5c_hue_census_is_complete`: `145 passed, 3 skipped` (`0` failed; the 3 skips are pre-existing Windows-only `skipif(not sys.platform.startswith("win"))` tests in `test_b101_flow_ext_copy.py` lines 563, 796, 1268).
  - `tests/test_b97_flow_execution.py`: `75 passed` (`0` skipped, `0` failed).
  - Repo-wide `*cdfx*.py`: `16 passed` (`0` skipped, `0` failed).
  - `tests/test_b102_flow_block_edit.py`: `34 passed` (`0` skipped, `0` failed).
  - `tests/test_flow_report_composer_f2.py`: `8 passed`; `tests/test_flow_a2b_b94.py`: `13 passed`.
  - `tui_lint.py --strict`: `0 error(s), 0 warning(s)`.
- **Traceability (`trace_check.py`):** `trace_check: 1 US, 4 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)` against Inc 1 commit `a1cedfc9d`.
