# Inc 2 Validation Record — Patch Editor V2 Split Calibration Workbench UI

- **Batch:** `2026-12-08-patch-v2-and-nav-n1`
- **Increment:** `inc-2`
- **Branch / Base:** `feat/patch-v2-and-nav-n1` (`46821d408`)
- **Source Files Modified (`4/4` budget):**
  - `s19_app/tui/screens_directionb/patch_editor/sheet.py`
  - `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`
  - `s19_app/tui/window_help.py`
  - `s19_app/tui/styles.tcss`
- **Test Files Modified (uncapped):**
  - `tests/test_patch_v2_workbench.py` *(new — 6 end-to-end Textual pilot tests covering `R-PE-V2.9`..`R-PE-V2.14`)*
  - `tests/test_id_registry.py` *(bumped `EXPECTED_SCANNED_TEST_FILES` `397 -> 398`)*
  - `tests/support/b103_inc8_s2.py` *(scoped `bar_statics` to `#patch_sheet_bar`)*
  - `tests/test_b103_inc8_s2_sheet_keys.py`, `tests/test_b103_inc8_p_layout.py`, `tests/test_b103_inc9_w_select.py` *(reconciled superseded 9-row `LANDS IN` / h-scroll / 143-col strip width assertions with V2)*
- **Evidence Log:** `.dev-flow/2026-12-08-patch-v2-and-nav-n1/inc-2/evidence/inc2-verification.txt`

## Requirement Verification Matrix

| Req ID | Test Function | TDD RED | TDD GREEN | Mutant ID | Mutant Verdict |
| --- | --- | --- | --- | --- | --- |
| `R-PE-V2.9` | `test_r_pe_v2_9_split_workbench_zero_hscroll_and_slimmer_lands_in` | FAILED | PASSED | `M9` | KILLED |
| `R-PE-V2.10` | `test_r_pe_v2_10_four_base_fields_was_lines_and_s19_memory_context` | FAILED | PASSED | `M10` | KILLED |
| `R-PE-V2.11` | `test_r_pe_v2_11_live_bidirectional_hex_dec_utf_sync_and_stage` | FAILED | PASSED | `M11` | KILLED |
| `R-PE-V2.12` | `test_r_pe_v2_12_fail_closed_invalid_base_input_and_revert_recovery` | FAILED | PASSED | `M12` | KILLED |
| `R-PE-V2.13` | `test_r_pe_v2_13_bench_cursor_four_base_sync_tool_labels_and_focus` | FAILED | PASSED | `M13` | KILLED |
| `R-PE-V2.14` | `test_r_pe_v2_14_window_help_covers_v2_controls_and_zero_raw_hex` | FAILED | PASSED | `M14` | KILLED |

## Gate Summary

- **Inc 2 Workbench Suite:** `6 passed in 2.16s` (`0` skipped, `0` failed).
- **Negative-Control Mutants:** `6/6 KILLED` (`M9`..`M14`).
- **TUI Static Lint (`tui_lint.py --strict`):** `0 error(s), 0 warning(s)`.
- **Regression & Law-Guard Suites:** `200/200` passing (including hue census `test_tc079_5c_hue_census_is_complete`, `test_tc_b97_32_patch_help_names_every_label`, `test_id_registry.py`, and batch-103 sheet/bench suites).
- **Traceability (`trace_check.py`):** `trace_check: 2 US, 6 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)`
