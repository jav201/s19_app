# Inc 1 Validation Record — Pure 4-Base Transcoder & Adaptive V2 Sheet Model

- **Batch:** `2026-12-08-patch-v2-and-nav-n1`
- **Increment:** `inc-1`
- **Branch / Base:** `feat/patch-v2-and-nav-n1` (`0a4178992`)
- **Source Files Modified (`1/4` budget):**
  - `s19_app/tui/patch_four_base.py` *(new, C-7 pure — zero Textual imports, zero file I/O, zero raw `#RRGGBB` literals)*
- **Test Files Modified (uncapped):**
  - `tests/test_patch_four_base.py` *(new — 13 collected nodes covering `R-PE-V2.1`..`R-PE-V2.8`)*
  - `tests/test_id_registry.py` *(bumped `EXPECTED_SCANNED_TEST_FILES` `396 -> 397`)*
- **Evidence Log:** `.dev-flow/2026-12-08-patch-v2-and-nav-n1/inc-1/evidence/inc1-verification.txt`

## Requirement Verification Matrix

| Req ID | Test Function | TDD RED | TDD GREEN | Mutant ID | Mutant Verdict |
| --- | --- | --- | --- | --- | --- |
| `R-PE-V2.1` | `test_r_pe_v2_1_scalar_enum_and_bitmask_four_base_pair` | FAILED | PASSED | `M1` | KILLED |
| `R-PE-V2.2` | `test_r_pe_v2_2_ascii_text_four_base_and_nul_padding` | FAILED | PASSED | `M2` | KILLED |
| `R-PE-V2.3` | `test_r_pe_v2_3_bench_curve_and_column_dir_map_cursor_cell` | FAILED | PASSED | `M3` | KILLED |
| `R-PE-V2.4` | `test_r_pe_v2_4_bidirectional_dec_hex_utf_transcoding` | FAILED | PASSED | `M4` | KILLED |
| `R-PE-V2.5` | `test_r_pe_v2_5_fail_closed_hostile_and_out_of_bounds_inputs` | FAILED | PASSED | `M5` | KILLED |
| `R-PE-V2.6` | `test_r_pe_v2_6_s19_memory_context_was_vs_now_and_unmapped` | FAILED | PASSED | `M6` | KILLED |
| `R-PE-V2.7` | `test_r_pe_v2_7_v2_widths_header_rows_details_and_adaptive_limits[52..130]` | FAILED | PASSED (6/6) | `M7` | KILLED |
| `R-PE-V2.8` | `test_r_pe_v2_8_pure_c7_isolation_and_zero_raw_hex_literals` | FAILED | PASSED | `M8` | KILLED |

## Gate Summary

- **Inc 1 Unit Suite:** `13 passed in 0.08s` (`0` skipped, `0` failed).
- **Negative-Control Mutants:** `8/8 KILLED` (semantic mutations verified individually against their owning tests).
- **TUI Static Lint (`tui_lint.py --strict`):** `0 error(s), 0 warning(s)`.
- **Regression & Law-Guard Suite:** `277 passed in 273.35s` (`test_patch_four_base.py`, `test_b103_inc8_s1.py`, `test_b103_inc8_s1_detail.py`, `test_tui_patch_json.py` including hue census, `test_id_registry.py`, `test_b99_staging.py`, `test_window_usage_help.py`).
- **Traceability (`trace_check.py`):** `trace_check: 2 US, 8 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)`
