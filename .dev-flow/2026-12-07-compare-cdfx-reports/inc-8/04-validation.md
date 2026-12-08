# INC 8 — Validation Record (`04-validation.md`)

- **Batch:** `2026-12-07-compare-cdfx-reports`, Increment 8 (`R-LIST-FLT.1` .. `R-LIST-FLT.9`, `US-LIST-FLT-1`).
- **Source files modified (split across two <=4-file increments):**
  - Inc 8a (4 source files): `s19_app/tui/a2l_parameter_picker.py`, `s19_app/tui/screens_directionb/a2l_compare.py`, `s19_app/tui/screens_directionb/cdfx_import.py`, `s19_app/tui/screens_directionb/mac_compare.py`
  - Inc 8b (4 source files): `s19_app/tui/a2l_parameter_picker.py`, `s19_app/tui/screens.py`, `s19_app/tui/app/patch.py`, `s19_app/tui/window_help.py`
- **Canon fold:** `REQUIREMENTS.md` §S10.14 (`R-LIST-FLT.1` .. `R-LIST-FLT.9`), `trace_check.py --canon REQUIREMENTS.md`: `0 gap(s)`.
- **Evidence:** `evidence/inc8-verification.txt`

## Test Results

- `tests/test_list_record_filter.py`: **7 passed** (RED -> GREEN).
- `tests/test_b103_picker_editor.py -k "not (r011 and /1)"`: **32 passed** (`R-PICKER-CORRECT.015` preserved).
- Headless law guards & affected TUI suites (`tests/test_list_record_filter.py`, `test_tui_a2l_compare.py`, `test_tui_cdfx_import.py`, `test_tui_mac_compare.py`, `test_id_registry.py`, `test_requirements_canon.py`, `test_window_usage_help.py`, `test_b103_clipboard_core.py`): **154 passed, 2 skipped, 0 failed** (`OsClipboardInput == 54`, `Input == 0`, `EXPECTED_SCANNED_TEST_FILES == 392`, `QC-TM: 0 under 20% margin`).
- Static gate `tui_lint.py` on all modified TUI files: **0 new errors, 0 warnings** (1 pre-existing untouched hit at `s19_app/tui/screens.py:3508`).

## Negative-Control Mutation Table (9 / 9 KILLED)

| Mutant | Requirement | Killing Test | Outcome |
|---|---|---|---|
| `M1-R-LIST-FLT.1-take-paste` | `R-LIST-FLT.1` | `test_tc_list_flt_02_patch_editor_list_filter_and_esc` | KILLED |
| `M2-R-LIST-FLT.2-list-branch` | `R-LIST-FLT.2` | `test_tc_list_flt_01_pure_list_query_semantics` | KILLED |
| `M3-R-LIST-FLT.3-esc-clear` | `R-LIST-FLT.3` | `test_tc_list_flt_02_patch_editor_list_filter_and_esc` | KILLED |
| `M4-R-LIST-FLT.4-picker-rebuild` | `R-LIST-FLT.4` | `test_tc_list_flt_03_check_editor_list_filter` | KILLED |
| `M5-R-LIST-FLT.5-a2l-cmp` | `R-LIST-FLT.5` | `test_tc_list_flt_04_a2l_compare_list_filter` | KILLED |
| `M6-R-LIST-FLT.6-cdfx-sec` | `R-LIST-FLT.6` | `test_tc_list_flt_05_cdfx_import_list_filter` | KILLED |
| `M7-R-LIST-FLT.7-mac-search` | `R-LIST-FLT.7` | `test_tc_list_flt_06_mac_compare_list_filter` | KILLED |
| `M8-R-LIST-FLT.8-filter-sheet` | `R-LIST-FLT.8` | `test_tc_list_flt_07_patch_add_list_filter_sheet_action` | KILLED |
| `M9-R-LIST-FLT.9-zero-match-open` | `R-LIST-FLT.9` | `test_tc_list_flt_07_patch_add_list_filter_sheet_action` | KILLED |
