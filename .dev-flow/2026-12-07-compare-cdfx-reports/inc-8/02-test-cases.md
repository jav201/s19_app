# INC 8 — Test Cases (`02-test-cases.md`)

| Case | Example and discriminating expectation | Test node | Coverage |
|---|---|---|---|
| R-LIST-FLT.1/1 | Multiline `events.Paste` joins parsed tokens with `, ` across Patch, Check, A2L Compare, CDFX Import, and MAC Compare | `tests/test_list_record_filter.py::test_tc_list_flt_02_patch_editor_list_filter_and_esc` | full |
| R-LIST-FLT.2/1 | Pure `filter_names_by_query` / `filter_rows_by_query` preserves empty/single-substring behavior and matches >=2 tokens in deduplicated pasted order with exact-case priority & secondary keys | `tests/test_list_record_filter.py::test_tc_list_flt_01_pure_list_query_semantics` | full |
| R-LIST-FLT.3/1 | Pressing `Esc` on `#patch_param_filter` holding a pasted multi-item list clears it to `""` and restores all rows | `tests/test_list_record_filter.py::test_tc_list_flt_02_patch_editor_list_filter_and_esc` | full |
| R-LIST-FLT.4/1 | Patch Editor `#patch_param_filter` and Check Editor `#check_param_filter` narrow ledger and `StagingSheet` in pasted order | `tests/test_list_record_filter.py::test_tc_list_flt_03_check_editor_list_filter` | full |
| R-LIST-FLT.5/1 | A2L Compare `#a2l_cmp_search` narrows `#a2l_cmp_table` in pasted order and intersects with `#a2l_cmp_f_diffs` | `tests/test_list_record_filter.py::test_tc_list_flt_04_a2l_compare_list_filter` | full |
| R-LIST-FLT.6/1 | CDFX Import `#cdfx_imp_search` matches pasted `short_name` and `feature_ref` lists and intersects with `#cdfx_imp_cat_value` | `tests/test_list_record_filter.py::test_tc_list_flt_05_cdfx_import_list_filter` | full |
| R-LIST-FLT.7/1 | MAC Compare `#mac_cmp_search` filters both synced tables by single term and pasted list, intersects `#mac_cmp_f_moved`, fits `80x24` & `120x40` | `tests/test_list_record_filter.py::test_tc_list_flt_06_mac_compare_list_filter` | full |
| R-LIST-FLT.8/1 | Patch `Add list` `#bulk_param_filter_button` filters `#patch_param_filter` & `StagingSheet`, keeps `picked_params == []` & clean doc, dismisses; Check modal omits button | `tests/test_list_record_filter.py::test_tc_list_flt_07_patch_add_list_filter_sheet_action` | full |
| R-LIST-FLT.9/1 | Patch `Add list` `Filter sheet` on empty or hostile `[red]NOPE[/red]` keeps modal open with literal summary and untouched filter | `tests/test_list_record_filter.py::test_tc_list_flt_07_patch_add_list_filter_sheet_action` | full |
