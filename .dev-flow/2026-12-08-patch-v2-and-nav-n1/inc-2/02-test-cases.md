# Inc 2 Test Cases — Patch Editor V2 Split Calibration Workbench UI

| Case ID | Requirement | Test Function (`tests/test_patch_v2_workbench.py`) | Verification |
| --- | --- | --- | --- |
| `R-PE-V2.9/1` | `R-PE-V2.9` | `test_r_pe_v2_9_split_workbench_zero_hscroll_and_slimmer_lands_in` | Real `S19TuiApp` at `(136, 48)`: `#v2_left_col` left of `#v2_right_pane`, `#patch_sheet_grid.show_horizontal_scrollbar is False`, `#patch_sheet_bar.display is False`, `#patch_inspector.region.height == 6`. |
| `R-PE-V2.10/1` | `R-PE-V2.10` | `test_r_pe_v2_10_four_base_fields_was_lines_and_s19_memory_context` | Scalar LINEAR + ASCII rows populate `#v2_hdr`, `#patch_sheet_input`, `#v2_inp_dec`, `#v2_inp_hex`, `#v2_inp_utf`, `#v2_was_*`, `#v2_verdict`, and 3-line `#v2_mem`. |
| `R-PE-V2.11/1` | `R-PE-V2.11` | `test_r_pe_v2_11_live_bidirectional_hex_dec_utf_sync_and_stage` | Typing `"B8 88"` in `#v2_inp_hex` syncs `#patch_sheet_input == "350000"`, `#v2_inp_dec == "35000"`, `#v2_was_*` gets `◆`, `#v2_mem` shows `NOW ... B8 88`, and `#v2_btn_stage` posts `StageRequested("VALUE_0002", "350000")`. |
| `R-PE-V2.12/1` | `R-PE-V2.12` | `test_r_pe_v2_12_fail_closed_invalid_base_input_and_revert_recovery` | Typing `"ZZ"` in `#v2_inp_hex` surfaces error in `#v2_verdict`, blocks staging on Enter / `#v2_btn_stage`, and `#v2_btn_revert` / `Escape` restores clean state & body focus. |
| `R-PE-V2.13/1` | `R-PE-V2.13` | `test_r_pe_v2_13_bench_cursor_four_base_sync_tool_labels_and_focus` | `ArrayBenchSheet` tracks `MAP` cursor cell across 4 bases, switches `#v2_lbl_phys` for `d`/`p`, keeps `_input_has_focus()` True on `#v2_inp_hex`, and applies bench `Set` on secondary base submit. |
| `R-PE-V2.14/1` | `R-PE-V2.14` | `test_r_pe_v2_14_window_help_covers_v2_controls_and_zero_raw_hex` | `"patch"` help in `window_help.py` contains `Phys`, `Dec`, `Hex`, `UTF-8`, `Stage`, `Revert` entries and `sheet.py` / `bench_sheet.py` contain zero `#RRGGBB` literals. |
