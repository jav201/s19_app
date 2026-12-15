# Test cases, increment 2, group G1

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PE-DEF.26/1 | number 10 to 25.5, limits -40 and 150: `Δ +15.5 (+8.2% of range)` (pending PURPLE, staged GREEN) | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_26_number_row_pending_and_staged_give_the_delta_line_with_percent` | full |
| R-PE-DEF.26/2 | bit mask 12 to 200: `Δ +188` | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_26_bit_mask_enum_and_text_rows` | full |
| R-PE-DEF.26/3 | enum 1 to 3: `Δ 1 → 3` | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_26_bit_mask_enum_and_text_rows` | full |
| R-PE-DEF.26/4 | text `ABC` to `ABD`: `Δ 1 char` | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_26_bit_mask_enum_and_text_rows` | full |
| R-PE-DEF.26/5 | FLOAT64 0 to 1e300: `Δ +1e+300` | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_26_float64_bounded_and_signed_zero` | full |
| R-PE-DEF.26/6 | 0.0 staged as -0.0, limits 0 and 10: `Δ +0 (+0% of range)` | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_26_float64_bounded_and_signed_zero` | full |
| R-PE-DEF.26/7 | text row erased to empty in the sheet: pane `Δ <n> chars` (pane form of the 24_4 id) | `tests/test_b103_inc8_s2_sheet_rows.py::test_r_pe_def_24_4_a_text_row_erased_to_empty_is_pending` | full |
| R-PE-DEF.26/8 | FLOAT64 0 to 1e307, limits 0 and 1e308: `Δ +1e+307 (+10% of range)` [E5 F-19: 100 times the delta overflows] | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_26_the_percent_survives_a_delta_whose_hundredfold_overflows` | full |
| R-PE-DEF.27/1 | formula `abc`, current 10: `✗ refused` bold RED | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_27_a_refused_preview_shows_the_refused_line_in_bold_red[ten]` | full |
| R-PE-DEF.27/2 | formula `abc`, current NaN: `✗ refused` bold RED | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_27_a_refused_preview_shows_the_refused_line_in_bold_red[nan]` | full |
| R-PE-DEF.27/3 | formula `abc`, no current value: `✗ refused` bold RED | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_27_a_refused_preview_shows_the_refused_line_in_bold_red[absent]` | full |
| R-PE-DEF.28.1/1 | clean row: New cell is the dot alone | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_28_1_a_clean_row_shows_the_dot_in_its_new_cell` | full |
| R-PE-DEF.28.2/1 | clean number row, current 10: `Δ — nothing new on this row` | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_28_2_a_clean_row_shows_the_nothing_new_line[ten]` | full |
| R-PE-DEF.28.2/2 | clean number row, current NaN: nothing-new line | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_28_2_a_clean_row_shows_the_nothing_new_line[nan]` | full |
| R-PE-DEF.28.2/3 | clean number row, span not in the image: nothing-new line | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_28_2_a_clean_row_shows_the_nothing_new_line[absent]` | full |
| R-PE-DEF.77/1 | current 10, new 12, no limits: `Δ +2` [limits set on the definition] | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_77_the_delta_line_drops_the_percent_without_a_usable_span[none]` | partial |
| R-PE-DEF.77/2 | limits 5 and 5: `Δ +2` [limits set on the definition] | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_77_the_delta_line_drops_the_percent_without_a_usable_span[equal]` | partial |
| R-PE-DEF.77/3 | limits -inf and 150: `Δ +2` [limits set on the definition] | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_77_the_delta_line_drops_the_percent_without_a_usable_span[minus_inf]` | partial |
| R-PE-DEF.77/4 | limits -1.7e308 and 1.7e308: `Δ +2` [limits set on the definition] | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_77_the_delta_line_drops_the_percent_without_a_usable_span[huge]` | partial |
| R-PE-DEF.77/5 | limits 0 and 5e-324: `Δ +2` [limits set on the definition] | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_77_the_delta_line_drops_the_percent_without_a_usable_span[denormal]` | partial |
| R-PE-DEF.98/1 | staged row: New cell bold GREEN (painted) | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_98_a_staged_row_paints_its_elements_in_bold_green` | full |
| R-PE-DEF.98/2 | staged row: mark `●` bold GREEN (painted) | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_98_a_staged_row_paints_its_elements_in_bold_green` | full |
| R-PE-DEF.98/3 | staged row: track new-value mark bold GREEN (painted) | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_98_a_staged_row_paints_its_elements_in_bold_green` | full |
| R-PE-DEF.98/4 | staged row: pane Delta line bold GREEN (painted) | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_98_a_staged_row_paints_its_elements_in_bold_green` | full |
| R-PE-DEF.99/1 | pending row: New cell bold PURPLE (painted) | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_99_a_pending_row_paints_its_elements_in_bold_purple` | full |
| R-PE-DEF.99/2 | pending row: pending mark bold PURPLE (painted) | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_99_a_pending_row_paints_its_elements_in_bold_purple` | full |
| R-PE-DEF.99/3 | pending row: track new-value mark bold PURPLE (painted) | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_99_a_pending_row_paints_its_elements_in_bold_purple` | full |
| R-PE-DEF.99/4 | pending row: pane Delta line bold PURPLE (painted) | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_99_a_pending_row_paints_its_elements_in_bold_purple` | full |
| R-PE-DEF.99/5 | refused pending row: New cell not PURPLE | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_100_a_refused_pending_row_paints_new_and_delta_in_bold_red` | full |
| R-PE-DEF.99/6 | refused pending row: pane Delta line not PURPLE | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_100_a_refused_pending_row_paints_new_and_delta_in_bold_red` | full |
| R-PE-DEF.100/1 | refused pending row: New cell bold RED (painted) | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_100_a_refused_pending_row_paints_new_and_delta_in_bold_red` | full |
| R-PE-DEF.100/2 | refused pending row: pane Delta line `✗ refused` bold RED (painted) | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_100_a_refused_pending_row_paints_new_and_delta_in_bold_red` | full |
| R-PE-DEF.104/1 | Limits width 15: slots 4, track 5 | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_104_slots_and_track_follow_the_limits_width[15]` | full |
| R-PE-DEF.104/2 | Limits width 18: slots 4, track 8 | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_104_slots_and_track_follow_the_limits_width[18]` | full |
| R-PE-DEF.104/3 | Limits width 36: slots 6, track 22 | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_104_slots_and_track_follow_the_limits_width[36]` | full |
| R-PE-DEF.105/1 | upper 65535 in 18 cells: `7e4` in its 4-cell slot [limits set on the definition] | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_105_a_wide_limit_takes_its_exponent_form` | partial |
| R-PE-DEF.114/1 | 18 cells, limits -40 and 150, current NaN: `?` on track cell 3, no mark | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_114_a_value_that_is_not_finite_draws_the_no_position_track[nan]` | full |
| R-PE-DEF.114/2 | current NaN, new 25.5: `?` on track cell 3, no mark [new value a stand-in decode] | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_114_a_value_that_is_not_finite_draws_the_no_position_track[nan_new]` | partial |
| R-PE-DEF.114/3 | current 10, new infinite: `?` on track cell 3, no mark [new value a stand-in decode] | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_114_a_value_that_is_not_finite_draws_the_no_position_track[new_inf]` | partial |
| R-PE-DEF.118/1 | erased FLOAT32 staged at 25.5: `Δ n/a — current is NaN` | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_118_a_nan_current_staged` | full |
| R-PE-DEF.118/2 | erased FLOAT32 pending, new infinite: `Δ n/a — current is NaN` [stand-in preview: I-2 never decodes to infinity] | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_118_a_nan_current_pending_with_an_infinite_new_value` | partial |
| R-PE-DEF.119/1 | current infinite, new 1: `Δ n/a — not finite` | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_119_not_finite[inf_to_1]` | full |
| R-PE-DEF.119/2 | current 1, new infinite: `Δ n/a — not finite` | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_119_not_finite[1_to_inf]` | full |
| R-PE-DEF.119/3 | current -1.7e308, new 1.7e308: `Δ n/a — not finite` | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_119_not_finite[overflow]` | full |
| R-PE-DEF.120/1 | 120x34, pending number row: identity, Delta line, then Phys row | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_120_a_pending_number_row_shows_its_delta_line_under_the_identity` | full |
| R-PE-DEF.120/2 | 120x34, the NaN row: identity, `Δ n/a — current is NaN`, then Phys row | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_120_the_nan_row_shows_its_delta_line_under_the_identity` | full |
| R-PE-DEF.120/3 | 120x34, curve with a pending edit: identity, cursor line, summary line, then Phys row | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_120_a_curve_with_a_pending_edit_shows_cursor_then_summary` | full |
| R-PE-DEF.121/1 | span not in the image, staged at 5: `Δ n/a — no current value` | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_121_no_current_value[staged]` | full |
| R-PE-DEF.121/2 | span not in the image, pending formula 5: `Δ n/a — no current value` | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_121_no_current_value[pending]` | full |
| R-PE-DEF.122/1 | fallback row (kind none): no line | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_122_a_fallback_row_shows_no_delta_line` | full |
| R-PE-DEF.122/2 | fallback row selected on screen: no row between identity and Phys | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_123_a_fallback_row_hides_the_delta_region` | full |
| R-PE-DEF.123/1 | 80x24, no row selected: region hidden, Phys row right under the identity | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_123_no_row_selected_hides_the_delta_region` | full |
| R-PE-DEF.123/2 | 80x24, a fallback row: region hidden | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_123_a_fallback_row_hides_the_delta_region` | full |
| R-PE-DEF.123/3 | 80x24, a bench row still decoding: region hidden | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_123_a_bench_row_still_decoding_hides_the_delta_region` | full |
| R-PE-BENCH.11/1 | 100-element array at view width 50 after a resize: whole strip then ` 100` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_11_the_strip_is_rebuilt_for_each_painted_current_width` | full |
| R-PE-BENCH.11/2 | at view width 77 after a resize: whole strip then ` 100` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_11_the_strip_is_rebuilt_for_each_painted_current_width` | full |
| R-PE-BENCH.11/3 | at view width 145 after a resize: whole strip then ` 100` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_11_the_strip_is_rebuilt_for_each_painted_current_width` | full |
| R-PE-BENCH.17/1 | bench row, limits 0 and 65535: `0 … 65.5k` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_17_bench_limits_forms[range]` | full |
| R-PE-BENCH.17/2 | bench row, no limits: `-` at offset 0 | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_17_bench_limits_forms[no_limits]` | full |
| R-PE-BENCH.17/3 | bench row, limits -inf and 150: `-` at offset 0 [limits set on the definition] | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_17_bench_limits_forms[minus_inf]` | partial |
| R-PE-BENCH.114/1 | staged record, no bench edit: `● staged in patch script` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_114_a_staged_record_shows_the_staged_verdict` | full |
| R-PE-BENCH.114/2 | raw bytes entry over the row: `● staged in patch script` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_114_a_raw_entry_over_the_row_shows_the_staged_verdict` | full |
| R-PE-BENCH.16.1/1 | point 2 of 24691 edited to 1200: `Δ cell [2] 24.7k → 1.20k  -23491` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_1_cursor_lines_of_an_edit_and_of_the_staged_value` | full |
| R-PE-BENCH.16.1/2 | then staged at 1200: the same line | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_1_cursor_lines_of_an_edit_and_of_the_staged_value` | full |
| R-PE-BENCH.16.1/3 | point 2 with no new value: `Δ cell [2] unchanged` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_1_unchanged_cursor_cells` | full |
| R-PE-BENCH.16.1/4 | point 0 of NaN, no edit: `Δ cell [0] unchanged` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_1_unchanged_cursor_cells` | full |
| R-PE-BENCH.16.1/5 | point 3 of 0.05 edited to 0.072: `Δ cell [3] 0.05 → 0.072  +0.022` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_1_cell_numbers_below_one[small]` | full |
| R-PE-BENCH.16.1/6 | point 3 of 0 edited to 0.00001: `Δ cell [3] 0 → 1e-05  +1e-05` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_1_cell_numbers_below_one[zero]` | full |
| R-PE-BENCH.16.1/7 | point 0 of 24.6913 at 2 decimals edited to `24.69`: `Δ cell [0] 24.7 → 24.7  -0.0013` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_1_cell_numbers_below_one[decimals]` | partial |
| R-PE-BENCH.16.2/1 | point 0 of NaN edited to 5: `Δ cell [0] n/a — current is NaN` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_2_nan_current_with_an_edit` | full |
| R-PE-BENCH.16.3/1 | map cell x1 y2 infinite, edit 5: `Δ cell [x1,y2] n/a — not finite` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_3_not_finite_cursor_cells[map_inf]` | full |
| R-PE-BENCH.16.3/2 | FLOAT64 point 1 of -1.7e308 edited to 1.7e308: `Δ cell [1] n/a — not finite` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_3_not_finite_cursor_cells[curve_overflow]` | full |
| R-PE-BENCH.16.4/1 | staged FLOAT32 curve, 24691 to 1200: `max \|Δ\| 23.5k · 1 staged` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_4_staged_summaries` | full |
| R-PE-BENCH.16.4/2 | staged FLOAT32 curve, 0.0 to -0.0: `max \|Δ\| 0 · 1 staged` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_4_staged_summaries` | full |
| R-PE-BENCH.16.4/3 | VAL_BLK set 10 then alt+s: pane `max \|Δ\| <v> · 1 staged` (pane form of the 15_16_18 id) | `tests/test_b103_inc9_w_stage.py::test_r_pe_bench_15_16_18_the_painted_row_shows_mark_new_count_and_delta_after_an_apply_and_a_stage` | full |
| R-PE-BENCH.16.4/4 | raw entry over VAL_BLK, then selected: pane `max \|Δ\| <I-2 delta> · <n> staged` (pane form of the 22_6 id) | `tests/test_b103_inc9_w_mutants.py::test_r_pe_bench_22_6_a_selected_row_over_a_raw_entry_shows_the_staged_delta_of_that_entry` | full |
| R-PE-BENCH.16.4/5 | raw entry over VAL_BLK while not selected, then selected: pane summary ends `staged` (pane form of the 25_3 id) | `tests/test_b103_inc9_w_mutants.py::test_r_pe_bench_25_3_a_raw_entry_over_a_row_that_is_not_selected_gives_it_a_staged_delta` | full |
| R-PE-BENCH.16.5/1 | point 2 edited 24691 to 1200: `max \|Δ\| 23.5k · 1 pending` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_1_cursor_lines_of_an_edit_and_of_the_staged_value` | full |
| R-PE-BENCH.16.5/2 | point 3 edited 0.05 to 0.072: `max \|Δ\| 0.022 · 1 pending` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_1_cell_numbers_below_one[small]` | full |
| R-PE-BENCH.16.5/3 | point 0 of 24.6913 edited to `24.69`: `max \|Δ\| 0.0013 · 1 pending` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_1_cell_numbers_below_one[decimals]` | partial |
| R-PE-BENCH.16.5/4 | VAL_BLK set 10: pane `max \|Δ\| <v> · 1 pending` (pane form of the 15_16_18 id) | `tests/test_b103_inc9_w_stage.py::test_r_pe_bench_15_16_18_the_painted_row_shows_mark_new_count_and_delta_after_an_apply_and_a_stage` | full |
| R-PE-BENCH.16.5/5 | CURVE_DEF_0002 point 2 set to 1200 on screen: pane summary `· 1 pending` | `tests/test_ci_green_inc2_g1.py::test_r_pe_def_120_a_curve_with_a_pending_edit_shows_cursor_then_summary` | full |
| R-PE-BENCH.16.6/1 | only edited point has a NaN current: `max \|Δ\| n/a · 1 pending` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_2_nan_current_with_an_edit` | full |
| R-PE-BENCH.16.6/2 | staged curve, changed bytes outside every element: `max \|Δ\| n/a · 0 staged` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_6_staged_bytes_outside_every_element` | full |
| R-PE-BENCH.16.7/1 | refused bench preview: `✗ refused` after the cursor-cell line | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_7_and_16_9_a_refused_edit` | full |
| R-PE-BENCH.16.8/1 | bench row held in its decode: no Delta line | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_8_no_line_before_the_values_are_decoded` | full |
| R-PE-BENCH.16.8/2 | staged row whose staged decode has not landed: no Delta line | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_8_no_line_before_the_values_are_decoded` | full |
| R-PE-BENCH.16.9/1 | point 2 edited to `abc`: `Δ cell [2] ✗ refused` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_7_and_16_9_a_refused_edit` | full |
| R-PE-BENCH.16.9/2 | point 2 edited to `nan`: `Δ cell [2] ✗ refused` [E5 F-17] | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_9_an_edit_the_encoder_refuses_is_refused_on_the_cursor_line[nan]` | full |
| R-PE-BENCH.16.9/3 | point 2 edited to `inf`: `Δ cell [2] ✗ refused` [E5 F-17] | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_9_an_edit_the_encoder_refuses_is_refused_on_the_cursor_line[inf]` | full |
| R-PE-BENCH.16.9/4 | point 2 edited to `1_000`: `Δ cell [2] ✗ refused` [E5 F-17] | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_9_an_edit_the_encoder_refuses_is_refused_on_the_cursor_line[underscore]` | full |
| R-PE-BENCH.16.9/5 | point 2 edited to `two Arabic-Indic digits`: `Δ cell [2] ✗ refused` [E5 F-17] | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_9_an_edit_the_encoder_refuses_is_refused_on_the_cursor_line[arabic_digits]` | full |
| R-PE-BENCH.16.10/1 | point outside the image edited to 5: `Δ cell [4] n/a — no current value` [stand-in missing element: I-2 refuses a whole record with a byte outside the image] | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_10_no_current_value_cursor_cells[outside_image]` | partial |
| R-PE-BENCH.16.10/2 | text element edited to 5: `Δ cell [4] n/a — no current value` | `tests/test_ci_green_inc2_g1.py::test_r_pe_bench_16_10_no_current_value_cursor_cells[text_element]` | full |
