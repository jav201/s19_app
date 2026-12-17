# Cases, MAC View 80x24 rescue and adaptive 8/16-byte hex

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-TB2.1/1 | (T-2) render_hex_view_text with bytes_per_row=8 emits exact 49-cell 8-byte rows with accurate focus marker, cross-boundary search highlight, MAC overlay, and ASCII gutter | test_r_tb2_1_compact_8byte_hex_rendering_markers_and_highlights | full |
| R-TB2.2/1 | (T-1) adaptive_hex_bytes_per_row returns 8 for 0 < interior < 82 and 16 for >= 82 or <= 0 | test_r_tb2_2_adaptive_hex_bytes_per_row_boundaries | full |
| R-TB2.3/1 | (T-3) width-compact (< 104 cols) stacks #mac_panes vertically at 80x24 without crushing #mac_records_pane while 119/120/250 keep horizontal floor untouched | test_r_tb2_3_mac_compact_vertical_stack_below_104_and_wide_floor | full |
| R-TB2.4/1 | (T-4, T-5, T-6, T-7) MAC hex renders wrap-free 49-cell 8B rows at 80x24 and 120x34 and 81-cell 16B rows at 250x40 after load-on-Workspace screen switch and round-trip | test_r_tb2_4_mac_hex_view_zero_wrap_across_viewports_and_screen_switch | full |
