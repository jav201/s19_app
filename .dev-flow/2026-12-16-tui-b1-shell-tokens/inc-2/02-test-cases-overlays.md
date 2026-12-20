# Cases, overlays and top menu dropdown

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-TB1.8/1 | (T-14) Ctrl+K opens #command_palette on overlay layer at 80x24 and 120x34 with 0 menubar/body reflow, above key bar, and clicks outside pass through | test_r_tb1_8_command_palette_overlay_zero_reflow_and_bounds | full |
| R-TB1.9/1 | (T-10) compact 1-row #palette_input, format_palette_row shows label, group, and right-aligned [key] without emitting [] for empty shortcut | test_r_tb1_9_palette_compact_input_hints_self_exclusion_and_set_entries | full |
| R-TB1.9/2 | (T-12, T-13) _build_palette_entries excludes focus_palette, preserves plain visible_palette_labels, and set_entries works both unmounted and mounted | test_r_tb1_9_palette_compact_input_hints_self_exclusion_and_set_entries | full |
| R-TB1.10/1 | (T-15, T-17) TopDropdown buttons paint flush-left labels with intact right-aligned [key] and hints across all 4 groups with CR >= 4.5:1 on focus | test_r_tb1_10_top_dropdown_left_aligned_with_right_keys_and_focus_contrast | full |
| R-TB1.11/1 | (T-15, T-16, T-17) Flows dropdown paints Flow Execution shortcut []] and live canonical len(REPORT_HUB_IDS) reports count while top_menu stays C-7 pure | test_r_tb1_11_flows_dropdown_shortcut_and_live_report_count | full |
| R-TB1.12/1 | (T-14) Competing overlays (#command_palette, #n1_dropdown, #settings_menu, #n1_help, #n1_folder) are mutually exclusive on open | test_r_tb1_12_overlay_mutual_exclusion_and_c17_cell_safety | full |
| R-TB1.12/2 | (T-11) Hostile ANSI/CSI/OSC/C0/C1/Rich-markup and wide CJK strings render literally and stay within cell_len width budget across palette and dropdown formatters | test_r_tb1_12_overlay_mutual_exclusion_and_c17_cell_safety | full |
