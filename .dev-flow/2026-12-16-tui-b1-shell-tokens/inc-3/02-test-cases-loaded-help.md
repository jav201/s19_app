# Cases, loaded artifacts panel and window help modal

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-TB1.13/1 | (T-18, T-19) Synchronous LoadedArtifactsPanel compose eliminates all 18 TUI-RUN-GEO-01 startup errors at 80x24 and 120x34 verified by self-contained U1 startup geometry guard | test_r_tb1_13_loaded_panel_synchronous_compose_and_zero_area_startup_guard | full |
| R-TB1.14/1 | (T-20, T-21) Loading Intel HEX sets primary slot kind to HEX while S19 or empty shows S19, keeping 3 positional .loaded-detail cells and 5 direct #loaded_slots rows | test_r_tb1_14_loaded_panel_real_hex_vs_s19_kind_label_and_structure | full |
| R-TB1.15/1 | (T-18) At 80x24 narrow regime #loaded_slots lays out as a 2-column grid in 2 rows painting PROJ, S19, MAC, and A2L simultaneously without clipping workspace panes | test_r_tb1_15_loaded_panel_narrow_2x2_grid_keeps_all_four_slots_visible | full |
| R-TB1.16/1 | (T-22, T-23, T-24) All 15 help sections render inline backtick tokens as styled badges with zero raw backticks, markup=False, verbatim section_body_text, and C-7/C-17 safety | test_r_tb1_16_window_help_styled_key_badges_and_c17_safety | full |
| R-TB1.17/1 | (T-25, T-26, T-27, T-28) Compact 1-row All keys F1 and Close esc bar fits 80x24/120x34 with 0 OOB, preserves Close focus and 1-tab wrap, and toggles HelpPanel cleanly via F1 and ? | test_r_tb1_17_window_help_compact_action_bar_and_f1_all_keys_toggle | full |
