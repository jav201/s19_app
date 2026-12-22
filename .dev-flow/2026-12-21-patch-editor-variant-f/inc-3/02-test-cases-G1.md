# Cases, Patch Editor Variant F inc-3

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PF3-001/1 | cdfx_bar stays display False with 0 rows, live Import CDFX sits in patch_doc_file_line2 bubbling to app, doc_controls holds exact 3 buttons | test_pf3_001_cdfx_bar_hidden_live_button_in_file_row_and_doc_controls | full |
| R-PF3-002/1 | -compact-chrome hides #patch_legend below 34 rows (80x24, 104x30) and shows it at >=34 rows (120x34, 200x44) | test_pf3_002_legend_auto_hides_below_34_rows_and_shows_at_34_plus | full |
| R-PF3-003/1 | dirty document paints -f-dirty bold Polaris count updating live across entry mutations without ellipsis; clean shows 5 shortcuts | test_pf3_003_polaris_dirty_deck_live_count_and_zero_ellipsis | full |
| R-PF3-004/1 | address inputs capped <=18 and value/bytes/filter/raw-value inputs capped <=72 at 200x44 and 220x44 | test_pf3_004_ultrawide_input_width_caps | full |
| R-PF3-005/1 | compact and narrow closed Funnel button renders literal ${VAR} and ${VAR}(N) with zero right clip at 80x24 and 120x34 | test_pf3_005_funnel_compact_var_label_literal_and_zero_clip | full |
| R-PF3-006/1 | FunnelPane stacks vertically below 96 cols with -funnel-compact-dock zero overflow, zero empty-state clip, back pill, and clean live resize | test_pf3_006_funnel_narrow_stack_zero_overflow_back_pill_and_resize | full |
| R-PF3-007/1 | 4 breakpoints (80x24, 104x30, 120x34, 200x44) x 5 views (Staging, Inspector, JSON, Whole Bytes, Funnel) pass all Variant F zero-clip/zero-scroll/line-budget gates | test_pf3_007_four_breakpoint_five_view_variant_f_gate | full |
| R-PF3-008/1 | hostile ANSI/OSC/bidi/Rich-markup file paths never leak into #patch_pipeline_hints matching strict allow-list | test_pf3_008_polaris_hints_hostile_path_isolation | full |
