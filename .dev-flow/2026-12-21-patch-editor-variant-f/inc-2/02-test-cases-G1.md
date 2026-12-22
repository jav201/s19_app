# Cases, Patch Editor Variant F inc-2

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PF2-001/1 | workspace split wraps sheet and inspector preserving 6-row default script stack | test_pf2_001_workspace_split_default_stack_and_height | full |
| R-PF2-002/1 | 120x34 and 200x44 open right drawer with fractional widths, zero overflow, hidden right pane, LANDS IN title | test_pf2_002_right_drawer_geometry_zero_overflow_and_lands_in_title | full |
| R-PF2-003/1 | 80x24 and 104x30 open focus overlay hiding sheet, keeping filter row, rehoming focus, closing before Funnel/RawTarget | test_pf2_003_focus_overlay_geometry_focus_rehome_and_mode_switches | full |
| R-PF2-004/1 | default Patch script tab preserves 6-row ledger and 12-row sheet floor at 80x24 and 118x54 | test_pf2_004_default_script_tab_keeps_6_row_ledger_and_sheet_height | full |
| R-PF2-005/1 | breadcrumb displays Esc and view before symbol, closes on click or Escape with priority and S19-only safety, zero tab clip at 120x34 | test_pf2_005_breadcrumb_escape_priority_click_return_and_narrow_drawer_tabs | full |
| R-PF2-006/1 | 4 breakpoints Inspector achieves zero scroll, 8-byte drawer hex strip without wrap, 3-row inputs, and full-width ledger return | test_pf2_006_inspector_zero_scroll_adaptive_card_and_ledger_protection | full |
| R-PF2-007/1 | 4 breakpoints JSON keeps verdict height 1, DOM parents, visible scope line, compact Validate/Parse labels, and full-height JSON lines | test_pf2_007_json_drawer_dom_parents_verdict_scope_zero_clip_and_height | full |
| R-PF2-008/1 | hostile CSI/OSC/DCS/bidi/filler/Mn/CJK symbols and bool/negative addresses scrubbed <= 40 cells as literal Text | test_pf2_008_breadcrumb_hostile_symbol_and_address_scrub | full |
| R-PF2-002/2 | live resize transitions drawer to overlay to wide drawer and unmounted __new__ stays safe | test_pf2_resize_drawer_to_overlay_transition_and_unmounted_safety | full |
