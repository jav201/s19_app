# Test cases, TUI Design 0.8.0 Batch 4, increment 5

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-TB4.17/1 | Compact cards (<36h), 80x24 scroll-0 visibility & 1-row unclipped 8-chip palette, 104x30/120x34 expanded result, 200x44 #flow_ref <= 64c cap, and 118x54/220x60 full card preservation | tests/test_tui_b4_verify_flows.py::test_r_tb4_17_flow_builder_compact_cards_narrow_palette_and_caps | full |
| R-TB4.18/1 | Focusable FlowPipelineCanvas left/right/home/end selection, #flow_pick & status sync without dirtying, auto-scroll, Enter -> Edit modal, Delete -> Remove confirm, and empty/hidden/modal guards | tests/test_tui_b4_verify_flows.py::test_r_tb4_18_flow_pipeline_keyboard_canvas_and_guards | full |
| R-TB4.19/1 | CHECK cyan & WRITE-OUT light-blue role continuity, missing: alert-red annotation, #N flow-binding light-blue highlight, and zero WAITING_HUMAN pipeline cells | tests/test_tui_b4_verify_flows.py::test_r_tb4_19_flow_builder_role_colors_missing_red_and_flow_refs | full |
| R-TB4.20/1 | FlowBlockEditScreen glyph+role-colored title across 8 kinds (zero markup-span regression), Alt+S live save, no Browse on WriteOutBlock, and 80x24 unclipped ReportBlock reflow | tests/test_tui_b4_verify_flows.py::test_r_tb4_20_flow_block_edit_polish_alts_writeout_and_report_80x24 | full |
