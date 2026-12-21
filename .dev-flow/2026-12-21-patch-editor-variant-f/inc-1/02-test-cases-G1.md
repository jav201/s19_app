# Cases, Patch Editor Variant F inc-1

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PF1-001/1 | scalar four-base pair with 48-cell originals rendered without ellipsis | test_pf1_001_complete_originals_and_bench_phys_before | full |
| R-PF1-001/2 | long original exceeding pane width wraps to indented continuation line | test_pf1_001_overflow_continuation_line_no_ellipsis | full |
| R-PF1-002/1 | wide widths 44, 52, and 68 emit wide header and cell_len alignment | test_pf1_002_wide_three_column_header_and_cjk_alignment | full |
| R-PF1-003/1 | compact widths 30, 35, and 43 emit 7-cell label header and complete originals | test_pf1_003_compact_header_and_complete_originals | full |
| R-PF1-004/1 | missing, refused physical, secondary base_error, changed, and unchanged markers | test_pf1_004_marker_precedence_and_error_attribution | full |
| R-PF1-005/1 | mounted StagingSheet places diff matrix above inputs, hides side stubs, compact phys | test_pf1_005_staging_sheet_mounts_matrix_hides_was_compact_phys | full |
| R-PF1-006/1 | 1fr left, 46% max 68 right with 1-cell scrollbar, docked buttons across 4 sizes | test_pf1_006_four_breakpoints_zero_clip_docked_actions_and_scroll | full |
| R-PF1-007/1 | viewport height below 30 renders 1-line header and compact matrix class | test_pf1_007_compact_height_single_line_header_and_matrix_class | full |
| R-PF1-008/1 | narrow widths 30..47 drop Kind/Limits and keep 6 columns at 48..120 for scalar and bench | test_pf1_008_narrow_fit_v2_widths_scalar_and_bench_aligned | full |
| R-PF1-009/1 | ANSI CSI/OSC, C0/C1, bidi overrides, zero-width, and 200-char strings scrubbed <= 128 | test_pf1_009_hostile_input_scrub_and_cell_bound | full |
