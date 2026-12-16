# Cases, CDFX import service round-to-nearest and limits

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-CDFX.25/1 | Scalar LINEAR 3.0 5000 (0..6000 and 0..5000 overrun), UWORD LINEAR 1e8 empty-notices overrun, TAB_INTP near-table and off-grid 2.1, mem_map warning precedence, range and A_UINT64 > 2^53 blocks | test_r_cdfx_25_1_round_to_nearest_scalar_and_post_encode_overruns | full |
| R-CDFX.25/2 | VAL_BLK 25-element notice cap, VAL_BLK post-encode overrun and mixed-side lower+upper warnings, CURVE STD_AXIS rounding, axis overrun, and monotony block | test_r_cdfx_25_2_round_to_nearest_multi_element_axis_and_mixed_side | full |
| R-CDFX.26/1 | Scalar, VAL_BLK, and end-to-end AXIS_DESCR STD_AXIS EXTENDED_LIMITS hard blocks, soft declared warnings inside extended limits, FLOAT64/converted ULP ready parity, 0..DBL_MAX, A_UINT64 10^13+1, 500 KB bounded warning, 1e400 | test_r_cdfx_26_1_extended_limits_hard_block_and_ulp_tolerance | full |
| R-CDFX.27/1 | CURVE STD_AXIS 2-of-4 (with and without mem_map) and 5-of-4, MAP Y-axis 1-of-3, CURVE COM_AXIS 2-of-4 blocked with both counts | test_r_cdfx_27_1_partial_axis_mismatch_blocked_with_counts | full |
| R-CDFX.28/1 | Scalar and VAL_BLK rounding notices preserved beside declared-limit warnings, CURVE COM_AXIS and FIX_AXIS ignored inline points sanitized warnings, reference-only COM_AXIS unwarned | test_r_cdfx_28_1_notice_preservation_and_ignored_com_fix_axis_warnings | full |
