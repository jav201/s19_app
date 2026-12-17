# Cases, A2L definition round-to-nearest and limits

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-A2L-DEF.175/1 | FLOAT64 1000.0, UWORD 0.3, zero-bound offsets, A_UINT64 10^13+1, NaN | test_r_a2l_def_175_1_float64_and_converted_limits_tolerate_roundtrip_ulp | full |
| R-A2L-DEF.176/1 | LINEAR 3.0 UWORD 5000, RAT_FUNC + 1e200, BIT_MASK, enum, FORMAT %.0, default refusal | test_r_a2l_def_176_1_round_to_nearest_integer_raw_and_notices | full |
| R-A2L-DEF.176/2 | 25-element VAL_BLK rounding cap (10 + 1 summary) and CURVE with STD_AXIS | test_r_a2l_def_176_2_round_to_nearest_multi_element_values_and_notice_cap | full |
| R-A2L-DEF.177/1 | TAB_INTP 2.1 (table_form and None), display precision, R-A2L-DEF.44 preservation, A_UINT64 > 2^53, inf | test_r_a2l_def_177_1_round_to_nearest_precision_tab_intp_and_guards | full |
| R-A2L-DEF.178/1 | Extended limits enforced with empty, one-sided, and narrower regular limits | test_r_a2l_def_178_1_extended_limits_enforced_regardless_of_regular_limits | full |
