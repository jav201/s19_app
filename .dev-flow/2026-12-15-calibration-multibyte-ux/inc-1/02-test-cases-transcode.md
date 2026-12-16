# Cases, transcoding and live bench

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PE-V2.15/1 | RAT_FUNC DC 05 -> 150, TAB_INTP 64 00 -> 50, TAB_NOINTP, BIT_MASK 50 12 -> 5, FLOAT32+LINEAR 00 00 A0 40 -> 11, and _pack_scalar round-trip | test_r_pe_v2_15_canonical_transcoding_rat_func_tab_bitmask_float_linear | full |
| R-PE-V2.15/2 | Live StagingSheet RAT_FUNC Hex DC 05 stages exact DC 05 (not 98 3A) and TAB_INTP bench/scalar canonical decode | test_r_pe_v2_15_live_rat_func_hex_stages_exact_bytes | full |
| R-PE-V2.16/1 | 0x0028 logical word on UWORD LE yields 10 (wire 28 00), 0x01F4 on bench yields 500, BE yields BE wire, pair.hex_word populated | test_r_pe_v2_16_logical_hex_word_vs_wire_bytes_le_and_be | full |
| R-PE-V2.16/2 | Right pane labels Hex LE / Hex BE and displays Word 0x0028 in header | test_r_pe_v2_16_live_pane_shows_hex_endian_and_word | full |
| R-PE-V2.17/1 | snap_candidate_for_refusal resolves A2L-DEF-ENCODE non-integral (10.1 -> 10.00, 100.04 -> 100.0), A2L-DEF-PRECISION (75.3 -> 75.0), TAB_NOINTP nearest distance (40 -> 50.0), and None on limits | test_r_pe_v2_17_snap_candidate_precision_non_integral_and_tab_nointp | full |
| R-PE-V2.17/2 | Live Alt+N and Snap button fix scalar refusal and single bench cursor cell without clobbering multi-cell selection | test_r_pe_v2_17_live_alt_n_and_snap_button_scalar_and_bench | full |
| R-PE-V2.18/1 | Malformed or over-width 0x, BIT_MASK non-fitting dec and non-mask hex bit change, Unicode/underscore/overlong dec, non-finite float bytes, control/markup echo scrubbed | test_r_pe_v2_18_fail_closed_hostile_inputs_and_bitmask_guard | full |
| R-PE-V2.18/2 | Secondary base inputs carry bounded max_length and refuse staging on hostile input | test_r_pe_v2_18_live_bounded_inputs_and_c17_snap_label | full |
| R-PE-V2.19/1 | four_base_for_row with live_draft on bench Set, +Delta, and x% tools updates after_bytes, hex_after, hex_word, verdict before Enter | test_r_pe_v2_19_bench_live_draft_updates_four_base_before_enter | full |
| R-PE-V2.19/2 | Live Pilot typing 500 on CAL_BLK_U16[0] before Enter paints editing verdict and NOW F4 01 in S19 MEMORY | test_r_pe_v2_19_live_bench_typing_updates_memory_before_enter | full |
| R-PE-V2.20/1 | Interpolate and Smooth operate over edited bench cells while invalid edited cell refuses and +Delta / x% keep image baseline | test_r_pe_v2_20_interpolate_and_smooth_overlay_bench_edits | full |
| R-PE-V2.21/1 | Real Pilot Alt+P, Alt+D, Alt+X, Alt+U focus and select matching inputs; select_after selects next row text for immediate overwrite | test_r_pe_v2_21_base_jump_hotkeys_and_select_after_overwrite | full |
| R-PE-V2.22/1 | Inline was layout keeps right pane virtual height <= content height (0 clipped rows) and input width >= 14 at 118x34 | test_r_pe_v2_22_inline_was_zero_clip_at_118x34 | full |
| R-PE-V2.22/2 | Pure C-7 check: patch_four_base has 0 Textual imports and 0 raw hex literals; definition_bench has 0 Textual imports and 0 new raw hex literals | test_r_pe_v2_22_c7_purity_and_zero_new_raw_hex_literals | full |
