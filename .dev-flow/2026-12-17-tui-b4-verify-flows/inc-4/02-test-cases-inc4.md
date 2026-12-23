# Test cases — Batch 4, Increment 4 (US-TB4-4)

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-TB4.13/1 | 6 compact 1-row Selects, above-the-fold JSON preview at 120x34/200x44 across states, unclipped narrow hero (including 64-bit mismatch at 80x24), max-width caps, and zero row-child clipping across 4 sizes | tests/test_tui_b4_verify_flows.py::test_r_tb4_13_crc_compact_bench_fold_and_zero_clipping | full |
| R-TB4.14/1 | Calm Dark Switch slider tokens, synchronized [on]/[off] badges on seed/preset/toggle/load, single bounded markup-safe #crc_form_status for error and dirty baseline, and AT-219/TC-510 parity | tests/test_tui_b4_verify_flows.py::test_r_tb4_14_crc_calm_dark_toggles_badges_and_single_status_bar | full |
| R-TB4.15/1 | WINDOW_KEYS and KeyBar/Help paint, rail/workspace entry ]/[ single-recompute preset cycling, alt+s/alt+l from Input, and Input/Select.expanded/hidden/modal guards | tests/test_tui_b4_verify_flows.py::test_r_tb4_15_crc_keybar_bindings_and_sr2_guards | full |
| R-TB4.16/1 | Read-only U4 4-state stored-word comparator (match, img mismatch, endianness flip, partial, unmapped), abort-refusal safety, and zero mem_map mutation | tests/test_tui_b4_verify_flows.py::test_r_tb4_16_crc_u4_live_stored_word_comparator | full |
