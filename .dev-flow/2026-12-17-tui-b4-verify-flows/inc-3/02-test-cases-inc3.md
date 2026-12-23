# Test cases — Batch 4, Increment 3 (US-TB4-3)

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-TB4.9/1 | Check Editor Validate/Report live render in Checks, Patch precedence & undo isolation, image-change invalidation, and C-17 hostile linkage/reason literal text | tests/test_tui_b4_verify_flows.py::test_r_tb4_9_checks_view_live_loop_and_c17_isolation | full |
| R-TB4.10/1 | adaptive_peek_bytes_per_row boundaries, 4B/8B/16B wrap-free hex peek with visible marker across 80x24/104x30/120x34/200x44, dynamic resize, compact i toggle, and j/k/up/down live traversal | tests/test_tui_b4_verify_flows.py::test_r_tb4_10_adaptive_hex_stride_navigation_and_compact_toggle | full |
| R-TB4.11/1 | No-run collapsed hex pane, distinct .checks-no-run-note with 3-part CTAs, Open Check Editor and Patch Editor navigation, closed allowlist rejection, and 0/0/0 empty-run distinction | tests/test_tui_b4_verify_flows.py::test_r_tb4_11_no_run_collapsed_pane_and_guided_ctas | full |
| R-TB4.12/1 | _valid_address SR2-1 validation, focused CheckRow g jump to Workspace hex with Checks Back round-trip, blurred-g notice parity, unaddressed/hidden/modal/no-image/invalid-address guards | tests/test_tui_b4_verify_flows.py::test_r_tb4_12_checks_u4_g_jump_and_sr2_guards | full |
