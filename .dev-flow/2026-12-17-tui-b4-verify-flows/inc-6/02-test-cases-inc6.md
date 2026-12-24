# Test cases, TUI Design 0.8.0 Batch 4, increment 6

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-TB4.21/1 | Docked `Confirm: #N (c)` inside `#fx_required` at scroll 0 across 80x24..200x44, click/space confirm routing, in-flight disable, filled/waiting owner boundaries, zero margin bleed, and hostile chain-name literal rendering | tests/test_tui_b4_verify_flows.py::test_r_tb4_21_fx_docked_confirm_banner_and_boundaries | full |
| R-TB4.22/1 | Always-visible x=0 block progress tracker in `#fx_lane_N_head` using closed FX_CABLE_GLYPHS across 80x24..200x44 (including wait_third_6 & long hostile name) preserving leading mark, done prefix, and set clock | tests/test_tui_b4_verify_flows.py::test_r_tb4_22_fx_lane_progress_tracker_and_glyph_law | full |
| R-TB4.23/1 | 1-row `#fx_set_select` with borderless ellipsized `Static#label`, 36-cell `#fx_set_name` cap at 200x44, 8/8 header controls inside panel on 2 single rows, and hostile saved-set literal options | tests/test_tui_b4_verify_flows.py::test_r_tb4_23_fx_one_row_set_select_and_header_budget | full |
| R-TB4.24/1 | Off-thread `asyncio.to_thread` worker thread-id proof and live UI responsiveness during slow Builder `run_flow` and Execution `run_chain_set` with live elapsed busy indicator and hostile busy label safety | tests/test_tui_b4_verify_flows.py::test_r_tb4_24_off_thread_workers_responsiveness_and_busy | full |
| R-TB4.24/2 | Off-thread Execution confirm re-run, single-run & cross-panel exclusion, stale completion discard across mid-run `begin_set_restore` and project reset, late timer tick no-op, and single-line English exception recovery | tests/test_tui_b4_verify_flows.py::test_r_tb4_24_worker_exclusion_stale_discard_and_recovery | full |
