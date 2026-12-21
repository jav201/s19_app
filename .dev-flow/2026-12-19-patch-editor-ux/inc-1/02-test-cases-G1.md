# Test cases, Patch Editor UX and Funnel, increment 1, group G1

Every case below runs against the real application under Textual Pilot or the real change service over a generated synthetic multi-page A2L and S19 fixture, computing expected encoded bytes from the committed definition encoder.

## Staged-only filter and empty states

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX1-001/1 | `T-PUX1-001b`: 0, 1, and 3 staged entries at `120x34` with text filter hiding 2 staged entries; toggle button keeps total count `Staged (3)` | test_pux1_001_staged_filter_button_live_counts_and_text_filter_independence | full |
| R-PUX1-001/2 | `T-PUX1-001a`: mounted panel at `80x24` with loaded A2L across `Stg(0)`, `Stg(3)`, and active `●Stg(3)`; all filter-row controls have positive area, zero horizontal overflow, and compact narrow label | test_pux1_001_staged_filter_button_fits_80x24_with_compact_label | full |
| R-PUX1-002/1 | `T-PUX1-002r`: `ChangeService.rows()` exposes `symbol` for symbol-bearing (`K_BoostLimit`) and address-only (`None`) entries | test_pux1_002_change_service_rows_carry_symbol | full |
| R-PUX1-002/2 | `T-PUX1-002a`, `T-PUX1-002b`: 215-parameter A2L with staged entries on page 1 and page 2 (`K_BoostLimit` by symbol, `K_VinOffPage` by address only) plus >200 cap check; button and `Alt+G` surface cross-page matches only | test_pux1_002_staged_only_filter_surfaces_multipage_symbol_and_address_matches | full |
| R-PUX1-002/3 | `T-PUX1-002v`: typing a text filter while staged-only is active triggers picker `ViewChanged` and narrows staged parameters without dropping staged-only mode | test_pux1_002_staged_only_preserves_text_filter_across_picker_view_changed | full |
| R-PUX1-002/4 | Staged-only view stays active across sheet unstage, ledger delete, `Ctrl+Z` undo, `Ctrl+Y` redo, and pasted document reload | test_pux1_002_staged_only_survives_unstage_delete_undo_redo_and_reload | full |
| R-PUX1-003/1 | `T-PUX1-003a`: two toggle cycles (button press and `Alt+G`) disable staged-only and restore the full filtered A2L page while keeping `#patch_param_filter` value intact | test_pux1_003_disabling_staged_only_restores_filtered_page_and_keeps_text_filter | full |
| R-PUX1-004/1 | `T-PUX1-004a`, `T-PUX1-004b`: staged-only active with loaded A2L and 0 staged entries displays `No staged parameters yet — edit a row or press Alt+G to show all.` | test_pux1_004_staged_only_empty_copy_zero_staged_and_filtered_out | full |
| R-PUX1-004/2 | `T-PUX1-004f`: staged-only active with loaded A2L and staged entries excluded by text filter displays `No staged parameters match the current filter — clear filter or press Alt+G.` | test_pux1_004_staged_only_empty_copy_zero_staged_and_filtered_out | full |
| R-PUX1-004/3 | Unloaded A2L preserves `Load an A2L file to edit parameters by definition.` precedence even when staged-only hint is enabled | test_pux1_004_no_a2l_precedence_over_staged_only_empty_hint | full |

## Staging Sheet dynamic button, unstage, discard, and shortcut guards

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX1-005/1 | `T-PUX1-005a`, `T-PUX1-005b`, `T-PUX1-005u`: staged scalar row with no local draft labels `#v2_btn_revert` as `Unstage`, unstaged row labels it `Revert` | test_pux1_005_revert_button_labeled_unstage_for_staged_scalar_bench_and_noop_bytes | full |
| R-PUX1-005/2 | Staged `VAL_BLK` bench row with no local draft labels `#v2_btn_revert` as `Unstage` | test_pux1_005_revert_button_labeled_unstage_for_staged_scalar_bench_and_noop_bytes | full |
| R-PUX1-005/3 | `T-PUX1-005n`: staged entry whose encoded bytes match the loaded image still labels `#v2_btn_revert` as `Unstage` | test_pux1_005_revert_button_labeled_unstage_for_staged_scalar_bench_and_noop_bytes | full |
| R-PUX1-005/4 | `T-PUX1-005e`: conflicting-symbol inner staged entry (`A_SPAN_INNER_A` inside `A_SPAN_OUTER`) and non-contained symbol-less overlap (`A_SPAN_TARGET`) keep `#v2_btn_revert` at `Revert`, while contained symbol-less entry labels it `Unstage` | test_pux1_005_revert_button_labeled_unstage_for_staged_scalar_bench_and_noop_bytes | full |
| R-PUX1-006/1 | `T-PUX1-006b`: unsaved scalar draft on a staged row switches `#v2_btn_revert` label from `Unstage` to `Discard` | test_pux1_006_revert_button_labeled_discard_for_scalar_bench_and_inline_drafts | full |
| R-PUX1-006/2 | `T-PUX1-006a`: unsaved bench cell edit on a staged bench row switches `#v2_btn_revert` label from `Unstage` to `Discard` | test_pux1_006_revert_button_labeled_discard_for_scalar_bench_and_inline_drafts | full |
| R-PUX1-006/3 | Active inline bench typing on a staged bench row switches `#v2_btn_revert` label from `Unstage` to `Discard` | test_pux1_006_revert_button_labeled_discard_for_scalar_bench_and_inline_drafts | full |
| R-PUX1-007/1 | `T-PUX1-007a`, `T-PUX1-007c`, `T-PUX1-007d`, `T-PUX1-007u`: pressing `Unstage` on a staged scalar removes the entry, preserves local drafts on busy refusal, clears residual local draft on success, records 1 Undo snapshot, marks panel dirty, invalidates check run, reports removed count, and refreshes ledger and sheet | test_pux1_007_unstage_scalar_via_button_and_bench_via_delete_key | full |
| R-PUX1-007/2 | Pressing `Delete` on a focused staged bench row removes the entry, clears residual local bench draft, records 1 Undo snapshot, marks panel dirty, invalidates check run, reports removed count, and refreshes ledger and sheet | test_pux1_007_unstage_scalar_via_button_and_bench_via_delete_key | full |
| R-PUX1-007/3 | `T-PUX1-007b`: `unstage_span` preserves a neighbouring overlapping entry extending outside the parameter span and preserves a contained entry with a conflicting symbol | test_pux1_007_unstage_span_preserves_overlapping_neighbor_and_conflicting_symbol | full |
| R-PUX1-008/1 | `T-PUX1-008a`: clicking `Discard` on a staged scalar with local pending text clears only the local draft and preserves the staged entry in `ChangeService` | test_pux1_008_discard_clears_only_local_draft_and_preserves_staged_scalar_and_bench | full |
| R-PUX1-008/2 | Clicking `Discard` on a staged bench row with local cell edits clears only the bench draft and preserves the staged entry in `ChangeService` | test_pux1_008_discard_clears_only_local_draft_and_preserves_staged_scalar_and_bench | full |
| R-PUX1-009/1 | Pressing `Delete` or `Alt+G` while `#patch_sheet_input` holds focus edits input text and does not unstage the staged row or toggle staged-only | test_pux1_009_delete_and_alt_g_ignored_in_inputs_inline_bench_and_inactive_panel | full |
| R-PUX1-009/2 | `T-PUX1-009b`: pressing `Delete` or `Alt+G` while `#patch_param_filter` holds focus edits filter text and leaves staged entries and staged-only intact | test_pux1_009_delete_and_alt_g_ignored_in_inputs_inline_bench_and_inactive_panel | full |
| R-PUX1-009/3 | `T-PUX1-009a`: pressing `Delete` or `Alt+G` during active bench inline editing does not unstage the bench row or toggle staged-only | test_pux1_009_delete_and_alt_g_ignored_in_inputs_inline_bench_and_inactive_panel | full |
| R-PUX1-009/4 | Pressing `Alt+G` or `Delete` (and direct sheet/panel unstage/delete actions) while Patch Editor panel is inactive leaves staged-only mode and staged entries unchanged (workspace switch; modal/TextArea not mounted here) | test_pux1_009_delete_and_alt_g_ignored_in_inputs_inline_bench_and_inactive_panel | partial |

## Patch script ledger positional delete, Undo recovery, and Jump

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX1-010/1 | `T-PUX1-010a`, `T-PUX1-010d`, `T-PUX1-010p`: two duplicate-address entries at `0x1000`; clicking `#patch_ledger_delete_button` on row 1 removes only index 1, keeps index 0, pushes 1 Undo snapshot, marks dirty, invalidates active check run, and refreshes ledger and sheet | test_pux1_010_ledger_positional_delete_duplicate_address_and_dirty_checks | full |
| R-PUX1-010/2 | `T-PUX1-010c`, `T-PUX1-010k`: pressing `Delete` on focused ledger row 2 of 3 removes row 2, clamps cursor to row 1 (not 0), and refreshes ledger and sheet | test_pux1_010_ledger_delete_key_clamps_cursor_and_refreshes_sheet | full |
| R-PUX1-010/3 | `T-PUX1-010b`: `#patch_ledger_jump_button` and `#patch_ledger_delete_button` sit in `#patch_tabs` keeping the four tab-chip labels and stay disabled when document is empty or on non-script tabs | test_pux1_010_ledger_action_buttons_in_tabs_disabled_when_empty_or_off_tab | full |
| R-PUX1-011/1 | `Ctrl+Z` after unstaging scalar and bench rows from Staging Sheet restores entries in original document order and repaints ledger and sheet | test_pux1_011_ctrl_z_restores_unstaged_sheet_and_deleted_ledger_entries_in_order | full |
| R-PUX1-011/2 | `T-PUX1-011a`: `Ctrl+Z` after deleting a middle row from Patch script ledger restores the entry at its original index and repaints ledger and sheet | test_pux1_011_ctrl_z_restores_unstaged_sheet_and_deleted_ledger_entries_in_order | full |
| R-PUX1-012/1 | `T-PUX1-012a`, `T-PUX1-012c`: `Jump` on ledger row with case-insensitive off-page symbol `k_boostlimit` exits `RawTargetPane`, displays and selects `K_BoostLimit` in Staging Sheet, and focuses `#patch_sheet_body` | test_pux1_012_jump_exits_raw_target_and_selects_offpage_case_insensitive_symbol | full |
| R-PUX1-012/2 | `T-PUX1-012r`: `Jump` on address-only ledger row at `0x1104` picks smallest containing span and breaks ties by ascending name (`A_SPAN_INNER_A` over `A_SPAN_OUTER` and `A_SPAN_INNER_B`) | test_pux1_012_jump_prefers_smallest_containing_span_with_ascending_name_tiebreak | full |
| R-PUX1-012/3 | `T-PUX1-012b`: `Jump` on off-page address-only entry at `0x2010` displays and selects `K_VinOffPage`; `select_by_name` on absent name returns `False` keeping selection unchanged | test_pux1_012_jump_selects_offpage_address_match_and_select_by_name_miss_noop | full |
| R-PUX1-013/1 | `T-PUX1-013a`, `T-PUX1-013s`: `Jump` on unmatched address `0x90001000` with loaded A2L keeps sheet selection unchanged and reports `Patch Editor: no matching A2L parameter for 0x90001000.` | test_pux1_013_jump_miss_unmatched_address_and_no_a2l_preserves_selection_and_reports_status | full |
| R-PUX1-013/2 | `Jump` on ledger row at `0x1000` with no A2L loaded keeps selection unchanged and reports `Patch Editor: no matching A2L parameter for 0x1000.` | test_pux1_013_jump_miss_unmatched_address_and_no_a2l_preserves_selection_and_reports_status | full |

## Status sanitization and fail-closed invalid target guards

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX1-014/1 | `T-PUX1-014s`: `_sanitize_status_token` strips ANSI CSI/OSC escapes and C0 controls (`\x1b[31m`, `\x07`, `\x00`) and clips 300-char payload strictly to 256 chars | test_pux1_014_sanitize_status_token_strips_ansi_controls_and_clips_to_256 | partial |
| R-PUX1-014/2 | `T-PUX1-014a`: unstage, ledger delete, and live Jump miss (`_jump_to_selected_ledger_entry`) status routes strip ANSI CSI/OSC escapes and C0/C1 controls and clip 300-char tokens to at most 256 chars preserving clipped prefix | test_pux1_014_unstage_delete_and_jump_routes_sanitize_hostile_tokens | full |
| R-PUX1-015/1 | `T-PUX1-015a`, `T-PUX1-015s`: `ChangeService.remove_entry_at` rejects `-1`, out-of-range, `True`, `False`, non-int with `IndexError` and stale or malformed `expected` with `ValueError` without altering document or Undo depth | test_pux1_015_change_service_rejects_invalid_remove_and_unstage_targets_without_undo | full |
| R-PUX1-015/2 | `T-PUX1-015b`: `ChangeService.unstage_span` rejects negative address, `byte_length=0`, `byte_length=-4`, boolean args, and absent span with `KeyError` without altering document or Undo depth | test_pux1_015_change_service_rejects_invalid_remove_and_unstage_targets_without_undo | full |
| R-PUX1-015/3 | `T-PUX1-015c`, `T-PUX1-015d`: invalid `UnstageRequested` and out-of-range or stale `EntryDeleteRequested` leave document and Undo depth unchanged and report non-fatal status messages | test_pux1_015_app_handlers_reject_invalid_requests_with_nonfatal_status | full |
