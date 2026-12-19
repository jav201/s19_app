# Requirements, Patch Editor UX and Funnel, increment 1

## User stories

**US-PUX1.** As a calibration engineer, I want to isolate staged parameters across the full A2L catalog, jump from any staged ledger entry to its parameter, and unstage or delete staged edits in one step from the Staging Sheet, Bench, or Patch script ledger with Undo recovery, so that staged changes never get lost or stuck in large A2L files.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PUX1-001 | The system shall display a staged-only filter toggle button showing the live total staged entry count on the Patch Editor filter row without overflowing at `80x24`. [US-PUX1] | >= 3 counts (0, 1, 3) and 80x24 fit | a mutant that freezes the staged-only filter button label at zero or omits the narrow-mode label |
| R-PUX1-002 | When the operator enables the staged-only filter via the filter button or `Alt+G`, the system shall narrow the Staging Sheet to A2L parameters across all pages (capped to one 200-row page) whose declared address span overlaps or whose symbol matches a staged entry, preserve any active text filter, and keep the staged-only view active across picker filter updates, unstage, delete, undo, redo, and document reloads. [US-PUX1] | >= 3 cases (multi-page, text filter kept, survives unstage and undo) | a mutant that filters only the current page or lets picker ViewChanged overwrite staged-only mode |
| R-PUX1-003 | When the operator disables the staged-only filter, the system shall restore the full filtered A2L parameter page without altering the text filter value. [US-PUX1] | >= 2 toggle cycles | a mutant that clears the text filter value when disabling the staged-only filter |
| R-PUX1-004 | While the staged-only filter is active with a loaded A2L and zero A2L parameters match any staged entry under the active filter, the system shall display `No staged parameters yet — edit a row or press Alt+G to show all.` for zero staged entries or `No staged parameters match the current filter — clear filter or press Alt+G.` for filtered-out staged entries. [US-PUX1] | >= 2 empty staged-only states (0 staged and filtered-out staged) | a mutant that paints the generic filter-mismatch message instead of the staged-only empty state |
| R-PUX1-005 | While the selected Staging Sheet row holds no local unsaved draft and has an unstage-eligible staged entry (matching its symbol and overlapping its span, or contained within its span without a conflicting symbol, including entries whose bytes match the current image), the system shall label the revert button `Unstage`. [US-PUX1] | >= 4 cases (scalar, bench, no-op-bytes staged entry, ineligible overlap stays Revert) | a mutant that keeps the revert button label fixed at Revert or checks only decoded value inequality |
| R-PUX1-006 | While the selected Staging Sheet row holds a local unsaved scalar or bench draft (including inline bench typing), the system shall label the revert button `Discard`. [US-PUX1] | >= 3 draft states (scalar pending, bench cell edit, bench inline typing) | a mutant that labels the revert button Unstage while a local unsaved draft exists |
| R-PUX1-007 | When the operator activates `Unstage` or presses `Delete` on a focused Staging Sheet row for a staged scalar or bench parameter, the system shall remove every staged entry whose symbol matches and overlaps the parameter span or whose byte interval is contained within that span without a conflicting symbol, record one Undo snapshot, clear any residual local draft for that row, mark the panel dirty, invalidate any active check run, report the removed count in status, and refresh both the Patch script ledger and the Staging Sheet. [US-PUX1] | >= 3 cases (scalar, bench, non-overlapping neighbor preserved) | a mutant that clears only local pending text or over-deletes a neighbouring overlapping parameter |
| R-PUX1-008 | When the operator activates `Discard` on a Staging Sheet row that holds a local unsaved scalar or bench draft, the system shall clear only the local unsaved draft and preserve any staged entry in the active change document. [US-PUX1] | >= 2 row kinds (scalar and bench) | a mutant that deletes the staged entry when discarding a local unsaved draft |
| R-PUX1-009 | While keyboard focus is inside any text entry widget or a bench inline edit is active or the Patch Editor panel is inactive, the system shall ignore `Delete` and `Alt+G` shortcuts so text editing and modals stay unaffected. [US-PUX1] | >= 3 guards (formula input, filter input, bench inline edit) | a mutant that unstages the row on Delete while a text entry widget or bench inline edit is active |
| R-PUX1-010 | When the operator activates ledger `Unstage` or presses `Delete` on a focused Patch script ledger row, the system shall remove only the entry at the highlighted row index after verifying its address and bytes still match, record one Undo snapshot, mark the panel dirty, invalidate any active check run, clamp the ledger cursor within remaining rows, keep ledger row actions disabled on empty documents or non-script tabs, and refresh both the ledger and the Staging Sheet. [US-PUX1] | >= 3 cases (positional duplicate-address delete, cursor clamp, disabled off-tab) | a mutant that deletes by first matching address instead of positional index or resets cursor to row 0 |
| R-PUX1-011 | When the operator activates Undo after unstaging or deleting from the Staging Sheet, Bench, or Patch script ledger, the system shall restore the removed entry in its original document order and repaint both the Patch script ledger and the Staging Sheet. [US-PUX1] | >= 2 restore paths (sheet unstage and ledger delete) | a mutant that mutates the entries list without pushing a pre-mutation history snapshot |
| R-PUX1-012 | When the operator activates `Jump` on a highlighted Patch script ledger row whose symbol or address span matches a loaded A2L parameter (preferring exact case-insensitive symbol match, then smallest containing span with ascending name tie-break), the system shall exit raw-target mode, display and select the matched parameter in the Staging Sheet across pages, and move keyboard focus to the sheet body. [US-PUX1] | >= 3 match paths (symbol match, address-span match, off-page jump) | a mutant that leaves the Staging Sheet selection unchanged or fails on an off-page symbol on Jump |
| R-PUX1-013 | If the operator activates `Jump` on a Patch script ledger row with no matching loaded A2L parameter, then the system shall keep the current selection unchanged and report `Patch Editor: no matching A2L parameter for <address>.`. [US-PUX1] | >= 2 miss cases (unmatched address and no A2L) | a mutant that clears selection or drops the status message on an unmatched Jump |
| R-PUX1-014 | If a loaded file supplies a symbol name or address text containing control characters, ANSI escape sequences, or longer than 256 chars, then the system shall strip ANSI escape sequences and control characters and clip the rendered token to at most 256 chars in every unstage, delete, or jump status message. [US-PUX1] | >= 3 hostile payloads (control char, ANSI CSI escape, 300-char name) | a mutant that formats raw symbol text directly into status output or clips to 257 chars |
| R-PUX1-015 | If a positional delete targets an out-of-range, non-integer, boolean, or stale index, or a span unstage targets a negative address, zero or negative byte length, or a span with no matching staged entry, then the system shall leave the active change document and Undo history unchanged and report a non-fatal status message. [US-PUX1] | >= 5 invalid targets (negative index, stale row, zero byte length, negative byte length, absent span) | a mutant that coerces zero byte length to 1 or pushes an Undo snapshot before rejecting an invalid request |

## Slice

| Function | File | Requirements |
|---|---|---|
| rows | s19_app/tui/services/change_service.py | R-PUX1-002, R-PUX1-012 |
| remove_entry_at | s19_app/tui/services/change_service.py | R-PUX1-010, R-PUX1-011, R-PUX1-015 |
| unstage_span | s19_app/tui/services/change_service.py | R-PUX1-007, R-PUX1-011, R-PUX1-015 |
| set_entry_records | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PUX1-005, R-PUX1-007 |
| _row_is_staged | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PUX1-005, R-PUX1-007 |
| _has_pending_draft | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PUX1-005, R-PUX1-006, R-PUX1-008, R-PUX1-009 |
| _sync_revert_button_label | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PUX1-005, R-PUX1-006 |
| action_unstage_selected | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PUX1-007, R-PUX1-008, R-PUX1-009 |
| select_by_name | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PUX1-012 |
| set_staged_only_empty_hint | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PUX1-004 |
| compose | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-001, R-PUX1-010, R-PUX1-012 |
| on_button_pressed | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-001, R-PUX1-010, R-PUX1-012 |
| note_unstaged | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-007, R-PUX1-010 |
| set_ledger_cursor | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-010 |
| action_toggle_staged_only | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-001, R-PUX1-002, R-PUX1-003, R-PUX1-004, R-PUX1-009 |
| _sync_staged_sheet_view | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-001, R-PUX1-002, R-PUX1-003, R-PUX1-004 |
| _on_a2l_parameter_picker_view_changed | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-002, R-PUX1-003, R-PUX1-004 |
| action_delete_ledger_entry | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-009, R-PUX1-010 |
| _jump_to_selected_ledger_entry | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-012, R-PUX1-013, R-PUX1-014 |
| _sanitize_status_token | s19_app/tui/app/patch.py | R-PUX1-014 |
| on_staging_sheet_unstage_requested | s19_app/tui/app/patch.py | R-PUX1-007, R-PUX1-011, R-PUX1-014, R-PUX1-015 |
| on_patch_editor_panel_entry_delete_requested | s19_app/tui/app/patch.py | R-PUX1-010, R-PUX1-011, R-PUX1-014, R-PUX1-015 |
| on_patch_editor_panel_status_message_requested | s19_app/tui/app/patch.py | R-PUX1-013, R-PUX1-014 |
