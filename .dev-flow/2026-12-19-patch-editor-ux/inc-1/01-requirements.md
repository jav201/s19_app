# Requirements, Patch Editor UX and Funnel, increment 1

## User stories

**US-PUX1.** As a calibration engineer, I want to isolate staged parameters across the full A2L catalog, jump from any staged ledger entry to its parameter, and unstage or delete staged edits in one step from the Staging Sheet, Bench, or Patch script ledger with Undo recovery, so that staged changes never get lost or stuck in large A2L files.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PUX1-001 | The system shall display a staged-only filter toggle button showing the live staged entry count on the Patch Editor filter row. [US-PUX1] | >= 3 counts (0, 1, 3) | a mutant that freezes the staged-only filter button label at zero |
| R-PUX1-002 | When the operator enables the staged-only filter via the filter button or `Alt+G`, the system shall narrow the Staging Sheet to A2L parameters across all pages whose declared address span overlaps or whose symbol matches a staged entry and preserve any active text filter. [US-PUX1] | >= 2 multi-page cases | a mutant that filters only the current page instead of all A2L parameters |
| R-PUX1-003 | When the operator disables the staged-only filter, the system shall restore the full filtered A2L parameter page without altering the text filter value. [US-PUX1] | >= 2 toggle cycles | a mutant that clears the text filter value when disabling the staged-only filter |
| R-PUX1-004 | While the staged-only filter is active and zero A2L parameters match any staged entry, the system shall display `No staged parameters yet — edit a row or press Alt+G to show all.` in the Staging Sheet. [US-PUX1] | >= 1 empty staged-only state | a mutant that paints the generic filter-mismatch message instead of the staged-only empty state |
| R-PUX1-005 | While the selected Staging Sheet row holds no local unsaved draft and is staged, the system shall label the revert button `Unstage`. [US-PUX1] | >= 2 row kinds (scalar and bench) | a mutant that keeps the revert button label fixed at Revert for staged rows |
| R-PUX1-006 | While the selected Staging Sheet row holds a local unsaved scalar or bench draft, the system shall label the revert button `Discard`. [US-PUX1] | >= 2 row kinds (scalar and bench) | a mutant that labels the revert button Unstage while a local unsaved draft exists |
| R-PUX1-007 | When the operator activates `Unstage` or presses `Delete` on a focused Staging Sheet row for a staged scalar or bench parameter, the system shall remove every matching staged entry for that parameter from the active change document, record one Undo snapshot, mark the panel dirty, and refresh both the Patch script ledger and the Staging Sheet. [US-PUX1] | >= 2 row kinds (scalar and bench) | a mutant that clears only local pending text without removing the staged entry from the active document |
| R-PUX1-008 | When the operator activates `Discard` on a Staging Sheet row that holds a local unsaved scalar or bench draft, the system shall clear only the local unsaved draft and preserve any staged entry in the active change document. [US-PUX1] | >= 2 row kinds (scalar and bench) | a mutant that deletes the staged entry when discarding a local unsaved draft |
| R-PUX1-009 | While keyboard focus is inside a text entry widget, the system shall ignore `Delete` as an unstage or ledger-delete shortcut so character editing stays intact. [US-PUX1] | >= 2 text widgets (formula and filter) | a mutant that unstages the row on Delete even while a text entry widget has focus |
| R-PUX1-010 | When the operator activates ledger `Unstage` or presses `Delete` on a focused Patch script ledger row, the system shall remove only the entry at the highlighted row index from the active change document, record one Undo snapshot, mark the panel dirty, clamp the ledger cursor within remaining rows, and refresh both the ledger and the Staging Sheet. [US-PUX1] | >= 2 positional cases including duplicate-address entries | a mutant that deletes the first matching address instead of the entry at the highlighted row index |
| R-PUX1-011 | When the operator activates Undo after unstaging or deleting from the Staging Sheet, Bench, or Patch script ledger, the system shall restore the removed entry in its original document order and repaint both the Patch script ledger and the Staging Sheet. [US-PUX1] | >= 2 restore paths (sheet unstage and ledger delete) | a mutant that mutates the entries list without pushing a pre-mutation history snapshot |
| R-PUX1-012 | When the operator activates `Jump` on a highlighted Patch script ledger row whose symbol or address span matches a loaded A2L parameter, the system shall select that parameter in the Staging Sheet and move keyboard focus to the sheet body. [US-PUX1] | >= 2 match paths (symbol and address span) | a mutant that leaves the Staging Sheet selection unchanged on Jump |
| R-PUX1-013 | If the operator activates `Jump` on a Patch script ledger row with no matching loaded A2L parameter, then the system shall keep the current selection unchanged and report `Patch Editor: no matching A2L parameter for <address>.`. [US-PUX1] | >= 2 miss cases (unmatched address and no A2L) | a mutant that clears selection or raises an exception on an unmatched Jump |
| R-PUX1-014 | If a loaded file supplies a symbol name containing control characters, ANSI escape sequences, or longer than 256 chars, then the system shall sanitize control characters and clip the rendered name to 256 chars in every unstage, delete, or jump status message. [US-PUX1] | >= 3 hostile payloads (control char, ANSI escape, 300-char name) | a mutant that formats raw symbol text directly into status output without sanitization |
| R-PUX1-015 | If a positional delete or span unstage request targets an out-of-range index or an address span with no staged entry, then the system shall leave the active change document and Undo history unchanged and report a non-fatal status message. [US-PUX1] | >= 3 invalid targets (negative index, index at length, absent span) | a mutant that pushes an Undo snapshot before rejecting an out-of-range index |

## Slice

| Function | File | Requirements |
|---|---|---|
| remove_entry_at | s19_app/tui/services/change_service.py | R-PUX1-010, R-PUX1-011, R-PUX1-015 |
| unstage_span | s19_app/tui/services/change_service.py | R-PUX1-007, R-PUX1-011, R-PUX1-015 |
| _has_pending_draft | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PUX1-005, R-PUX1-006, R-PUX1-008 |
| _sync_revert_button_label | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PUX1-005, R-PUX1-006 |
| action_unstage_selected | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PUX1-007, R-PUX1-009 |
| select_by_name | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PUX1-012 |
| set_staged_only_empty_hint | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PUX1-004 |
| compose | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-001, R-PUX1-010, R-PUX1-012 |
| action_toggle_staged_only | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-001, R-PUX1-002, R-PUX1-003, R-PUX1-004 |
| _sync_staged_sheet_view | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-001, R-PUX1-002, R-PUX1-003, R-PUX1-004 |
| action_delete_ledger_entry | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-009, R-PUX1-010 |
| _jump_to_selected_ledger_entry | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX1-012, R-PUX1-013, R-PUX1-014 |
| on_staging_sheet_unstage_requested | s19_app/tui/app/patch.py | R-PUX1-007, R-PUX1-011, R-PUX1-014, R-PUX1-015 |
| on_patch_editor_panel_entry_delete_requested | s19_app/tui/app/patch.py | R-PUX1-010, R-PUX1-011, R-PUX1-014, R-PUX1-015 |
