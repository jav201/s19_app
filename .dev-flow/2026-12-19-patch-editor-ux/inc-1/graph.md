# Patch Editor UX and Funnel — Increment 1 Code-Wire Graph

Single-owner design map for `inc-1` (`US-PUX1`): full-catalog `Staged (N)` filter (`Alt+G`), dynamic `Discard` / `Unstage` and `Delete` on scalar and bench Staging Sheet rows, positional ledger `Unstage` / `Delete`, Undo-safe removal in `ChangeService`, and `Jump` from Patch script ledger to Staging Sheet. Four source files owned by one worker group (`G1`).

## Entities

[Data: active ChangeDocument]
in: ChangeDocument
desc: active change document entries and source_path owned by ChangeService

[Data: undo/redo history stacks]
in: list[ChangeDocument]
desc: bounded deep-copy _undo_stack and _redo_stack owned by ChangeService

[Data: panel staged filter state]
in: bool
desc: _staged_only toggle, _entry_rows snapshot, and _dirty flag on PatchEditorPanel

[Data: sheet local draft state]
in: dict[str, str]
desc: pending scalar drafts, bench states dict, and _v2_base_error on StagingSheet

[Outside: key Alt+G]
desc: panel-local staged-only toggle shortcut

[Outside: key Delete]
desc: unstage or ledger-delete shortcut active outside text entry widgets

## Nodes

ChangeService.remove_entry_at
req: R-PUX1-010, R-PUX1-011, R-PUX1-015
in: ChangeService self; int index
out: ChangeEntry removed
func: validates positional index against active entries, pushes one pre-mutation Undo snapshot, removes only the entry at index, invalidates applied addresses and last check result, and returns the removed entry; raises IndexError without mutating history when index is out of range
module: s19_app/tui/services/change_service.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX1-010a) duplicate-address entries at indices `0` and `1` with index `1` -> removes index `1`, keeps index `0`, undo depth increments by `1`
examples: (T-PUX1-015a) index `-1` or index equal to entry count -> raises IndexError and leaves undo depth unchanged

ChangeService.unstage_span
req: R-PUX1-007, R-PUX1-011, R-PUX1-015
in: ChangeService self; int address; int byte_length; str? symbol = None
out: list[ChangeEntry] removed
func: finds every staged entry whose symbol matches symbol (case-insensitive) or whose byte interval overlaps [address, address + max(1, byte_length)), raises KeyError without touching Undo history when none match, otherwise pushes one pre-mutation Undo snapshot, removes all matched entries, invalidates applied addresses and last check result, and returns removed entries in document order
module: s19_app/tui/services/change_service.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX1-007a) staged scalar entry at `0x80040100` span `16` -> removes `1` entry and increments undo depth by `1`
examples: (T-PUX1-007b) staged bench array entry at `0x80040200` span `32` -> removes `1` entry and increments undo depth by `1`
examples: (T-PUX1-015b) unstaged span at `0x80049999` length `4` -> raises KeyError and leaves undo depth unchanged

StagingSheet._has_pending_draft
req: R-PUX1-005, R-PUX1-006, R-PUX1-008
in: StagingSheet self; object? row
out: bool has_draft
func: returns True when row has local unsaved edits (base decode error, scalar pending text, pending bench operands, or non-empty bench cell/axis edits on self.states[row.name]), else False
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (T-PUX1-005a) staged scalar row with empty pending dict -> has_draft `False`
examples: (T-PUX1-006a) scalar row with pending text or bench row with non-empty edit dict -> has_draft `True`

StagingSheet._sync_revert_button_label
req: R-PUX1-005, R-PUX1-006
in: StagingSheet self; object? row
out: str label
func: updates #v2_btn_revert label to "Discard" when _has_pending_draft(row) is True, to "Unstage" when row is staged with no local draft, or to "Revert" otherwise, and returns the applied label
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (T-PUX1-005b) staged row with no local draft -> label "Unstage"
examples: (T-PUX1-006b) staged or unstaged row with local unsaved draft -> label "Discard"
examples: (T-PUX1-006c) unstaged row with no local draft -> label "Revert"

StagingSheet.action_unstage_selected
req: R-PUX1-007, R-PUX1-008, R-PUX1-009
in: StagingSheet self; bool from_button = False
out: bool posted
func: guards against Delete firing while any text entry widget has focus (unless invoked from button click); if row has local draft and invoked from button delegates to _revert_button_pressed returning False; if row is staged posts UnstageRequested(name, address, byte_length) and returns True; else returns False
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (T-PUX1-007c, root action_unstage_selected) staged scalar or bench row focused on sheet body -> posts UnstageRequested and returns `True`
examples: (T-PUX1-008a) row with local unsaved draft and from_button `True` -> clears local draft only and returns `False`
examples: (T-PUX1-009a) focus inside formula Input with from_button `False` -> ignores Delete and returns `False`

StagingSheet.select_by_name
req: R-PUX1-012
in: StagingSheet self; str name; bool focus_body = True
out: bool found
func: locates row matching name in self.rows, moves sheet selection to that index, optionally focuses #patch_sheet_body, and returns True; returns False leaving selection untouched when absent
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (T-PUX1-012a) name "K_VinString" present in rows -> selects its index, focuses sheet body, returns `True`
examples: (T-PUX1-012b) name "MissingParam" absent from rows -> returns `False`

StagingSheet.set_staged_only_empty_hint
req: R-PUX1-004
in: StagingSheet self; bool active
out: None
func: records whether staged-only empty-state copy is active so _paint renders "No staged parameters yet — edit a row or press Alt+G to show all." whenever active is True and self.rows is empty
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (T-PUX1-004a) active `True` with empty rows -> body paints "No staged parameters yet — edit a row or press Alt+G to show all."

PatchEditorPanel.compose
req: R-PUX1-001, R-PUX1-010, R-PUX1-012
in: PatchEditorPanel self
out: ComposeResult widgets
func: wraps super().compose() to mount #patch_staged_filter_button inside #patch_filter_row and mount #patch_ledger_jump_button and #patch_ledger_delete_button (classes="patch-chip", never "tab-chip") inside #patch_tabs so _BUTTON_HOMES and R-TUI-063.3 stay intact
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX1-001a) mounted panel -> #patch_staged_filter_button sits in #patch_filter_row with label "Staged (0)"
examples: (T-PUX1-010b) mounted panel -> #patch_ledger_jump_button and #patch_ledger_delete_button sit in #patch_tabs without altering the four tab-chip labels

PatchEditorPanel.action_toggle_staged_only
req: R-PUX1-001, R-PUX1-002, R-PUX1-003, R-PUX1-004
in: PatchEditorPanel self
out: bool active
func: toggles self._staged_only, updates #patch_staged_filter_button label and active class, syncs StagingSheet via _sync_staged_sheet_view without altering the picker text filter input, and returns the new _staged_only state
module: s19_app/tui/screens_directionb/patch_editor/panel.py
modify: [Data: panel staged filter state] (replace)
examples: (T-PUX1-002a, root action_toggle_staged_only) toggle ON with staged parameter on page 2 -> shows staged parameter from page 2 while preserving text filter
examples: (T-PUX1-003a, root action_toggle_staged_only) toggle OFF -> restores full filtered picker page and preserves text filter value

PatchEditorPanel._sync_staged_sheet_view
req: R-PUX1-001, R-PUX1-002, R-PUX1-003, R-PUX1-004
in: PatchEditorPanel self
out: int matched_count
func: refreshes #patch_staged_filter_button label ("● Staged (N)" when active else "Staged (N)"), scans all filtered A2L parameters in self._a2l_picker across every page when _staged_only is True, describes matched staged parameters and pushes them (or empty list with staged-only empty hint) to self._sheet.show_page, or restores picker.visible_params when _staged_only is False
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX1-001b) 3 staged entries -> updates button label to "Staged (3)" and returns `3`
examples: (T-PUX1-002b) _staged_only `True` with 250-parameter A2L and staged parameter at index 210 -> matched_count `1` and sheet shows that parameter
examples: (T-PUX1-004b) _staged_only `True` with 0 staged entries -> matched_count `0` and activates staged-only empty hint

PatchEditorPanel.action_delete_ledger_entry
req: R-PUX1-009, R-PUX1-010
in: PatchEditorPanel self; bool from_button = False
out: bool posted
func: guards against Delete firing while a text entry widget has focus or while focus is not on #patch_doc_entries_table (unless from_button is True); reads highlighted cursor_row on #patch_doc_entries_table, checks bounds against self._entry_rows, remembers clamp target index, posts EntryDeleteRequested(index), and returns True
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX1-010c, root action_delete_ledger_entry) ledger focused at cursor row `1` of 2 rows -> posts EntryDeleteRequested(`1`) and returns `True`
examples: (T-PUX1-009b) focus inside #patch_param_filter Input with from_button `False` -> ignores Delete and returns `False`

PatchEditorPanel._jump_to_selected_ledger_entry
req: R-PUX1-012, R-PUX1-013, R-PUX1-014
in: PatchEditorPanel self
out: Optional[str] target_name
func: reads highlighted row of #patch_doc_entries_table, resolves matching loaded A2L parameter by symbol (case-insensitive) or byte-span overlap across all self._a2l_picker.param_rows; if matched ensures that parameter is loaded on self._sheet (switching page or describing if needed), calls self._sheet.select_by_name(name, focus_body=True) and returns name; if unmatched keeps selection unchanged, posts StatusMessageRequested with sanitized address message "Patch Editor: no matching A2L parameter for <address>.", and returns None
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX1-012c) ledger row matching A2L symbol "K_BoostLimit" -> selects "K_BoostLimit" in StagingSheet, focuses sheet body, returns "K_BoostLimit"
examples: (T-PUX1-013a) ledger row at `0x90001000` with no A2L match -> keeps selection unchanged and returns `None`

PatchMixin.on_staging_sheet_unstage_requested
req: R-PUX1-007, R-PUX1-011, R-PUX1-014, R-PUX1-015
in: PatchMixin self; StagingSheet.UnstageRequested event
out: None
func: refuses if busy; calls self._change_service.unstage_span(event.address, event.byte_length, symbol=event.name); on KeyError leaves document and Undo history unchanged and reports non-fatal status; on success marks panel dirty, hides save prompt, refreshes ledger, sheet, checks, and Undo/Redo state, and reports status using sanitized and 256-char-clipped symbol name
module: s19_app/tui/app/patch.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX1-007d, root on_staging_sheet_unstage_requested) valid staged scalar or bench UnstageRequested -> removes entry, marks dirty, refreshes ledger and sheet
examples: (T-PUX1-014a) symbol containing ESC ANSI sequence and length `300` -> status message strips controls and clips name to `256` chars
examples: (T-PUX1-015c) UnstageRequested for unstaged span -> leaves document and undo depth unchanged and sets non-fatal status

PatchMixin.on_patch_editor_panel_entry_delete_requested
req: R-PUX1-010, R-PUX1-011, R-PUX1-014, R-PUX1-015
in: PatchMixin self; PatchEditorPanel.EntryDeleteRequested event
out: None
func: refuses if busy; calls self._change_service.remove_entry_at(event.index); on IndexError leaves document and Undo history unchanged and reports non-fatal status; on success marks panel dirty, hides save prompt, refreshes ledger, sheet, checks, and Undo/Redo state with clamped ledger cursor, and reports status using sanitized and 256-char-clipped symbol or address text
module: s19_app/tui/app/patch.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX1-010d, root on_patch_editor_panel_entry_delete_requested) EntryDeleteRequested(`1`) on 2-entry document -> removes index `1`, clamps ledger cursor to `0`, updates Undo depth
examples: (T-PUX1-011a) subsequent Undo -> restores removed entry at index `1` and repaints ledger and sheet
examples: (T-PUX1-015d) EntryDeleteRequested(`99`) -> leaves document and undo depth unchanged and sets non-fatal status

## Edges

[Outside: key Alt+G] ──▶ PatchEditorPanel.action_toggle_staged_only
when: PatchEditorPanel is active

PatchEditorPanel.action_toggle_staged_only ──▶ [Data: panel staged filter state]

[Data: panel staged filter state] ──▶ PatchEditorPanel._sync_staged_sheet_view

[Data: sheet local draft state] ──▶ StagingSheet._has_pending_draft

[Outside: key Delete] ──▶ StagingSheet.action_unstage_selected
when: focus is on StagingSheet and not in a text entry widget

[Outside: key Delete] ──▶ PatchEditorPanel.action_delete_ledger_entry
when: focus is on #patch_doc_entries_table and not in a text entry widget

PatchMixin.on_staging_sheet_unstage_requested ──▶ ChangeService.unstage_span

ChangeService.unstage_span ──▶ [Data: active ChangeDocument]

ChangeService.unstage_span ──▶ [Data: undo/redo history stacks]

PatchMixin.on_patch_editor_panel_entry_delete_requested ──▶ ChangeService.remove_entry_at

ChangeService.remove_entry_at ──▶ [Data: active ChangeDocument]

ChangeService.remove_entry_at ──▶ [Data: undo/redo history stacks]

PatchEditorPanel._jump_to_selected_ledger_entry ──▶ StagingSheet.select_by_name
