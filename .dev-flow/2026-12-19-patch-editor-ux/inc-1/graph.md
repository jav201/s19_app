# Patch Editor UX and Funnel — Increment 1 Code-Wire Graph

Single-owner design map for `inc-1` (`US-PUX1`) after E3 dual-family design review (`F-1`..`F-12` applied): full-catalog `Staged (N)` filter (`Alt+G`), dynamic `Discard` / `Unstage` and `Delete` on scalar and bench Staging Sheet rows, positional stale-checked ledger `Unstage` / `Delete`, Undo-safe removal in `ChangeService`, and deterministic `Jump` from Patch script ledger to Staging Sheet. Strictly 4 source files (`change_service.py`, `sheet.py`, `panel.py`, `app/patch.py`), owned by one worker group (`G1`).

## Entities

[Data: active ChangeDocument]
in: ChangeDocument
desc: active change document entries and source_path owned by ChangeService

[Data: undo/redo history stacks]
in: list[ChangeDocument]
desc: bounded deep-copy _undo_stack and _redo_stack owned by ChangeService

[Data: panel staged filter state]
in: bool
desc: class-defaulted _staged_only toggle, _entry_rows snapshot, and _dirty flag (w7 note_unstaged) on PatchEditorPanel

[Data: sheet local draft state]
in: dict[str, str]
desc: pending scalar drafts, bench states/edit/axis_edit/_pending_bench_operands/_bench_input_dirty/_inline_editing, and _v2_base_error on StagingSheet

[Outside: key Alt+G]
desc: panel-local staged-only toggle shortcut guarded by _is_panel_active()

[Outside: key Delete]
desc: unstage or ledger-delete shortcut (no priority=True) ignored inside Input, TextArea, bench inline edit, or inactive panel

[Interface: PatchEditor messages]
desc: typed Message contracts UnstageRequested, EntryDeleteRequested, StatusMessageRequested preserving C-7 purity

## Nodes

ChangeService.rows
req: R-PUX1-002, R-PUX1-012
in: ChangeService self; Optional[Sequence[tuple[int, int]]] loaded_ranges
out: list[ChangeEntryRow] rows
func: builds ChangeEntryRow snapshots for every entry in self.document.entries including additive field symbol=entry.symbol so C-7 pure views can match staged entries by symbol without importing changes or service internals
module: s19_app/tui/services/change_service.py
examples: (T-PUX1-002r) ChangeEntry with symbol "K_BoostLimit" -> ChangeEntryRow carries symbol "K_BoostLimit"
examples: (T-PUX1-012r) address-only ChangeEntry with symbol `None` -> ChangeEntryRow carries symbol `None`

ChangeService.remove_entry_at
req: R-PUX1-010, R-PUX1-011, R-PUX1-015
in: ChangeService self; int index; Optional[tuple[int, tuple[int, ...]]] expected = None
out: ChangeEntry removed
func: rejects non-int, bool, < 0, or >= len(entries) with IndexError before mutating history; if expected is given and (entry.address, tuple(entry.encoded_bytes)) != expected raises ValueError without mutating history; otherwise pushes one pre-mutation Undo snapshot, removes only entries[index], clears _applied_addresses, calls end_check_run(), and returns removed
module: s19_app/tui/services/change_service.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX1-010a) duplicate-address entries at indices `0` and `1` with index `1` and matching expected -> removes index `1`, keeps index `0`, undo depth increments by `1`
examples: (T-PUX1-015a) index `-1`, bool `True`, or index >= len -> raises IndexError and leaves undo depth unchanged
examples: (T-PUX1-015s) stale expected bytes at index `0` -> raises ValueError and leaves document and undo depth unchanged

ChangeService.unstage_span
req: R-PUX1-007, R-PUX1-011, R-PUX1-015
in: ChangeService self; int address; int byte_length; str? symbol = None
out: list[ChangeEntry] removed
func: validates address is non-bool int >= 0 and byte_length is non-bool int > 0 (never coercing <= 0 to 1); normalizes norm_sym = symbol.strip().lower() if non-blank else None; matches entries where (entry.symbol matches norm_sym and entry overlaps [address, address + byte_length)) OR (entry byte interval is contained in [address, address + byte_length) and entry.symbol is None or matches norm_sym); raises KeyError without touching Undo history when zero entries match or inputs invalid; otherwise pushes one pre-mutation Undo snapshot, removes matched entries, clears _applied_addresses, calls end_check_run(), and returns removed entries in document order
module: s19_app/tui/services/change_service.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX1-007a) staged scalar entry at `0x80040100` span `16` -> removes `1` entry and increments undo depth by `1`
examples: (T-PUX1-007b) neighboring entry starting at `0x80040108` extending to `0x80040118` outside span `0x80040100..0x80040110` -> preserved untouched
examples: (T-PUX1-015b) byte_length `0`, byte_length `-4`, negative address, or absent span -> raises KeyError and leaves undo depth unchanged

StagingSheet.set_entry_records
req: R-PUX1-005, R-PUX1-007
in: StagingSheet self; Sequence[tuple[int, int, Optional[str]]] records
out: None
func: caches normalized (address, byte_length, symbol) entry metadata from PatchEditorPanel before set_document so _row_is_staged applies the exact unstage_span eligibility rule without changing ArrayBenchSheet.set_document signature
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (T-PUX1-005e) set_entry_records([(0x1104, 2, "A_SPAN_INNER_A")]) -> _entry_records stores symbol metadata aligned with _entries

StagingSheet._row_is_staged
req: R-PUX1-005, R-PUX1-007
in: StagingSheet self; object? row
out: bool staged
func: returns True when row is not None and at least one staged entry record satisfies the ChangeService.unstage_span eligibility rule ((symbol_matches and overlaps) or (contained and (entry_sym is None or symbol_matches))), covering both changed-value and no-op-bytes staged entries while returning False for conflicting-symbol inner entries or non-contained symbol-less overlaps
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (T-PUX1-005n) staged entry writing identical image bytes (`row.is_staged` is `False`) -> staged `True`
examples: (T-PUX1-005u) row with no covering entry or only conflicting-symbol/non-contained overlap -> staged `False`

StagingSheet._has_pending_draft
req: R-PUX1-005, R-PUX1-006, R-PUX1-008, R-PUX1-009
in: StagingSheet self; object? row
out: bool has_draft
func: returns True when row is not None and local unsaved edits exist (_v2_base_error is not None, row.name in self.pending, row.name in _pending_bench_operands, row.name in _bench_input_dirty, _inline_editing is True, or non-empty edit/axis_edit on self.states[row.name]), else False
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (T-PUX1-005a) staged scalar row with empty pending dict -> has_draft `False`
examples: (T-PUX1-006a) bench row with _bench_input_dirty containing row.name or non-empty state.edit -> has_draft `True`

StagingSheet._sync_revert_button_label
req: R-PUX1-005, R-PUX1-006
in: StagingSheet self; object? row
out: str label
func: called from _paint_v2_pane; sets #v2_btn_revert label to "Discard" when _has_pending_draft(row) is True, to "Unstage" when _row_is_staged(row) is True with no draft, or to "Revert" otherwise (including row is None), and returns the label
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (T-PUX1-005b) staged row with no local draft -> label "Unstage"
examples: (T-PUX1-006b) row with local unsaved draft -> label "Discard"
examples: (T-PUX1-006c) unstaged row with no draft or row `None` -> label "Revert"

StagingSheet.action_unstage_selected
req: R-PUX1-007, R-PUX1-008, R-PUX1-009
in: StagingSheet self; bool from_button = False
out: bool posted
func: invoked by Delete binding (no priority=True) or on_button_pressed("#v2_btn_revert", from_button=True); when from_button is False returns False if focus is on any Input/TextArea or _inline_editing is True or panel is inactive; when from_button is True and _has_pending_draft(row) delegates to _revert_button_pressed() returning False; otherwise requires _row_is_staged(row) and valid non-None address and byte_length > 0, posts UnstageRequested(name, address, byte_length) without dropping local drafts prematurely (app clears residual draft after unstage_span succeeds), and returns True
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (T-PUX1-007c, root action_unstage_selected) staged scalar or bench row with no draft -> posts UnstageRequested and returns `True`
examples: (T-PUX1-008a) row with local unsaved draft and from_button `True` -> clears local draft only and returns `False`
examples: (T-PUX1-009a) focus inside Input/TextArea or bench _inline_editing `True` with from_button `False` -> ignores Delete and returns `False`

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
in: StagingSheet self; bool active; str? message = None
out: None
func: sets class-defaulted _staged_only_empty_hint flag and optional message so _paint renders wrapped (no_wrap=False) staged-only empty copy when active is True, self.a2l_data is not None, and self.rows is empty, while preserving _NO_A2L precedence when a2l_data is None
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (T-PUX1-004a) active `True` with loaded A2L and empty rows -> paints wrapped "No staged parameters yet — edit a row or press Alt+G to show all."
examples: (T-PUX1-004f) active `True` with staged entries filtered out -> paints "No staged parameters match the current filter — clear filter or press Alt+G."

PatchEditorPanel.compose
req: R-PUX1-001, R-PUX1-010, R-PUX1-012
in: PatchEditorPanel self
out: ComposeResult widgets
func: intercepts leaf yields from super().compose() to mount compact #patch_staged_filter_button inside #patch_filter_row right after self._a2l_picker and mount compact #patch_ledger_jump_button and #patch_ledger_delete_button (classes="patch-chip", initially disabled while empty) inside #patch_tabs right after patch_tab_checks, with narrow-mode responsive CSS in DEFAULT_CSS so all 8 filter-row controls and #patch_tabs fit at 80x24
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX1-001a) mounted panel at 80x24 and 120x34 -> #patch_staged_filter_button sits in #patch_filter_row with zero horizontal overflow
examples: (T-PUX1-010b) mounted panel -> #patch_ledger_jump_button and #patch_ledger_delete_button sit in #patch_tabs without changing the four tab-chip labels

PatchEditorPanel.on_button_pressed
req: R-PUX1-001, R-PUX1-010, R-PUX1-012
in: PatchEditorPanel self; Button.Pressed event
out: None
func: routes #patch_staged_filter_button to action_toggle_staged_only(), #patch_ledger_jump_button to _jump_to_selected_ledger_entry(), and #patch_ledger_delete_button to action_delete_ledger_entry(from_button=True); delegates every other button press to super().on_button_pressed(event)
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX1-001p) press #patch_staged_filter_button -> stops event and toggles staged-only mode
examples: (T-PUX1-010p) press #patch_ledger_delete_button -> stops event and invokes positional delete

PatchEditorPanel.note_unstaged
req: R-PUX1-007, R-PUX1-010
in: PatchEditorPanel self
out: None
func: documented dirty writer w7 mirroring note_staged: sets self._dirty = True, resets _applied_in_ram and _written_to_disk to False, hides save-back prompt, refreshes dirty indicator and lifecycle stepper
module: s19_app/tui/screens_directionb/patch_editor/panel.py
modify: [Data: panel staged filter state] (replace)
examples: (T-PUX1-007u) call note_unstaged() -> is_dirty `True`, _applied_in_ram `False`, saveback prompt hidden

PatchEditorPanel.set_ledger_cursor
req: R-PUX1-010
in: PatchEditorPanel self; int index
out: None
func: clamps index into valid #patch_doc_entries_table row range after refresh, moves table cursor to clamped row, and repaints _render_before_after_card(clamped)
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX1-010k) 3 rows remaining with requested index `2` -> cursor moves to row `2` and before/after card previews row `2`

PatchEditorPanel.action_toggle_staged_only
req: R-PUX1-001, R-PUX1-002, R-PUX1-003, R-PUX1-004, R-PUX1-009
in: PatchEditorPanel self
out: bool active
func: returns current _staged_only unchanged if not _is_panel_active(); otherwise toggles self._staged_only, updates #patch_staged_filter_button label and active class, syncs StagingSheet via _sync_staged_sheet_view without altering the picker text filter input, and returns new _staged_only
module: s19_app/tui/screens_directionb/patch_editor/panel.py
modify: [Data: panel staged filter state] (replace)
examples: (T-PUX1-002a, root action_toggle_staged_only) toggle ON with staged parameter on page 2 -> shows staged parameter from page 2 while preserving text filter
examples: (T-PUX1-003a, root action_toggle_staged_only) toggle OFF -> restores full filtered picker page and preserves text filter value

PatchEditorPanel._sync_staged_sheet_view
req: R-PUX1-001, R-PUX1-002, R-PUX1-003, R-PUX1-004
in: PatchEditorPanel self
out: int matched_count
func: updates #patch_staged_filter_button label from total staged count N = len(self._entry_rows) ("● Staged (N)" / "Staged (N)" or compact "●Stg(N)" / "Stg(N)" when narrow) and updates ledger action button enabled states; when _staged_only is True scans all picker.filtered_params across every page against sorted staged spans (bisect) and entry.symbol, describes up to PAGE_SIZE (200) matched names via describe_context (falling back to picker.definitions), sets empty hint when 0 matched, and pushes to self._sheet.show_page; when _staged_only is False clears staged-only empty hint and restores picker.visible_params
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX1-001b) 3 staged entries with text filter hiding 2 -> button label shows "Staged (3)"
examples: (T-PUX1-002b) _staged_only `True` with 250-parameter A2L and staged parameter at index 210 -> matched_count `1` and sheet shows that parameter
examples: (T-PUX1-004b) _staged_only `True` with 0 staged entries -> matched_count `0` and activates zero-staged empty hint

PatchEditorPanel._on_a2l_parameter_picker_view_changed
req: R-PUX1-002, R-PUX1-003, R-PUX1-004
in: PatchEditorPanel self; A2LParameterPicker.ViewChanged event
out: None
func: overrides A2lPickerMixin handler so when _staged_only is True it still refreshes A2L layout, use-status, and raw-target mode but routes sheet population through _sync_staged_sheet_view() instead of overwriting with picker.visible_params; when _staged_only is False clears staged-only empty hint and delegates to super()
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX1-002v) picker filter keystroke while _staged_only `True` -> preserves staged-only filter narrowed by typed text

PatchEditorPanel.action_delete_ledger_entry
req: R-PUX1-009, R-PUX1-010
in: PatchEditorPanel self; bool from_button = False
out: bool posted
func: refuses if not _is_panel_active(); when from_button is False refuses unless focus is on #patch_doc_entries_table and not on any Input/TextArea; when from_button is True refuses if patch_tab_script is not active; reads highlighted cursor_row and entry snapshot (index, address, encoded_bytes) from self._entry_rows, posts EntryDeleteRequested(index, address, encoded_bytes), and returns True
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX1-010c, root action_delete_ledger_entry) ledger focused at cursor row `1` of 2 rows -> posts EntryDeleteRequested(`1`, address, bytes) and returns `True`
examples: (T-PUX1-009b) focus inside #patch_param_filter Input with from_button `False` -> ignores Delete and returns `False`

PatchEditorPanel._jump_to_selected_ledger_entry
req: R-PUX1-012, R-PUX1-013, R-PUX1-014
in: PatchEditorPanel self
out: Optional[str] target_name
func: resolves highlighted row of #patch_doc_entries_table against self._a2l_picker.param_rows using exact case-insensitive symbol match first, then smallest positive span [addr, addr+size) containing the entry, breaking ties by ascending name; if matched exits RawTargetPane if active, ensures matched row is loaded in self._sheet (describing directly if off-page or filtered out without async ViewChanged clobber), calls self._sheet.select_by_name(name, focus_body=True), and returns name; if unmatched keeps selection unchanged, posts StatusMessageRequested with sanitized address message "Patch Editor: no matching A2L parameter for <address>.", and returns None
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX1-012c) ledger row matching off-page A2L symbol "K_BoostLimit" -> exits raw target if active, displays and selects "K_BoostLimit" in StagingSheet, focuses sheet body, returns "K_BoostLimit"
examples: (T-PUX1-013a) ledger row at `0x90001000` with no A2L match -> posts StatusMessageRequested and returns `None`

PatchMixin._sanitize_status_token
req: R-PUX1-014
in: PatchMixin self; object raw; int limit = 256
out: str cleaned
func: strips ANSI CSI and OSC escape sequences, scrubs remaining C0/C1 control characters via safe_text, and clips strictly to at most limit chars ([:limit-1] + "…" when longer)
module: s19_app/tui/app/patch.py
examples: (T-PUX1-014s) "\x1b[31m" + "A" * 300 -> no ESC or "[31m", len == `256`

PatchMixin.on_staging_sheet_unstage_requested
req: R-PUX1-007, R-PUX1-011, R-PUX1-014, R-PUX1-015
in: PatchMixin self; StagingSheet.UnstageRequested event
out: None
func: refuses if busy (preserving local drafts); calls self._change_service.unstage_span(event.address, event.byte_length, symbol=event.name); on KeyError leaves document, Undo history, and local drafts unchanged and reports non-fatal sanitized status; on success clears any residual local draft for event.name on panel._sheet, calls panel.note_unstaged(), runs _refresh_patch_history_view(), and reports sanitized status naming removed count and symbol
module: s19_app/tui/app/patch.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX1-007d, root on_staging_sheet_unstage_requested) valid staged scalar or bench UnstageRequested -> removes entry, marks dirty via note_unstaged(), refreshes ledger and sheet
examples: (T-PUX1-014a) symbol containing ANSI ESC sequence and length `300` -> status message has no control/ANSI tokens and name length <= `256`
examples: (T-PUX1-015c) UnstageRequested for unstaged span or byte_length `0` -> leaves document and undo depth unchanged and sets non-fatal status

PatchMixin.on_patch_editor_panel_entry_delete_requested
req: R-PUX1-010, R-PUX1-011, R-PUX1-014, R-PUX1-015
in: PatchMixin self; PatchEditorPanel.EntryDeleteRequested event
out: None
func: refuses if busy; calls self._change_service.remove_entry_at(event.index, expected=(event.address, event.encoded_bytes)); on IndexError or ValueError leaves document and Undo history unchanged and reports non-fatal status; on success calls panel.note_unstaged(), runs _refresh_patch_history_view(), clamps ledger cursor via panel.set_ledger_cursor(min(event.index, len(entries) - 1)) when rows remain, and reports sanitized status
module: s19_app/tui/app/patch.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX1-010d, root on_patch_editor_panel_entry_delete_requested) EntryDeleteRequested(`1`) on 2-entry document -> removes index `1`, clamps ledger cursor to `0`, updates Undo depth
examples: (T-PUX1-011a) subsequent Undo -> restores removed entry at index `1` and repaints ledger and sheet
examples: (T-PUX1-015d) EntryDeleteRequested(`99`) or stale row -> leaves document and undo depth unchanged and sets non-fatal status

PatchMixin.on_patch_editor_panel_status_message_requested
req: R-PUX1-013, R-PUX1-014
in: PatchMixin self; PatchEditorPanel.StatusMessageRequested event
out: None
func: sanitizes event.text through _sanitize_status_token and calls self.set_status(cleaned) so C-7 pure panel diagnostics (including Jump misses) always reach the app status bar safely
module: s19_app/tui/app/patch.py
examples: (T-PUX1-013s, root on_patch_editor_panel_status_message_requested) StatusMessageRequested("Patch Editor: no matching A2L parameter for 0x90001000.") -> status bar displays sanitized text

## Edges

[Outside: key Alt+G] ──▶ PatchEditorPanel.action_toggle_staged_only
when: PatchEditorPanel._is_panel_active() is True

PatchEditorPanel.action_toggle_staged_only ──▶ [Data: panel staged filter state]

[Data: panel staged filter state] ──▶ PatchEditorPanel._sync_staged_sheet_view

PatchEditorPanel._on_a2l_parameter_picker_view_changed ──▶ PatchEditorPanel._sync_staged_sheet_view
when: _staged_only is True

[Data: sheet local draft state] ──▶ StagingSheet._has_pending_draft

[Outside: key Delete] ──▶ StagingSheet.action_unstage_selected
when: StagingSheet focused, not in Input/TextArea, not in bench inline edit

[Outside: key Delete] ──▶ PatchEditorPanel.action_delete_ledger_entry
when: #patch_doc_entries_table focused, not in Input/TextArea

StagingSheet.action_unstage_selected ──▶ [Interface: PatchEditor messages]

PatchEditorPanel.action_delete_ledger_entry ──▶ [Interface: PatchEditor messages]

PatchEditorPanel._jump_to_selected_ledger_entry ──▶ [Interface: PatchEditor messages]

[Interface: PatchEditor messages] ──▶ PatchMixin.on_staging_sheet_unstage_requested

[Interface: PatchEditor messages] ──▶ PatchMixin.on_patch_editor_panel_entry_delete_requested

[Interface: PatchEditor messages] ──▶ PatchMixin.on_patch_editor_panel_status_message_requested

PatchMixin.on_staging_sheet_unstage_requested ──▶ ChangeService.unstage_span

PatchMixin.on_staging_sheet_unstage_requested ──▶ PatchEditorPanel.note_unstaged

PatchMixin.on_patch_editor_panel_entry_delete_requested ──▶ ChangeService.remove_entry_at

PatchMixin.on_patch_editor_panel_entry_delete_requested ──▶ PatchEditorPanel.note_unstaged

PatchMixin.on_patch_editor_panel_entry_delete_requested ──▶ PatchEditorPanel.set_ledger_cursor

ChangeService.unstage_span ──▶ [Data: active ChangeDocument]

ChangeService.unstage_span ──▶ [Data: undo/redo history stacks]

ChangeService.remove_entry_at ──▶ [Data: active ChangeDocument]

ChangeService.remove_entry_at ──▶ [Data: undo/redo history stacks]

PatchEditorPanel._jump_to_selected_ledger_entry ──▶ StagingSheet.select_by_name

PatchEditorPanel._sync_staged_sheet_view ──▶ StagingSheet.set_entry_records

StagingSheet.set_entry_records ──▶ StagingSheet._row_is_staged
