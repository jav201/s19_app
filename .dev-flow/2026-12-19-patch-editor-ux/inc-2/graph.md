# Patch Editor UX and Funnel — Increment 2 Code-Wire Graph

Single-owner design map for `inc-2` (`US-PUX2`) after E3 dual-family design review (`F-1`..`F-10` applied): live serialized Staged JSON tab replacing the pre-filled mock buffer, inline `Validate & Refresh` verdict pipeline, explicit `Import Paste` drawer toggle, and live-seeded `Edit JSON` enabled on both draft and file-backed `.json` documents (superseding the old `R-TUI-053.5` / `LLR-064b.4` A-01 disable-guard per explicit operator ruling). Strictly 4 source files (`change_service.py`, `document.py`, `panel.py`, `app/patch.py`), owned by one worker group (`G1`).

## Entities

[Data: active ChangeDocument]
in: ChangeDocument
desc: active change document entries, issues, kind, and optional source_path owned by ChangeService

[Data: undo/redo history stacks]
in: list[ChangeDocument]
desc: bounded deep-copy _undo_stack and _redo_stack owned by ChangeService

[Data: JSON view state]
in: PatchDocumentView
desc: _json_shown tuple (entry_count, hhmmss, json_text), #patch_json_view read-only text, #patch_json_stamp, and single-line #patch_json_verdict status line on PatchEditorPanel

[Data: paste import drawer state]
in: bool
desc: class-defaulted _paste_import_visible toggle, empty #patch_paste_text JsonHighlightTextArea, #patch_paste_gauge, and #patch_paste_parse_button disabled state on PatchEditorPanel

[Outside: button Validate & Refresh]
desc: docked chip #patch_json_validate_refresh_button inside #patch_paste_controls

[Outside: button Import Paste]
desc: docked chip #patch_paste_toggle_button inside #patch_paste_controls toggling #patch_win_json_body

[Outside: button Edit JSON]
desc: docked chip #patch_edit_json_button inside #patch_paste_controls opening ChangeSetJsonScreen modal

[Outside: button Parse pasted]
desc: docked chip #patch_paste_parse_button inside #patch_paste_controls submitting #patch_paste_text

[Interface: PatchEditor JSON messages]
desc: typed Message contracts PatchEditorPanel.ValidateRefreshJsonRequested, EditJsonRequested, ActionRequested(parse_paste) preserving C-7 purity

## Nodes

ChangeService.load_text
req: R-PUX2-007, R-PUX2-009
in: ChangeService self; str text; dict? a2l_context = None; bool preserve_source_path = False
out: ChangeActionResult result
func: parses text via parse_change_document(text, a2l_context=a2l_context); snapshots outgoing document via _push_history(); when preserve_source_path is True retains outgoing self.document.source_path ONLY when not document.has_errors and document.kind == outgoing.kind (never writing to disk and clearing source_path if kind changed); replaces self.document, clears last_summary and _applied_addresses, calls end_check_run(), and returns ChangeActionResult
module: s19_app/tui/services/change_service.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX2-007a) valid pasted JSON with preserve_source_path `False` -> replaces document with source_path `None`, increments Undo depth by `1`, invalidates active check run
examples: (T-PUX2-009a) valid edited JSON over loaded file `/tmp/cal.json` with matching kind and preserve_source_path `True` -> preserves `source_path == Path("/tmp/cal.json")`, leaves disk file untouched, increments Undo depth by `1`
examples: (T-PUX2-009k) valid edited JSON changing `kind` from `"change"` to `"check"` with preserve_source_path `True` -> clears `source_path` to `None`

DocumentMixin._compose_json_view
req: R-PUX2-001, R-PUX2-002, R-PUX2-003, R-PUX2-004, R-PUX2-012
in: DocumentMixin self
out: ComposeResult widgets
func: yields #patch_json_heading ("LOADED DOCUMENT · live JSON", markup=False, preserving existing lifecycle sentinel while clearly indicating live JSON), #patch_json_stamp (markup=False), single-line #patch_json_verdict (initialized to "Unvalidated · 0 entries · click Validate & Refresh", markup=False, styled in PatchEditorPanel.DEFAULT_CSS with height 1 nowrap ellipsis), and primary ReadOnlyJsonView #patch_json_view (read_only=True, soft_wrap=False)
module: s19_app/tui/screens_directionb/patch_editor/document.py
examples: (T-PUX2-001a) mounted panel at 80x24 and 120x34 -> #patch_json_view is the sole visible text area (>= 3 rows on shipped 13-row landing pane, expands with spare height) and #patch_json_verdict stays 1 row tall with markup=False

DocumentMixin._compose_paste_buffer
req: R-PUX2-001, R-PUX2-005, R-PUX2-006
in: DocumentMixin self
out: ComposeResult widgets
func: yields #patch_win_json_body initialized with classes="hidden" (collapsed by default, display False / area 0) holding #patch_paste_row, #patch_paste_head (#patch_paste_heading "PASTE BUFFER · empty" + #patch_paste_gauge), and empty JsonHighlightTextArea("", id="patch_paste_text") with zero DUMMY_CHANGESET_TEXT pre-fill; yields #patch_win_json_dock_spacer; yields #patch_paste_controls (patch-docked-row patch-chip-apply) holding #patch_json_validate_refresh_button ("Validate & Refresh"), #patch_edit_json_button ("Edit JSON"), #patch_paste_toggle_button ("Import Paste"), and #patch_paste_parse_button ("Parse pasted", initially disabled)
module: s19_app/tui/screens_directionb/patch_editor/document.py
examples: (T-PUX2-001b) freshly mounted panel -> #patch_paste_text is "" (not DUMMY_CHANGESET_TEXT), #patch_win_json_body has class "hidden" (area 0), #patch_paste_parse_button is disabled
examples: (T-PUX2-005a) #patch_paste_controls mounts all 4 chips inside patch-chip-apply container fitting within 71 cols at 80x24 with max_scroll_x == 0

DocumentMixin._show_document
req: R-PUX2-002
in: DocumentMixin self; PatchDocumentView document
out: None
func: updates panel identity and ribbon; preserves equal-payload scroll skip when _json_shown matches document.json_text; on changed payload updates _json_shown, loads capped live JSON into #patch_json_view, refreshes #patch_json_stamp, and resets #patch_json_verdict to unvalidated ("Unvalidated · N entries · click Validate & Refresh") via set_json_verdict(None, ...) so stale valid badges never survive mutations
module: s19_app/tui/screens_directionb/patch_editor/document.py
modify: [Data: JSON view state] (replace)
examples: (T-PUX2-002a) staging a scalar parameter -> #patch_json_view renders live serialized v2 JSON and #patch_json_verdict resets to unvalidated
examples: (T-PUX2-002b) unstaging or deleting an entry -> #patch_json_view updates immediately and clears prior valid verdict

DocumentMixin.force_refresh_document
req: R-PUX2-003, R-PUX2-004
in: DocumentMixin self; PatchDocumentView document
out: None
func: refreshes identity and ribbon, records a fresh deps._json_clock() timestamp in _json_shown even when document.json_text equals the previously shown text, reloads #patch_json_view when text changed or view was not yet populated (preserving scroll_y when text is identical), and repaints #patch_json_stamp
module: s19_app/tui/screens_directionb/patch_editor/document.py
modify: [Data: JSON view state] (replace)
examples: (T-PUX2-003a) Validate & Refresh called twice with monkeypatched deps._json_clock -> #patch_json_stamp updates to new clock tick while preserving #patch_json_view text and scroll_y

DocumentMixin.set_json_verdict
req: R-PUX2-002, R-PUX2-003, R-PUX2-004, R-PUX2-012
in: DocumentMixin self; Optional[bool] valid; str summary; int error_count = 0; int warning_count = 0; bool caution = False
out: None
func: sanitizes summary locally via _sanitize_json_token (stripping 7-bit and 8-bit ANSI/C1 CSI, OSC including embedded ESC and 8-bit ST, DCS/SOS/PM/APC, 2-byte ESC sequences, C0/C1 controls via safe_text, and Unicode bidi overrides/isolates, clipping strictly to <= 256 chars — also imported by panel.py to eliminate duplication); renders literal single-line Rich Text (GREEN for valid=True with caution=False, YELLOW for valid=True with caution=True such as outside-image entries, RED for valid=False, DGRAY for valid=None unvalidated/unchecked; appends warning count via word-boundary regex when warning_count > 0) into #patch_json_verdict
module: s19_app/tui/screens_directionb/patch_editor/document.py
modify: [Data: JSON view state] (replace)
examples: (T-PUX2-003v) valid=True, 2 entries, 0 errors, 1 warning -> paints green "✓ Valid · 2 entries · 0 errors · 1 warning"
examples: (T-PUX2-003c) valid=True, caution=True, 1 outside image -> paints yellow "! Valid · 12 entries · 1 outside image (skipped on apply)"
examples: (T-PUX2-004v) valid=False, 1 error with detail -> paints red "✗ 1 error · ..."
examples: (T-PUX2-012v) summary containing 7-bit/8-bit CSI/OSC/DCS/ST/bidi + "[red]PWN[/red]" + 300 chars -> strips all escapes/bidi/controls, renders "[red]PWN[/red]" literally, clips <= 256 chars

DocumentMixin.set_paste_import_visible
req: R-PUX2-001, R-PUX2-005, R-PUX2-007
in: DocumentMixin self; bool visible; bool focus_editor = False
out: bool visible
func: updates _paste_import_visible, toggles class "hidden" on #patch_win_json_body, syncs button labels via _sync_json_control_labels(), focuses #patch_paste_text only when visible and focus_editor and self._is_panel_active() is True, and returns visible
module: s19_app/tui/screens_directionb/patch_editor/document.py
modify: [Data: paste import drawer state] (replace)
examples: (T-PUX2-005b) set_paste_import_visible(True, focus_editor=True) on active panel -> removes "hidden" on #patch_win_json_body, focuses #patch_paste_text, switches toggle label to "Hide Paste"
examples: (T-PUX2-005c) set_paste_import_visible(False) -> adds "hidden" on #patch_win_json_body and switches toggle label to "Import Paste"

DocumentMixin._sync_json_control_labels
req: R-PUX2-001, R-PUX2-005
in: DocumentMixin self
out: None
func: single label synchronizer reading _paste_import_visible to set #patch_paste_toggle_button label ("Hide Paste" when open else "Import Paste") with btn.refresh(layout=True) and parent.refresh(layout=True) so toggle label never drifts across resizes or drawer toggles
module: s19_app/tui/screens_directionb/patch_editor/document.py
examples: (T-PUX2-005l) toggle drawer open then resize 120x34 -> 80x24 -> label remains "Hide Paste" with 0 horizontal overflow

DocumentMixin._refresh_paste_gauge
req: R-PUX2-001, R-PUX2-006
in: DocumentMixin self
out: None
func: reads #patch_paste_text.text length to paint #patch_paste_gauge, sets #patch_paste_heading to "PASTE BUFFER · empty" when blank or "PASTE BUFFER · editable" when non-empty (never "example"), and sets #patch_paste_parse_button.disabled = not bool(text.strip())
module: s19_app/tui/screens_directionb/patch_editor/document.py
modify: [Data: paste import drawer state] (replace)
examples: (T-PUX2-006a) empty or whitespace-only #patch_paste_text -> heading "PASTE BUFFER · empty" and #patch_paste_parse_button.disabled is `True`
examples: (T-PUX2-006b) non-empty pasted JSON -> heading "PASTE BUFFER · editable" and #patch_paste_parse_button.disabled is `False`

DocumentMixin.set_edit_json_enabled
req: R-PUX2-008
in: DocumentMixin self; bool enabled
out: None
func: sets #patch_edit_json_button.disabled = not enabled (called with True across all three app sync sites for both draft and file-backed documents)
module: s19_app/tui/screens_directionb/patch_editor/document.py
examples: (T-PUX2-008e) file-backed document loaded -> set_edit_json_enabled(True) keeps #patch_edit_json_button enabled

PatchEditorPanel.on_button_pressed
req: R-PUX2-003, R-PUX2-005, R-PUX2-008
in: PatchEditorPanel self; Button.Pressed event
out: None
func: declares nested Message PatchEditorPanel.ValidateRefreshJsonRequested and class default _paste_import_visible = False; intercepts #patch_json_validate_refresh_button (posts ValidateRefreshJsonRequested), #patch_paste_toggle_button (calls set_paste_import_visible(not _paste_import_visible, focus_editor=True)), and #patch_edit_json_button (posts EditJsonRequested(paste_text="")) calling event.stop() and returning early without delegating to super().on_button_pressed so ActionsMixin never dispatches a second time; preserves all inc-1 and base routes
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX2-003p, root on_button_pressed) click #patch_json_validate_refresh_button -> posts ValidateRefreshJsonRequested once
examples: (T-PUX2-005p) click #patch_paste_toggle_button -> toggles Paste Import drawer visibility without posting ActionRequested

PatchEditorPanel.set_mem_map
req: R-PUX2-002
in: PatchEditorPanel self; Optional[Mapping[int, int]] mem_map
out: None
func: updates self._mem_map, pushes sheet document, syncs raw target mode and lifecycle stepper, and resets #patch_json_verdict to unvalidated ("Unvalidated · N entries · click Validate & Refresh") whenever image state changes so a valid verdict from a prior image never goes stale on an equal JSON payload
module: s19_app/tui/screens_directionb/patch_editor/panel.py
modify: [Data: JSON view state] (replace)
examples: (T-PUX2-002m) validate document against image A then load image B with identical entries -> #patch_json_verdict resets to unvalidated

PatchMixin.on_patch_editor_panel_action_requested
req: R-PUX2-003, R-PUX2-004, R-PUX2-006, R-PUX2-007, R-PUX2-008
in: PatchMixin self; PatchEditorPanel.ActionRequested event
out: None
func: on blank/whitespace parse_paste refuses fail-closed with early return leaving service.document and Undo unchanged and reporting non-fatal status; on non-blank parse_paste clears _parsed_paste_text, loads via service.load_text (preserving collect-don't-abort + Undo recovery), marks panel dirty unconditionally, collapses drawer and resets verdict to unvalidated (awaiting image containment validation) on ok while keeping drawer open with error verdict on errors; at tail keeps panel.set_edit_json_enabled(True) (all 3 sites updated) and applies deferred verdict strictly AFTER panel.refresh_entries(..., document=...) for validate_doc and parse_paste so _show_document never clobbers the verdict
module: s19_app/tui/app/patch.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX2-006c, root on_patch_editor_panel_action_requested) parse_paste with "   \n" -> early return, document and Undo unchanged, non-fatal status
examples: (T-PUX2-007b) parse_paste with valid v2 JSON -> replaces document, collapses drawer; malformed JSON -> keeps drawer open with red error verdict
examples: (T-PUX2-008f) validate_doc action on file-backed document -> #patch_edit_json_button stays enabled

PatchMixin.on_patch_editor_panel_validate_refresh_json_requested
req: R-PUX2-003, R-PUX2-004, R-PUX2-012
in: PatchMixin self; PatchEditorPanel.ValidateRefreshJsonRequested event
out: None
func: refuses if busy; runs service.validate(loaded_ranges); executes exact order: panel.refresh_entries(service.rows(loaded_ranges), mem_map=..., document=doc_view) -> panel.force_refresh_document(doc_view) -> panel.refresh_issues(sanitized_issues) -> self._refresh_patch_checks_tab(panel) -> panel.set_json_verdict(...) via shared verdict formatter -> self.set_status(sanitized_status)
module: s19_app/tui/app/patch.py
examples: (T-PUX2-003b, root on_patch_editor_panel_validate_refresh_json_requested) valid 2-entry document -> runs validate, updates ledger containment, force-refreshes timestamp, paints valid verdict
examples: (T-PUX2-004a) document with duplicate-address collision error -> paints red error verdict with count and sanitized first finding without mutating entries

PatchMixin.on_patch_editor_panel_edit_json_requested
req: R-PUX2-008, R-PUX2-011
in: PatchMixin self; PatchEditorPanel.EditJsonRequested event
out: None
func: refuses if busy or if a ChangeSetJsonScreen is already on self.screen_stack; serializes live active document via serialize_change_document(self._change_service.document) for BOTH draft and file-backed documents (never reading #patch_paste_text or DUMMY_CHANGESET_TEXT); checks len(raw_bytes) > 1_048_576 before UTF-8 decode and refuses fail-closed with non-fatal status if exceeded; otherwise pushes ChangeSetJsonScreen(seed, self._apply_changeset_json_edit)
module: s19_app/tui/app/patch.py
examples: (T-PUX2-008a, root on_patch_editor_panel_edit_json_requested) file-backed document loaded and #patch_paste_text dirty -> opens single ChangeSetJsonScreen seeded with live serialized file document
examples: (T-PUX2-011a) serialized document > 1_048_576 UTF-8 bytes -> refuses modal push and reports non-fatal status

PatchMixin._apply_changeset_json_edit
req: R-PUX2-009, R-PUX2-010, R-PUX2-011, R-PUX2-012
in: PatchMixin self; Optional[str] edited
out: None
func: refuses if busy; returns no-op on Cancel (edited is None); refuses fail-closed if len(edited.encode("utf-8")) > 1_048_576 without mutating document; pre-validates edited via parse_change_document(edited, a2l_context=self.current_a2l_data) and on errors surfaces sanitized issues in #patch_doc_issues, #patch_json_verdict, and status leaving service.document, source_path, Undo history, and #patch_paste_text untouched; on clean parse hides replaced-document controls via _hide_replaced_document_controls(panel), clears self._parsed_paste_text = None, calls service.load_text(edited, a2l_context=self.current_a2l_data, preserve_source_path=(service.document.source_path is not None)), marks panel dirty (resetting applied/written flags) without writing to disk, refreshes via _refresh_patch_history_view(), and reports sanitized status (noting "in memory only — Save to write" when file-backed)
module: s19_app/tui/app/patch.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX2-009b, root _apply_changeset_json_edit) valid confirm on file-backed document -> updates in-memory entries, preserves source_path, clears saveback prompt and _parsed_paste_text, marks dirty, leaves disk bytes unchanged, Undo restores prior state
examples: (T-PUX2-010a) invalid JSON confirm -> leaves active document, Undo history, and paste buffer untouched and shows error findings
examples: (T-PUX2-010b) Cancel (None) -> leaves active document, Undo history, dirty flag, and paste buffer unchanged

PatchMixin._patch_editor_load_tail
req: R-PUX2-002, R-PUX2-008
in: PatchMixin self; PatchEditorPanel panel
out: None
func: refreshes ledger, sheet, live JSON view, issues, checks, resets #patch_json_verdict to unvalidated (even on equal payload reload), and keeps Edit JSON enabled (panel.set_edit_json_enabled(True)) for both draft and file-backed documents
module: s19_app/tui/app/patch.py
examples: (T-PUX2-008b) after loading .json file from disk -> #patch_edit_json_button stays enabled and #patch_json_view shows loaded JSON

PatchMixin._patch_refresh_tail
req: R-PUX2-002, R-PUX2-008
in: PatchMixin self; PatchEditorPanel panel
out: None
func: shared history, unstage, and Edit JSON confirm refresh tail called by _refresh_patch_history_view; refreshes ledger, sheet, live JSON view, issues, checks, explicitly resets #patch_json_verdict to unvalidated even when canonical JSON payload is unchanged (clearing stale green or red verdicts across equal-payload Edit JSON confirm and Undo/Redo), and keeps Edit JSON enabled (panel.set_edit_json_enabled(True))
module: s19_app/tui/app/patch.py
examples: (T-PUX2-002c) after Ctrl+Z undo of Edit JSON confirm -> #patch_json_view shows restored prior JSON and Edit JSON stays enabled

## Edges

[Outside: button Validate & Refresh] ──▶ PatchEditorPanel.on_button_pressed

[Outside: button Import Paste] ──▶ PatchEditorPanel.on_button_pressed

[Outside: button Edit JSON] ──▶ PatchEditorPanel.on_button_pressed

[Outside: button Parse pasted] ──▶ PatchEditorPanel.on_button_pressed

PatchEditorPanel.on_button_pressed ──▶ DocumentMixin.set_paste_import_visible

PatchEditorPanel.on_button_pressed ──▶ [Interface: PatchEditor JSON messages]

[Interface: PatchEditor JSON messages] ──▶ PatchMixin.on_patch_editor_panel_validate_refresh_json_requested

[Interface: PatchEditor JSON messages] ──▶ PatchMixin.on_patch_editor_panel_edit_json_requested

[Interface: PatchEditor JSON messages] ──▶ PatchMixin.on_patch_editor_panel_action_requested

PatchMixin.on_patch_editor_panel_validate_refresh_json_requested ──▶ DocumentMixin.force_refresh_document

PatchMixin.on_patch_editor_panel_validate_refresh_json_requested ──▶ DocumentMixin.set_json_verdict

PatchMixin.on_patch_editor_panel_edit_json_requested ──▶ PatchMixin._apply_changeset_json_edit

PatchMixin._apply_changeset_json_edit ──▶ ChangeService.load_text

PatchMixin._apply_changeset_json_edit ──▶ PatchMixin._patch_refresh_tail

PatchMixin.on_patch_editor_panel_action_requested ──▶ ChangeService.load_text

PatchMixin.on_patch_editor_panel_action_requested ──▶ DocumentMixin.set_paste_import_visible

PatchMixin.on_patch_editor_panel_action_requested ──▶ DocumentMixin.set_json_verdict

PatchEditorPanel.set_mem_map ──▶ DocumentMixin.set_json_verdict

ChangeService.load_text ──▶ [Data: active ChangeDocument]

ChangeService.load_text ──▶ [Data: undo/redo history stacks]

DocumentMixin._show_document ──▶ DocumentMixin.set_json_verdict

DocumentMixin._show_document ──▶ [Data: JSON view state]

DocumentMixin.force_refresh_document ──▶ [Data: JSON view state]

DocumentMixin.set_paste_import_visible ──▶ DocumentMixin._sync_json_control_labels

DocumentMixin.set_paste_import_visible ──▶ [Data: paste import drawer state]

DocumentMixin._refresh_paste_gauge ──▶ [Data: paste import drawer state]
