# Patch Editor UX and Funnel — Increment 2 Code-Wire Graph

Single-owner design map for `inc-2` (`US-PUX2`): live serialized Staged JSON tab replacing the pre-filled mock buffer, inline `Validate & Refresh` verdict pipeline, explicit `Import Paste` drawer toggle, and live-seeded `Edit JSON` enabled on both draft and file-backed `.json` documents. Strictly 4 source files (`change_service.py`, `document.py`, `panel.py`, `app/patch.py`), owned by one worker group (`G1`).

## Entities

[Data: active ChangeDocument]
in: ChangeDocument
desc: active change document entries, issues, and optional source_path owned by ChangeService

[Data: undo/redo history stacks]
in: list[ChangeDocument]
desc: bounded deep-copy _undo_stack and _redo_stack owned by ChangeService

[Data: JSON view state]
in: PatchDocumentView
desc: _json_shown tuple (entry_count, hhmmss, json_text), #patch_json_view read-only text, #patch_json_stamp, and #patch_json_verdict status line on PatchEditorPanel

[Data: paste import drawer state]
in: bool
desc: _paste_import_visible toggle, empty #patch_paste_text JsonHighlightTextArea, #patch_paste_gauge, and #patch_paste_parse_button disabled state on PatchEditorPanel

[Outside: button Validate & Refresh]
desc: docked chip #patch_json_validate_refresh_button inside #patch_paste_controls

[Outside: button Import Paste]
desc: docked chip #patch_paste_toggle_button inside #patch_paste_controls toggling #patch_win_json_body

[Outside: button Edit JSON]
desc: docked chip #patch_edit_json_button inside #patch_paste_controls opening ChangeSetJsonScreen modal

[Outside: button Parse pasted]
desc: docked chip #patch_paste_parse_button inside #patch_paste_controls submitting #patch_paste_text

[Interface: PatchEditor JSON messages]
desc: typed Message contracts ValidateRefreshJsonRequested, EditJsonRequested, ActionRequested(parse_paste) preserving C-7 purity

## Nodes

ChangeService.load_text
req: R-PUX2-007, R-PUX2-009
in: ChangeService self; str text; dict? a2l_context = None; bool preserve_source_path = False
out: ChangeActionResult result
func: parses text via parse_change_document(text, a2l_context=a2l_context); snapshots outgoing document via _push_history(); when preserve_source_path is True retains outgoing self.document.source_path on the newly parsed document without writing to disk; replaces self.document, clears last_summary and _applied_addresses, calls end_check_run(), and returns ChangeActionResult
module: s19_app/tui/services/change_service.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX2-007a) valid pasted JSON with preserve_source_path `False` -> replaces document with source_path `None`, increments Undo depth by `1`, invalidates active check run
examples: (T-PUX2-009a) valid edited JSON over loaded file `/tmp/cal.json` with preserve_source_path `True` -> preserves `source_path == Path("/tmp/cal.json")`, leaves disk file untouched, increments Undo depth by `1`

DocumentMixin._compose_json_view
req: R-PUX2-001, R-PUX2-002, R-PUX2-003, R-PUX2-004, R-PUX2-012
in: DocumentMixin self
out: ComposeResult widgets
func: yields #patch_json_heading ("LIVE STAGED JSON · read-only", markup=False), #patch_json_stamp (markup=False), #patch_json_verdict (markup=False, literal Text renderable for inline validation verdict), and primary ReadOnlyJsonView #patch_json_view (read_only=True, soft_wrap=False)
module: s19_app/tui/screens_directionb/patch_editor/document.py
examples: (T-PUX2-001a) mounted panel at 80x24 and 120x34 -> #patch_json_view is visible with primary height and #patch_json_verdict carries markup=False

DocumentMixin._compose_paste_buffer
req: R-PUX2-001, R-PUX2-005, R-PUX2-006
in: DocumentMixin self
out: ComposeResult widgets
func: yields #patch_win_json_body initialized with class "hidden" (collapsed by default) holding #patch_paste_row, #patch_paste_head (#patch_paste_heading "PASTE BUFFER · empty" + #patch_paste_gauge), and empty JsonHighlightTextArea("", id="patch_paste_text") with zero DUMMY_CHANGESET_TEXT pre-fill; yields #patch_win_json_dock_spacer; yields #patch_paste_controls (patch-docked-row patch-chip-apply) holding #patch_json_validate_refresh_button ("Validate & Refresh"), #patch_edit_json_button ("Edit JSON"), #patch_paste_toggle_button ("Import Paste"), and #patch_paste_parse_button ("Parse pasted", initially disabled)
module: s19_app/tui/screens_directionb/patch_editor/document.py
examples: (T-PUX2-001b) freshly mounted panel -> #patch_paste_text is "" (not DUMMY_CHANGESET_TEXT), #patch_win_json_body has class "hidden", #patch_paste_parse_button is disabled
examples: (T-PUX2-005a) #patch_paste_controls mounts all 4 chips inside patch-chip-apply container without overflow at 80x24

DocumentMixin._show_document
req: R-PUX2-002
in: DocumentMixin self; PatchDocumentView document
out: None
func: updates panel identity and ribbon; preserves equal-payload scroll skip when _json_shown matches document.json_text; on changed payload updates _json_shown, loads capped live JSON into #patch_json_view, refreshes #patch_json_stamp, and resets #patch_json_verdict to unvalidated ("Unvalidated · N entries · click Validate & Refresh") so stale valid badges never survive mutations
module: s19_app/tui/screens_directionb/patch_editor/document.py
modify: [Data: JSON view state] (replace)
examples: (T-PUX2-002a) staging a scalar parameter -> #patch_json_view renders live serialized v2 JSON and #patch_json_verdict resets to unvalidated
examples: (T-PUX2-002b) unstaging or deleting an entry -> #patch_json_view updates immediately and clears prior valid verdict

DocumentMixin.force_refresh_document
req: R-PUX2-003, R-PUX2-004
in: DocumentMixin self; PatchDocumentView document
out: None
func: refreshes identity and ribbon, records a fresh _json_clock() timestamp in _json_shown even when document.json_text equals the previously shown text, reloads #patch_json_view when text changed or view was empty (preserving scroll_y when text is identical), and repaints #patch_json_stamp
module: s19_app/tui/screens_directionb/patch_editor/document.py
modify: [Data: JSON view state] (replace)
examples: (T-PUX2-003a) Validate & Refresh called twice on unchanged document -> #patch_json_stamp updates to new clock tick while preserving #patch_json_view text and scroll_y

DocumentMixin.set_json_verdict
req: R-PUX2-002, R-PUX2-003, R-PUX2-004, R-PUX2-012
in: DocumentMixin self; Optional[bool] valid; str summary; int error_count = 0; int warning_count = 0
out: None
func: sanitizes summary by stripping ANSI CSI/OSC escapes and C0/C1 control characters and clipping strictly to <= 256 chars, builds a literal Rich Text renderable (never markup-parsed) styled by semantic verdict state (GREEN valid, RED error, DGRAY unvalidated), and updates #patch_json_verdict
module: s19_app/tui/screens_directionb/patch_editor/document.py
modify: [Data: JSON view state] (replace)
examples: (T-PUX2-003v) valid=True, 2 entries, 0 errors -> paints green "✓ Valid · 2 entries · 0 errors"
examples: (T-PUX2-004v) valid=False, 1 error with detail -> paints red "✗ 1 error · ..."
examples: (T-PUX2-012v) summary containing "\x1b[31m[red]PWN[/red]\x07" + 300 chars -> strips ANSI/controls, renders "[red]PWN[/red]" literally, clips token <= 256 chars

DocumentMixin.set_paste_import_visible
req: R-PUX2-001, R-PUX2-005, R-PUX2-007
in: DocumentMixin self; bool visible; bool focus_editor = False
out: bool visible
func: updates _paste_import_visible, toggles class "hidden" on #patch_win_json_body, updates #patch_paste_toggle_button label ("Hide Paste" / "Import Paste", or "Hide" / "Paste" in narrow mode), optionally focuses #patch_paste_text when visible, and returns visible
module: s19_app/tui/screens_directionb/patch_editor/document.py
modify: [Data: paste import drawer state] (replace)
examples: (T-PUX2-005b) set_paste_import_visible(True, focus_editor=True) -> removes "hidden" on #patch_win_json_body, focuses #patch_paste_text, switches toggle label to "Hide Paste"
examples: (T-PUX2-005c) set_paste_import_visible(False) -> adds "hidden" on #patch_win_json_body, restores full-height #patch_json_view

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
func: sets #patch_edit_json_button.disabled = not enabled (called with True for both draft and file-backed documents per live-seeded Edit JSON contract)
module: s19_app/tui/screens_directionb/patch_editor/document.py
examples: (T-PUX2-008e) file-backed document loaded -> set_edit_json_enabled(True) keeps #patch_edit_json_button enabled

PatchEditorPanel.on_button_pressed
req: R-PUX2-003, R-PUX2-005, R-PUX2-008
in: PatchEditorPanel self; Button.Pressed event
out: None
func: routes #patch_json_validate_refresh_button to ValidateRefreshJsonRequested(), #patch_paste_toggle_button to set_paste_import_visible(not _paste_import_visible, focus_editor=True), and #patch_edit_json_button to EditJsonRequested(paste_text="") with event.prevent_default() so ActionsMixin does not dispatch twice; preserves all inc-1 and base button routes
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX2-003p, root on_button_pressed) click #patch_json_validate_refresh_button -> posts ValidateRefreshJsonRequested once
examples: (T-PUX2-005p) click #patch_paste_toggle_button -> toggles Paste Import drawer visibility without posting ActionRequested

PatchEditorPanel._apply_narrow_filter_styles
req: R-PUX2-001, R-PUX2-005
in: PatchEditorPanel self; bool narrow
out: None
func: compacts filter-row chrome and shortens JSON-tab control labels in #patch_paste_controls ("Val & Refresh", "Edit JSON", "Paste"/"Hide", "Parse") when narrow (<92 cols) so all 4 JSON buttons fit on one row at 80x24 with zero horizontal overflow
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX2-001n) 80x24 viewport -> all 4 buttons inside #patch_paste_controls fit with positive area and zero horizontal overflow

PatchMixin.on_patch_editor_panel_action_requested
req: R-PUX2-003, R-PUX2-004, R-PUX2-006, R-PUX2-007
in: PatchMixin self; PatchEditorPanel.ActionRequested event
out: None
func: on parse_paste refuses blank/whitespace paste_text fail-closed without mutating service.document or Undo history and sets non-fatal status; on non-blank parse_paste delegates to service.load_text, marks dirty and collapses Paste Import drawer via panel.set_paste_import_visible(False) on ok while keeping drawer open on parse errors, and updates #patch_json_verdict; on validate_doc also syncs #patch_json_verdict cleanly while preserving equal-payload scroll skip
module: s19_app/tui/app/patch.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX2-006c, root on_patch_editor_panel_action_requested) parse_paste with "   \n" -> leaves document and Undo unchanged and reports non-fatal status
examples: (T-PUX2-007b) parse_paste with valid v2 JSON -> replaces document, collapses drawer; malformed JSON -> keeps drawer open with error verdict

PatchMixin.on_patch_editor_panel_validate_refresh_json_requested
req: R-PUX2-003, R-PUX2-004, R-PUX2-012
in: PatchMixin self; PatchEditorPanel.ValidateRefreshJsonRequested event
out: None
func: refuses if busy; runs service.validate(loaded_ranges); refreshes entries, issues, checks, and live JSON via panel.force_refresh_document(self._patch_document_view()); formats sanitized pass or error summary (first error detail clipped <= 256 chars) into panel.set_json_verdict(...) and reports sanitized status
module: s19_app/tui/app/patch.py
examples: (T-PUX2-003b, root on_patch_editor_panel_validate_refresh_json_requested) valid 2-entry document -> runs validate, force-refreshes timestamp, paints valid verdict
examples: (T-PUX2-004a) document with duplicate-address collision error -> paints red error verdict with count and first finding without mutating entries

PatchMixin.on_patch_editor_panel_edit_json_requested
req: R-PUX2-008, R-PUX2-011
in: PatchMixin self; PatchEditorPanel.EditJsonRequested event
out: None
func: refuses if busy; serializes live active document via serialize_change_document(self._change_service.document).decode("ascii") for BOTH draft and file-backed documents (never reading #patch_paste_text or DUMMY_CHANGESET_TEXT); refuses fail-closed with non-fatal status when serialized length exceeds 1_048_576 chars; otherwise pushes ChangeSetJsonScreen(seed, self._apply_changeset_json_edit)
module: s19_app/tui/app/patch.py
examples: (T-PUX2-008a, root on_patch_editor_panel_edit_json_requested) file-backed document loaded and #patch_paste_text dirty -> opens ChangeSetJsonScreen seeded with live serialized file document
examples: (T-PUX2-011a) serialized document > 1_048_576 chars -> refuses modal push and reports non-fatal status

PatchMixin._apply_changeset_json_edit
req: R-PUX2-009, R-PUX2-010, R-PUX2-012
in: PatchMixin self; Optional[str] edited
out: None
func: refuses if busy; returns no-op on Cancel (edited is None); pre-validates edited via parse_change_document(edited, a2l_context=self.current_a2l_data) and on errors surfaces sanitized issues in #patch_doc_issues, #patch_json_verdict, and status leaving service.document, source_path, Undo history, and #patch_paste_text untouched; on clean parse calls service.load_text(edited, a2l_context=self.current_a2l_data, preserve_source_path=(service.document.source_path is not None)), marks panel dirty without writing to disk, refreshes ledger, Staging Sheet, live JSON view, checks, and sets sanitized status
module: s19_app/tui/app/patch.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX2-009b, root _apply_changeset_json_edit) valid confirm on file-backed document -> updates in-memory entries, preserves source_path, marks dirty, leaves disk bytes unchanged, Undo restores prior state
examples: (T-PUX2-010a) invalid JSON confirm -> leaves active document, Undo history, and paste buffer untouched and shows error findings
examples: (T-PUX2-010b) Cancel (None) -> leaves active document, Undo history, dirty flag, and paste buffer unchanged

PatchMixin._patch_editor_load_tail
req: R-PUX2-002, R-PUX2-008
in: PatchMixin self; PatchEditorPanel panel
out: None
func: refreshes ledger, sheet, live JSON view, issues, checks, and keeps Edit JSON enabled (set_edit_json_enabled(True)) for both draft and file-backed documents
module: s19_app/tui/app/patch.py
examples: (T-PUX2-008b) after loading .json file from disk -> #patch_edit_json_button stays enabled and #patch_json_view shows loaded JSON

PatchMixin._refresh_patch_history_view
req: R-PUX2-002, R-PUX2-008
in: PatchMixin self
out: None
func: refreshes ledger, sheet, live JSON view, issues, checks, and keeps Edit JSON enabled (set_edit_json_enabled(True)) after stage, unstage, delete, undo, and redo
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

PatchMixin.on_patch_editor_panel_action_requested ──▶ ChangeService.load_text

PatchMixin.on_patch_editor_panel_action_requested ──▶ DocumentMixin.set_paste_import_visible

ChangeService.load_text ──▶ [Data: active ChangeDocument]

ChangeService.load_text ──▶ [Data: undo/redo history stacks]

DocumentMixin._show_document ──▶ DocumentMixin.set_json_verdict

DocumentMixin._show_document ──▶ [Data: JSON view state]

DocumentMixin.force_refresh_document ──▶ [Data: JSON view state]

DocumentMixin.set_paste_import_visible ──▶ [Data: paste import drawer state]

DocumentMixin._refresh_paste_gauge ──▶ [Data: paste import drawer state]
