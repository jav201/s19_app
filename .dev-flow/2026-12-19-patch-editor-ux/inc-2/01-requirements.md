# Requirements, Patch Editor UX and Funnel, increment 2

## User stories

**US-PUX2.** As a calibration engineer, I want the Patch Editor JSON tab to show my live staged changes without a pre-filled mock, validate and refresh on demand with a clear verdict, hide paste import behind an explicit toggle, and seed Edit JSON from the live active document including loaded change files, so that I can inspect, verify, and edit real change-sets safely.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PUX2-001 | The system shall initialize the Patch Editor paste buffer empty without pre-filled mock change-set JSON and keep the Paste Import drawer collapsed by default so the read-only live JSON view is the sole visible text area in the JSON tab with zero overflow at `80x24` and `120x34`. [US-PUX2] | >= 2 viewports (80x24 and 120x34) | a mutant that pre-fills the paste buffer with mock JSON or leaves the paste drawer expanded on mount |
| R-PUX2-002 | When staged entries or the loaded memory image change through staging, unstaging, deletion, loading, parsing, history navigation, or image replacement, the system shall render the live serialized v2 change-set JSON in the read-only JSON view and reset the JSON validation verdict to unvalidated. [US-PUX2] | >= 4 mutations (stage, unstage, load, equal-payload image change) | a mutant that skips updating the read-only JSON view or keeps a stale valid verdict after a staged mutation or image reload |
| R-PUX2-003 | When the operator activates Validate and Refresh on a valid change document, the system shall validate collisions and image containment against the loaded image, force-refresh the JSON view and clock timestamp, display a valid verdict with the entry count and any warning count on the single-line inline verdict bar, refresh issues, and report status. [US-PUX2] | >= 2 cases (valid with image and equal-payload timestamp refresh via clock seam) | a mutant that skips validation or leaves the JSON stamp timestamp unchanged on Validate and Refresh |
| R-PUX2-004 | When the operator activates Validate and Refresh on a change document carrying collision or structural errors, the system shall display an error verdict with the error count and first finding summary on the single-line inline verdict bar, refresh the issue list, and refresh the JSON view without mutating staged entries. [US-PUX2] | >= 2 error states (collision error and parse-retained error) | a mutant that displays a valid verdict despite active document errors |
| R-PUX2-005 | When the operator activates the Import Paste toggle, the system shall reveal the editable Paste Import drawer with its cap gauge and focus the paste buffer on an active panel, and hide it again on a second activation without overflowing JSON tab controls at `80x24` in either state. [US-PUX2] | >= 2 toggle cycles and 80x24 fit (collapsed and expanded) | a mutant that keeps the paste drawer permanently hidden or fails to hide it on the second toggle |
| R-PUX2-006 | If the operator triggers paste parsing with an empty or whitespace-only paste buffer, then the system shall keep Parse pasted disabled for blank buffers, leave the active change document and Undo history unchanged, and report a non-fatal status message. [US-PUX2] | >= 2 blank payloads (empty string and whitespace-only) | a mutant that replaces the active change document with an empty errored document on blank paste parse |
| R-PUX2-007 | When the operator parses non-blank pasted JSON from the Paste Import drawer, the system shall load the parsed document with one Undo snapshot, mark the panel dirty, refresh the ledger, Staging Sheet, live JSON view, and inline verdict, collapse the Paste Import drawer on clean parse, and keep the drawer open on parse errors. [US-PUX2] | >= 2 cases (valid paste collapses drawer and malformed paste keeps drawer open with Undo recovery) | a mutant that leaves the paste drawer open after a valid parse or collapses it on a parse error |
| R-PUX2-008 | When the operator activates Edit JSON on either a draft change-set or a file-backed change-set loaded from disk (including after panel actions), the system shall keep Edit JSON enabled and open at most one JSON editor modal seeded with the live serialized active change document rather than the paste buffer or mock template. [US-PUX2] | >= 3 cases (staged draft with dirty paste buffer, file-backed document after action, duplicate open ignored) | a mutant that disables Edit JSON for file-backed documents or seeds the modal from the paste buffer |
| R-PUX2-009 | When the operator confirms valid edited JSON in the Edit JSON modal, the system shall update the active change document with one Undo snapshot, preserve any existing loaded file path only for matching document kind without writing to disk, clear stale export prompts and paste tracking, invalidate any active check run, mark the panel dirty, and refresh the ledger, Staging Sheet, and live JSON view. [US-PUX2] | >= 3 paths (file-backed confirm preserves path and disk bytes, kind change clears path, Undo restores prior entries) | a mutant that clears matching file path on file-backed confirm, keeps path across kind change, writes to disk, or skips Undo history |
| R-PUX2-010 | If the operator confirms invalid JSON or cancels the Edit JSON modal, then the system shall leave the active change document, loaded file path, Undo history, and paste buffer unchanged and surface collected validation issues on invalid confirm. [US-PUX2] | >= 2 cases (invalid JSON confirm and Cancel or Escape) | a mutant that mutates the active change document on invalid Edit JSON confirm or overwrites the paste buffer |
| R-PUX2-011 | If the live serialized change document or confirmed modal payload exceeds the 1 MiB UTF-8 byte cap, then the system shall refuse the modal open or confirm, leave the active change document and Undo history unchanged, and report a non-fatal status message. [US-PUX2] | >= 2 boundary checks (1048576-byte pass or open boundary and >1048576-byte refusal) | a mutant that pushes the modal or parses confirm text without checking the 1 MiB UTF-8 byte cap |
| R-PUX2-012 | If a loaded file, pasted JSON, or edited JSON supplies malformed text, control characters, ANSI or C1 or DCS escape sequences, Unicode bidi overrides, Rich markup tags, or finding summaries longer than 256 chars, then the system shall render every inline verdict line and status message literally with escape sequences, control characters, and bidi controls stripped and tokens clipped to at most 256 chars. [US-PUX2] | >= 4 hostile payloads (ANSI CSI/OSC/C1 escape, Unicode bidi override, Rich markup tag, 300-char payload) | a mutant that passes raw unsanitized finding text into the JSON verdict line or status bar |

## Slice

| Function | File | Requirements |
|---|---|---|
| load_text | s19_app/tui/services/change_service.py | R-PUX2-007, R-PUX2-009 |
| _compose_json_view | s19_app/tui/screens_directionb/patch_editor/document.py | R-PUX2-001, R-PUX2-002, R-PUX2-003, R-PUX2-004, R-PUX2-012 |
| _compose_paste_buffer | s19_app/tui/screens_directionb/patch_editor/document.py | R-PUX2-001, R-PUX2-005, R-PUX2-006 |
| _show_document | s19_app/tui/screens_directionb/patch_editor/document.py | R-PUX2-002 |
| force_refresh_document | s19_app/tui/screens_directionb/patch_editor/document.py | R-PUX2-003, R-PUX2-004 |
| set_json_verdict | s19_app/tui/screens_directionb/patch_editor/document.py | R-PUX2-002, R-PUX2-003, R-PUX2-004, R-PUX2-012 |
| set_paste_import_visible | s19_app/tui/screens_directionb/patch_editor/document.py | R-PUX2-001, R-PUX2-005, R-PUX2-007 |
| _sync_json_control_labels | s19_app/tui/screens_directionb/patch_editor/document.py | R-PUX2-001, R-PUX2-005 |
| _refresh_paste_gauge | s19_app/tui/screens_directionb/patch_editor/document.py | R-PUX2-001, R-PUX2-006 |
| set_edit_json_enabled | s19_app/tui/screens_directionb/patch_editor/document.py | R-PUX2-008 |
| on_button_pressed | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX2-003, R-PUX2-005, R-PUX2-008 |
| set_mem_map | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PUX2-002 |
| on_patch_editor_panel_action_requested | s19_app/tui/app/patch.py | R-PUX2-003, R-PUX2-004, R-PUX2-006, R-PUX2-007, R-PUX2-008 |
| on_patch_editor_panel_validate_refresh_json_requested | s19_app/tui/app/patch.py | R-PUX2-003, R-PUX2-004, R-PUX2-012 |
| on_patch_editor_panel_edit_json_requested | s19_app/tui/app/patch.py | R-PUX2-008, R-PUX2-011 |
| _apply_changeset_json_edit | s19_app/tui/app/patch.py | R-PUX2-009, R-PUX2-010, R-PUX2-011, R-PUX2-012 |
| _patch_editor_load_tail | s19_app/tui/app/patch.py | R-PUX2-002, R-PUX2-008 |
| _patch_refresh_tail | s19_app/tui/app/patch.py | R-PUX2-002, R-PUX2-008 |
