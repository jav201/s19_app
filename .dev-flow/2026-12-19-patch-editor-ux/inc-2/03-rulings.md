# Rulings, increment 2

E3 builder: gemini-pro

Conductor: gemini-pro

E3 reviewer: design-security-gemini (gemini-pro)

E3 reviewer: design-security-claude (claude-sonnet-4)

E5 builder: gemini-pro

E5 reviewer: code-security-gemini (gemini-pro)

E5 reviewer: code-security-claude (claude-sonnet-4)

All E3 design and security findings from both independent reviewers (conductor-family `gemini-pro` with live Textual `8.2.8` layout and sanitizer probes, plus cross-family `claude-sonnet-4`) were deduplicated and resolved directly in `01-requirements.md` and `graph.md` before writing any source code. The 4-source-file budget (`change_service.py`, `document.py`, `panel.py`, `app/patch.py`) is strictly preserved by placing `PatchEditorPanel #patch_json_verdict` single-line nowrap CSS in `PatchEditorPanel.DEFAULT_CSS` (C-30 scoped, zero `styles.tcss` edit) and intercepting JSON buttons in `PatchEditorPanel.on_button_pressed` (zero `actions.py` edit). Per explicit operator ruling, live-seeded `Edit JSON` supersedes the legacy `R-TUI-053.5` / `LLR-064b.4` file-backed disable guard (`Before`: disabled on loaded `.json` because modal seeded from stale `DUMMY_CHANGESET_TEXT` paste buffer; `After`: enabled on loaded `.json` seeded from live serialized document, marks dirty without disk write, preserves `source_path` only when `kind` is unchanged). Forward-compatibility note for `inc-4`: Funnel `${VAR}` binding metadata added in `inc-4` must round-trip through `serialize_change_document` and `parse_change_document` so live-seeded `Edit JSON` preserves it.

At E5, both independent reviewers (`code-security-gemini` on `gemini-pro` with live probes and `code-security-claude` on `claude-sonnet-4`) reported 0 BLOCKERs, 3 deduplicated MAJOR findings (`F-11`..`F-13`), and 6 deduplicated MINOR findings (`F-14`..`F-19`). All 3 MAJOR findings (`F-11` containment-aware verdict distinguishing all-in-image green, outside-image yellow caution with ASCII `!` per `TUI-GLYPH-01`, and no-image unchecked, plus clean `parse_paste` resetting verdict to unvalidated; `F-12` unconditional verdict reset in `_patch_refresh_tail` clearing stale green and red verdicts across equal-payload `Edit JSON` confirm and Undo/Redo; `F-13` full 7-bit/8-bit ECMA-48 CSI/OSC/DCS/SOS/PM/APC/ST/ESC sanitizer hardening and `panel.py` deduplication) plus 3 MINOR findings (`F-14`..`F-16`) were fixed test-first; the `F-11` design-gap and `F-12`..`F-16` patch passed targeted cross-family re-review (`code-security-claude`, PASS, 0 open BLOCKER/MAJOR). Three scope-bounded MINOR findings (`F-17`..`F-19`) are deferred to backlog.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `s19_app/tui/app/patch.py` on_patch_editor_panel_action_requested, _patch_refresh_tail, and _patch_editor_load_tail (all 3 set_edit_json_enabled call sites) |
| F-2 | E3 | MAJOR | fixed | `s19_app/tui/services/change_service.py` load_text kind-preserving source_path guard and `s19_app/tui/app/patch.py` _apply_changeset_json_edit cleanup of saveback prompts and _parsed_paste_text |
| F-3 | E3 | MAJOR | fixed | `s19_app/tui/app/patch.py` verdict ordering after refresh_entries, early return on blank parse_paste, and `s19_app/tui/screens_directionb/patch_editor/panel.py` set_mem_map verdict reset |
| F-4 | E3 | MAJOR | fixed | `s19_app/tui/app/patch.py` parse_paste vs _apply_changeset_json_edit error contract explicitly specified in R-PUX2-007 and R-PUX2-010 |
| F-5 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/document.py` _sanitize_json_token and `s19_app/tui/app/patch.py` _sanitize_status_token C1/DCS/unclosed-OSC/bidi hardening |
| F-6 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` DEFAULT_CSS single-line nowrap #patch_json_verdict and `document.py` LOADED DOCUMENT heading sentinel |
| F-7 | E3 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` on_button_pressed stop-and-return dispatch and explicit ValidateRefreshJsonRequested Message class |
| F-8 | E3 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/document.py` _sync_json_control_labels, class default _paste_import_visible, and _is_panel_active focus guard |
| F-9 | E3 | MINOR | fixed | `s19_app/tui/app/patch.py` on_patch_editor_panel_edit_json_requested and _apply_changeset_json_edit 1 MiB UTF-8 byte cap and duplicate modal guard |
| F-10 | E3 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/document.py` fresh-mount verdict text, warning count display, and deps._json_clock seam |
| F-11 | E5 | MAJOR | fixed | `s19_app/tui/app/patch.py` _sync_patch_json_verdict and on_patch_editor_panel_action_requested, `s19_app/tui/screens_directionb/patch_editor/document.py` set_json_verdict caution yellow verdict, plus 01-requirements.md and graph.md |
| F-12 | E5 | MAJOR | fixed | `s19_app/tui/app/patch.py` _patch_refresh_tail unconditional verdict reset across equal-payload Edit JSON confirm and Undo/Redo plus 01-requirements.md and graph.md |
| F-13 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/document.py` _sanitize_json_token, `s19_app/tui/screens_directionb/patch_editor/panel.py` aliased import, and `s19_app/tui/app/patch.py` _sanitize_status_token full ECMA-48 7-bit and 8-bit escape hardening |
| F-14 | E5 | MINOR | fixed | `s19_app/tui/app/patch.py` on_patch_editor_panel_action_requested parse_paste clearing _parsed_paste_text and marking dirty on malformed parses |
| F-15 | E5 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/document.py` set_json_verdict word-boundary _VERDICT_WARN_COUNT_RE warning count check |
| F-16 | E5 | MINOR | fixed | `tests/test_patch_ux_inc2.py` test-fidelity strengthening and audited full/partial marks in 02-test-cases-G1.md |
| F-17 | E5 | MINOR | deferred | `s19_app/tui/app/patch.py` _apply_changeset_json_edit skipping Undo push and dirty flip on byte-identical Edit JSON confirm |
| F-18 | E5 | MINOR | deferred | `s19_app/tui/app/patch.py` on_patch_editor_panel_edit_json_requested and _apply_changeset_json_edit document revision token for out-of-band mutations while modal is open |
| F-19 | E5 | MINOR | deferred | `s19_app/tui/app/patch.py` _apply_changeset_json_edit double parse and Validate and Refresh double clock tick plus `s19_app/tui/screens_directionb/patch_editor/panel.py` _same_mem_map journal identity check |
