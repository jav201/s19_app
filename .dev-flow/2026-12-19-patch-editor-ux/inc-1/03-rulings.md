# Rulings, increment 1

E3 builder: gemini-pro

Conductor: gemini-pro

E3 reviewer: design-security-gemini (gemini-pro)

E3 reviewer: design-security-claude (claude-sonnet-4)

E5 builder: gemini-pro

E5 reviewer: code-security-gemini (gemini-pro)

E5 reviewer: code-security-claude (claude-sonnet-4)

All E3 design and security findings from both independent reviewers (conductor-family `gemini-pro` with live `80x24` Pilot probes and cross-family `claude-sonnet-4`) were synthesized, deduplicated, and resolved directly in `01-requirements.md` and `graph.md` before any source code was written. The 4-source-file budget (`change_service.py`, `sheet.py`, `panel.py`, `app/patch.py`) is preserved via Textual compose-stack leaf-yield interception (`PatchEditorPanel.compose` + scoped `DEFAULT_CSS`) and inherited `StagingSheet.on_button_pressed` routing (avoiding edits to `layout.py`, `a2l_picker.py`, `bench_sheet.py`, or `styles.tcss`).

At E5, both independent reviewers (`code-security-gemini` with live probes and `code-security-claude`) reported zero BLOCKERs, 4 deduplicated MAJOR findings (`F-13`..`F-16`), and 8 MINOR findings (`F-17`..`F-24`). All 4 MAJOR findings (`F-13` design-gap aligning `StagingSheet._row_is_staged` and `R-PUX1-005`/`graph.md` via additive `set_entry_records` with `ChangeService.unstage_span`, and `F-14`..`F-16` strengthening `tests/test_patch_ux_inc1.py` and auditing `02-test-cases-G1.md`) plus 3 fail-closed/spec-alignment MINOR findings (`F-17`..`F-19`) were fixed test-first; the `F-13` interface fix passed targeted cross-family re-review (`code-security-claude`: PASS, 0 open BLOCKER/MAJOR). The remaining 5 scope-bounded MINOR findings (`F-20`..`F-24`) are deferred to backlog.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `s19_app/tui/services/change_service.py` ChangeEntryRow and rows |
| F-2 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` StatusMessageRequested and `s19_app/tui/app/patch.py` on_patch_editor_panel_status_message_requested |
| F-3 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` _on_a2l_parameter_picker_view_changed, refresh_entries and refresh_sheet_document |
| F-4 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` compose and DEFAULT_CSS narrow-mode 80x24 budget |
| F-5 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/sheet.py` _row_is_staged, _has_pending_draft, on_button_pressed and action_unstage_selected |
| F-6 | E3 | BLOCKER | fixed | `s19_app/tui/services/change_service.py` unstage_span and remove_entry_at fail-closed span and end_check_run |
| F-7 | E3 | MAJOR | fixed | `s19_app/tui/services/change_service.py` remove_entry_at expected stale-row guard |
| F-8 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` _sync_staged_sheet_view and _jump_to_selected_ledger_entry multi-page describe and Jump |
| F-9 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` note_unstaged, set_ledger_cursor, on_button_pressed and off-tab disable |
| F-10 | E3 | MAJOR | fixed | `s19_app/tui/app/patch.py` _sanitize_status_token and `s19_app/tui/screens_directionb/patch_editor/sheet.py` focus and modal guards |
| F-11 | E3 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` class defaults and `s19_app/tui/screens_directionb/patch_editor/sheet.py` wrapped empty hint |
| F-12 | E3 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` _sync_staged_sheet_view bisect scan and PAGE_SIZE cap |
| F-13 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/sheet.py` set_entry_records and _row_is_staged aligned with ChangeService.unstage_span plus R-PUX1-005 and graph.md |
| F-14 | E5 | MAJOR | fixed | `tests/test_patch_ux_inc1.py` test_pux1_014 live Jump _sanitize_panel_token route and clipped-prefix assertions plus 02-test-cases-G1.md |
| F-15 | E5 | MAJOR | fixed | `tests/test_patch_ux_inc1.py` test_pux1_011 scalar and bench sheet unstage Ctrl+Z Undo round-trip plus 02-test-cases-G1.md |
| F-16 | E5 | MAJOR | fixed | `tests/test_patch_ux_inc1.py` test_pux1_001, test_pux1_007, test_pux1_009, test_pux1_010 and audited full/partial marks in 02-test-cases-G1.md |
| F-17 | E5 | MINOR | fixed | `s19_app/tui/services/change_service.py` remove_entry_at expected byte-sequence guard raising ValueError instead of TypeError |
| F-18 | E5 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/sheet.py` action_unstage_selected and `s19_app/tui/app/patch.py` on_staging_sheet_unstage_requested deferring _clear_row_draft until after unstage_span succeeds |
| F-19 | E5 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` _jump_to_selected_ledger_entry removing undocumented partial-overlap fallback |
| F-20 | E5 | MINOR | deferred | `s19_app/tui/screens_directionb/patch_editor/panel.py` _jump_to_selected_ledger_entry off-page picker page counter sync (requires a2l_picker.py outside 4-file cap) |
| F-21 | E5 | MINOR | deferred | `s19_app/tui/app/patch.py` _stage_bench_record async typing staleness check before pending.pop |
| F-22 | E5 | MINOR | deferred | `s19_app/tui/app/patch.py` and `s19_app/tui/screens_directionb/patch_editor/panel.py` shared sanitizer helper and DCS/bidi/256-char Jump suffix hardening |
| F-23 | E5 | MINOR | deferred | `s19_app/tui/screens_directionb/patch_editor/panel.py` action_toggle_staged_only preserving off-view scalar drafts across show_page |
| F-24 | E5 | MINOR | deferred | `s19_app/tui/screens_directionb/patch_editor/panel.py` _sync_staged_sheet_view PAGE_SIZE 200 truncation cue |
