# Rulings, increment 1

E3 builder: gemini-pro

Conductor: gemini-pro

E3 reviewer: design-security-gemini (gemini-pro)

E3 reviewer: design-security-claude (claude-sonnet-4)

All E3 design and security findings from both independent reviewers (conductor-family `gemini-pro` with live `80x24` Pilot probes and cross-family `claude-sonnet-4`) were synthesized, deduplicated, and resolved directly in `01-requirements.md` and `graph.md` before any source code was written. The 4-source-file budget (`change_service.py`, `sheet.py`, `panel.py`, `app/patch.py`) is preserved via Textual compose-stack leaf-yield interception (`PatchEditorPanel.compose` + scoped `DEFAULT_CSS`) and inherited `StagingSheet.on_button_pressed` routing (avoiding edits to `layout.py`, `a2l_picker.py`, `bench_sheet.py`, or `styles.tcss`).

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
