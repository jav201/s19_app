# Code-Wire extractor report

- Marks found: 0
- Graph nodes parsed: 23
- Real calls between marked nodes: 0
- Findings: 23 (23 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 66
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 23 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|

## Graph node without mark (no code yet)

- `s19_app/tui/services/change_service.py` — `ChangeService.rows`
- `s19_app/tui/services/change_service.py` — `ChangeService.remove_entry_at`
- `s19_app/tui/services/change_service.py` — `ChangeService.unstage_span`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py` — `StagingSheet.set_entry_records`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py` — `StagingSheet._row_is_staged`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py` — `StagingSheet._has_pending_draft`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py` — `StagingSheet._sync_revert_button_label`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py` — `StagingSheet.action_unstage_selected`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py` — `StagingSheet.select_by_name`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py` — `StagingSheet.set_staged_only_empty_hint`
- `s19_app/tui/screens_directionb/patch_editor/panel.py` — `PatchEditorPanel.compose`
- `s19_app/tui/screens_directionb/patch_editor/panel.py` — `PatchEditorPanel.on_button_pressed`
- `s19_app/tui/screens_directionb/patch_editor/panel.py` — `PatchEditorPanel.note_unstaged`
- `s19_app/tui/screens_directionb/patch_editor/panel.py` — `PatchEditorPanel.set_ledger_cursor`
- `s19_app/tui/screens_directionb/patch_editor/panel.py` — `PatchEditorPanel.action_toggle_staged_only`
- `s19_app/tui/screens_directionb/patch_editor/panel.py` — `PatchEditorPanel._sync_staged_sheet_view`
- `s19_app/tui/screens_directionb/patch_editor/panel.py` — `PatchEditorPanel._on_a2l_parameter_picker_view_changed`
- `s19_app/tui/screens_directionb/patch_editor/panel.py` — `PatchEditorPanel.action_delete_ledger_entry`
- `s19_app/tui/screens_directionb/patch_editor/panel.py` — `PatchEditorPanel._jump_to_selected_ledger_entry`
- `s19_app/tui/app/patch.py` — `PatchMixin._sanitize_status_token`
- `s19_app/tui/app/patch.py` — `PatchMixin.on_staging_sheet_unstage_requested`
- `s19_app/tui/app/patch.py` — `PatchMixin.on_patch_editor_panel_entry_delete_requested`
- `s19_app/tui/app/patch.py` — `PatchMixin.on_patch_editor_panel_status_message_requested`
