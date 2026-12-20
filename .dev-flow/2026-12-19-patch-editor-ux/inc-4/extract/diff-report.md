# Code-Wire extractor report

- Marks found: 65
- Graph nodes parsed: 65
- Real calls between marked nodes: 99
- Findings: 11 (10 drift, 1 info)
- Ambiguous call resolutions (a name matched several defs): 71
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Input in graph, not a parameter in code | 2 |
| Parameter in code, not an input in graph | 3 |
| Input type mismatch | 3 |
| Output type mismatch | 2 |
| Info: nodes replaced by a later graph (`--layered`) | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `DocumentMixin._show_document` | `ChangeService.load_text` | s19_app/tui/screens_directionb/patch_editor/document.py:108 |
| `DocumentMixin._show_document` | `DocumentMixin.set_json_verdict` | s19_app/tui/screens_directionb/patch_editor/document.py:86 |
| `DocumentMixin.force_refresh_document` | `ChangeService.load_text` | s19_app/tui/screens_directionb/patch_editor/document.py:142 |
| `DocumentMixin.set_paste_import_visible` | `DocumentMixin._sync_json_control_labels` | s19_app/tui/screens_directionb/patch_editor/document.py:248 |
| `PatchEditorPanel._jump_to_selected_ledger_entry` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:1267 |
| `PatchEditorPanel._jump_to_selected_ledger_entry` | `RawTargetPane.clear_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:1263 |
| `PatchEditorPanel._jump_to_selected_ledger_entry` | `StagingSheet.select_by_name` | s19_app/tui/screens_directionb/patch_editor/panel.py:1282 |
| `PatchEditorPanel._jump_to_selected_ledger_entry` | `StagingSheet.set_staged_only_empty_hint` | s19_app/tui/screens_directionb/patch_editor/panel.py:1279 |
| `PatchEditorPanel._on_a2l_parameter_picker_view_changed` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:1956, s19_app/tui/screens_directionb/patch_editor/panel.py:1985 |
| `PatchEditorPanel._on_a2l_parameter_picker_view_changed` | `PatchEditorPanel._sync_staged_sheet_view` | s19_app/tui/screens_directionb/patch_editor/panel.py:1968 |
| `PatchEditorPanel._on_a2l_parameter_picker_view_changed` | `RawTargetPane.clear_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:1951 |
| `PatchEditorPanel._on_a2l_parameter_picker_view_changed` | `StagingSheet.set_staged_only_empty_hint` | s19_app/tui/screens_directionb/patch_editor/panel.py:1970 |
| `PatchEditorPanel._prefill_raw_target_from_selection` | `RawTargetPane.load_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:1428 |
| `PatchEditorPanel._prefill_raw_target_from_selection` | `_sanitize_raw_token` | s19_app/tui/screens_directionb/patch_editor/panel.py:1363, s19_app/tui/screens_directionb/patch_editor/panel.py:1381, s19_app/tui/screens_directionb/patch_editor/panel.py:1418 |
| `PatchEditorPanel._sync_raw_target_mode` | `PatchEditorPanel.set_mem_map` | s19_app/tui/screens_directionb/patch_editor/panel.py:1514 |
| `PatchEditorPanel._sync_raw_target_symbol_context` | `RawTargetPane.update_symbol_bytes` | s19_app/tui/screens_directionb/patch_editor/panel.py:1458 |
| `PatchEditorPanel._sync_staged_sheet_view` | `StagingSheet.set_staged_only_empty_hint` | s19_app/tui/screens_directionb/patch_editor/panel.py:1028, s19_app/tui/screens_directionb/patch_editor/panel.py:1093, s19_app/tui/screens_directionb/patch_editor/panel.py:1097 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._prefill_raw_target_from_selection` | s19_app/tui/screens_directionb/patch_editor/panel.py:1592 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:1599, s19_app/tui/screens_directionb/patch_editor/panel.py:1610 |
| `PatchEditorPanel.action_toggle_raw_target` | `RawTargetPane.clear_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:1595, s19_app/tui/screens_directionb/patch_editor/panel.py:1606 |
| `PatchEditorPanel.action_toggle_staged_only` | `PatchEditorPanel._sync_staged_sheet_view` | s19_app/tui/screens_directionb/patch_editor/panel.py:1118 |
| `PatchEditorPanel.compose` | `RawTargetPane.compose` | s19_app/tui/screens_directionb/patch_editor/panel.py:714 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel._jump_to_selected_ledger_entry` | s19_app/tui/screens_directionb/patch_editor/panel.py:761 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel.action_delete_ledger_entry` | s19_app/tui/screens_directionb/patch_editor/panel.py:765 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel.action_toggle_raw_target` | s19_app/tui/screens_directionb/patch_editor/panel.py:769 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel.action_toggle_staged_only` | s19_app/tui/screens_directionb/patch_editor/panel.py:757 |
| `PatchEditorPanel.on_raw_target_pane_raw_target_closed` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:1646 |
| `PatchEditorPanel.on_raw_target_pane_raw_target_closed` | `RawTargetPane.clear_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:1642 |
| `PatchEditorPanel.set_mem_map` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:1869 |
| `PatchEditorPanel.set_mem_map` | `PatchEditorPanel._sync_raw_target_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:1868 |
| `PatchEditorPanel.set_mem_map` | `RawTargetPane.clear_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:1867 |
| `PatchEditorPanel.set_mem_map` | `StagingSheet.set_entry_records` | s19_app/tui/screens_directionb/patch_editor/panel.py:1860 |
| `PatchMixin._apply_changeset_json_edit` | `ChangeService.load_text` | s19_app/tui/app/patch.py:1543 |
| `PatchMixin._apply_changeset_json_edit` | `ChangeService.rows` | s19_app/tui/app/patch.py:1177 |
| `PatchMixin._apply_changeset_json_edit` | `DocumentMixin.set_json_verdict` | s19_app/tui/app/patch.py:489, s19_app/tui/app/patch.py:496, s19_app/tui/app/patch.py:504, s19_app/tui/app/patch.py:520 |
| `PatchMixin._apply_changeset_json_edit` | `PatchMixin._patch_refresh_tail` | s19_app/tui/app/patch.py:1189 |
| `PatchMixin._apply_changeset_json_edit` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:1504, s19_app/tui/app/patch.py:1531, s19_app/tui/app/patch.py:1555, s19_app/tui/app/patch.py:1559, s19_app/tui/app/patch.py:1561, s19_app/tui/app/patch.py:1860, s19_app/tui/app/patch.py:1863, s19_app/tui/app/patch.py:515, s19_app/tui/app/patch.py:519 |
| `PatchMixin._patch_editor_load_tail` | `ChangeService.rows` | s19_app/tui/app/patch.py:2238 |
| `PatchMixin._patch_editor_load_tail` | `DocumentMixin.set_edit_json_enabled` | s19_app/tui/app/patch.py:2259 |
| `PatchMixin._patch_editor_load_tail` | `DocumentMixin.set_json_verdict` | s19_app/tui/app/patch.py:2253 |
| `PatchMixin._patch_editor_load_tail` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:2248 |
| `PatchMixin._patch_refresh_tail` | `DocumentMixin.set_edit_json_enabled` | s19_app/tui/app/patch.py:1264 |
| `PatchMixin._patch_refresh_tail` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:1245 |
| `PatchMixin._sanitize_status_token` | `_sanitize_raw_token` | s19_app/tui/app/patch.py:461 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `ChangeService.load_text` | s19_app/tui/app/patch.py:248 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `ChangeService.rows` | s19_app/tui/app/patch.py:370 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `DocumentMixin.set_edit_json_enabled` | s19_app/tui/app/patch.py:384 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `DocumentMixin.set_json_verdict` | s19_app/tui/app/patch.py:489, s19_app/tui/app/patch.py:496, s19_app/tui/app/patch.py:504, s19_app/tui/app/patch.py:520 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `DocumentMixin.set_paste_import_visible` | s19_app/tui/app/patch.py:258 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `PatchMixin._patch_editor_load_tail` | s19_app/tui/app/patch.py:2202, s19_app/tui/app/patch.py:2469 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:1860, s19_app/tui/app/patch.py:1863, s19_app/tui/app/patch.py:380, s19_app/tui/app/patch.py:515, s19_app/tui/app/patch.py:519 |
| `PatchMixin.on_patch_editor_panel_edit_json_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:1463 |
| `PatchMixin.on_patch_editor_panel_entry_delete_requested` | `ChangeService.remove_entry_at` | s19_app/tui/app/patch.py:598 |
| `PatchMixin.on_patch_editor_panel_entry_delete_requested` | `ChangeService.rows` | s19_app/tui/app/patch.py:1177 |
| `PatchMixin.on_patch_editor_panel_entry_delete_requested` | `PatchEditorPanel.note_unstaged` | s19_app/tui/app/patch.py:609 |
| `PatchMixin.on_patch_editor_panel_entry_delete_requested` | `PatchEditorPanel.set_ledger_cursor` | s19_app/tui/app/patch.py:613 |
| `PatchMixin.on_patch_editor_panel_entry_delete_requested` | `PatchMixin._patch_refresh_tail` | s19_app/tui/app/patch.py:1189 |
| `PatchMixin.on_patch_editor_panel_entry_delete_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:603, s19_app/tui/app/patch.py:614, s19_app/tui/app/patch.py:616 |
| `PatchMixin.on_patch_editor_panel_status_message_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:628 |
| `PatchMixin.on_patch_editor_panel_validate_refresh_json_requested` | `ChangeService.rows` | s19_app/tui/app/patch.py:541 |
| `PatchMixin.on_patch_editor_panel_validate_refresh_json_requested` | `DocumentMixin.force_refresh_document` | s19_app/tui/app/patch.py:545 |
| `PatchMixin.on_patch_editor_panel_validate_refresh_json_requested` | `DocumentMixin.set_json_verdict` | s19_app/tui/app/patch.py:489, s19_app/tui/app/patch.py:496, s19_app/tui/app/patch.py:504, s19_app/tui/app/patch.py:520 |
| `PatchMixin.on_patch_editor_panel_validate_refresh_json_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:515, s19_app/tui/app/patch.py:519, s19_app/tui/app/patch.py:547, s19_app/tui/app/patch.py:551 |
| `PatchMixin.on_patch_editor_panel_whole_bytes_stage_requested` | `ChangeService.rows` | s19_app/tui/app/patch.py:1177 |
| `PatchMixin.on_patch_editor_panel_whole_bytes_stage_requested` | `PatchMixin._patch_refresh_tail` | s19_app/tui/app/patch.py:1189 |
| `PatchMixin.on_patch_editor_panel_whole_bytes_stage_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:1860, s19_app/tui/app/patch.py:1863, s19_app/tui/app/patch.py:651, s19_app/tui/app/patch.py:709, s19_app/tui/app/patch.py:770, s19_app/tui/app/patch.py:795, s19_app/tui/app/patch.py:811, s19_app/tui/app/patch.py:819 |
| `PatchMixin.on_staging_sheet_unstage_requested` | `ChangeService.rows` | s19_app/tui/app/patch.py:1177 |
| `PatchMixin.on_staging_sheet_unstage_requested` | `ChangeService.unstage_span` | s19_app/tui/app/patch.py:562 |
| `PatchMixin.on_staging_sheet_unstage_requested` | `PatchEditorPanel.note_unstaged` | s19_app/tui/app/patch.py:581 |
| `PatchMixin.on_staging_sheet_unstage_requested` | `PatchMixin._patch_refresh_tail` | s19_app/tui/app/patch.py:1189 |
| `PatchMixin.on_staging_sheet_unstage_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:560 |
| `RawTargetPane._refresh_preview` | `_sanitize_raw_token` | s19_app/tui/screens_directionb/patch_editor/layout.py:732, s19_app/tui/screens_directionb/patch_editor/layout.py:788 |
| `RawTargetPane._refresh_preview` | `pack_raw_target` | s19_app/tui/screens_directionb/patch_editor/layout.py:745 |
| `RawTargetPane._refresh_preview` | `pack_typeover` | s19_app/tui/screens_directionb/patch_editor/layout.py:667 |
| `RawTargetPane.action_cycle_raw_endian` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:559 |
| `RawTargetPane.action_cycle_raw_kind` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:552 |
| `RawTargetPane.action_cycle_raw_kind` | `RawTargetPane.set_overwrite_kind` | s19_app/tui/screens_directionb/patch_editor/layout.py:544 |
| `RawTargetPane.clear_symbol_context` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:524 |
| `RawTargetPane.load_entry` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:587 |
| `RawTargetPane.load_entry` | `RawTargetPane.clear_symbol_context` | s19_app/tui/screens_directionb/patch_editor/layout.py:575 |
| `RawTargetPane.load_symbol_context` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:462 |
| `RawTargetPane.load_symbol_context` | `resolve_typeover_layout` | s19_app/tui/screens_directionb/patch_editor/layout.py:428 |
| `RawTargetPane.set_overwrite_kind` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:537 |
| `RawTargetPane.submit_current` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:809 |
| `RawTargetPane.update_symbol_bytes` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:491 |
| `StagingSheet._sync_revert_button_label` | `StagingSheet._has_pending_draft` | s19_app/tui/screens_directionb/patch_editor/sheet.py:630 |
| `StagingSheet._sync_revert_button_label` | `StagingSheet._row_is_staged` | s19_app/tui/screens_directionb/patch_editor/sheet.py:632 |
| `StagingSheet.action_unstage_selected` | `StagingSheet._has_pending_draft` | s19_app/tui/screens_directionb/patch_editor/sheet.py:715 |
| `StagingSheet.action_unstage_selected` | `StagingSheet._row_is_staged` | s19_app/tui/screens_directionb/patch_editor/sheet.py:718 |
| `StagingSheet.action_unstage_selected` | `StagingSheet._sync_revert_button_label` | s19_app/tui/screens_directionb/patch_editor/sheet.py:875, s19_app/tui/screens_directionb/patch_editor/sheet.py:991 |
| `StagingSheet.select_by_name` | `StagingSheet._sync_revert_button_label` | s19_app/tui/screens_directionb/patch_editor/sheet.py:875, s19_app/tui/screens_directionb/patch_editor/sheet.py:991 |
| `StagingSheet.set_staged_only_empty_hint` | `StagingSheet._sync_revert_button_label` | s19_app/tui/screens_directionb/patch_editor/sheet.py:875, s19_app/tui/screens_directionb/patch_editor/sheet.py:991 |
| `format_five_bases` | `_sanitize_raw_token` | s19_app/tui/patch_raw_packer.py:657 |
| `pack_raw_target` | `_sanitize_raw_token` | s19_app/tui/patch_raw_packer.py:166 |
| `pack_typeover` | `_sanitize_raw_token` | s19_app/tui/patch_raw_packer.py:166, s19_app/tui/patch_raw_packer.py:454, s19_app/tui/patch_raw_packer.py:530, s19_app/tui/patch_raw_packer.py:533, s19_app/tui/patch_raw_packer.py:539, s19_app/tui/patch_raw_packer.py:779, s19_app/tui/patch_raw_packer.py:814, s19_app/tui/patch_raw_packer.py:879, s19_app/tui/patch_raw_packer.py:885, s19_app/tui/patch_raw_packer.py:887 |
| `pack_typeover` | `build_byte_map` | s19_app/tui/patch_raw_packer.py:880, s19_app/tui/patch_raw_packer.py:956 |
| `pack_typeover` | `format_five_bases` | s19_app/tui/patch_raw_packer.py:881, s19_app/tui/patch_raw_packer.py:957 |
| `pack_typeover` | `parse_raw_offset` | s19_app/tui/patch_raw_packer.py:889 |
| `parse_raw_offset` | `_sanitize_raw_token` | s19_app/tui/patch_raw_packer.py:228, s19_app/tui/patch_raw_packer.py:230, s19_app/tui/patch_raw_packer.py:237 |

Top-level sites (no marked node above them):

- `ChangeService.load_text`: s19_app/tui/app/patch.py:2924
- `ChangeService.rows`: s19_app/tui/app/loaded_state.py:720, s19_app/tui/app/project_load.py:1059
- `DocumentMixin._refresh_paste_gauge`: s19_app/tui/screens_directionb/patch_editor/document.py:297, s19_app/tui/screens_directionb/patch_editor/document.py:362
- `PatchEditorPanel._sync_raw_target_mode`: s19_app/tui/screens_directionb/patch_editor/panel.py:1629, s19_app/tui/screens_directionb/patch_editor/panel.py:1654, s19_app/tui/screens_directionb/patch_editor/panel.py:1913, s19_app/tui/screens_directionb/patch_editor/panel.py:2063
- `PatchEditorPanel._sync_raw_target_symbol_context`: s19_app/tui/screens_directionb/patch_editor/panel.py:1914, s19_app/tui/screens_directionb/patch_editor/panel.py:1992
- `PatchEditorPanel._sync_staged_sheet_view`: s19_app/tui/screens_directionb/patch_editor/panel.py:1921, s19_app/tui/screens_directionb/patch_editor/panel.py:1996
- `PatchEditorPanel.set_mem_map`: s19_app/tui/screens_directionb/patch_editor/entries.py:178
- `PatchMixin._patch_editor_load_tail`: s19_app/tui/app/patch.py:2931
- `RawTargetPane._refresh_preview`: s19_app/tui/screens_directionb/patch_editor/layout.py:356, s19_app/tui/screens_directionb/patch_editor/layout.py:360, s19_app/tui/screens_directionb/patch_editor/layout.py:409, s19_app/tui/screens_directionb/patch_editor/layout.py:501, s19_app/tui/screens_directionb/patch_editor/layout.py:846
- `RawTargetPane.action_close_raw_target`: s19_app/tui/screens_directionb/patch_editor/layout.py:403
- `RawTargetPane.action_cycle_raw_endian`: s19_app/tui/screens_directionb/patch_editor/layout.py:397
- `RawTargetPane.clear_symbol_context`: s19_app/tui/screens_directionb/patch_editor/panel.py:1625, s19_app/tui/screens_directionb/patch_editor/panel.py:1912
- `RawTargetPane.load_entry`: s19_app/tui/screens_directionb/patch_editor/entries.py:270
- `RawTargetPane.set_overwrite_kind`: s19_app/tui/screens_directionb/patch_editor/layout.py:394
- `RawTargetPane.submit_current`: s19_app/tui/screens_directionb/patch_editor/layout.py:400, s19_app/tui/screens_directionb/patch_editor/layout.py:856
- `StagingSheet.action_unstage_selected`: s19_app/tui/screens_directionb/patch_editor/sheet.py:759
- `StagingSheet.set_entry_records`: s19_app/tui/screens_directionb/patch_editor/panel.py:1918, s19_app/tui/screens_directionb/patch_editor/panel.py:1990

## Input in graph, not a parameter in code

- `s19_app/tui/services/change_service.py:3491` — graph input `loaded_ranges` not a parameter of `ChangeService.rows`
- `s19_app/tui/app/patch.py:1236` — graph input `panel` not a parameter of `PatchMixin._patch_refresh_tail`

## Parameter in code, not an input in graph

- `s19_app/tui/services/change_service.py:3491` — parameter `ranges: Optional[Sequence[Tuple[int, int]]]` not in graph
- `s19_app/tui/screens_directionb/patch_editor/panel.py:1102` — parameter `from_button: bool` not in graph
- `s19_app/tui/screens_directionb/patch_editor/layout.py:466` — parameter `clear_input: bool` not in graph

## Input type mismatch

- `s19_app/tui/screens_directionb/patch_editor/sheet.py:539` — `row`: graph `Optional[object]` vs code `object`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:593` — `row`: graph `Optional[object]` vs code `object`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:625` — `row`: graph `Optional[object]` vs code `object`

## Output type mismatch

- `s19_app/tui/patch_raw_packer.py:195` — graph `tuple[str, int, bool] (default_kind, elem_width,` vs code `Tuple[str, int, bool]`
- `s19_app/tui/patch_raw_packer.py:219` — graph `tuple[Optional[int], Optional[str]] (offset,` vs code `Tuple[Optional[int], Optional[str]]`

## Info: nodes replaced by a later graph (`--layered`)

- `graphs` — 2 replaced by a later graph: `PatchEditorPanel.on_button_pressed`, `PatchEditorPanel.compose`
