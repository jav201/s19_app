# Code-Wire extractor report

- Marks found: 98
- Graph nodes parsed: 98
- Real calls between marked nodes: 171
- Findings: 16 (14 drift, 2 info)
- Ambiguous call resolutions (a name matched several defs): 78
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Input in graph, not a parameter in code | 2 |
| Parameter in code, not an input in graph | 3 |
| Input type mismatch | 4 |
| Output type mismatch | 5 |
| Info: nodes replaced by a later graph (`--layered`) | 1 |
| Info: graph names the bare container only (loose match) | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `ChangeEntry.__post_init__` | `is_safe_funnel_value` | s19_app/tui/changes/model.py:292 |
| `ChangeService.apply` | `ChangeService.validate_funnel_bindings` | s19_app/tui/services/change_service.py:3335 |
| `ChangeService.bind_funnel_var` | `ChangeService.evaluate_funnel_contract` | s19_app/tui/services/change_service.py:2491 |
| `ChangeService.bind_funnel_var` | `ChangeService.validate_funnel_bindings` | s19_app/tui/services/change_service.py:2834 |
| `ChangeService.bind_funnel_var` | `_sanitize_raw_token` | s19_app/tui/services/change_service.py:2533 |
| `ChangeService.edit_entry_json` | `ChangeService.validate_funnel_bindings` | s19_app/tui/services/change_service.py:2834 |
| `ChangeService.edit_entry_json` | `parse_change_document` | s19_app/tui/services/change_service.py:1944 |
| `ChangeService.evaluate_funnel_contract` | `ChangeService.funnel_defaults` | s19_app/tui/services/change_service.py:2080 |
| `ChangeService.evaluate_funnel_contract` | `_encode_entry` | s19_app/tui/changes/io.py:1808, s19_app/tui/services/change_service.py:2162 |
| `ChangeService.evaluate_funnel_contract` | `_sanitize_raw_token` | s19_app/tui/services/change_service.py:2092, s19_app/tui/services/change_service.py:2137, s19_app/tui/services/change_service.py:2153, s19_app/tui/services/change_service.py:2189, s19_app/tui/services/change_service.py:2236, s19_app/tui/services/change_service.py:2353, s19_app/tui/services/change_service.py:2355, s19_app/tui/services/change_service.py:2386, s19_app/tui/services/change_service.py:2388, s19_app/tui/services/change_service.py:2393 |
| `ChangeService.evaluate_funnel_contract` | `parse_change_document` | s19_app/tui/services/change_service.py:2334 |
| `ChangeService.funnel_defaults` | `ChangeEntry.funnel_default_value` | s19_app/tui/services/change_service.py:2056 |
| `ChangeService.load` | `ChangeService.validate_funnel_bindings` | s19_app/tui/services/change_service.py:2834 |
| `ChangeService.load` | `read_change_document` | s19_app/tui/services/change_service.py:2895 |
| `ChangeService.load_text` | `ChangeService.validate_funnel_bindings` | s19_app/tui/services/change_service.py:2834 |
| `ChangeService.load_text` | `parse_change_document` | s19_app/tui/services/change_service.py:2981 |
| `ChangeService.remove_entry_at` | `ChangeService.validate_funnel_bindings` | s19_app/tui/services/change_service.py:2834 |
| `ChangeService.rows` | `ChangeEntry.funnel_default_value` | s19_app/tui/services/change_service.py:4569 |
| `ChangeService.suggest_funnel_var_name` | `_sanitize_raw_token` | s19_app/tui/services/change_service.py:2027 |
| `ChangeService.unbind_funnel_var` | `ChangeService.validate_funnel_bindings` | s19_app/tui/services/change_service.py:2834 |
| `ChangeService.unstage_span` | `ChangeService.validate_funnel_bindings` | s19_app/tui/services/change_service.py:2834 |
| `ChangeService.validate` | `ChangeService.validate_funnel_bindings` | s19_app/tui/services/change_service.py:3042 |
| `ChangeService.validate_funnel_bindings` | `ChangeEntry.funnel_default_value` | s19_app/tui/services/change_service.py:2658, s19_app/tui/services/change_service.py:2716 |
| `ChangeService.validate_funnel_bindings` | `_encode_entry` | s19_app/tui/changes/io.py:1808 |
| `ChangeService.validate_funnel_bindings` | `_sanitize_raw_token` | s19_app/tui/services/change_service.py:2782 |
| `ChangeService.validate_funnel_bindings` | `is_safe_funnel_value` | s19_app/tui/services/change_service.py:2663 |
| `ChangeService.validate_funnel_bindings` | `parse_change_document` | s19_app/tui/services/change_service.py:2748 |
| `DocumentMixin._show_document` | `ChangeService.load_text` | s19_app/tui/screens_directionb/patch_editor/document.py:108 |
| `DocumentMixin._show_document` | `DocumentMixin.set_json_verdict` | s19_app/tui/screens_directionb/patch_editor/document.py:86 |
| `DocumentMixin.force_refresh_document` | `ChangeService.load_text` | s19_app/tui/screens_directionb/patch_editor/document.py:142 |
| `DocumentMixin.set_paste_import_visible` | `DocumentMixin._sync_json_control_labels` | s19_app/tui/screens_directionb/patch_editor/document.py:248 |
| `FlowBuilderPanel._add_funnel_entry` | `_sanitize_raw_token` | s19_app/tui/flow_screens.py:2059, s19_app/tui/flow_screens.py:2060, s19_app/tui/flow_screens.py:2648 |
| `FlowBuilderPanel._detect_funnel_entries` | `_sanitize_raw_token` | s19_app/tui/flow_screens.py:199, s19_app/tui/flow_screens.py:2059, s19_app/tui/flow_screens.py:2060, s19_app/tui/flow_screens.py:2648 |
| `FlowBuilderPanel._detect_funnel_entries` | `is_safe_funnel_value` | s19_app/tui/flow_screens.py:2348 |
| `FlowBuilderPanel._remove_funnel_entry` | `_sanitize_raw_token` | s19_app/tui/flow_screens.py:2059, s19_app/tui/flow_screens.py:2060, s19_app/tui/flow_screens.py:2205, s19_app/tui/flow_screens.py:2214, s19_app/tui/flow_screens.py:2648 |
| `FlowBuilderPanel.merge_funnel_vars` | `_sanitize_raw_token` | s19_app/tui/flow_screens.py:199, s19_app/tui/flow_screens.py:2059, s19_app/tui/flow_screens.py:2060, s19_app/tui/flow_screens.py:2124, s19_app/tui/flow_screens.py:2648 |
| `FunnelPane.apply_contract_preview` | `_sanitize_raw_token` | s19_app/tui/screens_directionb/patch_editor/panel.py:727, s19_app/tui/screens_directionb/patch_editor/panel.py:730, s19_app/tui/screens_directionb/patch_editor/panel.py:778, s19_app/tui/screens_directionb/patch_editor/panel.py:781, s19_app/tui/screens_directionb/patch_editor/panel.py:790 |
| `FunnelPane.set_entries` | `_sanitize_raw_token` | s19_app/tui/screens_directionb/patch_editor/panel.py:492, s19_app/tui/screens_directionb/patch_editor/panel.py:495, s19_app/tui/screens_directionb/patch_editor/panel.py:524, s19_app/tui/screens_directionb/patch_editor/panel.py:600 |
| `PatchEditorPanel._jump_to_selected_ledger_entry` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:2281, s19_app/tui/screens_directionb/patch_editor/panel.py:2289 |
| `PatchEditorPanel._jump_to_selected_ledger_entry` | `RawTargetPane.clear_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:2285 |
| `PatchEditorPanel._jump_to_selected_ledger_entry` | `StagingSheet.select_by_name` | s19_app/tui/screens_directionb/patch_editor/panel.py:2304 |
| `PatchEditorPanel._jump_to_selected_ledger_entry` | `StagingSheet.set_staged_only_empty_hint` | s19_app/tui/screens_directionb/patch_editor/panel.py:2301 |
| `PatchEditorPanel._on_a2l_parameter_picker_view_changed` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:3169, s19_app/tui/screens_directionb/patch_editor/panel.py:3198 |
| `PatchEditorPanel._on_a2l_parameter_picker_view_changed` | `PatchEditorPanel._sync_staged_sheet_view` | s19_app/tui/screens_directionb/patch_editor/panel.py:3181 |
| `PatchEditorPanel._on_a2l_parameter_picker_view_changed` | `RawTargetPane.clear_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:3164 |
| `PatchEditorPanel._on_a2l_parameter_picker_view_changed` | `StagingSheet.set_staged_only_empty_hint` | s19_app/tui/screens_directionb/patch_editor/panel.py:3183 |
| `PatchEditorPanel._prefill_raw_target_from_selection` | `RawTargetPane.load_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:2517 |
| `PatchEditorPanel._prefill_raw_target_from_selection` | `_sanitize_raw_token` | s19_app/tui/screens_directionb/patch_editor/panel.py:2452, s19_app/tui/screens_directionb/patch_editor/panel.py:2470, s19_app/tui/screens_directionb/patch_editor/panel.py:2507 |
| `PatchEditorPanel._sync_raw_target_mode` | `PatchEditorPanel._sync_funnel_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:2601, s19_app/tui/screens_directionb/patch_editor/panel.py:2635 |
| `PatchEditorPanel._sync_raw_target_mode` | `PatchEditorPanel.set_mem_map` | s19_app/tui/screens_directionb/patch_editor/panel.py:2587 |
| `PatchEditorPanel._sync_raw_target_symbol_context` | `RawTargetPane.update_symbol_bytes` | s19_app/tui/screens_directionb/patch_editor/panel.py:2547 |
| `PatchEditorPanel._sync_staged_sheet_view` | `StagingSheet.set_staged_only_empty_hint` | s19_app/tui/screens_directionb/patch_editor/panel.py:2047, s19_app/tui/screens_directionb/patch_editor/panel.py:2112, s19_app/tui/screens_directionb/patch_editor/panel.py:2116 |
| `PatchEditorPanel.action_toggle_funnel_studio` | `FunnelPane.set_entries` | s19_app/tui/screens_directionb/patch_editor/panel.py:2699 |
| `PatchEditorPanel.action_toggle_funnel_studio` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:2695, s19_app/tui/screens_directionb/patch_editor/panel.py:2703 |
| `PatchEditorPanel.action_toggle_funnel_studio` | `RawTargetPane.clear_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:2691 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._prefill_raw_target_from_selection` | s19_app/tui/screens_directionb/patch_editor/panel.py:2728 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:2730, s19_app/tui/screens_directionb/patch_editor/panel.py:2737, s19_app/tui/screens_directionb/patch_editor/panel.py:2748 |
| `PatchEditorPanel.action_toggle_raw_target` | `RawTargetPane.clear_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:2733, s19_app/tui/screens_directionb/patch_editor/panel.py:2744 |
| `PatchEditorPanel.action_toggle_staged_only` | `PatchEditorPanel._sync_staged_sheet_view` | s19_app/tui/screens_directionb/patch_editor/panel.py:2137 |
| `PatchEditorPanel.compose` | `FlowBuilderPanel.compose` | s19_app/tui/screens_directionb/patch_editor/panel.py:1703 |
| `PatchEditorPanel.compose` | `FunnelPane.compose` | s19_app/tui/screens_directionb/patch_editor/panel.py:1703 |
| `PatchEditorPanel.compose` | `RawTargetPane.compose` | s19_app/tui/screens_directionb/patch_editor/panel.py:1703 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel._jump_to_selected_ledger_entry` | s19_app/tui/screens_directionb/patch_editor/panel.py:1759 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel.action_delete_ledger_entry` | s19_app/tui/screens_directionb/patch_editor/panel.py:1763 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel.action_toggle_funnel_studio` | s19_app/tui/screens_directionb/patch_editor/panel.py:1771 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel.action_toggle_raw_target` | s19_app/tui/screens_directionb/patch_editor/panel.py:1767 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel.action_toggle_staged_only` | s19_app/tui/screens_directionb/patch_editor/panel.py:1755 |
| `PatchEditorPanel.on_raw_target_pane_raw_target_closed` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:2844 |
| `PatchEditorPanel.on_raw_target_pane_raw_target_closed` | `RawTargetPane.clear_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:2840 |
| `PatchEditorPanel.set_mem_map` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:3067 |
| `PatchEditorPanel.set_mem_map` | `PatchEditorPanel._sync_raw_target_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:3066 |
| `PatchEditorPanel.set_mem_map` | `RawTargetPane.clear_symbol_context` | s19_app/tui/screens_directionb/patch_editor/panel.py:3065 |
| `PatchEditorPanel.set_mem_map` | `StagingSheet.set_entry_records` | s19_app/tui/screens_directionb/patch_editor/panel.py:3058 |
| `PatchMixin._apply_changeset_json_edit` | `ChangeService.load_text` | s19_app/tui/app/patch.py:1689 |
| `PatchMixin._apply_changeset_json_edit` | `ChangeService.rows` | s19_app/tui/app/patch.py:1321 |
| `PatchMixin._apply_changeset_json_edit` | `DocumentMixin.set_json_verdict` | s19_app/tui/app/patch.py:494, s19_app/tui/app/patch.py:501, s19_app/tui/app/patch.py:509, s19_app/tui/app/patch.py:525 |
| `PatchMixin._apply_changeset_json_edit` | `PatchMixin._patch_refresh_tail` | s19_app/tui/app/patch.py:1333 |
| `PatchMixin._apply_changeset_json_edit` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:1648, s19_app/tui/app/patch.py:1677, s19_app/tui/app/patch.py:1701, s19_app/tui/app/patch.py:1705, s19_app/tui/app/patch.py:1707, s19_app/tui/app/patch.py:2006, s19_app/tui/app/patch.py:2009, s19_app/tui/app/patch.py:520, s19_app/tui/app/patch.py:524 |
| `PatchMixin._apply_changeset_json_edit` | `parse_change_document` | s19_app/tui/app/patch.py:1658 |
| `PatchMixin._patch_editor_load_tail` | `ChangeService.rows` | s19_app/tui/app/patch.py:2384 |
| `PatchMixin._patch_editor_load_tail` | `DocumentMixin.set_edit_json_enabled` | s19_app/tui/app/patch.py:2405 |
| `PatchMixin._patch_editor_load_tail` | `DocumentMixin.set_json_verdict` | s19_app/tui/app/patch.py:2399 |
| `PatchMixin._patch_editor_load_tail` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:2394 |
| `PatchMixin._patch_editor_load_tail` | `_encode_entry` | s19_app/tui/changes/io.py:1808 |
| `PatchMixin._patch_refresh_tail` | `DocumentMixin.set_edit_json_enabled` | s19_app/tui/app/patch.py:1408 |
| `PatchMixin._patch_refresh_tail` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:1389 |
| `PatchMixin._sanitize_status_token` | `_sanitize_raw_token` | s19_app/tui/app/patch.py:466 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `ChangeService.apply` | s19_app/tui/app/patch.py:284 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `ChangeService.load` | s19_app/tui/app/patch.py:2342 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `ChangeService.load_text` | s19_app/tui/app/patch.py:250 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `ChangeService.rows` | s19_app/tui/app/patch.py:375 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `ChangeService.validate` | s19_app/tui/app/patch.py:277 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `DocumentMixin.set_edit_json_enabled` | s19_app/tui/app/patch.py:389 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `DocumentMixin.set_json_verdict` | s19_app/tui/app/patch.py:494, s19_app/tui/app/patch.py:501, s19_app/tui/app/patch.py:509, s19_app/tui/app/patch.py:525 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `DocumentMixin.set_paste_import_visible` | s19_app/tui/app/patch.py:260 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `PatchMixin._patch_editor_load_tail` | s19_app/tui/app/patch.py:2348, s19_app/tui/app/patch.py:2615 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:2006, s19_app/tui/app/patch.py:2009, s19_app/tui/app/patch.py:385, s19_app/tui/app/patch.py:520, s19_app/tui/app/patch.py:524 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `_encode_entry` | s19_app/tui/changes/io.py:1808 |
| `PatchMixin.on_patch_editor_panel_action_requested` | `read_change_document` | s19_app/tui/services/variant_execution_service.py:2558 |
| `PatchMixin.on_patch_editor_panel_edit_json_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:1607 |
| `PatchMixin.on_patch_editor_panel_edit_json_requested` | `_encode_entry` | s19_app/tui/changes/io.py:1808 |
| `PatchMixin.on_patch_editor_panel_entry_delete_requested` | `ChangeService.remove_entry_at` | s19_app/tui/app/patch.py:605 |
| `PatchMixin.on_patch_editor_panel_entry_delete_requested` | `ChangeService.rows` | s19_app/tui/app/patch.py:1321 |
| `PatchMixin.on_patch_editor_panel_entry_delete_requested` | `PatchEditorPanel.note_unstaged` | s19_app/tui/app/patch.py:616 |
| `PatchMixin.on_patch_editor_panel_entry_delete_requested` | `PatchEditorPanel.set_ledger_cursor` | s19_app/tui/app/patch.py:620 |
| `PatchMixin.on_patch_editor_panel_entry_delete_requested` | `PatchMixin._patch_refresh_tail` | s19_app/tui/app/patch.py:1333 |
| `PatchMixin.on_patch_editor_panel_entry_delete_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:610, s19_app/tui/app/patch.py:621, s19_app/tui/app/patch.py:623 |
| `PatchMixin.on_patch_editor_panel_funnel_bind_requested` | `ChangeService.bind_funnel_var` | s19_app/tui/app/patch.py:674 |
| `PatchMixin.on_patch_editor_panel_funnel_bind_requested` | `ChangeService.evaluate_funnel_contract` | s19_app/tui/app/patch.py:686 |
| `PatchMixin.on_patch_editor_panel_funnel_bind_requested` | `ChangeService.rows` | s19_app/tui/app/patch.py:1321 |
| `PatchMixin.on_patch_editor_panel_funnel_bind_requested` | `PatchEditorPanel.note_unstaged` | s19_app/tui/app/patch.py:695 |
| `PatchMixin.on_patch_editor_panel_funnel_bind_requested` | `PatchMixin._patch_refresh_tail` | s19_app/tui/app/patch.py:1333 |
| `PatchMixin.on_patch_editor_panel_funnel_bind_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:682, s19_app/tui/app/patch.py:698 |
| `PatchMixin.on_patch_editor_panel_funnel_preview_requested` | `ChangeService.evaluate_funnel_contract` | s19_app/tui/app/patch.py:644 |
| `PatchMixin.on_patch_editor_panel_funnel_send_to_flow_requested` | `ChangeService.funnel_defaults` | s19_app/tui/app/patch.py:743 |
| `PatchMixin.on_patch_editor_panel_funnel_send_to_flow_requested` | `ChangeService.validate_funnel_bindings` | s19_app/tui/app/patch.py:729 |
| `PatchMixin.on_patch_editor_panel_funnel_send_to_flow_requested` | `FlowBuilderPanel.merge_funnel_vars` | s19_app/tui/app/patch.py:756 |
| `PatchMixin.on_patch_editor_panel_funnel_send_to_flow_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:738, s19_app/tui/app/patch.py:761, s19_app/tui/app/patch.py:770 |
| `PatchMixin.on_patch_editor_panel_funnel_unbind_requested` | `ChangeService.rows` | s19_app/tui/app/patch.py:1321 |
| `PatchMixin.on_patch_editor_panel_funnel_unbind_requested` | `ChangeService.unbind_funnel_var` | s19_app/tui/app/patch.py:709 |
| `PatchMixin.on_patch_editor_panel_funnel_unbind_requested` | `PatchEditorPanel.note_unstaged` | s19_app/tui/app/patch.py:716 |
| `PatchMixin.on_patch_editor_panel_funnel_unbind_requested` | `PatchMixin._patch_refresh_tail` | s19_app/tui/app/patch.py:1333 |
| `PatchMixin.on_patch_editor_panel_funnel_unbind_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:714, s19_app/tui/app/patch.py:719 |
| `PatchMixin.on_patch_editor_panel_status_message_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:635 |
| `PatchMixin.on_patch_editor_panel_validate_refresh_json_requested` | `ChangeService.rows` | s19_app/tui/app/patch.py:548 |
| `PatchMixin.on_patch_editor_panel_validate_refresh_json_requested` | `ChangeService.validate` | s19_app/tui/app/patch.py:543 |
| `PatchMixin.on_patch_editor_panel_validate_refresh_json_requested` | `DocumentMixin.force_refresh_document` | s19_app/tui/app/patch.py:552 |
| `PatchMixin.on_patch_editor_panel_validate_refresh_json_requested` | `DocumentMixin.set_json_verdict` | s19_app/tui/app/patch.py:494, s19_app/tui/app/patch.py:501, s19_app/tui/app/patch.py:509, s19_app/tui/app/patch.py:525 |
| `PatchMixin.on_patch_editor_panel_validate_refresh_json_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:520, s19_app/tui/app/patch.py:524, s19_app/tui/app/patch.py:554, s19_app/tui/app/patch.py:558 |
| `PatchMixin.on_patch_editor_panel_validate_refresh_json_requested` | `_encode_entry` | s19_app/tui/changes/io.py:1808 |
| `PatchMixin.on_patch_editor_panel_whole_bytes_stage_requested` | `ChangeDocument.concrete_entries` | s19_app/tui/app/patch.py:878 |
| `PatchMixin.on_patch_editor_panel_whole_bytes_stage_requested` | `ChangeService.rows` | s19_app/tui/app/patch.py:1321 |
| `PatchMixin.on_patch_editor_panel_whole_bytes_stage_requested` | `PatchMixin._patch_refresh_tail` | s19_app/tui/app/patch.py:1333 |
| `PatchMixin.on_patch_editor_panel_whole_bytes_stage_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:2006, s19_app/tui/app/patch.py:2009, s19_app/tui/app/patch.py:795, s19_app/tui/app/patch.py:853, s19_app/tui/app/patch.py:914, s19_app/tui/app/patch.py:939, s19_app/tui/app/patch.py:955, s19_app/tui/app/patch.py:963 |
| `PatchMixin.on_staging_sheet_unstage_requested` | `ChangeService.rows` | s19_app/tui/app/patch.py:1321 |
| `PatchMixin.on_staging_sheet_unstage_requested` | `ChangeService.unstage_span` | s19_app/tui/app/patch.py:569 |
| `PatchMixin.on_staging_sheet_unstage_requested` | `PatchEditorPanel.note_unstaged` | s19_app/tui/app/patch.py:588 |
| `PatchMixin.on_staging_sheet_unstage_requested` | `PatchMixin._patch_refresh_tail` | s19_app/tui/app/patch.py:1333 |
| `PatchMixin.on_staging_sheet_unstage_requested` | `PatchMixin._sanitize_status_token` | s19_app/tui/app/patch.py:567 |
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
| `_encode_entry` | `ChangeEntry.funnel_default_value` | s19_app/tui/changes/io.py:1859, s19_app/tui/changes/io.py:1867 |
| `_parse_entry` | `is_safe_funnel_value` | s19_app/tui/changes/io.py:1152 |
| `format_five_bases` | `_sanitize_raw_token` | s19_app/tui/patch_raw_packer.py:657 |
| `pack_raw_target` | `_sanitize_raw_token` | s19_app/tui/patch_raw_packer.py:166 |
| `pack_typeover` | `_sanitize_raw_token` | s19_app/tui/patch_raw_packer.py:166, s19_app/tui/patch_raw_packer.py:454, s19_app/tui/patch_raw_packer.py:530, s19_app/tui/patch_raw_packer.py:533, s19_app/tui/patch_raw_packer.py:539, s19_app/tui/patch_raw_packer.py:779, s19_app/tui/patch_raw_packer.py:814, s19_app/tui/patch_raw_packer.py:879, s19_app/tui/patch_raw_packer.py:885, s19_app/tui/patch_raw_packer.py:887 |
| `pack_typeover` | `build_byte_map` | s19_app/tui/patch_raw_packer.py:880, s19_app/tui/patch_raw_packer.py:956 |
| `pack_typeover` | `format_five_bases` | s19_app/tui/patch_raw_packer.py:881, s19_app/tui/patch_raw_packer.py:957 |
| `pack_typeover` | `parse_raw_offset` | s19_app/tui/patch_raw_packer.py:889 |
| `parse_change_document` | `_parse_entry` | s19_app/tui/changes/io.py:975 |
| `parse_raw_offset` | `_sanitize_raw_token` | s19_app/tui/patch_raw_packer.py:228, s19_app/tui/patch_raw_packer.py:230, s19_app/tui/patch_raw_packer.py:237 |
| `read_change_document` | `parse_change_document` | s19_app/tui/changes/io.py:512 |

Top-level sites (no marked node above them):

- `ChangeService.edit_entry_json`: s19_app/tui/app/patch.py:1804
- `ChangeService.load`: s19_app/tui/services/flow_persistence_service.py:1138, s19_app/tui/services/flow_persistence_service.py:2000, s19_app/tui/services/project_gather_service.py:233
- `ChangeService.load_text`: s19_app/tui/app/patch.py:3070
- `ChangeService.rows`: s19_app/tui/app/loaded_state.py:720, s19_app/tui/app/project_load.py:1059
- `ChangeService.suggest_funnel_var_name`: s19_app/tui/app/patch.py:661
- `ChangeService.validate_funnel_bindings`: s19_app/tui/services/change_service.py:3599
- `DocumentMixin._refresh_paste_gauge`: s19_app/tui/screens_directionb/patch_editor/document.py:297, s19_app/tui/screens_directionb/patch_editor/document.py:362
- `FlowBuilderPanel._add_funnel_entry`: s19_app/tui/flow_screens.py:2861
- `FlowBuilderPanel._detect_funnel_entries`: s19_app/tui/flow_screens.py:2865
- `FlowBuilderPanel._remove_funnel_entry`: s19_app/tui/flow_screens.py:2863
- `FunnelPane.apply_contract_preview`: s19_app/tui/screens_directionb/patch_editor/panel.py:2387, s19_app/tui/screens_directionb/patch_editor/panel.py:436
- `FunnelPane.set_entries`: s19_app/tui/screens_directionb/patch_editor/panel.py:2403, s19_app/tui/screens_directionb/patch_editor/panel.py:3119
- `PatchEditorPanel._sync_funnel_button`: s19_app/tui/screens_directionb/patch_editor/panel.py:1949, s19_app/tui/screens_directionb/patch_editor/panel.py:2406, s19_app/tui/screens_directionb/patch_editor/panel.py:3115
- `PatchEditorPanel._sync_raw_target_mode`: s19_app/tui/screens_directionb/patch_editor/panel.py:2776, s19_app/tui/screens_directionb/patch_editor/panel.py:2852, s19_app/tui/screens_directionb/patch_editor/panel.py:3111, s19_app/tui/screens_directionb/patch_editor/panel.py:3284
- `PatchEditorPanel._sync_raw_target_symbol_context`: s19_app/tui/screens_directionb/patch_editor/panel.py:3112, s19_app/tui/screens_directionb/patch_editor/panel.py:3213
- `PatchEditorPanel._sync_staged_sheet_view`: s19_app/tui/screens_directionb/patch_editor/panel.py:3126, s19_app/tui/screens_directionb/patch_editor/panel.py:3217
- `PatchEditorPanel.action_toggle_funnel_studio`: s19_app/tui/screens_directionb/patch_editor/panel.py:2766, s19_app/tui/screens_directionb/patch_editor/panel.py:2828
- `PatchEditorPanel.check_action`: s19_app/tui/app/core.py:974, s19_app/tui/app/navigation.py:1737, s19_app/tui/segment_split_view.py:1812, s19_app/tui/window_help.py:1390, s19_app/tui/window_help.py:1401
- `PatchEditorPanel.set_mem_map`: s19_app/tui/screens_directionb/patch_editor/entries.py:178
- `PatchMixin._patch_editor_load_tail`: s19_app/tui/app/patch.py:3077
- `RawTargetPane._refresh_preview`: s19_app/tui/screens_directionb/patch_editor/layout.py:356, s19_app/tui/screens_directionb/patch_editor/layout.py:360, s19_app/tui/screens_directionb/patch_editor/layout.py:409, s19_app/tui/screens_directionb/patch_editor/layout.py:501, s19_app/tui/screens_directionb/patch_editor/layout.py:846
- `RawTargetPane.action_close_raw_target`: s19_app/tui/screens_directionb/patch_editor/layout.py:403
- `RawTargetPane.action_cycle_raw_endian`: s19_app/tui/screens_directionb/patch_editor/layout.py:397
- `RawTargetPane.clear_symbol_context`: s19_app/tui/screens_directionb/patch_editor/panel.py:2772, s19_app/tui/screens_directionb/patch_editor/panel.py:3110
- `RawTargetPane.load_entry`: s19_app/tui/screens_directionb/patch_editor/entries.py:270
- `RawTargetPane.set_overwrite_kind`: s19_app/tui/screens_directionb/patch_editor/layout.py:394
- `RawTargetPane.submit_current`: s19_app/tui/screens_directionb/patch_editor/layout.py:400, s19_app/tui/screens_directionb/patch_editor/layout.py:856
- `StagingSheet.action_unstage_selected`: s19_app/tui/screens_directionb/patch_editor/sheet.py:759
- `StagingSheet.set_entry_records`: s19_app/tui/screens_directionb/patch_editor/panel.py:3123, s19_app/tui/screens_directionb/patch_editor/panel.py:3211
- `_sanitize_raw_token`: s19_app/tui/screens_directionb/patch_editor/panel.py:684
- `parse_change_document`: s19_app/tui/app/deps.py:428, s19_app/tui/services/cdfx_import_service.py:2244, s19_app/tui/services/flow_execution_service.py:214, s19_app/tui/services/full_calibration_compare_service.py:1419
- `read_change_document`: s19_app/tui/app/checks_diff.py:398, s19_app/tui/app/checks_diff.py:832, s19_app/tui/services/flow_execution_service.py:210, s19_app/tui/services/flow_execution_service.py:585, s19_app/tui/services/flow_execution_service.py:877

## Input in graph, not a parameter in code

- `s19_app/tui/app/patch.py:1380` — graph input `panel` not a parameter of `PatchMixin._patch_refresh_tail`
- `s19_app/tui/services/change_service.py:3262` — graph input `now_fn` not a parameter of `ChangeService.apply`

## Parameter in code, not an input in graph

- `s19_app/tui/screens_directionb/patch_editor/panel.py:2121` — parameter `from_button: bool` not in graph
- `s19_app/tui/screens_directionb/patch_editor/layout.py:466` — parameter `clear_input: bool` not in graph
- `s19_app/tui/services/change_service.py:2624` — parameter `_ignore_missing_a2l: bool` not in graph

## Input type mismatch

- `s19_app/tui/screens_directionb/patch_editor/sheet.py:539` — `row`: graph `Optional[object]` vs code `object`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:593` — `row`: graph `Optional[object]` vs code `object`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:625` — `row`: graph `Optional[object]` vs code `object`
- `s19_app/tui/app/patch.py:1617` — `edited`: graph `str` vs code `Optional[str]`

## Output type mismatch

- `s19_app/tui/patch_raw_packer.py:195` — graph `tuple[str, int, bool] (default_kind, elem_width,` vs code `Tuple[str, int, bool]`
- `s19_app/tui/patch_raw_packer.py:219` — graph `tuple[Optional[int], Optional[str]] (offset,` vs code `Tuple[Optional[int], Optional[str]]`
- `s19_app/tui/services/change_service.py:3262` — graph `ChangeActionResult` vs code `ChangeSummary`
- `s19_app/tui/flow_screens.py:2104` — graph `tuple[int, int, Optional[str]] (added, updated,` vs code `Tuple[int, int, Optional[str]]`
- `s19_app/tui/flow_screens.py:2218` — graph `tuple[int, tuple[str, ...]] (added_count,` vs code `Tuple[int, Tuple[str, ...]]`

## Info: nodes replaced by a later graph (`--layered`)

- `graphs` — 8 replaced by a later graph: `PatchEditorPanel.on_button_pressed`, `PatchEditorPanel.compose`, `ChangeService.load_text`, `ChangeService.rows`, `PatchEditorPanel._sync_raw_target_mode`, `PatchMixin.on_patch_editor_panel_action_requested`, `PatchMixin._apply_changeset_json_edit`, `PatchMixin.on_patch_editor_panel_validate_refresh_json_requested`

## Info: graph names the bare container only (loose match)

- `s19_app/tui/screens_directionb/patch_editor/panel.py:2751` — `parameters`: graph `tuple` vs code `tuple[object, ...]`
