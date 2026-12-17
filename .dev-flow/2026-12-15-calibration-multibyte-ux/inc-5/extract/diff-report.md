# Code-Wire extractor report

- Marks found: 99
- Graph nodes parsed: 99
- Real calls between marked nodes: 112
- Findings: 53 (51 drift, 2 info)
- Ambiguous call resolutions (a name matched several defs): 80
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Input in graph, not a parameter in code | 1 |
| Input type mismatch | 3 |
| Parameter unannotated in code (cannot compare) | 15 |
| Default value mismatch | 25 |
| Output type mismatch | 6 |
| Return unannotated in code (cannot compare) | 1 |
| Info: nodes replaced by a later graph (`--layered`) | 1 |
| Info: graph names the bare container only (loose match) | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `ActionsMixin.on_input_submitted` | `ActionsMixin._confirm_saveback` | s19_app/tui/screens_directionb/patch_editor/actions.py:113 |
| `ArrayBenchSheet._commit_inline_step` | `ArrayBenchSheet._end_inline_edit` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:572 |
| `ArrayBenchSheet._commit_inline_step` | `_precheck` | s19_app/tui/definition_bench.py:481 |
| `ArrayBenchSheet._commit_inline_step` | `_tool_results` | s19_app/tui/definition_bench.py:485 |
| `ArrayBenchSheet._commit_inline_step` | `decode_bench_base_input` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:827 |
| `ArrayBenchSheet._make_input_paste_hook` | `ArrayBenchSheet._open_paste_modal` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:175 |
| `ArrayBenchSheet._on_bulk_paste_dismissed` | `apply_2d_paste` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:1046 |
| `ArrayBenchSheet._on_formula_escape` | `ArrayBenchSheet._end_inline_edit` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:775 |
| `ArrayBenchSheet._on_secondary_base_input` | `StagingSheet._on_secondary_base_input` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:685 |
| `ArrayBenchSheet._on_secondary_base_input` | `decode_bench_base_input` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:690 |
| `ArrayBenchSheet._open_paste_modal` | `ArrayBenchSheet._end_inline_edit` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:961 |
| `ArrayBenchSheet._open_paste_modal` | `ArrayBenchSheet._on_bulk_paste_dismissed` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:980 |
| `ArrayBenchSheet.action_edit` | `ArrayBenchSheet._end_inline_edit` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:516 |
| `ArrayBenchSheet.action_open_bulk_paste` | `ArrayBenchSheet._open_paste_modal` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:987 |
| `ArrayBenchSheet.action_paste_clipboard` | `ArrayBenchSheet._open_paste_modal` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:1005 |
| `ArrayBenchSheet.action_snap_precision` | `ArrayBenchSheet._end_inline_edit` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:731 |
| `ArrayBenchSheet.action_snap_precision` | `ArrayBenchSheet._live_bench_draft` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:718 |
| `ArrayBenchSheet.action_snap_precision` | `StagingSheet.action_snap_precision` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:713 |
| `ArrayBenchSheet.action_snap_precision` | `four_base_for_row` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:719 |
| `ArrayBenchSheet.action_tool` | `ArrayBenchSheet._end_inline_edit` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:880 |
| `ArrayBenchSheet.action_tool` | `_precheck` | s19_app/tui/definition_bench.py:481 |
| `ArrayBenchSheet.action_tool` | `_tool_results` | s19_app/tui/definition_bench.py:485 |
| `ArrayBenchSheet.on_array_bench_sheet_bench_apply_requested` | `ArrayBenchSheet._end_inline_edit` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:937 |
| `ArrayBenchSheet.on_array_bench_sheet_bench_apply_requested` | `_precheck` | s19_app/tui/definition_bench.py:481 |
| `ArrayBenchSheet.on_array_bench_sheet_bench_apply_requested` | `_tool_results` | s19_app/tui/definition_bench.py:485 |
| `ArrayBenchSheet.on_array_bench_sheet_bench_apply_requested` | `decode_bench_base_input` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:827 |
| `ArrayBenchSheet.on_descendant_blur` | `ArrayBenchSheet._end_inline_edit` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:485 |
| `ArrayBenchSheet.on_key` | `ArrayBenchSheet._commit_inline_step` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:608 |
| `ArrayBenchSheet.on_key` | `ArrayBenchSheet._start_inline_edit` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:601 |
| `ArrayBenchSheet.on_mount` | `ArrayBenchSheet._make_input_paste_hook` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:165 |
| `ArrayBenchSheet.on_paste` | `ArrayBenchSheet._open_paste_modal` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:1015 |
| `BenchPasteModal._refresh_plan` | `parse_2d_paste` | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py:91 |
| `BenchPasteModal.action_confirm_paste` | `BenchPasteModal._refresh_plan` | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py:135 |
| `BenchPasteModal.action_toggle_base` | `BenchPasteModal._refresh_plan` | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py:131 |
| `BenchPasteModal.on_button_pressed` | `BenchPasteModal.action_cancel_paste` | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py:150 |
| `BenchPasteModal.on_button_pressed` | `BenchPasteModal.action_confirm_paste` | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py:148 |
| `BenchPasteModal.on_mount` | `BenchPasteModal._refresh_plan` | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py:84 |
| `BenchPasteModal.on_text_area_changed` | `BenchPasteModal._refresh_plan` | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py:126 |
| `EntriesMixin.on_data_table_row_selected` | `RawTargetPane.load_entry` | s19_app/tui/screens_directionb/patch_editor/entries.py:272 |
| `EntriesMixin.on_data_table_row_selected` | `format_raw_entry_reload` | s19_app/tui/screens_directionb/patch_editor/entries.py:262 |
| `EntriesMixin.refresh_entries` | `RawTargetPane.set_mem_map` | s19_app/tui/screens_directionb/patch_editor/entries.py:179 |
| `NavigationMixin._rehome_placeholder_focus_after_load` | `NavigationMixin._note_focus_landing` | s19_app/tui/app/navigation.py:1490 |
| `NavigationMixin._rehome_placeholder_focus_after_load` | `NavigationMixin._resolve_primary_target` | s19_app/tui/app/navigation.py:1475 |
| `NavigationMixin._resolve_focus_target` | `NavigationMixin._resolve_primary_target` | s19_app/tui/app/navigation.py:1287 |
| `PatchEditorPanel._focus_raw_addr_if_on_panel` | `PatchEditorPanel._is_panel_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:664 |
| `PatchEditorPanel._focus_raw_addr_if_on_panel` | `PatchEditorPanel._raw_addr_focus_target` | s19_app/tui/screens_directionb/patch_editor/panel.py:672 |
| `PatchEditorPanel._on_a2l_parameter_picker_view_changed` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:1079 |
| `PatchEditorPanel._raw_addr_focus_target` | `PatchEditorPanel._raw_target_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:642 |
| `PatchEditorPanel._sync_raw_target_mode` | `PatchEditorPanel._is_panel_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:756 |
| `PatchEditorPanel._sync_raw_target_mode` | `PatchEditorPanel._raw_target_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:750 |
| `PatchEditorPanel._sync_raw_target_mode` | `RawTargetPane.set_mem_map` | s19_app/tui/screens_directionb/patch_editor/panel.py:777 |
| `PatchEditorPanel._sync_responsive_chrome` | `PatchEditorPanel.refresh_lifecycle_stepper` | s19_app/tui/screens_directionb/patch_editor/panel.py:743 |
| `PatchEditorPanel.action_pipeline_apply` | `PatchEditorPanel._is_panel_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:801 |
| `PatchEditorPanel.action_pipeline_save` | `PatchEditorPanel._is_panel_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:823 |
| `PatchEditorPanel.action_pipeline_validate` | `PatchEditorPanel._is_panel_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:794 |
| `PatchEditorPanel.action_pipeline_write` | `PatchEditorPanel._is_panel_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:808 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._is_panel_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:830 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._raw_target_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:832 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:836 |
| `PatchEditorPanel.compose` | `BenchPasteModal.compose` | s19_app/tui/screens_directionb/patch_editor/panel.py:583 |
| `PatchEditorPanel.compose` | `LayoutMixin.compose` | s19_app/tui/screens_directionb/patch_editor/panel.py:583 |
| `PatchEditorPanel.compose` | `RawTargetPane.compose` | s19_app/tui/screens_directionb/patch_editor/panel.py:583 |
| `PatchEditorPanel.compose` | `StagingSheet.compose` | s19_app/tui/screens_directionb/patch_editor/panel.py:583 |
| `PatchEditorPanel.hide_save_prompt` | `ActionsMixin.hide_save_prompt` | s19_app/tui/screens_directionb/patch_editor/panel.py:856 |
| `PatchEditorPanel.note_staged` | `PatchEditorPanel.hide_save_prompt` | s19_app/tui/screens_directionb/patch_editor/panel.py:1107 |
| `PatchEditorPanel.note_staged` | `PatchEditorPanel.refresh_lifecycle_stepper` | s19_app/tui/screens_directionb/patch_editor/panel.py:1109 |
| `PatchEditorPanel.note_staged` | `StagingSheet.select_after` | s19_app/tui/screens_directionb/patch_editor/panel.py:1111 |
| `PatchEditorPanel.on_show` | `PatchEditorPanel._is_panel_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:1126 |
| `PatchEditorPanel.on_show` | `PatchEditorPanel._raw_target_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:1126 |
| `PatchEditorPanel.on_show` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:1125 |
| `PatchEditorPanel.primary_focus_target` | `PatchEditorPanel._raw_addr_focus_target` | s19_app/tui/screens_directionb/patch_editor/panel.py:652 |
| `PatchEditorPanel.primary_focus_target` | `PatchEditorPanel._raw_target_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:655 |
| `PatchEditorPanel.refresh_entries` | `EntriesMixin.refresh_entries` | s19_app/tui/screens_directionb/patch_editor/panel.py:1050 |
| `PatchEditorPanel.refresh_entries` | `PatchEditorPanel._is_panel_active` | s19_app/tui/screens_directionb/patch_editor/panel.py:1057 |
| `PatchEditorPanel.refresh_entries` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:1062 |
| `PatchEditorPanel.refresh_entries` | `PatchEditorPanel.refresh_lifecycle_stepper` | s19_app/tui/screens_directionb/patch_editor/panel.py:1065 |
| `PatchEditorPanel.refresh_lifecycle_stepper` | `PatchEditorPanel._lifecycle_stage` | s19_app/tui/screens_directionb/patch_editor/panel.py:693 |
| `PatchEditorPanel.set_image_mem_map` | `PatchEditorPanel._sync_raw_target_mode` | s19_app/tui/screens_directionb/patch_editor/panel.py:1028 |
| `PatchEditorPanel.set_image_mem_map` | `PatchEditorPanel.hide_save_prompt` | s19_app/tui/screens_directionb/patch_editor/panel.py:1026 |
| `PatchEditorPanel.set_image_mem_map` | `PatchEditorPanel.refresh_lifecycle_stepper` | s19_app/tui/screens_directionb/patch_editor/panel.py:1029 |
| `RawTargetPane._refresh_preview` | `pack_raw_target` | s19_app/tui/screens_directionb/patch_editor/layout.py:193 |
| `RawTargetPane.action_cycle_raw_endian` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:161 |
| `RawTargetPane.action_cycle_raw_kind` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:154 |
| `RawTargetPane.load_entry` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:183 |
| `RawTargetPane.load_entry` | `format_raw_entry_reload` | s19_app/tui/screens_directionb/patch_editor/layout.py:173 |
| `RawTargetPane.on_input_changed` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:256 |
| `RawTargetPane.on_input_submitted` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:267 |
| `RawTargetPane.set_mem_map` | `RawTargetPane._refresh_preview` | s19_app/tui/screens_directionb/patch_editor/layout.py:143 |
| `StagingSheet._on_secondary_base_input` | `StagingSheet._paint_v2_pane` | s19_app/tui/screens_directionb/patch_editor/sheet.py:551, s19_app/tui/screens_directionb/patch_editor/sheet.py:584 |
| `StagingSheet._on_secondary_base_input` | `decode_base_input` | s19_app/tui/screens_directionb/patch_editor/sheet.py:450 |
| `StagingSheet._paint_v2_pane` | `StagingSheet._live_bench_draft` | s19_app/tui/screens_directionb/patch_editor/sheet.py:620 |
| `StagingSheet._paint_v2_pane` | `four_base_for_row` | s19_app/tui/screens_directionb/patch_editor/sheet.py:616 |
| `StagingSheet.action_snap_precision` | `StagingSheet._live_bench_draft` | s19_app/tui/screens_directionb/patch_editor/sheet.py:428 |
| `StagingSheet.action_snap_precision` | `StagingSheet._paint_v2_pane` | s19_app/tui/screens_directionb/patch_editor/sheet.py:551, s19_app/tui/screens_directionb/patch_editor/sheet.py:584 |
| `StagingSheet.action_snap_precision` | `four_base_for_row` | s19_app/tui/screens_directionb/patch_editor/sheet.py:424 |
| `StagingSheet.select_after` | `StagingSheet._paint_v2_pane` | s19_app/tui/screens_directionb/patch_editor/sheet.py:551, s19_app/tui/screens_directionb/patch_editor/sheet.py:584 |
| `_decode_chunk_bytes` | `_scalar_element_def` | s19_app/tui/patch_four_base.py:1092 |
| `_pack_scalar` | `_scalar_element_def` | s19_app/tui/patch_four_base.py:308, s19_app/tui/patch_four_base.py:322 |
| `decode_base_input` | `_decode_chunk_bytes` | s19_app/tui/patch_four_base.py:1258 |
| `decode_base_input` | `_parse_logical_hex_word` | s19_app/tui/patch_four_base.py:1229 |
| `decode_bench_base_input` | `_decode_chunk_bytes` | s19_app/tui/patch_four_base.py:1324, s19_app/tui/patch_four_base.py:1338, s19_app/tui/patch_four_base.py:1344, s19_app/tui/patch_four_base.py:1357, s19_app/tui/patch_four_base.py:1363 |
| `decode_bench_base_input` | `_parse_logical_hex_word` | s19_app/tui/patch_four_base.py:1320 |
| `decode_bench_base_input` | `decode_base_input` | s19_app/tui/patch_four_base.py:1309 |
| `four_base_for_row` | `_pack_scalar` | s19_app/tui/patch_four_base.py:538, s19_app/tui/patch_four_base.py:556, s19_app/tui/patch_four_base.py:562 |
| `four_base_for_row` | `_scalar_element_def` | s19_app/tui/patch_four_base.py:544, s19_app/tui/patch_four_base.py:614 |
| `four_base_for_row` | `snap_candidate_for_refusal` | s19_app/tui/patch_four_base.py:548, s19_app/tui/patch_four_base.py:617, s19_app/tui/patch_four_base.py:730 |
| `pack_raw_target` | `_build_mem_slices` | s19_app/tui/patch_raw_packer.py:302, s19_app/tui/patch_raw_packer.py:309, s19_app/tui/patch_raw_packer.py:321 |
| `pack_raw_target` | `parse_raw_address` | s19_app/tui/patch_raw_packer.py:284 |
| `parse_2d_paste` | `_decode_hex_paste_cell` | s19_app/tui/definition_bench.py:1000 |
| `parse_2d_paste` | `_parse_paste_matrix` | s19_app/tui/definition_bench.py:948 |
| `parse_2d_paste` | `_scalar_paste_def` | s19_app/tui/definition_bench.py:982 |
| `snap_candidate_for_refusal` | `_scalar_element_def` | s19_app/tui/patch_four_base.py:342 |

Top-level sites (no marked node above them):

- `ActionsMixin._confirm_saveback`: s19_app/tui/screens_directionb/patch_editor/actions.py:173
- `ActionsMixin.hide_before_after_prompt`: s19_app/tui/app/patch.py:720
- `ActionsMixin.hide_save_prompt`: s19_app/tui/app/patch.py:1238, s19_app/tui/app/patch.py:202, s19_app/tui/app/patch.py:209, s19_app/tui/app/patch.py:214, s19_app/tui/app/patch.py:289, s19_app/tui/app/patch.py:426, s19_app/tui/app/patch.py:566, s19_app/tui/app/patch.py:721
- `ActionsMixin.show_before_after_prompt`: s19_app/tui/app/patch.py:633
- `ActionsMixin.show_save_prompt`: s19_app/tui/app/patch.py:276
- `ArrayBenchSheet._end_inline_edit`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:1075, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:1170, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:1177, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:1196, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:659, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:793
- `ArrayBenchSheet.check_action`: s19_app/tui/app/core.py:974, s19_app/tui/app/navigation.py:1741, s19_app/tui/segment_split_view.py:1812, s19_app/tui/window_help.py:1357, s19_app/tui/window_help.py:1368
- `ArrayBenchSheet.on_mount`: tools/e13/run.py:205
- `BenchPasteModal.on_mount`: tools/e13/run.py:205
- `EntriesMixin.refresh_entries`: s19_app/tui/app/loaded_state.py:719, s19_app/tui/app/patch.py:1809, s19_app/tui/app/patch.py:344, s19_app/tui/app/patch.py:777, s19_app/tui/app/project_load.py:1058
- `NavigationMixin._note_focus_landing`: s19_app/tui/app/navigation.py:1230, s19_app/tui/app/navigation.py:135, s19_app/tui/app/navigation.py:1369, s19_app/tui/app/navigation.py:149, s19_app/tui/app/navigation.py:1663, s19_app/tui/app/navigation.py:1844, s19_app/tui/app/navigation.py:1879
- `NavigationMixin._rehome_placeholder_focus_after_load`: s19_app/tui/app/loaded_state.py:871
- `NavigationMixin._resolve_focus_target`: s19_app/tui/app/navigation.py:114, s19_app/tui/app/navigation.py:1213, s19_app/tui/app/navigation.py:1360, s19_app/tui/app/navigation.py:1637, s19_app/tui/app/navigation.py:1834, s19_app/tui/app/navigation.py:1867
- `PatchEditorPanel._is_panel_active`: s19_app/tui/screens_directionb/patch_editor/panel.py:1159
- `PatchEditorPanel._sync_responsive_chrome`: s19_app/tui/screens_directionb/patch_editor/panel.py:1148
- `PatchEditorPanel.hide_save_prompt`: s19_app/tui/app/patch.py:1238, s19_app/tui/app/patch.py:202, s19_app/tui/app/patch.py:209, s19_app/tui/app/patch.py:214, s19_app/tui/app/patch.py:289, s19_app/tui/app/patch.py:426, s19_app/tui/app/patch.py:566, s19_app/tui/app/patch.py:721
- `PatchEditorPanel.note_staged`: s19_app/tui/app/patch.py:425, s19_app/tui/app/patch.py:499
- `PatchEditorPanel.refresh_entries`: s19_app/tui/app/loaded_state.py:719, s19_app/tui/app/patch.py:1809, s19_app/tui/app/patch.py:344, s19_app/tui/app/patch.py:777, s19_app/tui/app/project_load.py:1058, s19_app/tui/screens_directionb/patch_editor/panel.py:1141
- `PatchEditorPanel.set_image_mem_map`: s19_app/tui/app/loaded_state.py:408
- `RawTargetPane._refresh_preview`: s19_app/tui/screens_directionb/patch_editor/layout.py:136
- `RawTargetPane.on_input_changed`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:761
- `StagingSheet._focus_base`: s19_app/tui/screens_directionb/patch_editor/sheet.py:397
- `StagingSheet._on_secondary_base_input`: s19_app/tui/screens_directionb/patch_editor/sheet.py:383
- `StagingSheet.action_snap_precision`: s19_app/tui/screens_directionb/patch_editor/sheet.py:508

## Input in graph, not a parameter in code

- `s19_app/tui/screens_directionb/patch_editor/panel.py:850` — graph input `self` not a parameter of `PatchEditorPanel.hide_save_prompt`

## Input type mismatch

- `s19_app/tui/screens_directionb/patch_editor/panel.py:1031` — `mem_map`: graph `Mapping[int, int] | None | _Unset` vs code `Union[Mapping[int, int], None, _Unset]`
- `s19_app/tui/screens_directionb/patch_editor/entries.py:117` — `mem_map`: graph `Mapping[int, int] | None | _Unset` vs code `Union[Mapping[int, int], None, _Unset]`
- `s19_app/tui/screens_directionb/patch_editor/entries.py:117` — `document`: graph `object` vs code `Union['PatchDocumentView', _Unset]`

## Parameter unannotated in code (cannot compare)

- `s19_app/tui/definition_bench.py:442` — `definition` has no annotation (graph: `Definition`)
- `s19_app/tui/definition_bench.py:442` — `state` has no annotation (graph: `BenchState`)
- `s19_app/tui/definition_bench.py:442` — `grid` has no annotation (graph: `Grid`)
- `s19_app/tui/definition_bench.py:442` — `values` has no annotation (graph: `BenchValues`)
- `s19_app/tui/definition_bench.py:442` — `operand` has no annotation (graph: `str`)
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:442` — `row` has no annotation (graph: `SheetRow | None`)
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:447` — `row` has no annotation (graph: `SheetRow`)
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:586` — `row` has no annotation (graph: `SheetRow | None`)
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:586` — `preview` has no annotation (graph: `Preview | None`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:669` — `row` has no annotation (graph: `SheetRow | None`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:681` — `row` has no annotation (graph: `SheetRow`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:536` — `row` has no annotation (graph: `SheetRow`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:554` — `row` has no annotation (graph: `SheetRow`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:869` — `key` has no annotation (graph: `str`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:917` — `event` has no annotation (graph: `ArrayBenchSheet.BenchApplyRequested`)

## Default value mismatch

- `s19_app/tui/patch_four_base.py:238` — `relax_limits`: graph no default vs code default `False`
- `s19_app/tui/patch_four_base.py:292` — `a2l_data`: graph no default vs code default `None`
- `s19_app/tui/patch_four_base.py:329` — `a2l_data`: graph no default vs code default `None`
- `s19_app/tui/patch_four_base.py:329` — `image`: graph no default vs code default `None`
- `s19_app/tui/patch_four_base.py:1066` — `a2l_data`: graph no default vs code default `None`
- `s19_app/tui/patch_four_base.py:1127` — `a2l_data`: graph no default vs code default `None`
- `s19_app/tui/patch_four_base.py:1261` — `a2l_data`: graph no default vs code default `None`
- `s19_app/tui/patch_four_base.py:474` — `state`: graph no default vs code default `None`
- `s19_app/tui/patch_four_base.py:474` — `live_draft`: graph no default vs code default `None`
- `s19_app/tui/patch_four_base.py:474` — `a2l_data`: graph no default vs code default `None`
- `s19_app/tui/app/navigation.py:1414` — `switch`: graph no default vs code default `None`
- `s19_app/tui/app/navigation.py:1414` — `layout_waits`: graph no default vs code default `6`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:1031` — `mem_map`: graph no default vs code default `_UNSET`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:1031` — `document`: graph no default vs code default `_UNSET`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:1031` — `sheet`: graph no default vs code default `True`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:1091` — `advance`: graph no default vs code default `True`
- `s19_app/tui/patch_raw_packer.py:261` — `kind`: graph no default vs code default `'raw'`
- `s19_app/tui/patch_raw_packer.py:261` — `byte_order`: graph no default vs code default `'little'`
- `s19_app/tui/patch_raw_packer.py:261` — `mem_map`: graph no default vs code default `None`
- `s19_app/tui/patch_raw_packer.py:261` — `max_bytes`: graph no default vs code default `DEFAULT_RAW_MAX_BYTES`
- `s19_app/tui/screens_directionb/patch_editor/layout.py:163` — `focus`: graph no default vs code default `True`
- `s19_app/tui/screens_directionb/patch_editor/entries.py:117` — `mem_map`: graph no default vs code default `_UNSET`
- `s19_app/tui/screens_directionb/patch_editor/entries.py:117` — `document`: graph no default vs code default `_UNSET`
- `s19_app/tui/definition_bench.py:919` — `a2l_data`: graph no default vs code default `None`
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:943` — `initial_base`: graph no default vs code default `'phys'`

## Output type mismatch

- `s19_app/tui/patch_four_base.py:292` — graph `tuple[int | None, ...]` vs code `tuple[Optional[int], ...]`
- `s19_app/tui/patch_four_base.py:1048` — graph `tuple[bytes | None, str | None]` vs code `tuple[Optional[bytes], Optional[str]]`
- `s19_app/tui/patch_four_base.py:1066` — graph `tuple[str, str | None]` vs code `tuple[str, Optional[str]]`
- `s19_app/tui/patch_four_base.py:1127` — graph `tuple[str, str | None]` vs code `tuple[str, Optional[str]]`
- `s19_app/tui/patch_four_base.py:1261` — graph `tuple[list[str], str | None]` vs code `tuple[list[str], Optional[str]]`
- `s19_app/tui/patch_raw_packer.py:75` — graph `tuple[int | None, str | None]` vs code `Tuple[Optional[int], Optional[str]]`

## Return unannotated in code (cannot compare)

- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:167` — graph `Callable[[str], bool]`, no return annotation

## Info: nodes replaced by a later graph (`--layered`)

- `graphs` — 5 replaced by a later graph: `PatchEditorPanel._sync_raw_target_mode`, `PatchEditorPanel.action_toggle_raw_target`, `PatchEditorPanel.primary_focus_target`, `PatchEditorPanel.refresh_entries`, `PatchEditorPanel.set_image_mem_map`

## Info: graph names the bare container only (loose match)

- `s19_app/tui/definition_bench.py:263` — output: graph `dict[tuple, float]` vs code `dict`
