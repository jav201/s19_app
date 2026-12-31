# Code-Wire extractor report

- Marks found: 0
- Graph nodes parsed: 127
- Real calls between marked nodes: 0
- Findings: 128 (127 drift, 1 info)
- Ambiguous call resolutions (a name matched several defs): 66
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 127 |
| Info: nodes replaced by a later graph (`--layered`) | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|

## Graph node without mark (no code yet)

- `s19_app/tui/insight_style.py` — `PATCH_TEAL`
- `s19_app/tui/insight_style.py` — `SJE_FILL`
- `s19_app/tui/insight_style.py` — `SJE_CTX`
- `s19_app/tui/flow_screens.py` — `_KIND_LOOK`
- `s19_app/tui/segment_split_view.py` — `BAND_STYLES`
- `s19_app/tui/segment_split_view.py` — `OutFile`
- `s19_app/tui/segment_split_view.py` — `build_plan`
- `s19_app/tui/segment_split_view.py` — `ruler_text`
- `s19_app/tui/segment_split_view.py` — `gantt_text`
- `s19_app/tui/segment_split_view.py` — `_ChipRow`
- `s19_app/tui/segment_split_view.py` — `_chips_tabs`
- `s19_app/tui/segment_split_view.py` — `_chips_mode`
- `s19_app/tui/segment_split_view.py` — `_chips_gap`
- `s19_app/tui/segment_split_view.py` — `_chips_fmt`
- `s19_app/tui/segment_split_view.py` — `_chips_dest`
- `s19_app/tui/segment_split_view.py` — `SplitJoinWindow.compose`
- `s19_app/tui/segment_split_view.py` — `SplitJoinWindow._apply_regime`
- `s19_app/tui/segment_split_view.py` — `SplitJoinWindow._sync`
- `s19_app/tui/styles.tcss` — `b4_sje_and_select_caret_css`
- `s19_app/tui/services/change_service.py` — `ChangeService._format_check_message`
- `s19_app/tui/services/change_service.py` — `ChangeService._display_rows_for_result`
- `s19_app/tui/services/change_service.py` — `ChangeService.run_checks`
- `s19_app/tui/services/change_service.py` — `ChangeService.publish_external_check_result`
- `s19_app/tui/services/change_service.py` — `ChangeService.checks_view_is_current`
- `s19_app/tui/services/change_service.py` — `ChangeService.checks_view_display_rows`
- `s19_app/tui/services/change_service.py` — `ChangeService.checks_view_aggregates`
- `s19_app/tui/services/change_service.py` — `ChangeService.check_display_rows`
- `s19_app/tui/services/change_service.py` — `ChangeService.end_check_run`
- `s19_app/tui/services/change_service.py` — `ChangeService.undo`
- `s19_app/tui/services/change_service.py` — `ChangeService.redo`
- `s19_app/tui/screens_directionb/check_editor.py` — `CheckEditorPanel.JumpToAddressRequested`
- `s19_app/tui/screens_directionb/check_editor.py` — `CheckEditorPanel.action_jump_to_hex`
- `s19_app/tui/screens_directionb/check_editor.py` — `CheckEditorPanel._sync_responsive_regime`
- `s19_app/tui/screens_directionb/check_editor.py` — `CheckEditorPanel._apply_layout`
- `s19_app/tui/screens_directionb/check_editor.py` — `CheckEditorPanel.compose`
- `s19_app/tui/app/checks_diff.py` — `ChecksDiffMixin.on_check_editor_panel_action_requested`
- `s19_app/tui/app/checks_diff.py` — `ChecksDiffMixin.on_check_editor_panel_jump_to_address_requested`
- `s19_app/tui/styles.tcss` — `b4_check_editor_responsive_css`
- `s19_app/render/hexview.py` — `adaptive_peek_bytes_per_row`
- `s19_app/render/hexview.py` — `render_hex_view_text`
- `s19_app/tui/checks_view.py` — `_valid_address`
- `s19_app/tui/checks_view.py` — `CheckRow.__init__`
- `s19_app/tui/checks_view.py` — `CheckRow.on_click`
- `s19_app/tui/checks_view.py` — `CheckRow.on_focus`
- `s19_app/tui/checks_view.py` — `CheckRow.on_key`
- `s19_app/tui/checks_view.py` — `GroupedChecksPanel.JumpToAddressRequested`
- `s19_app/tui/checks_view.py` — `GroupedChecksPanel.OpenScreenRequested`
- `s19_app/tui/checks_view.py` — `GroupedChecksPanel.PeekRefreshRequested`
- `s19_app/tui/checks_view.py` — `GroupedChecksPanel.render_groups`
- `s19_app/tui/checks_view.py` — `GroupedChecksPanel.render_no_run`
- `s19_app/tui/checks_view.py` — `GroupedChecksPanel.on_key`
- `s19_app/tui/checks_view.py` — `GroupedChecksPanel.on_button_pressed`
- `s19_app/tui/checks_view.py` — `GroupedChecksPanel.on_resize`
- `s19_app/tui/checks_view.py` — `GroupedChecksPanel.sync_layout_regime`
- `s19_app/tui/app/issues_checks.py` — `IssuesChecksMixin.update_checks_view`
- `s19_app/tui/app/issues_checks.py` — `IssuesChecksMixin.on_check_row_selected`
- `s19_app/tui/app/issues_checks.py` — `IssuesChecksMixin._update_checks_hex_pane`
- `s19_app/tui/app/issues_checks.py` — `IssuesChecksMixin._refresh_checks_hex_for_viewport`
- `s19_app/tui/app/issues_checks.py` — `IssuesChecksMixin.on_grouped_checks_panel_jump_to_address_requested`
- `s19_app/tui/app/issues_checks.py` — `IssuesChecksMixin.on_grouped_checks_panel_open_screen_requested`
- `s19_app/tui/app/issues_checks.py` — `IssuesChecksMixin.on_grouped_checks_panel_peek_refresh_requested`
- `s19_app/tui/styles.tcss` — `b4_checks_view_responsive_css`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel.BINDINGS`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel.compose`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel._text_row`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel._select_row`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel._sync_reflection_badges`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel._is_dirty_from_baseline`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel._is_visible_active`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel.check_action`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel._step_preset`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel.action_save_template`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel.action_load_template`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel.action_prev_preset`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel.action_next_preset`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel._apply_algorithm`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel.on_switch_changed`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel._compute_coverage`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel._render_coverage_window`
- `s19_app/tui/crc_designer_view.py` — `CrcDesignerPanel._recompute`
- `s19_app/tui/window_help.py` — `WINDOW_KEYS`
- `s19_app/tui/styles.tcss` — `b4_crc_designer_compact_css`
- `s19_app/tui/flow_screens.py` — `flow_kind_look`
- `s19_app/tui/flow_screens.py` — `_S_MISSING`
- `s19_app/tui/flow_screens.py` — `_card_lines`
- `s19_app/tui/flow_screens.py` — `pipeline_text`
- `s19_app/tui/flow_screens.py` — `pipeline_card_x_span`
- `s19_app/tui/flow_screens.py` — `KindChip.set_narrow`
- `s19_app/tui/flow_screens.py` — `KindChip.get_content_width`
- `s19_app/tui/flow_screens.py` — `FlowPipelineCanvas`
- `s19_app/tui/flow_screens.py` — `FlowPipelineCanvas._is_interactive`
- `s19_app/tui/flow_screens.py` — `FlowPipelineCanvas.on_click`
- `s19_app/tui/flow_screens.py` — `FlowPipelineCanvas.on_key`
- `s19_app/tui/flow_screens.py` — `FlowBuilderPanel.compose`
- `s19_app/tui/flow_screens.py` — `FlowBuilderPanel._is_compact_cards`
- `s19_app/tui/flow_screens.py` — `FlowBuilderPanel._refresh_blocks`
- `s19_app/tui/flow_screens.py` — `FlowBuilderPanel._select_block_index`
- `s19_app/tui/flow_screens.py` — `FlowBuilderPanel.on_flow_pipeline_canvas_card_clicked`
- `s19_app/tui/flow_screens.py` — `FlowBuilderPanel.on_flow_pipeline_canvas_key_action`
- `s19_app/tui/flow_screens.py` — `FlowBuilderPanel._apply_layout`
- `s19_app/tui/screens.py` — `FlowBlockEditScreen.BINDINGS`
- `s19_app/tui/screens.py` — `FlowBlockEditScreen.compose`
- `s19_app/tui/screens.py` — `FlowBlockEditScreen.on_mount`
- `s19_app/tui/screens.py` — `FlowBlockEditScreen.on_resize`
- `s19_app/tui/screens.py` — `FlowBlockEditScreen.action_save`
- `s19_app/tui/styles.tcss` — `b4_flow_builder_modal_css`
- `s19_app/tui/flow_screens.py` — `_FxRequiredBar`
- `s19_app/tui/flow_screens.py` — `_lane_progress_tracker`
- `s19_app/tui/flow_screens.py` — `FlowBuilderPanel.is_running`
- `s19_app/tui/flow_screens.py` — `FlowBuilderPanel.begin_run_busy`
- `s19_app/tui/flow_screens.py` — `FlowBuilderPanel.render_result`
- `s19_app/tui/flow_screens.py` — `FlowExecutionPanel.compose`
- `s19_app/tui/flow_screens.py` — `FlowExecutionPanel._lane_head_text`
- `s19_app/tui/flow_screens.py` — `FlowExecutionPanel._rearm_attention`
- `s19_app/tui/flow_screens.py` — `FlowExecutionPanel._run_controls`
- `s19_app/tui/flow_screens.py` — `FlowExecutionPanel._enable_runs`
- `s19_app/tui/flow_screens.py` — `FlowExecutionPanel.begin_run_busy`
- `s19_app/tui/flow_screens.py` — `FlowExecutionPanel._end_run_busy`
- `s19_app/tui/flow_screens.py` — `FlowExecutionPanel.render_run`
- `s19_app/tui/flow_screens.py` — `FlowExecutionPanel.apply_confirmed_run`
- `s19_app/tui/flow_screens.py` — `FlowExecutionPanel.render_run_error`
- `s19_app/tui/flow_screens.py` — `FlowExecutionPanel.render_confirm_error`
- `s19_app/tui/flow_screens.py` — `FlowExecutionPanel.on_button_pressed`
- `s19_app/tui/app/flow.py` — `FlowMixin.on_flow_builder_panel_run_requested`
- `s19_app/tui/app/flow.py` — `FlowMixin.on_flow_execution_panel_run_requested`
- `s19_app/tui/app/core.py` — `CoreMixin.on_flow_execution_panel_external_step_confirmed`
- `s19_app/tui/styles.tcss` — `b4_flow_execution_css`

## Info: nodes replaced by a later graph (`--layered`)

- `graphs` — 1 replaced by a later graph: `_KIND_LOOK`
