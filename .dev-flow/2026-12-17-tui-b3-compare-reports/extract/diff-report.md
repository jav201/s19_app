# Code-Wire extractor report

- Marks found: 0
- Graph nodes parsed: 94
- Real calls between marked nodes: 0
- Findings: 95 (94 drift, 1 info)
- Ambiguous call resolutions (a name matched several defs): 66
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 94 |
| Info: nodes replaced by a later graph (`--layered`) | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|

## Graph node without mark (no code yet)

- `s19_app/tui/screens_directionb/cdfx_import.py` — `CdfxImportPanel`
- `s19_app/tui/screens_directionb/report_hub.py` — `ReportHubPanel`
- `s19_app/tui/screens_directionb/mac_compare.py` — `DiffHubHeader`
- `s19_app/tui/screens_directionb/mac_compare.py` — `MacComparePanel`
- `s19_app/tui/styles.tcss` — `b3_tokenized_panels_css`
- `s19_app/tui/screens_directionb/ab_diff.py` — `_highlight_diff_hex_text`
- `s19_app/tui/screens_directionb/ab_diff.py` — `AbDiffPanel.apply_regime`
- `s19_app/tui/screens_directionb/ab_diff.py` — `AbDiffPanel.invalidate_comparison`
- `s19_app/tui/screens_directionb/ab_diff.py` — `AbDiffPanel._render_run_windows`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.compose`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.on_resize`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel._render_coverage_ribbon`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel._update_filter_chip_labels`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.on_button_pressed`
- `s19_app/tui/app/checks_diff.py` — `ChecksDiffMixin._apply_compare_request`
- `s19_app/tui/app/checks_diff.py` — `ChecksDiffMixin.on_full_cal_compare_panel_compare_requested`
- `s19_app/tui/app/checks_diff.py` — `ChecksDiffMixin.on_full_cal_compare_panel_report_requested`
- `s19_app/tui/styles.tcss` — `b3_ab_diff_and_full_cal_css`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `EcuBankCluster`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `build_ecu_bank_minimap`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel.compose`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel.on_key`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel._apply_width_class`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel._render_address_map`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel.action_prev_bank`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel.action_next_bank`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel._populate_table`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel._build_mirror_side`
- `s19_app/tui/screens_directionb/mac_compare.py` — `MacComparePanel._apply_width_class`
- `s19_app/tui/screens_directionb/mac_compare.py` — `MacComparePanel.on_resize`
- `s19_app/tui/screens_directionb/mac_compare.py` — `MacComparePanel._render_hero`
- `s19_app/tui/screens_directionb/mac_compare.py` — `MacComparePanel._populate_tables`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.on_key`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel._render_bank_minimap`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.action_prev_bank`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.action_next_bank`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.action_copy_highlighted_row`
- `s19_app/tui/styles.tcss` — `b3_u3_minimap_and_a2l_mac_css`
- `s19_app/tui/screens_directionb/cdfx_import.py` — `CdfxImportPanel.compose`
- `s19_app/tui/screens_directionb/cdfx_import.py` — `CdfxImportPanel._apply_width_class`
- `s19_app/tui/screens_directionb/cdfx_import.py` — `CdfxImportPanel.invalidate_load`
- `s19_app/tui/screens_directionb/cdfx_import.py` — `CdfxImportPanel.set_exported_patch`
- `s19_app/tui/screens_directionb/cdfx_import.py` — `CdfxImportPanel.render_plan`
- `s19_app/tui/screens_directionb/cdfx_import.py` — `CdfxImportPanel._filtered_items`
- `s19_app/tui/screens_directionb/cdfx_import.py` — `CdfxImportPanel._build_preview_text`
- `s19_app/tui/screens_directionb/cdfx_import.py` — `CdfxImportPanel.action_toggle_more_actions`
- `s19_app/tui/screens_directionb/cdfx_import.py` — `CdfxImportPanel.action_export_json`
- `s19_app/tui/screens_directionb/cdfx_import.py` — `CdfxImportPanel.on_button_pressed`
- `s19_app/tui/screens_directionb/cdfx_export_modal.py` — `CdfxExportPatchScreen.compose`
- `s19_app/tui/screens_directionb/cdfx_export_modal.py` — `CdfxExportPatchScreen.on_mount`
- `s19_app/tui/screens_directionb/cdfx_export_modal.py` — `CdfxExportPatchScreen.on_resize`
- `s19_app/tui/screens_directionb/cdfx_export_modal.py` — `CdfxExportPatchScreen._apply_width_class`
- `s19_app/tui/screens_directionb/cdfx_export_modal.py` — `CdfxExportPatchScreen.action_toggle_changed`
- `s19_app/tui/screens_directionb/cdfx_export_modal.py` — `CdfxExportPatchScreen.action_toggle_strict`
- `s19_app/tui/screens_directionb/cdfx_export_modal.py` — `CdfxExportPatchScreen.action_toggle_addressing`
- `s19_app/tui/screens_directionb/cdfx_export_modal.py` — `CdfxExportPatchScreen.action_copy_funnel`
- `s19_app/tui/screens_directionb/cdfx_export_modal.py` — `CdfxExportPatchScreen.action_write_patch`
- `s19_app/tui/app/patch.py` — `PatchMixin._extract_a2l_limits_map`
- `s19_app/tui/app/patch.py` — `PatchMixin.on_cdfx_import_panel_load_requested`
- `s19_app/tui/styles.tcss` — `b3_cdfx_import_and_modal_css`
- `s19_app/tui/screens_directionb/report_hub.py` — `ReportHubPanel.compose`
- `s19_app/tui/screens_directionb/report_hub.py` — `ReportHubPanel._apply_width_class`
- `s19_app/tui/screens_directionb/report_hub.py` — `ReportHubPanel.invalidate_gen`
- `s19_app/tui/screens_directionb/report_hub.py` — `ReportHubPanel._render_recent`
- `s19_app/tui/screens_directionb/report_hub.py` — `ReportHubPanel.on_key`
- `s19_app/tui/app/reports.py` — `ReportsMixin._resolve_reports_hub_dest_input`
- `s19_app/tui/app/reports.py` — `ReportsMixin._is_reports_hub_symlink_or_reparse`
- `s19_app/tui/app/reports.py` — `ReportsMixin._resolve_reports_hub_scan_dir`
- `s19_app/tui/app/reports.py` — `ReportsMixin._build_report_session_snapshot`
- `s19_app/tui/app/reports.py` — `ReportsMixin._refresh_reports_hub`
- `s19_app/tui/app/reports.py` — `ReportsMixin.on_report_hub_panel_generate_requested`
- `s19_app/tui/app/reports.py` — `ReportsMixin.on_report_hub_panel_open_recent_requested`
- `s19_app/tui/app/reports.py` — `ReportsMixin.on_report_hub_panel_close_requested`
- `s19_app/tui/window_help.py` — `WINDOW_HELP_SECTIONS`
- `s19_app/tui/window_help.py` — `HELP_KEY_WINDOW`
- `s19_app/tui/window_help.py` — `_container_id`
- `s19_app/tui/window_help.py` — `SUBVIEW_KEYS`
- `s19_app/tui/styles.tcss` — `b3_reports_hub_css`
- `s19_app/tui/screens_directionb/shared.py` — `MIN_TERMINAL_WIDTH`
- `s19_app/tui/screens_directionb/shared.py` — `MIN_TERMINAL_HEIGHT`
- `s19_app/tui/screens_directionb/shared.py` — `MinSizeGuard.compose`
- `s19_app/tui/screens_directionb/shared.py` — `MinSizeGuard.update_dimensions`
- `s19_app/tui/screens_directionb/shared.py` — `EmptyStatePanel.compose`
- `s19_app/tui/screens_directionb/shared.py` — `EmptyStatePanel.for_context`
- `s19_app/tui/screens_directionb/shared.py` — `EmptyStatePanel.on_button_pressed`
- `s19_app/tui/app/core.py` — `S19TuiApp.compose`
- `s19_app/tui/app/core.py` — `S19TuiApp.on_mount`
- `s19_app/tui/app/core.py` — `S19TuiApp.on_diff_hub_header_mode_selected`
- `s19_app/tui/app/navigation.py` — `NavigationMixin._sync_min_size_guard`
- `s19_app/tui/app/navigation.py` — `NavigationMixin.on_resize`
- `s19_app/tui/app/navigation.py` — `NavigationMixin._active_window_help_key`
- `s19_app/tui/app/navigation.py` — `NavigationMixin._open_compare_hub_mode`
- `s19_app/tui/app/navigation.py` — `NavigationMixin._resolve_subview_focus_target`
- `s19_app/tui/styles.tcss` — `b3_min_size_guard_and_empty_css`

## Info: nodes replaced by a later graph (`--layered`)

- `graphs` — 2 replaced by a later graph: `FullCalComparePanel.compose`, `FullCalComparePanel.on_resize`
