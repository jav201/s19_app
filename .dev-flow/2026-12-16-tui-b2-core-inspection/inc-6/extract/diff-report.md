# Code-Wire extractor report

- Marks found: 0
- Graph nodes parsed: 70
- Real calls between marked nodes: 0
- Findings: 70 (70 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 64
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 70 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|

## Graph node without mark (no code yet)

- `s19_app/render/hexview.py` — `adaptive_hex_bytes_per_row`
- `s19_app/render/hexview.py` — `render_hex_view_text`
- `s19_app/tui/app/navigation.py` — `NavigationMixin._apply_width_regime`
- `s19_app/tui/app/navigation.py` — `NavigationMixin._refresh_mac_hex_for_viewport`
- `s19_app/tui/app/navigation.py` — `NavigationMixin.action_show_screen`
- `s19_app/tui/app/navigation.py` — `NavigationMixin.on_resize`
- `s19_app/tui/app/mac_view.py` — `MacViewMixin.update_mac_hex_view`
- `s19_app/tui/app/shared.py` — `_severity_style`
- `s19_app/tui/styles.tcss` — `datatable_fixed_surface_css`
- `s19_app/tui/services/validation_service.py` — `build_mac_coverage_strip`
- `s19_app/tui/issues_view.py` — `build_issues_severity_strip`
- `s19_app/tui/issues_view.py` — `IssueRow.on_key`
- `s19_app/tui/issues_view.py` — `GroupedIssuesPanel.render_groups`
- `s19_app/tui/issues_view.py` — `GroupedIssuesPanel.on_button_pressed`
- `s19_app/tui/app/issues_checks.py` — `IssuesChecksMixin._update_issues_filter_buttons`
- `s19_app/tui/app/issues_checks.py` — `IssuesChecksMixin.update_validation_issues_view`
- `s19_app/tui/app/issues_checks.py` — `IssuesChecksMixin._render_validation_issues_groups`
- `s19_app/tui/app/issues_checks.py` — `IssuesChecksMixin.on_grouped_issues_panel_reset_filter_requested`
- `s19_app/tui/app/issues_checks.py` — `IssuesChecksMixin._update_issues_hex_pane`
- `s19_app/tui/app/compose_screens.py` — `ComposeScreensMixin._compose_screen_issues`
- `s19_app/tui/styles.tcss` — `issues_narrow_and_scroll_css`
- `s19_app/tui/app/compose_screens.py` — `ComposeScreensMixin._compose_screen_workspace`
- `s19_app/tui/app/compose_screens.py` — `ComposeScreensMixin._compose_a2l_hex_pane`
- `s19_app/tui/app/compose_screens.py` — `ComposeScreensMixin._compose_screen_mac`
- `s19_app/tui/app/workspace_view.py` — `build_workspace_stats_text`
- `s19_app/tui/app/workspace_view.py` — `format_byte_decoder_ribbon`
- `s19_app/tui/app/workspace_view.py` — `resolve_symbol_at_address`
- `s19_app/tui/app/workspace_view.py` — `AddressDecoderBar`
- `s19_app/tui/app/workspace_view.py` — `WorkspaceViewMixin.update_sections`
- `s19_app/tui/app/workspace_view.py` — `WorkspaceViewMixin._ensure_workspace_focus`
- `s19_app/tui/app/workspace_view.py` — `WorkspaceViewMixin._record_nav_origin`
- `s19_app/tui/app/workspace_view.py` — `WorkspaceViewMixin._update_address_decoder`
- `s19_app/tui/app/workspace_view.py` — `WorkspaceViewMixin.on_memory_map_panel_open_in_hex_requested`
- `s19_app/tui/app/workspace_view.py` — `WorkspaceViewMixin.on_address_decoder_bar_back_requested`
- `s19_app/tui/app/hex_view.py` — `_AdaptiveHexScroll`
- `s19_app/tui/app/hex_view.py` — `HexViewMixin._hex_target_stride`
- `s19_app/tui/app/hex_view.py` — `HexViewMixin._refresh_workspace_hex_for_viewport`
- `s19_app/tui/app/hex_view.py` — `HexViewMixin._refresh_alt_hex_for_viewport`
- `s19_app/tui/app/hex_view.py` — `HexViewMixin.update_hex_view`
- `s19_app/tui/app/hex_view.py` — `HexViewMixin.update_alt_hex_view`
- `s19_app/tui/styles.tcss` — `workspace_compact_and_decoder_css`
- `s19_app/tui/screens_directionb/memory_map.py` — `MemoryMapPanel.compose`
- `s19_app/tui/screens_directionb/memory_map.py` — `MemoryMapPanel.render_ranges`
- `s19_app/tui/screens_directionb/memory_map.py` — `MemoryMapPanel._build_band_widgets`
- `s19_app/tui/screens_directionb/memory_map.py` — `MemoryMapPanel._build_region_row`
- `s19_app/tui/screens_directionb/memory_map.py` — `MemoryMapPanel._reset_detail`
- `s19_app/tui/screens_directionb/memory_map.py` — `MemoryMapPanel._reapportion_width_surfaces`
- `s19_app/tui/screens_directionb/memory_map.py` — `MemoryMapPanel._rebuild_rows_for_width`
- `s19_app/tui/screens_directionb/memory_map.py` — `MemoryMapPanel._apply_auto_selection`
- `s19_app/tui/screens_directionb/memory_map.py` — `MemoryMapPanel._select_region`
- `s19_app/tui/screens_directionb/memory_map.py` — `MemoryMapPanel._inspector_peek_rows`
- `s19_app/tui/screens_directionb/memory_map.py` — `MemoryMapPanel.on_button_pressed`
- `s19_app/tui/screens_directionb/map_parts.py` — `_compute_proportional_tick_layout`
- `s19_app/tui/screens_directionb/map_parts.py` — `MapRuler.__init__`
- `s19_app/tui/screens_directionb/map_parts.py` — `MapRuler._apply_tick_layout`
- `s19_app/tui/screens_directionb/map_parts.py` — `MapRuler._reflow_ticks`
- `s19_app/tui/screens_directionb/shared.py` — `EmptyStatePanel`
- `s19_app/tui/styles.tcss` — `memory_map_and_empty_state_css`
- `s19_app/tui/app/a2l_view.py` — `A2lViewMixin._a2l_text_chips`
- `s19_app/tui/a2l_label_list.py` — `A2LExplorerBody.on_resize`
- `s19_app/tui/a2l_label_list.py` — `LabelListPasteModal.compose`
- `s19_app/tui/a2l_label_list.py` — `LabelListPasteModal.on_mount`
- `s19_app/tui/a2l_label_list.py` — `LabelListPasteModal.on_resize`
- `s19_app/tui/a2l_label_list.py` — `LabelListPasteModal._apply_modal_width_regime`
- `s19_app/tui/a2l_describe.py` — `CurveDescriptionScreen.compose`
- `s19_app/tui/a2l_describe.py` — `CurveDescriptionScreen.action_scroll_up`
- `s19_app/tui/a2l_describe.py` — `CurveDescriptionScreen.action_scroll_down`
- `s19_app/tui/a2l_describe.py` — `CurveDescriptionScreen.action_scroll_page_up`
- `s19_app/tui/a2l_describe.py` — `CurveDescriptionScreen.action_scroll_page_down`
- `s19_app/tui/styles.tcss` — `a2l_filter_and_modals_css`
