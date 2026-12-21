# Code-Wire extractor report

- Marks found: 46
- Graph nodes parsed: 46
- Real calls between marked nodes: 68
- Findings: 55 (53 drift, 2 info)
- Ambiguous call resolutions (a name matched several defs): 2
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` and `tuple[A, B]` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is import-scoped (`f()`, `Class()` -> `__init__`, `self.m()` / `cls.m()`, imported modules/dotted chains/symbols/re-exports, constructors/classmethods, and bare function or class value refs; unknown instance `x.m()` falls back only to marked methods, same-file/imported first). Unannotated code parameters and non-constructor returns are reported as non-blocking info by default (pass `--strict-types` to enforce as drift). Line numbers reflect the marked tree. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Input in graph, not a parameter in code | 1 |
| Parameter in code, not an input in graph | 24 |
| Input type mismatch | 17 |
| Default value mismatch | 10 |
| Output type mismatch | 1 |
| Info: parameter unannotated in code (use `--strict-types` to enforce) | 2 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `EntriesMixin._render_before_after_card` | `EntriesMixin._live_strip_bytes` | s19_app/tui/screens_directionb/patch_editor/entries.py:378 |
| `EntriesMixin.refresh_entries` | `EntriesMixin._refresh_doc_tally` | s19_app/tui/screens_directionb/patch_editor/entries.py:176 |
| `EntriesMixin.refresh_entries` | `EntriesMixin._render_before_after_card` | s19_app/tui/screens_directionb/patch_editor/entries.py:177 |
| `FunnelPane._sync_layout_chrome` | `FunnelPane._compute_col_widths` | s19_app/tui/screens_directionb/patch_editor/panel.py:572 |
| `FunnelPane.on_resize` | `FunnelPane._sync_layout_chrome` | s19_app/tui/screens_directionb/patch_editor/panel.py:497 |
| `PatchEditorPanel._focus_active_tab_chip` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2150 |
| `PatchEditorPanel._is_workbench_drawer_or_overlay_open` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2140 |
| `PatchEditorPanel._on_breadcrumb_clicked` | `PatchEditorPanel._is_workbench_drawer_or_overlay_open` | s19_app/tui/screens_directionb/patch_editor/panel.py:2340 |
| `PatchEditorPanel._on_breadcrumb_clicked` | `PatchEditorPanel._show_tab` | s19_app/tui/screens_directionb/patch_editor/panel.py:2341 |
| `PatchEditorPanel._on_inspector_resized` | `PatchEditorPanel._is_workbench_drawer_or_overlay_open` | s19_app/tui/screens_directionb/patch_editor/panel.py:2322, s19_app/tui/screens_directionb/patch_editor/panel.py:2326 |
| `PatchEditorPanel._on_inspector_resized` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2320 |
| `PatchEditorPanel._on_inspector_resized` | `PatchEditorPanel._refresh_drawer_breadcrumb` | s19_app/tui/screens_directionb/patch_editor/panel.py:2325 |
| `PatchEditorPanel._on_staging_sheet_selection_changed` | `PatchEditorPanel._refresh_drawer_breadcrumb` | s19_app/tui/screens_directionb/patch_editor/panel.py:2333 |
| `PatchEditorPanel._refresh_dirty_indicator` | `PatchEditorPanel._refresh_pipeline_hints` | s19_app/tui/screens_directionb/patch_editor/panel.py:3713 |
| `PatchEditorPanel._refresh_drawer_breadcrumb` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2166 |
| `PatchEditorPanel._refresh_drawer_breadcrumb` | `PatchEditorPanel._viewport_size` | s19_app/tui/screens_directionb/patch_editor/panel.py:2177 |
| `PatchEditorPanel._refresh_drawer_breadcrumb` | `_scrub_breadcrumb_symbol` | s19_app/tui/screens_directionb/patch_editor/panel.py:2198 |
| `PatchEditorPanel._refresh_pipeline_hints` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2054 |
| `PatchEditorPanel._show_tab` | `PatchEditorPanel._sync_workbench_layout` | s19_app/tui/screens_directionb/patch_editor/panel.py:3791 |
| `PatchEditorPanel._sync_funnel_button` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2733 |
| `PatchEditorPanel._sync_json_control_labels` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2214 |
| `PatchEditorPanel._sync_responsive_chrome` | `PatchEditorPanel._apply_narrow_filter_styles` | s19_app/tui/screens_directionb/patch_editor/panel.py:2107 |
| `PatchEditorPanel._sync_responsive_chrome` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2096 |
| `PatchEditorPanel._sync_responsive_chrome` | `PatchEditorPanel._sync_workbench_layout` | s19_app/tui/screens_directionb/patch_editor/panel.py:2109 |
| `PatchEditorPanel._sync_workbench_layout` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2239 |
| `PatchEditorPanel._sync_workbench_layout` | `PatchEditorPanel._refresh_drawer_breadcrumb` | s19_app/tui/screens_directionb/patch_editor/panel.py:2283 |
| `PatchEditorPanel._sync_workbench_layout` | `PatchEditorPanel._refresh_pipeline_hints` | s19_app/tui/screens_directionb/patch_editor/panel.py:2285 |
| `PatchEditorPanel._sync_workbench_layout` | `PatchEditorPanel._sync_funnel_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:2281 |
| `PatchEditorPanel._sync_workbench_layout` | `PatchEditorPanel._sync_json_control_labels` | s19_app/tui/screens_directionb/patch_editor/panel.py:2282 |
| `PatchEditorPanel._sync_workbench_layout` | `PatchEditorPanel._sync_whole_bytes_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:2280 |
| `PatchEditorPanel._sync_workbench_layout` | `PatchEditorPanel._viewport_size` | s19_app/tui/screens_directionb/patch_editor/panel.py:2241 |
| `PatchEditorPanel._viewport_size` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2123 |
| `PatchEditorPanel.action_close_raw_target_if_open` | `PatchEditorPanel._is_workbench_drawer_or_overlay_open` | s19_app/tui/screens_directionb/patch_editor/panel.py:3194, s19_app/tui/screens_directionb/patch_editor/panel.py:3201, s19_app/tui/screens_directionb/patch_editor/panel.py:3212 |
| `PatchEditorPanel.action_close_raw_target_if_open` | `PatchEditorPanel._show_tab` | s19_app/tui/screens_directionb/patch_editor/panel.py:3195, s19_app/tui/screens_directionb/patch_editor/panel.py:3213 |
| `PatchEditorPanel.action_close_raw_target_if_open` | `PatchEditorPanel._sync_funnel_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:3017, s19_app/tui/screens_directionb/patch_editor/panel.py:3052 |
| `PatchEditorPanel.action_close_raw_target_if_open` | `PatchEditorPanel._sync_whole_bytes_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:3016, s19_app/tui/screens_directionb/patch_editor/panel.py:3051 |
| `PatchEditorPanel.action_close_raw_target_if_open` | `PatchEditorPanel._sync_workbench_layout` | s19_app/tui/screens_directionb/patch_editor/panel.py:3018, s19_app/tui/screens_directionb/patch_editor/panel.py:3053 |
| `PatchEditorPanel.action_close_raw_target_if_open` | `PatchEditorPanel.action_toggle_funnel_studio` | s19_app/tui/screens_directionb/patch_editor/panel.py:3198 |
| `PatchEditorPanel.action_toggle_funnel_studio` | `PatchEditorPanel._show_tab` | s19_app/tui/screens_directionb/patch_editor/panel.py:3109 |
| `PatchEditorPanel.action_toggle_funnel_studio` | `PatchEditorPanel._sync_funnel_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:3017, s19_app/tui/screens_directionb/patch_editor/panel.py:3052 |
| `PatchEditorPanel.action_toggle_funnel_studio` | `PatchEditorPanel._sync_whole_bytes_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:3016, s19_app/tui/screens_directionb/patch_editor/panel.py:3051 |
| `PatchEditorPanel.action_toggle_funnel_studio` | `PatchEditorPanel._sync_workbench_layout` | s19_app/tui/screens_directionb/patch_editor/panel.py:3018, s19_app/tui/screens_directionb/patch_editor/panel.py:3053 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._show_tab` | s19_app/tui/screens_directionb/patch_editor/panel.py:3144 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._sync_funnel_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:3017, s19_app/tui/screens_directionb/patch_editor/panel.py:3052 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._sync_whole_bytes_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:3016, s19_app/tui/screens_directionb/patch_editor/panel.py:3051 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._sync_workbench_layout` | s19_app/tui/screens_directionb/patch_editor/panel.py:3018, s19_app/tui/screens_directionb/patch_editor/panel.py:3053 |
| `PatchEditorPanel.check_action` | `PatchEditorPanel._is_workbench_drawer_or_overlay_open` | s19_app/tui/screens_directionb/patch_editor/panel.py:3184 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel._sync_funnel_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:3017, s19_app/tui/screens_directionb/patch_editor/panel.py:3052 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel._sync_whole_bytes_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:3016, s19_app/tui/screens_directionb/patch_editor/panel.py:3051 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel._sync_workbench_layout` | s19_app/tui/screens_directionb/patch_editor/panel.py:3018, s19_app/tui/screens_directionb/patch_editor/panel.py:3053 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel.action_toggle_funnel_studio` | s19_app/tui/screens_directionb/patch_editor/panel.py:1883 |
| `PatchEditorPanel.on_button_pressed` | `PatchEditorPanel.action_toggle_raw_target` | s19_app/tui/screens_directionb/patch_editor/panel.py:1879 |
| `PatchEditorPanel.refresh_entries` | `EntriesMixin.refresh_entries` | s19_app/tui/screens_directionb/patch_editor/panel.py:3528 |
| `PatchEditorPanel.refresh_entries` | `PatchEditorPanel._refresh_drawer_breadcrumb` | s19_app/tui/screens_directionb/patch_editor/panel.py:3562 |
| `PatchEditorPanel.refresh_entries` | `PatchEditorPanel._refresh_pipeline_hints` | s19_app/tui/screens_directionb/patch_editor/panel.py:3563 |
| `PatchEditorPanel.refresh_entries` | `PatchEditorPanel._sync_funnel_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:3017, s19_app/tui/screens_directionb/patch_editor/panel.py:3052, s19_app/tui/screens_directionb/patch_editor/panel.py:3549 |
| `PatchEditorPanel.refresh_entries` | `PatchEditorPanel._sync_whole_bytes_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:3016, s19_app/tui/screens_directionb/patch_editor/panel.py:3051 |
| `PatchEditorPanel.refresh_entries` | `PatchEditorPanel._sync_workbench_layout` | s19_app/tui/screens_directionb/patch_editor/panel.py:3018, s19_app/tui/screens_directionb/patch_editor/panel.py:3053 |
| `StagingSheet._paint_v2_pane` | `StagingSheet._sync_action_buttons` | s19_app/tui/screens_directionb/patch_editor/sheet.py:1038 |
| `StagingSheet._paint_v2_pane` | `_matrix_scrub` | s19_app/tui/screens_directionb/patch_editor/sheet.py:1028, s19_app/tui/screens_directionb/patch_editor/sheet.py:928, s19_app/tui/screens_directionb/patch_editor/sheet.py:929 |
| `StagingSheet._paint_v2_pane` | `render_diff_matrix` | s19_app/tui/screens_directionb/patch_editor/sheet.py:967 |
| `StagingSheet.on_resize` | `StagingSheet._paint_v2_pane` | s19_app/tui/screens_directionb/patch_editor/sheet.py:845, s19_app/tui/screens_directionb/patch_editor/sheet.py:878 |
| `StagingSheet.on_resize` | `_v2_columns` | s19_app/tui/patch_four_base.py:1708, s19_app/tui/patch_four_base.py:1717 |
| `StagingSheet.on_resize` | `fit_v2_widths` | s19_app/tui/screens_directionb/patch_editor/sheet.py:849 |
| `StagingSheet.on_resize` | `v2_row_line` | s19_app/tui/screens_directionb/patch_editor/sheet.py:861 |
| `_scrub_breadcrumb_symbol` | `_matrix_scrub` | s19_app/tui/screens_directionb/patch_editor/panel.py:81 |
| `render_diff_matrix` | `_matrix_scrub` | s19_app/tui/patch_four_base.py:1480, s19_app/tui/patch_four_base.py:1481, s19_app/tui/patch_four_base.py:1482, s19_app/tui/patch_four_base.py:1483, s19_app/tui/patch_four_base.py:1486, s19_app/tui/patch_four_base.py:1488, s19_app/tui/patch_four_base.py:1491, s19_app/tui/patch_four_base.py:1493, s19_app/tui/patch_four_base.py:1495, s19_app/tui/patch_four_base.py:1499, s19_app/tui/patch_four_base.py:1500, s19_app/tui/patch_four_base.py:1501, s19_app/tui/patch_four_base.py:1533 |
| `v2_row_line` | `_v2_columns` | s19_app/tui/patch_four_base.py:1771 |

Top-level sites (no marked node above them):

- `EntriesMixin._render_before_after_card`: s19_app/tui/screens_directionb/patch_editor/entries.py:228
- `FunnelPane._sync_layout_chrome`: s19_app/tui/screens_directionb/patch_editor/panel.py:1036, s19_app/tui/screens_directionb/patch_editor/panel.py:489, s19_app/tui/screens_directionb/patch_editor/panel.py:742, s19_app/tui/screens_directionb/patch_editor/panel.py:766, s19_app/tui/screens_directionb/patch_editor/panel.py:816, s19_app/tui/screens_directionb/patch_editor/panel.py:967, s19_app/tui/screens_directionb/patch_editor/panel.py:989
- `FunnelPane.on_resize`: s19_app/tui/app/shared.py:645
- `LayoutMixin.compose`: s19_app/tui/screens_directionb/patch_editor/panel.py:1812
- `PatchEditorPanel._refresh_dirty_indicator`: s19_app/tui/screens_directionb/patch_editor/panel.py:3680, s19_app/tui/screens_directionb/patch_editor/panel.py:3700
- `PatchEditorPanel._sync_funnel_button`: s19_app/tui/screens_directionb/patch_editor/panel.py:2797
- `PatchEditorPanel._sync_json_control_labels`: s19_app/tui/screens_directionb/patch_editor/panel.py:3745
- `PatchEditorPanel._sync_responsive_chrome`: s19_app/tui/screens_directionb/patch_editor/panel.py:3749
- `PatchEditorPanel.action_toggle_funnel_studio`: s19_app/tui/screens_directionb/patch_editor/panel.py:3264
- `PatchEditorPanel.check_action`: s19_app/tui/app/core.py:1052, s19_app/tui/app/navigation.py:1876, s19_app/tui/segment_split_view.py:1812, s19_app/tui/window_help.py:1531, s19_app/tui/window_help.py:1542
- `PatchEditorPanel.refresh_entries`: s19_app/tui/app/loaded_state.py:719, s19_app/tui/app/patch.py:1309, s19_app/tui/app/patch.py:2368, s19_app/tui/app/patch.py:373, s19_app/tui/app/patch.py:544, s19_app/tui/app/project_load.py:1058, s19_app/tui/screens_directionb/patch_editor/panel.py:3740
- `StagingSheet.on_resize`: s19_app/tui/app/shared.py:645
- `_InspectorPane.on_resize`: s19_app/tui/app/shared.py:645
- `fit_v2_widths`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:186, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:343

## Input in graph, not a parameter in code

- `s19_app/tui/screens_directionb/patch_editor/sheet.py:880` — graph input `state` not a parameter of `StagingSheet._paint_v2_pane`

## Parameter in code, not an input in graph

- `s19_app/tui/patch_four_base.py:1414` — parameter `text: str` not in graph
- `s19_app/tui/patch_four_base.py:1461` — parameter `pair: FourBasePair` not in graph
- `s19_app/tui/patch_four_base.py:1461` — parameter `pane_width: int` not in graph
- `s19_app/tui/patch_four_base.py:1461` — parameter `base_error: Optional[str]` not in graph
- `s19_app/tui/patch_four_base.py:1461` — parameter `error_base: Optional[str]` not in graph
- `s19_app/tui/patch_four_base.py:1461` — parameter `hex_label: str` not in graph
- `s19_app/tui/patch_four_base.py:1722` — parameter `row: SheetRow` not in graph
- `s19_app/tui/patch_four_base.py:1722` — parameter `widths: SheetWidths` not in graph
- `s19_app/tui/patch_four_base.py:1722` — parameter `selected: bool` not in graph
- `s19_app/tui/patch_four_base.py:1722` — parameter `pending: Optional[str]` not in graph
- `s19_app/tui/patch_four_base.py:1722` — parameter `preview: Optional[Preview]` not in graph
- `s19_app/tui/patch_four_base.py:1722` — parameter `state: object` not in graph
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:880` — parameter `row: None` not in graph
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:880` — parameter `preview: None` not in graph
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:1040` — parameter `pane_w: int` not in graph
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:1040` — parameter `pair: None` not in graph
- `s19_app/tui/screens_directionb/patch_editor/panel.py:61` — parameter `raw: object` not in graph
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3756` — parameter `chip_id: str` not in graph
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3175` — parameter `action: str` not in graph
- `s19_app/tui/screens_directionb/patch_editor/entries.py:117` — parameter `rows: Sequence[object]` not in graph
- `s19_app/tui/screens_directionb/patch_editor/entries.py:117` — parameter `mem_map: Union[Mapping[int, int], None, _Unset]` not in graph
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3509` — parameter `rows: Sequence[object]` not in graph
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3509` — parameter `mem_map: Union[Mapping[int, int], None, _Unset]` not in graph
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3509` — parameter `document: object` not in graph

## Input type mismatch

- `s19_app/tui/patch_four_base.py:1414` — `max_cells`: graph `str text, int` vs code `int`
- `s19_app/tui/patch_four_base.py:1461` — `phys_label`: graph `FourBasePair pair, int pane_width, Optional[str] base_error, Optional[str] error_base, str hex_label, str` vs code `str`
- `s19_app/tui/patch_four_base.py:1722` — `odd`: graph `SheetRow row, SheetWidths widths, bool selected, Optional[str] pending, Optional[Preview] preview, object state, bool` vs code `bool`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:450` — `event`: graph `StagingSheet self, events.Resize` vs code `events.Resize`
- `s19_app/tui/screens_directionb/patch_editor/layout.py:852` — `event`: graph `_InspectorPane self, events.Resize` vs code `events.Resize`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:61` — `max_cells`: graph `object raw, int` vs code `int`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:2343` — `narrow`: graph `PatchEditorPanel self, bool` vs code `bool`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3756` — `rehome_to_sheet`: graph `PatchEditorPanel self, str chip_id, bool` vs code `bool`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3100` — `from_button`: graph `PatchEditorPanel self, bool` vs code `bool`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3131` — `from_button`: graph `PatchEditorPanel self, bool` vs code `bool`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3175` — `parameters`: graph `PatchEditorPanel self, str action, tuple` vs code `tuple[object, ...]`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:2335` — `event`: graph `PatchEditorPanel self, events.Click` vs code `events.Click`
- `s19_app/tui/screens_directionb/patch_editor/entries.py:334` — `index`: graph `EntriesMixin self, Optional[int]` vs code `Optional[int]`
- `s19_app/tui/screens_directionb/patch_editor/entries.py:117` — `document`: graph `EntriesMixin self, Sequence rows, object mem_map, object` vs code `Union['PatchDocumentView', _Unset]`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:492` — `event`: graph `FunnelPane self, events.Resize` vs code `events.Resize`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:1857` — `event`: graph `PatchEditorPanel self, Button.Pressed` vs code `Button.Pressed`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3509` — `sheet`: graph `PatchEditorPanel self, Sequence rows, object mem_map, object document, bool` vs code `bool`

## Default value mismatch

- `s19_app/tui/patch_four_base.py:1414` — `max_cells`: graph no default vs code default `128`
- `s19_app/tui/patch_four_base.py:1461` — `phys_label`: graph no default vs code default `'Phys'`
- `s19_app/tui/patch_four_base.py:1722` — `odd`: graph no default vs code default `False`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:61` — `max_cells`: graph no default vs code default `40`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3756` — `rehome_to_sheet`: graph no default vs code default `False`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3100` — `from_button`: graph no default vs code default `False`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3131` — `from_button`: graph no default vs code default `False`
- `s19_app/tui/screens_directionb/patch_editor/entries.py:334` — `index`: graph no default vs code default `None`
- `s19_app/tui/screens_directionb/patch_editor/entries.py:117` — `document`: graph no default vs code default `_UNSET`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3509` — `sheet`: graph no default vs code default `True`

## Output type mismatch

- `s19_app/tui/app/compose_screens.py:500` — graph `WindowSection` vs code `Container`

## Info: parameter unannotated in code (use `--strict-types` to enforce)

- `s19_app/tui/screens_directionb/patch_editor/sheet.py:1040` — `row` has no annotation (graph: `StagingSheet self, int pane_w, FourBasePair pair, SheetRow`)
- `s19_app/tui/screens_directionb/patch_editor/panel.py:2329` — `event` has no annotation (graph: `PatchEditorPanel self, StagingSheet.SelectionChanged`)
