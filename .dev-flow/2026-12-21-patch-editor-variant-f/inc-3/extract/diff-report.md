# Code-Wire extractor report

- Marks found: 37
- Graph nodes parsed: 37
- Real calls between marked nodes: 47
- Findings: 47 (47 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 81
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Input in graph, not a parameter in code | 1 |
| Parameter in code, not an input in graph | 21 |
| Input type mismatch | 14 |
| Parameter unannotated in code (cannot compare) | 2 |
| Default value mismatch | 9 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `EntriesMixin._render_before_after_card` | `EntriesMixin._live_strip_bytes` | s19_app/tui/screens_directionb/patch_editor/entries.py:378 |
| `EntriesMixin.refresh_entries` | `EntriesMixin._refresh_doc_tally` | s19_app/tui/screens_directionb/patch_editor/entries.py:176 |
| `EntriesMixin.refresh_entries` | `EntriesMixin._render_before_after_card` | s19_app/tui/screens_directionb/patch_editor/entries.py:177 |
| `PatchEditorPanel._focus_active_tab_chip` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2051 |
| `PatchEditorPanel._is_workbench_drawer_or_overlay_open` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2041 |
| `PatchEditorPanel._on_breadcrumb_clicked` | `PatchEditorPanel._is_workbench_drawer_or_overlay_open` | s19_app/tui/screens_directionb/patch_editor/panel.py:2216 |
| `PatchEditorPanel._on_breadcrumb_clicked` | `PatchEditorPanel._show_tab` | s19_app/tui/screens_directionb/patch_editor/panel.py:2217 |
| `PatchEditorPanel._on_inspector_resized` | `PatchEditorPanel._is_workbench_drawer_or_overlay_open` | s19_app/tui/screens_directionb/patch_editor/panel.py:2198, s19_app/tui/screens_directionb/patch_editor/panel.py:2202 |
| `PatchEditorPanel._on_inspector_resized` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2196 |
| `PatchEditorPanel._on_inspector_resized` | `PatchEditorPanel._refresh_drawer_breadcrumb` | s19_app/tui/screens_directionb/patch_editor/panel.py:2201 |
| `PatchEditorPanel._on_staging_sheet_selection_changed` | `PatchEditorPanel._refresh_drawer_breadcrumb` | s19_app/tui/screens_directionb/patch_editor/panel.py:2209 |
| `PatchEditorPanel._refresh_drawer_breadcrumb` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2067 |
| `PatchEditorPanel._refresh_drawer_breadcrumb` | `PatchEditorPanel._viewport_size` | s19_app/tui/screens_directionb/patch_editor/panel.py:2078 |
| `PatchEditorPanel._refresh_drawer_breadcrumb` | `_scrub_breadcrumb_symbol` | s19_app/tui/screens_directionb/patch_editor/panel.py:2099 |
| `PatchEditorPanel._show_tab` | `PatchEditorPanel._sync_workbench_layout` | s19_app/tui/screens_directionb/patch_editor/panel.py:3662 |
| `PatchEditorPanel._sync_json_control_labels` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2115 |
| `PatchEditorPanel._sync_responsive_chrome` | `PatchEditorPanel._apply_narrow_filter_styles` | s19_app/tui/screens_directionb/patch_editor/panel.py:2008 |
| `PatchEditorPanel._sync_responsive_chrome` | `PatchEditorPanel._sync_workbench_layout` | s19_app/tui/screens_directionb/patch_editor/panel.py:2010 |
| `PatchEditorPanel._sync_workbench_layout` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2140 |
| `PatchEditorPanel._sync_workbench_layout` | `PatchEditorPanel._refresh_drawer_breadcrumb` | s19_app/tui/screens_directionb/patch_editor/panel.py:2172 |
| `PatchEditorPanel._sync_workbench_layout` | `PatchEditorPanel._sync_funnel_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:2170 |
| `PatchEditorPanel._sync_workbench_layout` | `PatchEditorPanel._sync_json_control_labels` | s19_app/tui/screens_directionb/patch_editor/panel.py:2171 |
| `PatchEditorPanel._sync_workbench_layout` | `PatchEditorPanel._sync_whole_bytes_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:2169 |
| `PatchEditorPanel._sync_workbench_layout` | `PatchEditorPanel._viewport_size` | s19_app/tui/screens_directionb/patch_editor/panel.py:2142 |
| `PatchEditorPanel._viewport_size` | `PatchEditorPanel._panel_mounted` | s19_app/tui/screens_directionb/patch_editor/panel.py:2024 |
| `PatchEditorPanel.action_close_raw_target_if_open` | `PatchEditorPanel._is_workbench_drawer_or_overlay_open` | s19_app/tui/screens_directionb/patch_editor/panel.py:3069, s19_app/tui/screens_directionb/patch_editor/panel.py:3076, s19_app/tui/screens_directionb/patch_editor/panel.py:3087 |
| `PatchEditorPanel.action_close_raw_target_if_open` | `PatchEditorPanel._show_tab` | s19_app/tui/screens_directionb/patch_editor/panel.py:3070, s19_app/tui/screens_directionb/patch_editor/panel.py:3088 |
| `PatchEditorPanel.action_close_raw_target_if_open` | `PatchEditorPanel._sync_funnel_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:2892, s19_app/tui/screens_directionb/patch_editor/panel.py:2927 |
| `PatchEditorPanel.action_close_raw_target_if_open` | `PatchEditorPanel._sync_whole_bytes_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:2891, s19_app/tui/screens_directionb/patch_editor/panel.py:2926 |
| `PatchEditorPanel.action_close_raw_target_if_open` | `PatchEditorPanel._sync_workbench_layout` | s19_app/tui/screens_directionb/patch_editor/panel.py:2893, s19_app/tui/screens_directionb/patch_editor/panel.py:2928 |
| `PatchEditorPanel.action_close_raw_target_if_open` | `PatchEditorPanel.action_toggle_funnel_studio` | s19_app/tui/screens_directionb/patch_editor/panel.py:3073 |
| `PatchEditorPanel.action_toggle_funnel_studio` | `PatchEditorPanel._show_tab` | s19_app/tui/screens_directionb/patch_editor/panel.py:2984 |
| `PatchEditorPanel.action_toggle_funnel_studio` | `PatchEditorPanel._sync_funnel_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:2892, s19_app/tui/screens_directionb/patch_editor/panel.py:2927 |
| `PatchEditorPanel.action_toggle_funnel_studio` | `PatchEditorPanel._sync_whole_bytes_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:2891, s19_app/tui/screens_directionb/patch_editor/panel.py:2926 |
| `PatchEditorPanel.action_toggle_funnel_studio` | `PatchEditorPanel._sync_workbench_layout` | s19_app/tui/screens_directionb/patch_editor/panel.py:2893, s19_app/tui/screens_directionb/patch_editor/panel.py:2928 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._show_tab` | s19_app/tui/screens_directionb/patch_editor/panel.py:3019 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._sync_funnel_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:2892, s19_app/tui/screens_directionb/patch_editor/panel.py:2927 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._sync_whole_bytes_button` | s19_app/tui/screens_directionb/patch_editor/panel.py:2891, s19_app/tui/screens_directionb/patch_editor/panel.py:2926 |
| `PatchEditorPanel.action_toggle_raw_target` | `PatchEditorPanel._sync_workbench_layout` | s19_app/tui/screens_directionb/patch_editor/panel.py:2893, s19_app/tui/screens_directionb/patch_editor/panel.py:2928 |
| `PatchEditorPanel.check_action` | `PatchEditorPanel._is_workbench_drawer_or_overlay_open` | s19_app/tui/screens_directionb/patch_editor/panel.py:3059 |
| `StagingSheet._paint_v2_pane` | `StagingSheet._sync_action_buttons` | s19_app/tui/screens_directionb/patch_editor/sheet.py:1038 |
| `StagingSheet._paint_v2_pane` | `_matrix_scrub` | s19_app/tui/screens_directionb/patch_editor/sheet.py:1028, s19_app/tui/screens_directionb/patch_editor/sheet.py:928, s19_app/tui/screens_directionb/patch_editor/sheet.py:929 |
| `StagingSheet._paint_v2_pane` | `render_diff_matrix` | s19_app/tui/screens_directionb/patch_editor/sheet.py:967 |
| `StagingSheet.on_resize` | `StagingSheet._paint_v2_pane` | s19_app/tui/screens_directionb/patch_editor/sheet.py:845, s19_app/tui/screens_directionb/patch_editor/sheet.py:878 |
| `_scrub_breadcrumb_symbol` | `_matrix_scrub` | s19_app/tui/screens_directionb/patch_editor/panel.py:81 |
| `render_diff_matrix` | `_matrix_scrub` | s19_app/tui/patch_four_base.py:1480, s19_app/tui/patch_four_base.py:1481, s19_app/tui/patch_four_base.py:1482, s19_app/tui/patch_four_base.py:1483, s19_app/tui/patch_four_base.py:1486, s19_app/tui/patch_four_base.py:1488, s19_app/tui/patch_four_base.py:1491, s19_app/tui/patch_four_base.py:1493, s19_app/tui/patch_four_base.py:1495, s19_app/tui/patch_four_base.py:1499, s19_app/tui/patch_four_base.py:1500, s19_app/tui/patch_four_base.py:1501, s19_app/tui/patch_four_base.py:1533 |
| `v2_row_line` | `_v2_columns` | s19_app/tui/patch_four_base.py:1771 |

Top-level sites (no marked node above them):

- `EntriesMixin._render_before_after_card`: s19_app/tui/screens_directionb/patch_editor/entries.py:228
- `EntriesMixin.refresh_entries`: s19_app/tui/app/loaded_state.py:719, s19_app/tui/app/patch.py:1309, s19_app/tui/app/patch.py:2368, s19_app/tui/app/patch.py:373, s19_app/tui/app/patch.py:544, s19_app/tui/app/project_load.py:1058, s19_app/tui/screens_directionb/patch_editor/panel.py:3402
- `LayoutMixin.compose`: s19_app/tui/screens_directionb/patch_editor/panel.py:1765
- `PatchEditorPanel._refresh_drawer_breadcrumb`: s19_app/tui/screens_directionb/patch_editor/panel.py:3436
- `PatchEditorPanel._sync_funnel_button`: s19_app/tui/screens_directionb/patch_editor/panel.py:2672, s19_app/tui/screens_directionb/patch_editor/panel.py:3423
- `PatchEditorPanel._sync_json_control_labels`: s19_app/tui/screens_directionb/patch_editor/panel.py:3616
- `PatchEditorPanel._sync_responsive_chrome`: s19_app/tui/screens_directionb/patch_editor/panel.py:3620
- `PatchEditorPanel.action_toggle_funnel_studio`: s19_app/tui/screens_directionb/patch_editor/panel.py:1832, s19_app/tui/screens_directionb/patch_editor/panel.py:3139
- `PatchEditorPanel.action_toggle_raw_target`: s19_app/tui/screens_directionb/patch_editor/panel.py:1828
- `PatchEditorPanel.check_action`: s19_app/tui/app/core.py:1052, s19_app/tui/app/navigation.py:1876, s19_app/tui/segment_split_view.py:1812, s19_app/tui/window_help.py:1531, s19_app/tui/window_help.py:1542
- `StagingSheet.compose`: s19_app/tui/screens_directionb/patch_editor/panel.py:1765
- `StagingSheet.on_resize`: s19_app/tui/app/shared.py:645
- `_InspectorPane.on_resize`: s19_app/tui/app/shared.py:645
- `_v2_columns`: s19_app/tui/patch_four_base.py:1708, s19_app/tui/patch_four_base.py:1717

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
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3627` — parameter `chip_id: str` not in graph
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3050` — parameter `action: str` not in graph
- `s19_app/tui/screens_directionb/patch_editor/entries.py:117` — parameter `rows: Sequence[object]` not in graph
- `s19_app/tui/screens_directionb/patch_editor/entries.py:117` — parameter `mem_map: Union[Mapping[int, int], None, _Unset]` not in graph

## Input type mismatch

- `s19_app/tui/patch_four_base.py:1414` — `max_cells`: graph `str text, int` vs code `int`
- `s19_app/tui/patch_four_base.py:1461` — `phys_label`: graph `FourBasePair pair, int pane_width, Optional[str] base_error, Optional[str] error_base, str hex_label, str` vs code `str`
- `s19_app/tui/patch_four_base.py:1722` — `odd`: graph `SheetRow row, SheetWidths widths, bool selected, Optional[str] pending, Optional[Preview] preview, object state, bool` vs code `bool`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:450` — `event`: graph `StagingSheet self, events.Resize` vs code `events.Resize`
- `s19_app/tui/screens_directionb/patch_editor/layout.py:852` — `event`: graph `_InspectorPane self, events.Resize` vs code `events.Resize`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:61` — `max_cells`: graph `object raw, int` vs code `int`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:2219` — `narrow`: graph `PatchEditorPanel self, bool` vs code `bool`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3627` — `rehome_to_sheet`: graph `PatchEditorPanel self, str chip_id, bool` vs code `bool`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:2975` — `from_button`: graph `PatchEditorPanel self, bool` vs code `bool`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3006` — `from_button`: graph `PatchEditorPanel self, bool` vs code `bool`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3050` — `parameters`: graph `PatchEditorPanel self, str action, tuple` vs code `tuple[object, ...]`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:2211` — `event`: graph `PatchEditorPanel self, events.Click` vs code `events.Click`
- `s19_app/tui/screens_directionb/patch_editor/entries.py:334` — `index`: graph `EntriesMixin self, Optional[int]` vs code `Optional[int]`
- `s19_app/tui/screens_directionb/patch_editor/entries.py:117` — `document`: graph `EntriesMixin self, Sequence rows, object mem_map, object` vs code `Union['PatchDocumentView', _Unset]`

## Parameter unannotated in code (cannot compare)

- `s19_app/tui/screens_directionb/patch_editor/sheet.py:1040` — `row` has no annotation (graph: `StagingSheet self, int pane_w, FourBasePair pair, SheetRow`)
- `s19_app/tui/screens_directionb/patch_editor/panel.py:2205` — `event` has no annotation (graph: `PatchEditorPanel self, StagingSheet.SelectionChanged`)

## Default value mismatch

- `s19_app/tui/patch_four_base.py:1414` — `max_cells`: graph no default vs code default `128`
- `s19_app/tui/patch_four_base.py:1461` — `phys_label`: graph no default vs code default `'Phys'`
- `s19_app/tui/patch_four_base.py:1722` — `odd`: graph no default vs code default `False`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:61` — `max_cells`: graph no default vs code default `40`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3627` — `rehome_to_sheet`: graph no default vs code default `False`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:2975` — `from_button`: graph no default vs code default `False`
- `s19_app/tui/screens_directionb/patch_editor/panel.py:3006` — `from_button`: graph no default vs code default `False`
- `s19_app/tui/screens_directionb/patch_editor/entries.py:334` — `index`: graph no default vs code default `None`
- `s19_app/tui/screens_directionb/patch_editor/entries.py:117` — `document`: graph no default vs code default `_UNSET`
