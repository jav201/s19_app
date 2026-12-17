# Code-Wire extractor report

- Marks found: 33
- Graph nodes parsed: 33
- Real calls between marked nodes: 48
- Findings: 35 (34 drift, 1 info)
- Ambiguous call resolutions (a name matched several defs): 25
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Input type mismatch | 1 |
| Default value mismatch | 21 |
| Output type mismatch | 12 |
| Info: nodes replaced by a later graph (`--layered`) | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `A2LPickerModal.compose` | `sanitize_query_label` | s19_app/folio_plugin/widgets.py:1731, s19_app/folio_plugin/widgets.py:1826 |
| `FlashHeatmapBar.update_heatmap` | `render_heatmap_text` | s19_app/folio_plugin/widgets.py:1047 |
| `NotationCheatStrip.compose_strip` | `inline_notation_strip` | s19_app/folio_plugin/widgets.py:1276 |
| `NotationGuideModal.compose` | `build_notation_guide` | s19_app/folio_plugin/widgets.py:546 |
| `S19FolioPlugin.matches` | `is_supported_image_path` | s19_app/folio_plugin/__init__.py:118 |
| `S19FolioPlugin.open_screen` | `is_supported_image_path` | s19_app/folio_plugin/__init__.py:206 |
| `S19FolioPlugin.open_screen` | `resolve_palette` | s19_app/folio_plugin/screen.py:397 |
| `S19FolioPlugin.render_dossier` | `render_dossier_for_path` | s19_app/folio_plugin/__init__.py:160 |
| `S19InspectorScreen.action_cycle_radius` | `extract_nearby_region` | s19_app/folio_plugin/screen.py:1673, s19_app/folio_plugin/screen.py:1695 |
| `S19InspectorScreen.action_cycle_radius` | `render_nearby_card_text` | s19_app/folio_plugin/screen.py:1796, s19_app/folio_plugin/screen.py:1848 |
| `S19InspectorScreen.action_cycle_radius` | `sanitize_query_label` | s19_app/folio_plugin/screen.py:2055, s19_app/folio_plugin/screen.py:2068, s19_app/folio_plugin/screen.py:2093, s19_app/folio_plugin/screen.py:2106 |
| `S19InspectorScreen.action_open_a2l_picker` | `discover_sibling_a2l_files` | s19_app/folio_plugin/screen.py:1146 |
| `S19InspectorScreen.action_open_a2l_picker` | `resolve_palette` | s19_app/folio_plugin/widgets.py:1722 |
| `S19InspectorScreen.action_run_query` | `FlashHeatmapBar.update_heatmap` | s19_app/folio_plugin/screen.py:1604 |
| `S19InspectorScreen.action_run_query` | `extract_nearby_region` | s19_app/folio_plugin/screen.py:1573 |
| `S19InspectorScreen.action_run_query` | `parse_query_lines` | s19_app/folio_plugin/screen.py:1557 |
| `S19InspectorScreen.action_run_query` | `render_nearby_card_text` | s19_app/folio_plugin/screen.py:1796, s19_app/folio_plugin/screen.py:1848 |
| `S19InspectorScreen.action_run_query` | `run_query_list` | s19_app/folio_plugin/screen.py:1561 |
| `S19InspectorScreen.action_run_query` | `sanitize_query_label` | s19_app/folio_plugin/screen.py:1627, s19_app/folio_plugin/screen.py:1637, s19_app/folio_plugin/screen.py:1642, s19_app/folio_plugin/screen.py:1647, s19_app/folio_plugin/screen.py:2055, s19_app/folio_plugin/screen.py:2068, s19_app/folio_plugin/screen.py:2093, s19_app/folio_plugin/screen.py:2106 |
| `S19InspectorScreen.action_show_guide` | `resolve_palette` | s19_app/folio_plugin/widgets.py:1440 |
| `S19InspectorScreen.on_mount` | `FlashHeatmapBar.update_heatmap` | s19_app/folio_plugin/screen.py:1291, s19_app/folio_plugin/screen.py:1337, s19_app/folio_plugin/screen.py:687 |
| `S19InspectorScreen.on_mount` | `NotationCheatStrip.compose_strip` | s19_app/folio_plugin/screen.py:683 |
| `S19InspectorScreen.on_mount` | `S19InspectorScreen.action_run_query` | s19_app/folio_plugin/screen.py:1360, s19_app/folio_plugin/screen.py:1493 |
| `S19InspectorScreen.on_mount` | `build_heatmap_bins` | s19_app/folio_plugin/screen.py:1246 |
| `S19InspectorScreen.on_mount` | `discover_sibling_a2l_files` | s19_app/folio_plugin/screen.py:1243 |
| `S19InspectorScreen.on_mount` | `load_a2l_index` | s19_app/folio_plugin/screen.py:1433 |
| `S19InspectorScreen.on_mount` | `load_image_snapshot` | s19_app/folio_plugin/screen.py:1229 |
| `S19InspectorScreen.on_mount` | `sanitize_query_label` | s19_app/folio_plugin/screen.py:1232, s19_app/folio_plugin/screen.py:1280, s19_app/folio_plugin/screen.py:1436, s19_app/folio_plugin/screen.py:1465, s19_app/folio_plugin/screen.py:1946, s19_app/folio_plugin/screen.py:92 |
| `check_regex_safety` | `sanitize_query_label` | s19_app/folio_plugin/query.py:555, s19_app/folio_plugin/query.py:569 |
| `extract_nearby_region` | `sanitize_query_label` | s19_app/folio_plugin/engine.py:1174 |
| `extract_top_ascii` | `sanitize_query_label` | s19_app/folio_plugin/engine.py:1137 |
| `load_a2l_index` | `sanitize_query_label` | s19_app/folio_plugin/engine.py:1007, s19_app/folio_plugin/engine.py:1013, s19_app/folio_plugin/engine.py:1027, s19_app/folio_plugin/engine.py:1030, s19_app/folio_plugin/engine.py:1035, s19_app/folio_plugin/engine.py:1041, s19_app/folio_plugin/engine.py:1042, s19_app/folio_plugin/engine.py:1052, s19_app/folio_plugin/engine.py:384, s19_app/folio_plugin/engine.py:398, s19_app/folio_plugin/engine.py:406, s19_app/folio_plugin/engine.py:414, s19_app/folio_plugin/engine.py:423, s19_app/folio_plugin/engine.py:431, s19_app/folio_plugin/engine.py:439, s19_app/folio_plugin/engine.py:459, s19_app/folio_plugin/engine.py:466, s19_app/folio_plugin/engine.py:478, s19_app/folio_plugin/engine.py:488, s19_app/folio_plugin/engine.py:500, s19_app/folio_plugin/engine.py:521, s19_app/folio_plugin/engine.py:975 |
| `load_image_snapshot` | `sanitize_query_label` | s19_app/folio_plugin/engine.py:384, s19_app/folio_plugin/engine.py:398, s19_app/folio_plugin/engine.py:406, s19_app/folio_plugin/engine.py:414, s19_app/folio_plugin/engine.py:423, s19_app/folio_plugin/engine.py:431, s19_app/folio_plugin/engine.py:439, s19_app/folio_plugin/engine.py:459, s19_app/folio_plugin/engine.py:466, s19_app/folio_plugin/engine.py:478, s19_app/folio_plugin/engine.py:488, s19_app/folio_plugin/engine.py:500, s19_app/folio_plugin/engine.py:521, s19_app/folio_plugin/engine.py:563, s19_app/folio_plugin/engine.py:797, s19_app/folio_plugin/engine.py:830 |
| `parse_query_lines` | `check_regex_safety` | s19_app/folio_plugin/query.py:713 |
| `parse_query_lines` | `sanitize_query_label` | s19_app/folio_plugin/query.py:586, s19_app/folio_plugin/query.py:588, s19_app/folio_plugin/query.py:589, s19_app/folio_plugin/query.py:591, s19_app/folio_plugin/query.py:608, s19_app/folio_plugin/query.py:618, s19_app/folio_plugin/query.py:624, s19_app/folio_plugin/query.py:639, s19_app/folio_plugin/query.py:687, s19_app/folio_plugin/query.py:705, s19_app/folio_plugin/query.py:733, s19_app/folio_plugin/query.py:768, s19_app/folio_plugin/query.py:795, s19_app/folio_plugin/query.py:811, s19_app/folio_plugin/query.py:839, s19_app/folio_plugin/query.py:855, s19_app/folio_plugin/query.py:872 |
| `render_compact_dossier` | `extract_top_ascii` | s19_app/folio_plugin/dossier.py:937 |
| `render_compact_dossier` | `resolve_palette` | s19_app/folio_plugin/dossier.py:842 |
| `render_compact_dossier` | `sanitize_query_label` | s19_app/folio_plugin/dossier.py:846, s19_app/folio_plugin/dossier.py:918, s19_app/folio_plugin/dossier.py:944 |
| `render_dossier_for_path` | `is_supported_image_path` | s19_app/folio_plugin/dossier.py:1021 |
| `render_dossier_for_path` | `load_image_snapshot` | s19_app/folio_plugin/dossier.py:1034 |
| `render_dossier_for_path` | `render_compact_dossier` | s19_app/folio_plugin/dossier.py:1045 |
| `render_dossier_for_path` | `resolve_palette` | s19_app/folio_plugin/dossier.py:1047 |
| `render_dossier_for_path` | `sanitize_query_label` | s19_app/folio_plugin/dossier.py:1037, s19_app/folio_plugin/dossier.py:1062, s19_app/folio_plugin/dossier.py:1101 |
| `render_heatmap_text` | `resolve_palette` | s19_app/folio_plugin/widgets.py:721 |
| `render_nearby_card_text` | `resolve_palette` | s19_app/folio_plugin/widgets.py:821 |
| `render_nearby_card_text` | `sanitize_query_label` | s19_app/folio_plugin/widgets.py:378, s19_app/folio_plugin/widgets.py:381, s19_app/folio_plugin/widgets.py:394, s19_app/folio_plugin/widgets.py:454, s19_app/folio_plugin/widgets.py:455, s19_app/folio_plugin/widgets.py:456, s19_app/folio_plugin/widgets.py:457, s19_app/folio_plugin/widgets.py:458 |
| `run_query_list` | `build_heatmap_bins` | s19_app/folio_plugin/engine.py:2285 |
| `run_query_list` | `sanitize_query_label` | s19_app/folio_plugin/engine.py:1174, s19_app/folio_plugin/engine.py:1880, s19_app/folio_plugin/engine.py:1890, s19_app/folio_plugin/engine.py:1894, s19_app/folio_plugin/engine.py:2090, s19_app/folio_plugin/engine.py:2092, s19_app/folio_plugin/engine.py:2218, s19_app/folio_plugin/engine.py:2219, s19_app/folio_plugin/engine.py:2232 |

Top-level sites (no marked node above them):

- `NotationCheatStrip.compose_strip`: s19_app/folio_plugin/widgets.py:1240, s19_app/folio_plugin/widgets.py:1331
- `S19InspectorScreen.action_close_inspector`: s19_app/folio_plugin/screen.py:842
- `S19InspectorScreen.action_cycle_radius`: s19_app/folio_plugin/screen.py:833
- `S19InspectorScreen.action_open_a2l_picker`: s19_app/folio_plugin/screen.py:836
- `S19InspectorScreen.action_run_query`: s19_app/folio_plugin/screen.py:1531, s19_app/folio_plugin/screen.py:830, s19_app/folio_plugin/screen.py:873
- `S19InspectorScreen.action_show_guide`: s19_app/folio_plugin/screen.py:839
- `extract_nearby_region`: s19_app/folio_plugin/screen.py:1821
- `render_heatmap_text`: s19_app/folio_plugin/widgets.py:1031
- `render_nearby_card_text`: s19_app/folio_plugin/screen.py:793
- `resolve_palette`: s19_app/folio_plugin/widgets.py:1026, s19_app/folio_plugin/widgets.py:1239
- `sanitize_query_label`: s19_app/folio_plugin/widgets.py:1751

## Input type mismatch

- `s19_app/folio_plugin/widgets.py:939` — `event`: graph `Key` vs code `events.Key`

## Default value mismatch

- `s19_app/folio_plugin/query.py:246` — `max_len`: graph no default vs code default `MAX_LABEL_LEN`
- `s19_app/folio_plugin/engine.py:734` — `max_bytes`: graph no default vs code default `MAX_IMAGE_FILE_BYTES`
- `s19_app/folio_plugin/engine.py:875` — `max_bytes`: graph no default vs code default `MAX_A2L_FILE_BYTES`
- `s19_app/folio_plugin/engine.py:1072` — `min_len`: graph no default vs code default `4`
- `s19_app/folio_plugin/engine.py:1072` — `limit`: graph no default vs code default `8`
- `s19_app/folio_plugin/engine.py:1239` — `target_len`: graph no default vs code default `1`
- `s19_app/folio_plugin/engine.py:1239` — `radius`: graph no default vs code default `DEFAULT_NEARBY_RADIUS`
- `s19_app/folio_plugin/engine.py:1239` — `rule_line`: graph no default vs code default `0`
- `s19_app/folio_plugin/engine.py:1239` — `source_kind`: graph no default vs code default `'addr'`
- `s19_app/folio_plugin/engine.py:1239` — `label`: graph no default vs code default `''`
- `s19_app/folio_plugin/engine.py:1239` — `a2l_symbol`: graph no default vs code default `None`
- `s19_app/folio_plugin/engine.py:1318` — `hits`: graph no default vs code default `()`
- `s19_app/folio_plugin/engine.py:1318` — `pinned_addresses`: graph no default vs code default `()`
- `s19_app/folio_plugin/engine.py:1318` — `width`: graph no default vs code default `64`
- `s19_app/folio_plugin/engine.py:2135` — `a2l_index`: graph no default vs code default `None`
- `s19_app/folio_plugin/engine.py:2135` — `radius`: graph no default vs code default `DEFAULT_NEARBY_RADIUS`
- `s19_app/folio_plugin/engine.py:2135` — `heatmap_width`: graph no default vs code default `64`
- `s19_app/folio_plugin/engine.py:2135` — `max_hits_per_rule`: graph no default vs code default `MAX_HITS_PER_RULE`
- `s19_app/folio_plugin/engine.py:2135` — `max_total_hits`: graph no default vs code default `MAX_TOTAL_HITS`
- `s19_app/folio_plugin/engine.py:2135` — `max_total_regions`: graph no default vs code default `MAX_TOTAL_NEARBY_REGIONS`
- `s19_app/folio_plugin/widgets.py:763` — `width`: graph default `72` vs code default `_DEFAULT_CARD_WIDTH`

## Output type mismatch

- `s19_app/folio_plugin/query.py:246` — graph `None` vs code `str`
- `s19_app/folio_plugin/query.py:511` — graph `None` vs code `str | None`
- `s19_app/folio_plugin/query.py:905` — graph `None` vs code `QuerySpec`
- `s19_app/folio_plugin/query.py:968` — graph `None` vs code `tuple[NotationHint, ...]`
- `s19_app/folio_plugin/query.py:997` — graph `None` vs code `str`
- `s19_app/folio_plugin/engine.py:734` — graph `None` vs code `ImageLoadResult`
- `s19_app/folio_plugin/engine.py:875` — graph `None` vs code `A2LLoadResult`
- `s19_app/folio_plugin/engine.py:1072` — graph `None` vs code `tuple[TopAsciiString, ...]`
- `s19_app/folio_plugin/engine.py:1239` — graph `None` vs code `NearbyRegion`
- `s19_app/folio_plugin/engine.py:1318` — graph `None` vs code `tuple[HeatmapBin, ...]`
- `s19_app/folio_plugin/engine.py:2135` — graph `None` vs code `QueryRunResult`
- `s19_app/folio_plugin/__init__.py:162` — graph `Optional[object]` vs code `Any`

## Info: nodes replaced by a later graph (`--layered`)

- `graphs` — 1 replaced by a later graph: `S19FolioPlugin.open_screen`
