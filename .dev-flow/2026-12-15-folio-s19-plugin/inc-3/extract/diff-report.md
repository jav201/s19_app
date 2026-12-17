# Code-Wire extractor report

- Marks found: 19
- Graph nodes parsed: 19
- Real calls between marked nodes: 19
- Findings: 32 (32 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 61
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Default value mismatch | 20 |
| Output type mismatch | 12 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `S19FolioPlugin.matches` | `is_supported_image_path` | s19_app/folio_plugin/__init__.py:114 |
| `S19FolioPlugin.render_dossier` | `render_dossier_for_path` | s19_app/folio_plugin/__init__.py:156 |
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
| `run_query_list` | `build_heatmap_bins` | s19_app/folio_plugin/engine.py:2285 |
| `run_query_list` | `sanitize_query_label` | s19_app/folio_plugin/engine.py:1174, s19_app/folio_plugin/engine.py:1880, s19_app/folio_plugin/engine.py:1890, s19_app/folio_plugin/engine.py:1894, s19_app/folio_plugin/engine.py:2090, s19_app/folio_plugin/engine.py:2092, s19_app/folio_plugin/engine.py:2218, s19_app/folio_plugin/engine.py:2219, s19_app/folio_plugin/engine.py:2232 |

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
- `s19_app/folio_plugin/__init__.py:158` — graph `Optional[object]` vs code `Any`
