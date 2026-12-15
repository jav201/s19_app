# Code-Wire extractor report

- Marks found: 20
- Graph nodes parsed: 20
- Real calls between marked nodes: 24
- Findings: 27 (26 drift, 1 info)
- Ambiguous call resolutions (a name matched several defs): 63
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Parameter unannotated in code (cannot compare) | 11 |
| Default value mismatch | 10 |
| Output type mismatch | 5 |
| Info: graph names the bare container only (loose match) | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `ArrayBenchSheet._on_secondary_base_input` | `StagingSheet._on_secondary_base_input` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:528 |
| `ArrayBenchSheet._on_secondary_base_input` | `decode_bench_base_input` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:533 |
| `ArrayBenchSheet.action_snap_precision` | `ArrayBenchSheet._live_bench_draft` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:561 |
| `ArrayBenchSheet.action_snap_precision` | `StagingSheet.action_snap_precision` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:556 |
| `ArrayBenchSheet.action_snap_precision` | `four_base_for_row` | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:562 |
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
| `snap_candidate_for_refusal` | `_scalar_element_def` | s19_app/tui/patch_four_base.py:342 |

Top-level sites (no marked node above them):

- `StagingSheet._focus_base`: s19_app/tui/screens_directionb/patch_editor/sheet.py:397
- `StagingSheet._on_secondary_base_input`: s19_app/tui/screens_directionb/patch_editor/sheet.py:383
- `StagingSheet.action_snap_precision`: s19_app/tui/screens_directionb/patch_editor/sheet.py:508
- `StagingSheet.select_after`: s19_app/tui/screens_directionb/patch_editor/panel.py:747
- `_precheck`: s19_app/tui/definition_bench.py:480
- `_tool_results`: s19_app/tui/definition_bench.py:484
- `decode_bench_base_input`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:663

## Parameter unannotated in code (cannot compare)

- `s19_app/tui/definition_bench.py:441` — `definition` has no annotation (graph: `Definition`)
- `s19_app/tui/definition_bench.py:441` — `state` has no annotation (graph: `BenchState`)
- `s19_app/tui/definition_bench.py:441` — `grid` has no annotation (graph: `Grid`)
- `s19_app/tui/definition_bench.py:441` — `values` has no annotation (graph: `BenchValues`)
- `s19_app/tui/definition_bench.py:441` — `operand` has no annotation (graph: `str`)
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:442` — `row` has no annotation (graph: `SheetRow | None`)
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:447` — `row` has no annotation (graph: `SheetRow`)
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:586` — `row` has no annotation (graph: `SheetRow | None`)
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:586` — `preview` has no annotation (graph: `Preview | None`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:512` — `row` has no annotation (graph: `SheetRow | None`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:524` — `row` has no annotation (graph: `SheetRow`)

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

## Output type mismatch

- `s19_app/tui/patch_four_base.py:292` — graph `tuple[int | None, ...]` vs code `tuple[Optional[int], ...]`
- `s19_app/tui/patch_four_base.py:1048` — graph `tuple[bytes | None, str | None]` vs code `tuple[Optional[bytes], Optional[str]]`
- `s19_app/tui/patch_four_base.py:1066` — graph `tuple[str, str | None]` vs code `tuple[str, Optional[str]]`
- `s19_app/tui/patch_four_base.py:1127` — graph `tuple[str, str | None]` vs code `tuple[str, Optional[str]]`
- `s19_app/tui/patch_four_base.py:1261` — graph `tuple[list[str], str | None]` vs code `tuple[list[str], Optional[str]]`

## Info: graph names the bare container only (loose match)

- `s19_app/tui/definition_bench.py:262` — output: graph `dict[tuple, float]` vs code `dict`
