# Code-Wire extractor report

- Marks found: 16
- Graph nodes parsed: 23
- Real calls between marked nodes: 2
- Findings: 14 (14 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 25
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 7 |
| Input type mismatch | 1 |
| Parameter unannotated in code (cannot compare) | 5 |
| Return unannotated in code (cannot compare) | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `StagingSheet._paint_v2_pane` | `four_base_for_row` | s19_app/tui/screens_directionb/patch_editor/sheet.py:531 |
| `v2_row_line` | `adaptive_limits_cell` | s19_app/tui/patch_four_base.py:950 |

Top-level sites (no marked node above them):

- `ArrayBenchSheet._derive`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:272, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:284
- `ArrayBenchSheet._paint`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:167, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:175, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:364, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:438, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:451, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:510, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:524, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:568, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:589, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:609, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:673, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:716, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:800, s19_app/tui/screens_directionb/patch_editor/sheet.py:61
- `StagingSheet._paint_v2_pane`: s19_app/tui/screens_directionb/patch_editor/sheet.py:471, s19_app/tui/screens_directionb/patch_editor/sheet.py:504

## Graph node without mark (no code yet)

- `.github/workflows/tui-ci.yml` — `tui_ci_job`
- `.github/workflows/tui-ci.yml` — `tui_ci_heavy_job`
- `pyproject.toml` — `pytest_testpaths`
- `s19_app/tui/patch_four_base.py` — `delta_lines`
- `tests/test_b97_patch_editor.py` — `test_r_pe_114_allow_listed_patch_ids_have_one_builder`
- `s19_app/tui/styles.tcss` — `landing_pane_height_rules`
- `s19_app/tui/window_help.py` — `patch_help_steps`

## Input type mismatch

- `tests/conftest.py:56` — `items`: graph `list[pytest.Item]` vs code `list`

## Parameter unannotated in code (cannot compare)

- `s19_app/tui/screens_directionb/patch_editor/sheet.py:506` — `row` has no annotation (graph: `Optional[SheetRow]`)
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:506` — `preview` has no annotation (graph: `Optional[Preview]`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:400` — `definition` has no annotation (graph: `Definition`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:400` — `decoded` has no annotation (graph: `object`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:400` — `values` has no annotation (graph: `BenchValues`)

## Return unannotated in code (cannot compare)

- `tests/test_b103_inc8_a3_help.py:62` — graph `None`, no return annotation
