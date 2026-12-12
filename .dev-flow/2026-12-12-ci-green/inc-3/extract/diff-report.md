# Code-Wire extractor report

- Marks found: 30
- Graph nodes parsed: 53
- Real calls between marked nodes: 7
- Findings: 31 (31 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 61
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 23 |
| Input type mismatch | 1 |
| Parameter unannotated in code (cannot compare) | 5 |
| Default value mismatch | 2 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `NavigationMixin.on_top_menu_bar_folder_requested` | `NavigationMixin._sync_top_menu` | s19_app/tui/app/navigation.py:258 |
| `NavigationMixin.on_top_menu_bar_help_requested` | `NavigationMixin._sync_top_menu` | s19_app/tui/app/navigation.py:258 |
| `OpenFolderChip._open_target` | `OpenFolderChip.refresh_target` | s19_app/tui/open_folder_chip.py:206, s19_app/tui/open_folder_chip.py:217 |
| `OpenFolderChip._open_target` | `open_folder_in_file_manager` | s19_app/tui/open_folder_chip.py:209 |
| `StagingSheet._paint_v2_pane` | `four_base_for_row` | s19_app/tui/screens_directionb/patch_editor/sheet.py:531 |
| `WorkspaceViewMixin.update_project_labels` | `OpenFolderChip.refresh_target` | s19_app/tui/app/workspace_view.py:708 |
| `v2_row_line` | `adaptive_limits_cell` | s19_app/tui/patch_four_base.py:950 |

Top-level sites (no marked node above them):

- `ArrayBenchSheet._derive`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:272, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:284
- `ArrayBenchSheet._paint`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:167, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:175, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:364, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:438, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:451, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:510, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:524, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:568, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:589, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:609, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:673, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:716, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:800, s19_app/tui/screens_directionb/patch_editor/sheet.py:61
- `NavigationMixin._sync_top_menu`: s19_app/tui/app/navigation.py:309, s19_app/tui/app/navigation.py:322, s19_app/tui/app/navigation.py:342, s19_app/tui/app/navigation.py:357, s19_app/tui/app/navigation.py:361, s19_app/tui/app/navigation.py:363, s19_app/tui/app/navigation.py:510, s19_app/tui/app/navigation.py:623, s19_app/tui/app/navigation.py:675
- `OpenFolderChip._open_target`: s19_app/tui/open_folder_chip.py:161
- `OpenFolderChip.refresh_target`: s19_app/tui/open_folder_chip.py:105
- `StagingSheet._paint_v2_pane`: s19_app/tui/screens_directionb/patch_editor/sheet.py:471, s19_app/tui/screens_directionb/patch_editor/sheet.py:504
- `WorkspaceViewMixin.update_project_labels`: s19_app/tui/app/loaded_state.py:863
- `open_folder_in_file_manager`: s19_app/tui/app/file_load.py:250

## Graph node without mark (no code yet)

- `.github/workflows/tui-ci.yml` — `tui_ci_job`
- `.github/workflows/tui-ci.yml` — `tui_ci_heavy_job`
- `pyproject.toml` — `pytest_testpaths`
- `s19_app/tui/patch_four_base.py` — `delta_lines`
- `s19_app/tui/styles.tcss` — `sheet_body_focus_rule`
- `s19_app/tui/styles.tcss` — `landing_pane_height_rules`
- `s19_app/tui/window_help.py` — `patch_help_steps`
- `s19_app/tui/styles.tcss` — `diff_run_list_layer_rule`
- `s19_app/tui/styles.tcss` — `reports_title_row_rule`
- `s19_app/tui/styles.tcss` — `panel_focus_column_rule`
- `s19_app/tui/styles.tcss` — `folder_entry_dimmed_rule`
- `s19_app/tui/styles.tcss` — `n1_shell_rules`
- `s19_app/tui/open_folder_chip.py` — `FolderEntryState`
- `s19_app/tui/open_folder_chip.py` — `folder_entry_state`
- `s19_app/tui/open_folder_chip.py` — `open_chip_target`
- `s19_app/tui/open_folder_chip.py` — `announce_no_target`
- `s19_app/tui/top_menu.py` — `TopMenuBar.set_folder_state`
- `s19_app/tui/top_menu.py` — `TopMenuBar.note_folder_targets`
- `s19_app/tui/app/navigation.py` — `NavigationMixin._n1_folder_state`
- `s19_app/tui/app/navigation.py` — `NavigationMixin.action_open_project_folder`
- `s19_app/tui/app/navigation.py` — `NavigationMixin._refresh_folder_entry`
- `s19_app/tui/app/core.py` — `S19TuiApp.EXTRA_PALETTE_ENTRIES`
- `s19_app/tui/window_help.py` — `flow_help_section`

## Input type mismatch

- `tests/conftest.py:56` — `items`: graph `list[pytest.Item]` vs code `list`

## Parameter unannotated in code (cannot compare)

- `s19_app/tui/screens_directionb/patch_editor/sheet.py:506` — `row` has no annotation (graph: `Optional[SheetRow]`)
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:506` — `preview` has no annotation (graph: `Optional[Preview]`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:400` — `definition` has no annotation (graph: `Definition`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:400` — `decoded` has no annotation (graph: `object`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:400` — `values` has no annotation (graph: `BenchValues`)

## Default value mismatch

- `s19_app/tui/services/folder_open_service.py:147` — `set_status`: graph no default vs code default `None`
- `s19_app/tui/services/folder_open_service.py:147` — `label`: graph no default vs code default `'folder'`
