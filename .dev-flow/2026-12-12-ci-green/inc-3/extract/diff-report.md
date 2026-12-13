# Code-Wire extractor report

- Marks found: 33
- Graph nodes parsed: 56
- Real calls between marked nodes: 22
- Findings: 31 (31 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 25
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
| `NavigationMixin._n1_folder_state` | `folder_entry_state` | s19_app/tui/app/navigation.py:226 |
| `NavigationMixin._refresh_folder_entry` | `NavigationMixin._sync_top_menu` | s19_app/tui/app/navigation.py:431 |
| `NavigationMixin._refresh_folder_entry` | `TopMenuBar.note_folder_targets` | s19_app/tui/app/navigation.py:428 |
| `NavigationMixin._refresh_folder_entry` | `folder_entry_state` | s19_app/tui/app/navigation.py:423 |
| `NavigationMixin._sync_top_menu` | `NavigationMixin._n1_folder_state` | s19_app/tui/app/navigation.py:250 |
| `NavigationMixin._sync_top_menu` | `TopMenuBar.set_folder_state` | s19_app/tui/app/navigation.py:262, s19_app/tui/app/navigation.py:264 |
| `NavigationMixin.action_open_project_folder` | `announce_no_target` | s19_app/tui/app/navigation.py:390 |
| `NavigationMixin.action_open_project_folder` | `open_chip_target` | s19_app/tui/app/navigation.py:392 |
| `NavigationMixin.on_top_menu_bar_folder_requested` | `NavigationMixin._n1_folder_state` | s19_app/tui/app/navigation.py:351 |
| `NavigationMixin.on_top_menu_bar_folder_requested` | `NavigationMixin._sync_top_menu` | s19_app/tui/app/navigation.py:292, s19_app/tui/app/navigation.py:358 |
| `NavigationMixin.on_top_menu_bar_folder_requested` | `announce_no_target` | s19_app/tui/app/navigation.py:355 |
| `NavigationMixin.on_top_menu_bar_folder_requested` | `open_chip_target` | s19_app/tui/app/navigation.py:357 |
| `NavigationMixin.on_top_menu_bar_help_requested` | `NavigationMixin._sync_top_menu` | s19_app/tui/app/navigation.py:292 |
| `OpenFolderChip._open_target` | `OpenFolderChip.refresh_target` | s19_app/tui/open_folder_chip.py:380 |
| `OpenFolderChip._open_target` | `announce_no_target` | s19_app/tui/open_folder_chip.py:377 |
| `OpenFolderChip._open_target` | `folder_entry_state` | s19_app/tui/open_folder_chip.py:375 |
| `OpenFolderChip._open_target` | `open_chip_target` | s19_app/tui/open_folder_chip.py:379 |
| `OpenFolderChip.refresh_target` | `folder_entry_state` | s19_app/tui/open_folder_chip.py:351 |
| `StagingSheet._paint_v2_pane` | `four_base_for_row` | s19_app/tui/screens_directionb/patch_editor/sheet.py:531 |
| `WorkspaceViewMixin.update_project_labels` | `OpenFolderChip.refresh_target` | s19_app/tui/app/workspace_view.py:708 |
| `open_chip_target` | `open_folder_in_file_manager` | s19_app/tui/open_folder_chip.py:294 |
| `v2_row_line` | `adaptive_limits_cell` | s19_app/tui/patch_four_base.py:950 |

Top-level sites (no marked node above them):

- `ArrayBenchSheet._derive`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:272, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:284
- `ArrayBenchSheet._paint`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:167, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:175, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:364, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:438, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:451, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:510, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:524, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:568, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:589, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:609, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:673, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:716, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:800, s19_app/tui/screens_directionb/patch_editor/sheet.py:61
- `NavigationMixin._sync_top_menu`: s19_app/tui/app/navigation.py:443, s19_app/tui/app/navigation.py:456, s19_app/tui/app/navigation.py:476, s19_app/tui/app/navigation.py:491, s19_app/tui/app/navigation.py:495, s19_app/tui/app/navigation.py:497, s19_app/tui/app/navigation.py:644, s19_app/tui/app/navigation.py:757, s19_app/tui/app/navigation.py:809
- `OpenFolderChip._open_target`: s19_app/tui/open_folder_chip.py:365
- `OpenFolderChip.refresh_target`: s19_app/tui/open_folder_chip.py:340
- `StagingSheet._paint_v2_pane`: s19_app/tui/screens_directionb/patch_editor/sheet.py:471, s19_app/tui/screens_directionb/patch_editor/sheet.py:504
- `WorkspaceViewMixin.update_project_labels`: s19_app/tui/app/loaded_state.py:863
- `open_folder_in_file_manager`: s19_app/tui/app/file_load.py:250

## Graph node without mark (no code yet)

- `tests/support/shard.py` — `parse_shard_setting`
- `tests/support/shard.py` — `select_shard`
- `tests/conftest.py` — `pytest_configure`
- `tests/conftest.py` — `pytest_collection_modifyitems`
- `tests/conftest.py` — `pytest_report_header`
- `.github/workflows/tui-ci.yml` — `tui_ci_job`
- `.github/workflows/tui-ci.yml` — `tui_ci_heavy_job`
- `pyproject.toml` — `pytest_testpaths`
- `s19_app/tui/patch_four_base.py` — `delta_lines`
- `tests/test_b97_patch_editor.py` — `test_tc_b97_04_no_unscoped_patch_rule_in_the_whole_stylesheet`
- `tests/test_b97_patch_editor.py` — `test_r_pe_114_allow_listed_patch_ids_have_one_builder`
- `s19_app/tui/styles.tcss` — `landing_pane_height_rules`
- `s19_app/tui/window_help.py` — `patch_help_steps`
- `tests/test_b103_inc8_a3_help.py` — `test_r_pe_def_85_1_staging_sheet_line_names_the_keys`
- `tests/test_b103_inc8_at_help.py` — `test_at_b103_i8_6_help_window_shows_the_new_rows`
- `s19_app/tui/styles.tcss` — `diff_run_list_layer_rule`
- `s19_app/tui/styles.tcss` — `reports_title_row_rule`
- `s19_app/tui/styles.tcss` — `panel_focus_column_rule`
- `s19_app/tui/styles.tcss` — `folder_entry_dimmed_rule`
- `s19_app/tui/styles.tcss` — `n1_shell_rules`
- `s19_app/tui/open_folder_chip.py` — `FolderEntryState`
- `s19_app/tui/app/core.py` — `S19TuiApp.EXTRA_PALETTE_ENTRIES`
- `s19_app/tui/window_help.py` — `flow_help_section`

## Input type mismatch

- `s19_app/tui/top_menu.py:402` — `has_target`: graph `dict[str, bool]` vs code `Mapping[str, bool]`

## Parameter unannotated in code (cannot compare)

- `s19_app/tui/screens_directionb/patch_editor/sheet.py:506` — `row` has no annotation (graph: `Optional[SheetRow]`)
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:506` — `preview` has no annotation (graph: `Optional[Preview]`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:400` — `definition` has no annotation (graph: `Definition`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:400` — `decoded` has no annotation (graph: `object`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:400` — `values` has no annotation (graph: `BenchValues`)

## Default value mismatch

- `s19_app/tui/services/folder_open_service.py:148` — `set_status`: graph no default vs code default `None`
- `s19_app/tui/services/folder_open_service.py:148` — `label`: graph no default vs code default `'folder'`
