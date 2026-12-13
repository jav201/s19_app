# Code-Wire extractor report

- Marks found: 66
- Graph nodes parsed: 86
- Real calls between marked nodes: 23
- Findings: 94 (92 drift, 2 info)
- Ambiguous call resolutions (a name matched several defs): 61
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 20 |
| Input in graph, not a parameter in code | 12 |
| Parameter in code, not an input in graph | 21 |
| Input type mismatch | 4 |
| Parameter unannotated in code (cannot compare) | 12 |
| Default value mismatch | 7 |
| Output type mismatch | 13 |
| Return unannotated in code (cannot compare) | 3 |
| Info: nodes replaced by a later graph (`--layered`) | 1 |
| Info: graph names the bare container only (loose match) | 1 |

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
| `StagingSheet._paint_v2_pane` | `delta_lines` | s19_app/tui/screens_directionb/patch_editor/sheet.py:545 |
| `StagingSheet._paint_v2_pane` | `four_base_for_row` | s19_app/tui/screens_directionb/patch_editor/sheet.py:537 |
| `WorkspaceViewMixin.update_project_labels` | `OpenFolderChip.refresh_target` | s19_app/tui/app/workspace_view.py:708 |
| `open_chip_target` | `open_folder_in_file_manager` | s19_app/tui/open_folder_chip.py:294 |
| `v2_row_line` | `adaptive_limits_cell` | s19_app/tui/patch_four_base.py:1260 |

Top-level sites (no marked node above them):

- `ArrayBenchSheet._derive`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:270, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:282
- `ArrayBenchSheet._paint`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:165, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:173, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:364, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:439, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:452, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:511, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:525, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:569, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:590, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:610, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:674, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:717, s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:801, s19_app/tui/screens_directionb/patch_editor/sheet.py:62
- `NavigationMixin._sync_top_menu`: s19_app/tui/app/navigation.py:443, s19_app/tui/app/navigation.py:456, s19_app/tui/app/navigation.py:476, s19_app/tui/app/navigation.py:491, s19_app/tui/app/navigation.py:495, s19_app/tui/app/navigation.py:497, s19_app/tui/app/navigation.py:644, s19_app/tui/app/navigation.py:757, s19_app/tui/app/navigation.py:809
- `OpenFolderChip._open_target`: s19_app/tui/open_folder_chip.py:365
- `OpenFolderChip.refresh_target`: s19_app/tui/open_folder_chip.py:340
- `StagingSheet._paint_v2_pane`: s19_app/tui/screens_directionb/patch_editor/sheet.py:476, s19_app/tui/screens_directionb/patch_editor/sheet.py:509
- `WorkspaceViewMixin.update_project_labels`: s19_app/tui/app/loaded_state.py:863
- `open_folder_in_file_manager`: s19_app/tui/app/file_load.py:250

## Graph node without mark (no code yet)

- `tests/conftest.py` — `pytest_report_header`
- `.github/workflows/tui-ci.yml` — `tui_ci_job`
- `.github/workflows/tui-ci.yml` — `tui_ci_heavy_job`
- `pyproject.toml` — `pytest_testpaths`
- `s19_app/tui/styles.tcss` — `landing_pane_height_rules`
- `s19_app/tui/window_help.py` — `patch_help_steps`
- `s19_app/tui/styles.tcss` — `diff_run_list_layer_rule`
- `s19_app/tui/styles.tcss` — `reports_title_row_rule`
- `s19_app/tui/styles.tcss` — `panel_focus_column_rule`
- `s19_app/tui/styles.tcss` — `folder_entry_dimmed_rule`
- `s19_app/tui/styles.tcss` — `n1_shell_rules`
- `s19_app/tui/open_folder_chip.py` — `FolderEntryState`
- `s19_app/tui/app/core.py` — `S19TuiApp.EXTRA_PALETTE_ENTRIES`
- `s19_app/tui/window_help.py` — `flow_help_section`
- `tests/test_import_census.py` — `MEASURED_SAFE_TEXT_CONSUMERS`
- `tests/test_tui_patch_json.py` — `_EXCLUDED_LITERALS`
- `.dev-flow/2026-12-12-ci-green/evidence/REDACTION.txt` — `records_redaction`
- `.github/workflows/clipboard-windows.yml` — `clipboard_windows_job`
- `tests/test_suite_hygiene.py` — `LANE_2_IF_PUSH`
- `tests/test_p279_i3_cache_load.py` — `_Ticks`

## Input in graph, not a parameter in code

- `tests/test_b103_copy_quit_dialog.py:1001` — graph input `tree` not a parameter of `test_r_dlg_14_101_copy_quit_has_reachable_shared_opener`
- `tests/test_ci_green_inc4_records_privacy.py:68` — graph input `tracked` not a parameter of `records_identity_sweep`
- `tests/test_suite_hygiene.py:1039` — graph input `workflow` not a parameter of `test_r_tst_214_a_failed_compile_starts_no_test_lane`
- `tests/test_suite_hygiene.py:1087` — graph input `workflow` not a parameter of `test_r_tst_215_216_clipboard_workflow_limits`
- `tests/test_b103_inc9b_w.py:438` — graph input `idle_colour` not a parameter of `test_r_pe_bench_96_2_the_pill_is_bold_dark_on_amber_and_the_title_keeps_its_colour`
- `tests/test_b103_inc9b_w.py:438` — graph input `busy_title_colour` not a parameter of `test_r_pe_bench_96_2_the_pill_is_bold_dark_on_amber_and_the_title_keeps_its_colour`
- `tests/test_tui_commandbar.py:82` — graph input `palette_actions` not a parameter of `test_tc007_palette_lists_every_bindings_action`
- `tests/test_tui_commandbar.py:2690` — graph input `observed` not a parameter of `test_at_b78_03_the_palette_action_set_matches_the_frozen_artifact`
- `tests/test_u1_inc3_palette_nav.py:549` — graph input `actions` not a parameter of `test_r_u1_14_deduped_palette_labels_and_compare_hub_entries`
- `tests/test_b101_help_legend_docs.py:357` — graph input `painted` not a parameter of `test_r_whelp_12_2_named_controls_exist`
- `tests/test_b102_patch_picker.py:461` — graph input `include_btn` not a parameter of `test_tc_b102_pe_02_id_isolation_and_highlight_mode`
- `tests/test_b103_picker_editor.py:561` — graph input `include` not a parameter of `test_r011_patch_pick_controls_and_id_isolation`

## Parameter in code, not an input in graph

- `tests/test_b103_copy_quit_dialog.py:1001` — parameter `clipboard: None` not in graph
- `tests/test_ci_green_inc4_records_privacy.py:68` — parameter `repo: Path` not in graph
- `tests/test_ci_green_inc4_records_privacy.py:68` — parameter `files: list[str]` not in graph
- `tests/test_ci_green_shard.py:294` — parameter `tmp_path: None` not in graph
- `tests/test_flow_report_service.py:386` — parameter `machine: None` not in graph
- `tests/test_flow_report_service.py:386` — parameter `monkeypatch: None` not in graph
- `tests/test_flow_report_service.py:386` — parameter `tmp_path: None` not in graph
- `tests/test_b103_inc9b_w.py:438` — parameter `tmp_path: None` not in graph
- `tests/test_b103_inc9b_w.py:438` — parameter `defc_dir: None` not in graph
- `tests/test_b103_inc9b_w.py:438` — parameter `monkeypatch: None` not in graph
- `tests/test_alp_inc2_a2l_attach.py:759` — parameter `pilot: None` not in graph
- `tests/test_alp_inc2_a2l_attach.py:759` — parameter `keys: tuple[str, str]` not in graph
- `tests/test_tui_commandbar.py:82` — parameter `tmp_path: Path` not in graph
- `tests/test_tui_commandbar.py:2690` — parameter `tmp_path: Path` not in graph
- `tests/test_u1_inc3_palette_nav.py:549` — parameter `tmp_path: Path` not in graph
- `tests/test_u1_inc3_palette_nav.py:549` — parameter `monkeypatch: None` not in graph
- `tests/test_b101_help_legend_docs.py:357` — parameter `tmp_path: Path` not in graph
- `tests/test_b102_patch_picker.py:461` — parameter `tmp_path: Path` not in graph
- `tests/test_b103_picker_editor.py:561` — parameter `tmp_path: Path` not in graph
- `tests/test_b103_picker_editor.py:561` — parameter `case: str` not in graph
- `tests/test_b103_picker_editor.py:561` — parameter `monkeypatch: pytest.MonkeyPatch` not in graph

## Input type mismatch

- `tests/conftest.py:56` — `items`: graph `list[pytest.Item]` vs code `list`
- `s19_app/tui/top_menu.py:402` — `has_target`: graph `dict[str, bool]` vs code `Mapping[str, bool]`
- `tests/test_b101_doc_hygiene.py:1237` — `identity_digests`: graph `dict[str, int]` vs code `dict | None`
- `tests/test_alp_inc2_a2l_attach.py:759` — `app`: graph `App` vs code `S19TuiApp`

## Parameter unannotated in code (cannot compare)

- `s19_app/tui/screens_directionb/patch_editor/sheet.py:511` — `row` has no annotation (graph: `Optional[SheetRow]`)
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:511` — `preview` has no annotation (graph: `Optional[Preview]`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:400` — `definition` has no annotation (graph: `Definition`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:400` — `decoded` has no annotation (graph: `object`)
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:400` — `values` has no annotation (graph: `BenchValues`)
- `tests/test_ci_green_shard.py:294` — `verbosity` has no annotation (graph: `str`)
- `tests/test_ci_green_shard.py:294` — `workers` has no annotation (graph: `str | None`)
- `tests/test_suite_hygiene.py:2388` — `skip` has no annotation (graph: `frozenset`)
- `tests/test_flow_report_service.py:386` — `leaky` has no annotation (graph: `str`)
- `tests/test_b103_inc9b_w.py:69` — `app` has no annotation (graph: `App`)
- `tests/test_alp_inc2_a2l_attach.py:808` — `holds` has no annotation (graph: `list[Hold]`)
- `tests/test_alp_inc2_a2l_attach.py:808` — `gates` has no annotation (graph: `list[threading.Event]`)

## Default value mismatch

- `s19_app/tui/patch_four_base.py:715` — `state`: graph no default vs code default `None`
- `s19_app/tui/services/folder_open_service.py:148` — `set_status`: graph no default vs code default `None`
- `s19_app/tui/services/folder_open_service.py:148` — `label`: graph no default vs code default `'folder'`
- `tests/test_ci_green_inc4_records_privacy.py:68` — `wsl_account`: graph no default vs code default `WSL_ACCOUNT`
- `tests/test_suite_hygiene.py:2388` — `skip`: graph no default vs code default `frozenset()`
- `tests/test_b101_doc_hygiene.py:1237` — `identity_digests`: graph no default vs code default `None`
- `tests/test_alp_inc2_a2l_attach.py:759` — `bound`: graph no default vs code default `1.0`

## Output type mismatch

- `tests/test_b103_copy_quit_dialog.py:1001` — graph `bool` vs code `None`
- `tests/test_ci_green_shard.py:294` — graph `bool` vs code `None`
- `tests/test_suite_hygiene.py:1039` — graph `bool` vs code `None`
- `tests/test_suite_hygiene.py:1087` — graph `bool` vs code `None`
- `tests/test_suite_hygiene.py:2388` — graph `list[str]` vs code `list`
- `tests/test_b103_clipboard_core.py:2098` — graph `bool` vs code `None`
- `tests/test_flow_report_service.py:386` — graph `bool` vs code `None`
- `tests/test_tui_commandbar.py:82` — graph `bool` vs code `None`
- `tests/test_tui_commandbar.py:2690` — graph `bool` vs code `None`
- `tests/test_u1_inc3_palette_nav.py:549` — graph `bool` vs code `None`
- `tests/test_b101_help_legend_docs.py:357` — graph `bool` vs code `None`
- `tests/test_b102_patch_picker.py:461` — graph `list[str]` vs code `None`
- `tests/test_b103_picker_editor.py:561` — graph `list[str]` vs code `None`

## Return unannotated in code (cannot compare)

- `tests/test_b103_inc8_a3_help.py:64` — graph `None`, no return annotation
- `tests/test_b103_copy_views.py:66` — graph `ClipboardLedger`, no return annotation
- `tests/test_b103_inc9b_w.py:438` — graph `bool`, no return annotation

## Info: nodes replaced by a later graph (`--layered`)

- `graphs` — 2 replaced by a later graph: `tui_ci_job`, `pytest_report_header`

## Info: graph names the bare container only (loose match)

- `tests/test_suite_hygiene.py:2388` — `identity_digests`: graph `dict[str, int]` vs code `dict`
