# Code-Wire extractor report

- Marks found: 3
- Graph nodes parsed: 62
- Real calls between marked nodes: 0
- Findings: 60 (60 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 61
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 59 |
| Input type mismatch | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|

## Graph node without mark (no code yet)

- `tests/support/shard.py` — `parse_shard_setting`
- `tests/support/shard.py` — `select_shard`
- `.github/workflows/tui-ci.yml` — `tui_ci_job`
- `.github/workflows/tui-ci.yml` — `tui_ci_heavy_job`
- `pyproject.toml` — `pytest_testpaths`
- `s19_app/tui/patch_four_base.py` — `delta_lines`
- `s19_app/tui/patch_four_base.py` — `adaptive_limits_cell`
- `s19_app/tui/patch_four_base.py` — `four_base_for_row`
- `s19_app/tui/patch_four_base.py` — `fit_v2_widths`
- `s19_app/tui/patch_four_base.py` — `v2_row_line`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py` — `StagingSheet.compose`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py` — `StagingSheet._paint_v2_pane`
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py` — `ArrayBenchSheet._paint`
- `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py` — `ArrayBenchSheet._derive`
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
- `s19_app/tui/open_folder_chip.py` — `folder_entry_state`
- `s19_app/tui/open_folder_chip.py` — `open_chip_target`
- `s19_app/tui/services/folder_open_service.py` — `open_folder_in_file_manager`
- `s19_app/tui/open_folder_chip.py` — `announce_no_target`
- `s19_app/tui/open_folder_chip.py` — `OpenFolderChip.refresh_target`
- `s19_app/tui/open_folder_chip.py` — `OpenFolderChip._open_target`
- `s19_app/tui/top_menu.py` — `TopMenuBar.set_folder_state`
- `s19_app/tui/top_menu.py` — `TopMenuBar.note_folder_targets`
- `s19_app/tui/app/navigation.py` — `NavigationMixin._n1_folder_state`
- `s19_app/tui/app/navigation.py` — `NavigationMixin._sync_top_menu`
- `s19_app/tui/app/navigation.py` — `NavigationMixin.on_top_menu_bar_folder_requested`
- `s19_app/tui/app/navigation.py` — `NavigationMixin.action_open_project_folder`
- `s19_app/tui/app/navigation.py` — `NavigationMixin._refresh_folder_entry`
- `s19_app/tui/app/navigation.py` — `NavigationMixin.on_top_menu_bar_help_requested`
- `s19_app/tui/app/core.py` — `S19TuiApp.EXTRA_PALETTE_ENTRIES`
- `s19_app/tui/app/workspace_view.py` — `WorkspaceViewMixin.update_project_labels`
- `s19_app/tui/app/compose_screens.py` — `ComposeScreensMixin._compose_screen_workspace`
- `s19_app/tui/app/compose_screens.py` — `ComposeScreensMixin._compose_screen_checks`
- `s19_app/tui/app/compose_screens.py` — `ComposeScreensMixin._compose_screen_map`
- `s19_app/tui/app/compose_screens.py` — `ComposeScreensMixin._compose_screen_flow`
- `s19_app/tui/app/compose_screens.py` — `ComposeScreensMixin._compose_screen_flow_execution`
- `s19_app/tui/app/compose_screens.py` — `ComposeScreensMixin._compose_screen_crc_designer`
- `s19_app/tui/app/compose_screens.py` — `ComposeScreensMixin._compose_screen_patch`
- `s19_app/tui/app/compose_screens.py` — `ComposeScreensMixin._compose_screen_check_editor`
- `s19_app/tui/app/compose_screens.py` — `ComposeScreensMixin._compose_screen_a2l`
- `s19_app/tui/segment_split_view.py` — `SplitJoinWindow.compose`
- `s19_app/tui/window_help.py` — `flow_help_section`
- `s19_app/tui/app/patch.py` — `PatchMixin.on_cdfx_import_panel_export_json_requested`
- `tests/test_b103_copy_quit_dialog.py` — `test_r_dlg_14_101_copy_quit_has_reachable_shared_opener`
- `tests/test_import_census.py` — `MEASURED_SAFE_TEXT_CONSUMERS`
- `tests/test_tui_patch_json.py` — `_EXCLUDED_LITERALS`
- `tests/test_ci_green_inc4_records_privacy.py` — `records_identity_sweep`
- `.dev-flow/2026-12-12-ci-green/evidence/REDACTION.txt` — `records_redaction`

## Input type mismatch

- `tests/conftest.py:56` — `items`: graph `list[pytest.Item]` vs code `list`
