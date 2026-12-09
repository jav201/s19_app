# Inc 4 Test Cases — `N1` Shell Cutover & Batch Closeout

| Case ID | Requirement | Test Function (`tests/test_nav_n1_cutover.py`) | Verification |
| --- | --- | --- | --- |
| `R-NAV-N1.7/1` | `R-NAV-N1.7` | `test_r_nav_n1_7_shell_mounts_menubar_hides_rail_and_reclaims_width` | Real `S19TuiApp` at `(136, 48)`: `#n1_menubar.region.height == 1`, `#rail_slot.display is False`, `.db-screen-header` hidden, `#workspace_body.region.width >= 132`. |
| `R-NAV-N1.8/1` | `R-NAV-N1.8` | `test_r_nav_n1_8_alt_hotkeys_and_click_toggle_dropdown_without_reflow` | `Alt+3` opens `calibrate` dropdown with zero reflow on `#workspace_body`, `Escape` closes it, clicking `#n1_grp_inspect` opens `inspect` and clicking again closes it. |
| `R-NAV-N1.9/1` | `R-NAV-N1.9` | `test_r_nav_n1_9_dropdown_and_direct_shortcuts_sync_menubar_and_crumb` | Selecting `#n1_go_patch` switches to `patch` and closes dropdown; pressing `2` switches to `a2l`, highlights `#n1_grp_inspect`, updates `#n1_crumb` to `"A2L Explorer"`. |
| `R-NAV-N1.10/1` | `R-NAV-N1.10` | `test_r_nav_n1_10_menubar_help_and_dynamic_folder_chip_delegation` | On `workspace` `#n1_folder.display is False`; on `patch` `#n1_folder.display is True` with `"Open patches/"`; pressing `#n1_help` pushes help screen. |
| `R-NAV-N1.11/1` | `R-NAV-N1.11` | `test_r_nav_n1_11_reclaimed_width_gives_patch_v2_full_workbench_budget` | At `(136, 48)` on Patch Editor: `#v2_left_col.region.width >= 84`, `#v2_right_pane.region.width >= 38`, `show_horizontal_scrollbar is False`, `#patch_inspector.region.height == 6`. |
| `R-NAV-N1.12/1` | `R-NAV-N1.12` | `test_r_nav_n1_12_n1_cutover_preserves_screen_ids_and_zero_raw_hex_in_python` | `SCREEN_CONTAINER_IDS` has all 12 screens, `navigation.py` & `core.py` introduce no raw hex literals in N1 helpers, and `Screen.styles.layers == ("base", "overlay")`. |
