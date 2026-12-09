# Inc 3 Test Cases — Grouped 1-Row Top Menubar & Floating Overlay Dropdown (`N1`)

| Case ID | Requirement | Test Function (`tests/test_top_menu.py`) | Verification |
| --- | --- | --- | --- |
| `R-NAV-N1.1/1` | `R-NAV-N1.1` | `test_r_nav_n1_1_taxonomy_matches_screen_container_ids_and_safe_glyphs` | `NAV_GROUPS` has 4 groups (`work`, `inspect`, `calibrate`, `flows`), exact 12-key bijection with `S19TuiApp.SCREEN_CONTAINER_IDS`, all glyphs `cell_len == 1`, zero default demo badges. |
| `R-NAV-N1.2/1` | `R-NAV-N1.2` | `test_r_nav_n1_2_menubar_single_row_active_group_crumb_and_folder_chip` | Mounted `TopMenuBar` has `region.height == 1`, sets `-active-grp`/`-open-grp`, renders live badge in `#n1_crumb`, toggles `#n1_folder` display with `folder_label`. |
| `R-NAV-N1.3/1` | `R-NAV-N1.3` | `test_r_nav_n1_3_menubar_posts_presentational_messages` | Pressing `#n1_grp_calibrate`, `#n1_help`, and `#n1_folder` posts `GroupToggled("calibrate")`, `HelpRequested`, and `FolderRequested`. |
| `R-NAV-N1.4/1` | `R-NAV-N1.4` | `test_r_nav_n1_4_floating_dropdown_zero_reflow_and_repeated_group_switching` | Opening and cycling all 4 groups on `TopDropdown` causes zero reflow on sibling `#body_box`, raises no `DuplicateIds`, shows only group items, marks `-cur` + `▸ ` on active screen. |
| `R-NAV-N1.5/1` | `R-NAV-N1.5` | `test_r_nav_n1_5_dropdown_selection_keyboard_nav_escape_and_c17_scrubbing` | Pressing item posts `ScreenSelected`, `Up`/`Down` cycle visible items, `Escape` posts `DismissRequested`, hostile `[bold red]x[/]\x1b[31m` badge is scrubbed & literal. |
| `R-NAV-N1.6/1` | `R-NAV-N1.6` | `test_r_nav_n1_6_help_documentation_c7_purity_and_zero_raw_hex` | `WINDOW_HELP_SECTIONS["workspace"]` documents `Alt+1..4` and the 4 groups; `top_menu.py` has 0 `#RRGGBB` literals and 0 engine/service imports. |
