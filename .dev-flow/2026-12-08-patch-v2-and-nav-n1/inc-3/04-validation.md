# Inc 3 Validation Record — Grouped 1-Row Top Menubar & Floating Overlay Dropdown (`N1`)

- **Batch:** `2026-12-08-patch-v2-and-nav-n1`
- **Increment:** `inc-3`
- **Branch / Base:** `feat/patch-v2-and-nav-n1` (`bc2fe3e7d`)
- **Source Files Modified (`2/4` budget):**
  - `s19_app/tui/top_menu.py` *(new — presentational `TopMenuBar`, `TopDropdown`, `NAV_GROUPS`, `SCREEN_BY_KEY`, `GROUP_BY_ID`, C-7 pure, 0 raw `#RRGGBB` literals)*
  - `s19_app/tui/window_help.py` *(documented N1 grouped top menubar in `WINDOW_HELP_SECTIONS["workspace"]`)*
- **Test Files Modified (uncapped):**
  - `tests/test_top_menu.py` *(new — 6 tests covering `R-NAV-N1.1`..`R-NAV-N1.6`)*
  - `tests/test_id_registry.py` *(bumped `EXPECTED_SCANNED_TEST_FILES` `398 -> 399`)*
  - `tests/test_window_usage_help.py`, `tests/support/help_copy_i14.py` *(named supersession of pinned help step counts & workspace copy for Inc 2 + Inc 3)*
- **Evidence Log:** `.dev-flow/2026-12-08-patch-v2-and-nav-n1/inc-3/evidence/inc3-verification.txt`

## Requirement Verification Matrix

| Req ID | Test Function | TDD RED | TDD GREEN | Mutant ID | Mutant Verdict |
| --- | --- | --- | --- | --- | --- |
| `R-NAV-N1.1` | `test_r_nav_n1_1_taxonomy_matches_screen_container_ids_and_safe_glyphs` | FAILED | PASSED | `M15` | KILLED |
| `R-NAV-N1.2` | `test_r_nav_n1_2_menubar_single_row_active_group_crumb_and_folder_chip` | FAILED | PASSED | `M16` | KILLED |
| `R-NAV-N1.3` | `test_r_nav_n1_3_menubar_posts_presentational_messages` | FAILED | PASSED | `M17` | KILLED |
| `R-NAV-N1.4` | `test_r_nav_n1_4_floating_dropdown_zero_reflow_and_repeated_group_switching` | FAILED | PASSED | `M18` | KILLED |
| `R-NAV-N1.5` | `test_r_nav_n1_5_dropdown_selection_keyboard_nav_escape_and_c17_scrubbing` | FAILED | PASSED | `M19` | KILLED |
| `R-NAV-N1.6` | `test_r_nav_n1_6_help_documentation_c7_purity_and_zero_raw_hex` | FAILED | PASSED | `M20` | KILLED |

## Gate Summary

- **Inc 3 Unit & Widget Suite:** `6 passed in 0.98s` (`0` skipped, `0` failed).
- **Negative-Control Mutants:** `6/6 KILLED` (`M15`..`M20`).
- **TUI Static Lint (`tui_lint.py --strict`):** `0 error(s), 0 warning(s)`.
- **Regression & Law-Guard Suites:** `77/77` passing across `test_top_menu.py`, `test_patch_v2_workbench.py`, `test_patch_four_base.py`, `test_window_usage_help.py`, `test_id_registry.py`, `test_tc079_5c_hue_census_is_complete`, and `test_tc_b97_32_patch_help_names_every_label`.
- **Traceability (`trace_check.py`):** `trace_check: 2 US, 6 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)`
