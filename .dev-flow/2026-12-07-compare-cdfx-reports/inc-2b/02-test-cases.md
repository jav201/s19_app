# INC 2b — Test Cases (`02-test-cases.md`)

| Case | Example and discriminating expectation | Test node | Coverage |
|---|---|---|---|
| R-MAC-CMP.9/1 | Open `#screen_diff` at 120x34, verify `DiffHubHeader` height == 1, click `#diff_mode_mac`, `#diff_mode_a2l`, `#diff_mode_images` → mutually exclusive panes & zero row loss on `#ab_diff_panel` | `tests/test_tui_mac_compare.py::test_compare_hub_tabs_switch_modes_and_preserve_ab_diff_row_budget` | full |
| R-MAC-CMP.10/1 | Compare two `.mac` files with 5 rows, move Table A cursor to row 2 → Table B cursor synchronizes to row 2 | `tests/test_tui_mac_compare.py::test_mac_compare_m3_end_to_end_lockstep_filter_report_and_copy` | full |
| R-MAC-CMP.11/1 | Click `#mac_cmp_f_moved` filter chip → both Table A and Table B narrow from 5 rows to 1 moved row | `tests/test_tui_mac_compare.py::test_mac_compare_m3_end_to_end_lockstep_filter_report_and_copy` | full |
| R-MAC-CMP.12/1 | Click `#mac_cmp_copy_button` and `#mac_cmp_report_button` → OS clipboard seam receives tab-separated row; 1 `.md` + 1 `.html` written to explicit destination | `tests/test_tui_mac_compare.py::test_mac_compare_m3_end_to_end_lockstep_filter_report_and_copy` | full |
| R-MAC-CMP.13/1 | Set MAC B path equal to MAC A path and click Compare → `#mac_cmp_status` reports refusal | `tests/test_tui_mac_compare.py::test_mac_compare_m3_end_to_end_lockstep_filter_report_and_copy` | full |
| R-MAC-CMP.14/1 | Hostile `[bold red]PWNED[/]` line rendered literally; non-zero DataTable geometry at `80x24` and `120x34`; narrow class toggled cleanly between `80x24` and `120x34` | `tests/test_tui_mac_compare.py::test_mac_compare_c17_hostile_markup_and_multi_width_geometry` | full |
