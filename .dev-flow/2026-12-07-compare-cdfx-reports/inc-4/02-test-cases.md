# INC 4 — Test Cases (`02-test-cases.md`)

| Case | Example and discriminating expectation | Test node | Coverage |
|---|---|---|---|
| R-A2L-CMP.12/1 | Click `#diff_mode_a2l` at 120x34 → `#diff_hub_header` height == 1, `#a2l_compare_panel` visible, `#ab_diff_panel` & `#mac_compare_panel` hidden | `tests/test_tui_a2l_compare.py::test_r_a2l_cmp_12_13_14_15_16_a3_end_to_end` | full |
| R-A2L-CMP.13/1 | Compare real `ASAP2_Demo_V161.a2l` vs `ASAP2_Demo_V171.a2l` → non-empty address map, picker populated, Baseline A and Candidate B mirrors show differing attributes | `tests/test_tui_a2l_compare.py::test_r_a2l_cmp_12_13_14_15_16_a3_end_to_end` | full |
| R-A2L-CMP.14/1 | Click `#a2l_cmp_f_removed` → picker narrows to 4 removed symbols; type search filter `"CURVE.STD_AXIS"` → narrows cleanly | `tests/test_tui_a2l_compare.py::test_r_a2l_cmp_12_13_14_15_16_a3_end_to_end` | full |
| R-A2L-CMP.15/1 | Click `#a2l_cmp_copy_button` and `#a2l_cmp_report_button` → OS clipboard seam receives TSV row; 1 `.md` + 1 `.html` written to explicit directory | `tests/test_tui_a2l_compare.py::test_r_a2l_cmp_12_13_14_15_16_a3_end_to_end` | full |
| R-A2L-CMP.16/1 | Retry compare with identical A2L A/B path → `#a2l_cmp_status` reports refusal | `tests/test_tui_a2l_compare.py::test_r_a2l_cmp_12_13_14_15_16_a3_end_to_end` | full |
| R-A2L-CMP.17/1 | Hostile `[bold red]PWNED[/]` description stays literal; non-zero geometry at `80x24` and `120x34`; narrow breakpoint toggles cleanly | `tests/test_tui_a2l_compare.py::test_r_a2l_cmp_17_c17_and_multi_width_geometry` | full |
| R-A2L-CMP.18/1 | AST inspection of `a2l_compare.py` confirms 0 service/parser imports and 0 stock `Input()` calls | `tests/test_tui_a2l_compare.py::test_r_a2l_cmp_18_c7_purity_and_clipboard_inputs` | full |
