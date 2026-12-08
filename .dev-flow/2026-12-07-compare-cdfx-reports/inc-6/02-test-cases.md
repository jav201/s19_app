# INC 6 — Test Cases (`02-test-cases.md`)

| Case | Example and discriminating expectation | Test node | Coverage |
|---|---|---|---|
| R-CDFX.17/1 | Click `#patch_import_cdfx_button` and invoke `action_open_cdfx_import()` → `#cdfx_import_panel` visible; click `#cdfx_imp_close_button` → `#patch_editor_panel` restored | `tests/test_tui_cdfx_import.py::test_r_cdfx_17_18_19_20_21_c2_end_to_end` | full |
| R-CDFX.18/1 | Load CDFX fixture against loaded A2L → instance table populated, `#cdfx_imp_cat_curve` narrows to CURVE rows, right preview & provenance card display values/flags/history | `tests/test_tui_cdfx_import.py::test_r_cdfx_17_18_19_20_21_c2_end_to_end` | full |
| R-CDFX.19/1 | Trigger Patch, Check, and Watchlist targets → Patch Editor receives staged entries, Check target produces `kind="check"` document, Watchlist records A2L-present symbols | `tests/test_tui_cdfx_import.py::test_r_cdfx_17_18_19_20_21_c2_end_to_end` | full |
| R-CDFX.20/1 | Click `#cdfx_imp_copy_button` and `#cdfx_imp_report_button` → clipboard seam receives TSV row; 1 `.md` + 1 `.html` written to explicit dir | `tests/test_tui_cdfx_import.py::test_r_cdfx_17_18_19_20_21_c2_end_to_end` | full |
| R-CDFX.21/1 | Load XXE CDFX and attempt load without A2L → `#cdfx_imp_status` reports refusal cleanly without clearing prior plan | `tests/test_tui_cdfx_import.py::test_r_cdfx_17_18_19_20_21_c2_end_to_end` | full |
| R-CDFX.22/1 | Hostile `[red]evil[@click=app.quit].cdfx` filename & `[bold red]PWNED[/]` remark render literally with 0 `@click` spans; non-zero geometry at `80x24` & `120x34`; AST C-7 purity & 0 stock `Input()` | `tests/test_tui_cdfx_import.py::test_r_cdfx_22_c17_geometry_and_c7_purity` | full |
