# INC 7b — Test Cases (`02-test-cases.md`)

| Case | Example and discriminating expectation | Test node | Coverage |
|---|---|---|---|
| R-RPT-HUB.8/1 | Invoke `action_open_reports_hub()` -> `#screen_reports_hub` visible; `action_show_screen("workspace")` hides it; re-open & click `#rpt_hub_close_button` hides it | `tests/test_tui_report_hub.py::test_r_rpt_hub_8_9_10_11_end_to_end` | full |
| R-RPT-HUB.9/1 | Open hub with live MAC + A2L comparisons -> 7 rows rendered, toggle selection button flips `[x]`/`[ ]`, right detail updates on row highlight | `tests/test_tui_report_hub.py::test_r_rpt_hub_8_9_10_11_end_to_end` | full |
| R-RPT-HUB.10/1 | Select `Both`, set explicit destination, click `#rpt_hub_gen_all_button` -> writes MAC + A2L `.md` and `.html` reports, updates status & recent reports | `tests/test_tui_report_hub.py::test_r_rpt_hub_8_9_10_11_end_to_end` | full |
| R-RPT-HUB.11/1 | Clear destination or deselect all and click Generate -> status reports refusal, zero extra files created | `tests/test_tui_report_hub.py::test_r_rpt_hub_8_9_10_11_end_to_end` | full |
| R-RPT-HUB.12/1 | Hostile `[bold red]PWNED[/] [@click=app.quit]` reason/filename renders literally with zero `@click` spans; non-zero geometry at `80x24` & `120x34` | `tests/test_tui_report_hub.py::test_r_rpt_hub_12_13_c17_geometry_and_c7_purity` | full |
| R-RPT-HUB.13/1 | AST scan of `report_hub.py` confirms 0 service imports and 0 stock `Input()` calls | `tests/test_tui_report_hub.py::test_r_rpt_hub_12_13_c17_geometry_and_c7_purity` | full |
