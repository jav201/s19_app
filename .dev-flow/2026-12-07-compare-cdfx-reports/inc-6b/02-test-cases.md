# INC 6b — Test Cases (`02-test-cases.md`)

| Case | Example and discriminating expectation | Test node | Coverage |
|---|---|---|---|
| R-CDFX.23/1 | Harvest every visible Button on `#screen_patch` including `Import CDFX` → every label has a matching `<label> — <effect>` entry in `WINDOW_HELP_SECTIONS["patch"]` | `tests/test_b97_chips_help.py::test_tc_b97_32_patch_help_names_every_label` | full |
| R-CDFX.24/1 | AST census of `S19TuiApp` `self.<attr>` matches `_SESSION_SNAPSHOT_NAMES` + `SNAPSHOT_EXCLUSIONS`, and project reset clears `_mac_diff_last_result`, `_a2l_diff_last_result`, and `_cdfx_last_plan` | `tests/test_b100_session_reset.py::test_tc_b100_09_domain_matches_the_live_source_census` | full |
