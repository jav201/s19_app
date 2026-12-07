# INC 7a — Test Cases (`02-test-cases.md`)

| Case | Example and discriminating expectation | Test node | Coverage |
|---|---|---|---|
| R-RPT-HUB.1/1 | Empty snapshot -> 7 entries all `available=False` with non-empty reasons; populated snapshot -> all 7 `available=True`; refused compare result -> `available=False` | `tests/test_report_hub_service.py::test_r_rpt_hub_1_catalog_availability_and_reasons` | full |
| R-RPT-HUB.2/1 | Generate MAC + A2L + CDFX reports with `fmt="md"`, `fmt="html"`, and `fmt="both"` into project dir and explicit `dest_input`, plus second same-second run verifying zero overwrite | `tests/test_report_hub_service.py::test_r_rpt_hub_2_batch_generation_formats_and_no_overwrite` | full |
| R-RPT-HUB.3/1 | Request `[available_mac, unavailable_flow, "unknown_id"]` -> `mac_diff` succeeds, `flow_run` & `unknown_id` recorded skipped with reasons | `tests/test_report_hub_service.py::test_r_rpt_hub_3_6_skips_unavailable_and_isolates_writer_errors` | full |
| R-RPT-HUB.4/1 | Empty `report_ids`, invalid `fmt="pdf"`, empty no-project `dest_input`, missing dir, NUL dest -> all `refused=True`, 0 files created | `tests/test_report_hub_service.py::test_r_rpt_hub_4_refuses_empty_invalid_format_and_bad_dest` | full |
| R-RPT-HUB.5/1 | Mixed reports directory with MAC/A2L/CDFX MD+HTML files + symlink -> newest-first list excluding symlink | `tests/test_report_hub_service.py::test_r_rpt_hub_5_7_recent_reports_and_ast_purity` | full |
| R-RPT-HUB.6/1 | Injected writer raises `RuntimeError` for one selected report -> recorded `ok=False` while sibling report completes `ok=True` | `tests/test_report_hub_service.py::test_r_rpt_hub_3_6_skips_unavailable_and_isolates_writer_errors` | full |
| R-RPT-HUB.7/1 | AST scan of `report_hub_service.py` confirms 0 `textual`/`rich`/`insight_style`/`logging` imports | `tests/test_report_hub_service.py::test_r_rpt_hub_5_7_recent_reports_and_ast_purity` | full |
