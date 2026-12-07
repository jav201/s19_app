# INC 7a — E3 Design Review Rulings (`c08ae210`)

All E3 findings folded before E4 coding:
1. **BLOCKER 1 (Real report writer contracts & `ReportSessionSnapshot`):**
   - Aligned `ReportSessionSnapshot` in `interfaces.md §6` to exact `S19TuiApp` & report service contracts (`project_dir`, `workarea`, `loaded_file`, `variant_set`, `last_execution`, `declared_regions`, `change_summary`, `a2l_data`, `a2l_records`, `mac_records`, `ab_diff_result`, `ab_diff_mem_map_a`, `ab_diff_mem_map_b`, `ab_diff_check_spec`, `ab_diff_check_spec_name`, `mac_compare_result`, `a2l_compare_result`, `cdfx_import_plan`, `flow_run_result`, `flow_run_name`, `recent_reports`).
   - `project` (`report_service.generate_project_report`) and `flow_run` (`flow_report_service.write_flow_report` / `compose_flow_report`) are MD-only (`supports_md=True, supports_html=False`); requesting `fmt="html"` on an MD-only report records an explicit skipped/unsupported diagnostic without writing spurious files.
   - `before_after` honors `fmt="md"`, `fmt="html"`, and `fmt="both"` cleanly (uses `before_after_service` / `diff_report_service` with `BeforeAfterProvenance` and `filename_stem="before-after-report"` so `fmt="md"` never leaves an unwanted `.html` file on disk).
   - `ab_diff` passes `mem_map_a` / `mem_map_b` + `now_fn=clock` and checks `DiffReportResult.written`.
   - `flow_run` supports both `<project_dir>/reports/` and explicit `dest_input` via atomic non-overwrite write of `compose_flow_report(FlowReportState(...), ts)`.
2. **MAJOR 2 (`dest_input` + `clock`):** Standardized parameter name on `dest_input: Optional[str] = None` and added optional `clock: Optional[Callable[[], datetime]] = None`.
3. **MAJOR 3 (`collect_recent_reports`):** Single-pass `directory.iterdir()` excluding symlinks & non-regular files (`os.lstat` `S_ISREG`), matching all `.md` and `.html` canonical report filename patterns across all 7 families, sorted newest-first by parsed `(timestamp_str, counter_int)`.
