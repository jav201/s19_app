# Inc 4 Test Cases — Flow Execution Multi-Lane Report Cards, Set-Report Toggles & Default TUI Auto-Reporting

- **Batch:** `2026-12-08-flow-report-block`
- **Increment:** `inc-4`
- **Test File:** `tests/test_tui_flow_execution_report_f2.py`

| Case ID | Requirement | Test Function | What It Proves |
|---|---|---|---|
| `R-FLOW-RPTB.23/1` | `R-FLOW-RPTB.23` | `test_r_flow_rptb_23_flow_builder_run_auto_reports_without_report_block` | Running a Check-Only flow (`LOAD -> CHECK`, no `ReportBlock`) via `#flow_run` writes a structured Markdown report with `## Check verdicts` and appends ` · report: reports/...` inline on `.flow-ribbon-cap` with 0 extra vertical rows. |
| `R-FLOW-RPTB.24/1` | `R-FLOW-RPTB.24` | `test_r_flow_rptb_24_fx_report_card_renders_live_section_counts_and_format` | A Flow Execution lane containing a configured `ReportBlock` renders `<inc>/<tot> sec · <FMT>` on row 1 and the scrubbed custom title (or `→ reports/*`) on row 2 in both DOM and `lane_paint_plain`. |
| `R-FLOW-RPTB.25/1` | `R-FLOW-RPTB.25` | `test_r_flow_rptb_25_fx_per_lane_set_report_toggle_and_help_coverage` | Each mounted lane exposes `#fx_rpt_<index>` (`Set Report: on` ↔ `Set Report: off`) toggleable by click and `Space`, updating `lane_specs()[i].in_set_report`, and `WINDOW_HELP_SECTIONS["flow_execution"]` documents `Set Report`. |
| `R-FLOW-RPTB.26/1` | `R-FLOW-RPTB.26` | `test_r_flow_rptb_26_compose_chain_set_report_check_verdicts_lane_reports_and_filter` | `compose_chain_set_report` filters to `included_chains`, emits `- **Included chains:**`, and renders `## Check verdicts` (PASS/FAIL + entry verdicts) and `## Lane reports` while keeping clean patch-only lanes backward-compatible. |
| `R-FLOW-RPTB.27/1` | `R-FLOW-RPTB.27` | `test_r_flow_rptb_27_fx_parallel_check_only_and_mixed_lanes_auto_report_and_filter` | Running 3 lanes (Check-Only without `ReportBlock`, mixed lane with `ReportBlock(both)`, excluded lane toggled `Set Report: off`) in `parallel` mode writes collision-free per-lane reports for all 3 lanes and a filtered chain-set report carrying only the 2 included lanes' check verdicts and lane reports. |
| `R-FLOW-RPTB.28/1` | `R-FLOW-RPTB.28` | `test_r_flow_rptb_28_hostile_names_and_titles_scrubbed_with_zero_fx_overflow` | Hostile Rich markup and C0/C1 control characters in lane names, check parameter names, and `ReportBlock.title` are scrubbed/escaped literally with 0 injected markup spans and 0 horizontal overflow or blank rows at `118x54`. |
