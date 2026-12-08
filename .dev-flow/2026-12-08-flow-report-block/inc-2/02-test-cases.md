# Inc 2 Test Cases — Structured Flow Report Composer (MD + HTML + Fused + Reports Hub)

- **Batch:** `2026-12-08-flow-report-block`
- **Increment:** `inc-2`
- **Test File:** `tests/test_flow_report_composer_f2.py`

| Case ID | Requirement | Test Function | What It Proves |
|---|---|---|---|
| `R-FLOW-RPTB.9/1` | `R-FLOW-RPTB.9` | `test_r_flow_rptb_9_check_only_flow_emits_verdict_table_and_bounds_cap` | Check-Only flow (`LOAD -> CHECK -> REPORT`, 0 patches) renders `## Check verdicts` with `pass`/`fail`/`uncheckable` rows, hex bytes, reasons, and enforces `MAX_REPORT_CHECK_ENTRIES_PER_BLOCK` truncation disclosure. |
| `R-FLOW-RPTB.10/1` | `R-FLOW-RPTB.10` | `test_r_flow_rptb_10_all_operations_and_paused_status_render_in_markdown` | Full multi-operation flow renders `## Source provenance` (incl. A2L + funnel), `## Check verdicts`, `## Change attribution`, `## CRC computation`, `## A2B image delta`, `## External step evidence`, enriched `## Written files`, and `PAUSED` status when paused; hostile tokens inject zero live Markdown structures. |
| `R-FLOW-RPTB.11/1` | `R-FLOW-RPTB.11` | `test_r_flow_rptb_11_exclusions_facets_presets_and_title_filter_output` | `excluded_blocks`, `facet_overrides` (`ledger`, `details`, `verdicts`, `bytes`, `findings`), presets (`checks_only`, `exec_summary`), and custom `title` deterministically control both Markdown and HTML output. |
| `R-FLOW-RPTB.12/1` | `R-FLOW-RPTB.12` | `test_r_flow_rptb_12_html_composer_is_self_contained_xss_safe_and_bounded` | `compose_flow_report_html` emits standalone HTML5 with zero external URLs, escapes `<script>` / attribute breakouts, redacts host paths, and stays `<= FLOW_REPORT_MAX_TOTAL_BYTES`. |
| `R-FLOW-RPTB.13/1` | `R-FLOW-RPTB.13` | `test_r_flow_rptb_13_run_flow_writes_md_html_and_both_formats` | `run_flow` with `ReportBlock(report_format="md"|"html"|"both")` writes `.md`, `.html`, or both without overwriting on same-second collisions, populates `result.report_paths`, and leaves `written_paths` image-only. |
| `R-FLOW-RPTB.14/1` | `R-FLOW-RPTB.14` | `test_r_flow_rptb_14_mid_flow_report_slices_structured_records_positionally` | Mid-flow `ReportBlock` includes only upstream `CheckBlock`/`CrcBlock`/`WriteOutBlock` records, while trailing `ReportBlock` includes the full pipeline. |
| `R-FLOW-RPTB.15/1` | `R-FLOW-RPTB.15` | `test_r_flow_rptb_15_fused_report_carries_structured_summaries_filter_and_html` | `build_fused_report_state(..., included_variants=...)` filters variants & rollup counts, includes per-variant check/CRC/patch summaries in MD & HTML, and writes requested formats via `write_fused_flow_report_outputs`. |
| `R-FLOW-RPTB.16/1` | `R-FLOW-RPTB.16` | `test_r_flow_rptb_16_reports_hub_generates_dual_format_structured_flow_report` | `build_report_catalog` advertises `supports_html=True` for `flow_run`, and `generate_selected_reports(..., ["flow_run"], fmt="both"|"html")` writes structured MD and HTML reports including check verdicts. |
