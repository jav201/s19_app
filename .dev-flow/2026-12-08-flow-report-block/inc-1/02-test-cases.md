# Inc 1 Test Cases — Flow Report Block Model, Persistence & Execution Capture

- **Batch:** `2026-12-08-flow-report-block`
- **Increment:** `inc-1`
- **Test File:** `tests/test_flow_report_block_model.py`

| Case ID | Requirement | Test Function | What It Proves |
|---|---|---|---|
| `R-FLOW-RPTB.1/1` | `R-FLOW-RPTB.1` | `test_r_flow_rpt_1_report_block_defaults_and_custom_fields` | Bare `ReportBlock()` defaults match backward-compatible contract; custom `report_format`, `excluded_blocks`, `facet_overrides`, `title` are frozen and hashable. |
| `R-FLOW-RPTB.2/1` | `R-FLOW-RPTB.2` | `test_r_flow_rpt_2_default_facet_resolution_and_presets` | `resolve_report_sources` auto-includes all 7 upstream block kinds with exact F2 default facets, skips nested `ReportBlock`, honors exclusions/overrides, and `apply_report_preset` produces distinct `all_auto` / `checks_only` / `exec_summary` configs. |
| `R-FLOW-RPTB.3/1` | `R-FLOW-RPTB.3` | `test_r_flow_rpt_3_persistence_bare_and_custom_roundtrip` | Bare `ReportBlock()` serializes to exact `{"kind": "report"}`; customized `ReportBlock(...)` omits default fields and round-trips field-for-field through JSON + `dict_to_flow`. |
| `R-FLOW-RPTB.4/1` | `R-FLOW-RPTB.4` | `test_r_flow_rpt_4_fail_closed_validation_rejects_hostile_report_fields` | Unknown keys, bad format, negative/OOB/bool/duplicate `excluded_blocks`, malformed/unknown-facet/non-bool/duplicate `facet_overrides`, and non-string/over-cap/NUL/newline `title` all reject the whole flow with `FLOW-BAD-FIELD`. |
| `R-FLOW-RPTB.5/1` | `R-FLOW-RPTB.5` | `test_r_flow_rpt_5_check_only_flow_captures_per_entry_verdicts` | Check-Only flow (`SourceBlock -> CheckBlock`, 0 patches) populates `result.source_records` and `result.check_records` with every `pass`, `fail`, and `uncheckable` entry (addresses, expected/actual bytes, linkage/symbol, reason code). |
| `R-FLOW-RPTB.6/1` | `R-FLOW-RPTB.6` | `test_r_flow_rpt_6_full_pipeline_captures_all_operation_records_and_chain_set` | Multi-operation flow (`Source -> Patch -> Check -> Crc -> A2B -> ExternalStep -> WriteOut`) populates `source_records`, `change_records`, `check_records`, `crc_records`, `a2b_records`, `external_records`, and `write_records` accurately, and `run_chain_set` carries them onto `ChainRunOutcome`. |
| `R-FLOW-RPTB.7/1` | `R-FLOW-RPTB.7` | `test_r_flow_rpt_7_auto_report_writes_when_opted_in_and_preserves_at006` | `FlowContext(auto_report=True)` writes a report on a Check-Only flow with no `ReportBlock`, records it in `result.report_paths`, keeps `len(result.block_results) == len(flow.blocks)` and `written_paths == []`; `auto_report=False` writes 0 reports. |
| `R-FLOW-RPTB.8/1` | `R-FLOW-RPTB.8` | `test_r_flow_rpt_8_explicit_report_paths_and_fused_auto_report` | Explicit `ReportBlock` appends to `result.report_paths` (not `written_paths`) and suppresses duplicate trailing auto-report; `run_flow_over_variants` with `auto_report=True` emits `fused.report_path` even without an explicit `ReportBlock`. |
