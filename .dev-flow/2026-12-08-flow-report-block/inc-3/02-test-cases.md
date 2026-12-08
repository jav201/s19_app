# Inc 3 Test Cases — Flow Builder F2 Auto-Wired Facet Matrix UI & `≡ REPORT` Palette Chip

- **Batch:** `2026-12-08-flow-report-block`
- **Increment:** `inc-3`
- **Test File:** `tests/test_tui_flow_report_block_f2.py`

| Case ID | Requirement | Test Function | What It Proves |
|---|---|---|---|
| `R-FLOW-RPTB.17/1` | `R-FLOW-RPTB.17` | `test_r_flow_rptb_17_report_palette_chip_and_contextual_add_controls` | `#flow_palette_report` is the 8th unclipped palette chip; clicking it marks `chip-selected` and shows only `#flow_report_format`, `#flow_report_preset`, `#flow_report_title`. |
| `R-FLOW-RPTB.18/1` | `R-FLOW-RPTB.18` | `test_r_flow_rptb_18_add_report_block_applies_format_preset_title_and_nul_guard` | `+ Add` appends a `ReportBlock` carrying selected format, preset exclusions/overrides against upstream blocks, and custom title; NUL in title refuses cleanly via `#flow_wiring_notice`. |
| `R-FLOW-RPTB.19/1` | `R-FLOW-RPTB.19` | `test_r_flow_rptb_19_pipeline_card_renders_live_upstream_count_and_format` | `pipeline_text` renders `<inc>/<total> upstream`, format (`BOTH`), scrubbed title, and `reports/*.md+.html` on the `≡ REPORT` card. |
| `R-FLOW-RPTB.20/1` | `R-FLOW-RPTB.20` | `test_r_flow_rptb_20_edit_modal_mounts_three_zone_f2_facet_matrix` | Editing a `ReportBlock` opens `FlowBlockEditScreen` with all 3 F2 zones (`#flow_edit_rpt_feeder`, `#flow_edit_rpt_matrix`, `#flow_edit_rpt_contract`), presets, format select, and prefilled title. |
| `R-FLOW-RPTB.21/1` | `R-FLOW-RPTB.21` | `test_r_flow_rptb_21_facet_toggles_and_presets_save_into_flow_preserving_state` | Toggling inclusion and individual facets + presets updates the 3 zones live and `Save` replaces only the `ReportBlock` with exact `excluded_blocks`/`facet_overrides`/`report_format`/`title`, preserving sibling blocks, funnel, and clipboard. |
| `R-FLOW-RPTB.22/1` | `R-FLOW-RPTB.22` | `test_r_flow_rptb_22_check_only_ui_build_and_run_writes_report_and_help_covers_controls` | Building `LOAD -> CHECK -> REPORT (Both)` via Flow Builder UI and pressing `Run` writes both `.md` and `.html` reports containing `Check verdicts`; `WINDOW_HELP_SECTIONS["flow"]` documents `REPORT`, `format`, `preset`, and `report title`. |
