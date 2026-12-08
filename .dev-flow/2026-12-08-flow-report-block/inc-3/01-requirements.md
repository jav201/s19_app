# Inc 3 Requirements — Flow Builder F2 Auto-Wired Facet Matrix UI & `≡ REPORT` Palette Chip

- **Batch:** `2026-12-08-flow-report-block`
- **Increment:** `inc-3`
- **User Story:** `US-FLOW-RPT-3`
- **US-FLOW-RPT-3:** Flow Builder offers `≡ REPORT` as the 8th palette chip with the F2 3-zone Auto-Wired Facet Matrix editor and automatic default reporting on Run.
- **Target Source Files (4/4):**
  - `s19_app/tui/flow_screens.py`
  - `s19_app/tui/screens.py`
  - `s19_app/tui/styles.tcss`
  - `s19_app/tui/window_help.py`

## EARS Requirements

### R-FLOW-RPTB.17 — First-class `≡ REPORT` 8th palette chip and contextual add controls
- **Story:** `US-FLOW-RPT-3`
- **Statement:** When `FlowBuilderPanel` composes `#flow_palette`, the system shall offer `≡ REPORT` (`#flow_palette_report`, `BLOCK_REPORT`) as the 8th kind chip without clipping at `118x54` or wider viewports, and when selected, the system shall display only the report add controls (`#flow_report_format`, `#flow_report_preset`, `#flow_report_title`) while hiding every other kind's add controls.

### R-FLOW-RPTB.18 — Appending configured `ReportBlock` from Flow Builder `+ Add`
- **Story:** `US-FLOW-RPT-3`
- **Statement:** When the operator presses `+ Add` (`#flow_add`) while `BLOCK_REPORT` is selected, the system shall build a `ReportBlock` applying the chosen format (`md`, `html`, or `both`), preset (`all_auto`, `checks_only`, or `exec_summary` resolved against the current upstream blocks), and optional single-line title, refusing any title containing a NUL character via `#flow_wiring_notice` without mutating the chain.

### R-FLOW-RPTB.19 — Auto-wired `≡ REPORT` card rendering on `#flow_pipeline`
- **Story:** `US-FLOW-RPT-3`
- **Statement:** When `pipeline_text` renders a chain containing a `ReportBlock`, the system shall render its card with live auto-wired upstream feeder counts (`<included>/<total> upstream`), configured format (`MD`, `HTML`, or `BOTH`), safe scrubbed note (`title` or `F2 facet matrix`), and target pattern (`reports/*.md`, `reports/*.html`, or `reports/*.md+.html`).

### R-FLOW-RPTB.20 — 3-zone F2 Auto-Wired Facet Matrix editor in `FlowBlockEditScreen`
- **Story:** `US-FLOW-RPT-3`
- **Statement:** When the operator picks a `ReportBlock` ledger number and opens `FlowBlockEditScreen`, the system shall mount the 3-zone F2 Auto-Wired Facet Matrix layout: Left upstream feeder tree (`#flow_edit_rpt_feeder`), Center per-operation × per-facet matrix (`#flow_edit_rpt_matrix`) with quick presets (`#flow_edit_preset_all_auto`, `#flow_edit_preset_checks_only`, `#flow_edit_preset_exec_summary`) and inclusion/facet toggles, and Right output contract (`#flow_edit_rpt_format`, `#flow_edit_rpt_title`, `#flow_edit_rpt_contract`).

### R-FLOW-RPTB.21 — Live facet/inclusion editing and validated save in `FlowBlockEditScreen`
- **Story:** `US-FLOW-RPT-3`
- **Statement:** When the operator toggles an upstream block's inclusion (`In`) or facet cell (`Ledger`, `Details`, `Verdicts`, `Bytes`, `Findings`), presses a preset chip, or edits format/title in `FlowBlockEditScreen`, the system shall update all three F2 zones live and, on `Save` (`#flow_edit_save`), validate the updated `ReportBlock` fail-closed through `dict_to_flow` and replace only that block in `FlowBuilderPanel` while preserving sibling blocks, funnel variables, and clipboard state.

### R-FLOW-RPTB.22 — End-to-end Flow Builder Check-Only execution and `?` help coverage
- **Story:** `US-FLOW-RPT-3`
- **Statement:** When an operator builds a Check-Only flow (`LOAD -> CHECK -> REPORT`) via the Flow Builder palette chips and presses `Run` (`#flow_run`), the system shall execute the flow and emit the configured Markdown/HTML report(s) containing the check verdicts, and Flow Builder's `?` help (`WINDOW_HELP_SECTIONS["flow"]`) shall document `REPORT`, `format`, `preset`, and `report title`.
