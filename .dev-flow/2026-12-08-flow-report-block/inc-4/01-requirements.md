# Inc 4 Requirements — Flow Execution Multi-Lane Report Cards, Set-Report Toggles & Default TUI Auto-Reporting

- **Batch:** `2026-12-08-flow-report-block`
- **Increment:** `inc-4`
- **User Stories:** `US-FLOW-RPT-3`, `US-FLOW-RPT-4`
- **US-FLOW-RPT-4:** Flow Execution displays per-lane `≡ REPORT` section counts and formats, emits structured Check-Only and mixed-lane reports, and supports per-lane chain-set report inclusion toggles.
- **Target Source Files (4/4):**
  - `s19_app/tui/services/flow_execution_service.py`
  - `s19_app/tui/flow_screens.py`
  - `s19_app/tui/app/flow.py`
  - `s19_app/tui/window_help.py`

## EARS Requirements

### R-FLOW-RPTB.23 — Flow Builder Run default auto-reporting and inline report caption
- **Story:** `US-FLOW-RPT-3`
- **Statement:** When the operator presses `Run` (`#flow_run`) in `FlowBuilderPanel` on a non-empty flow that contains no `ReportBlock`, the system shall execute `run_flow` with `auto_report=True` so a structured Markdown flow report is written under `reports/` and shall append ` · report: reports/<filename>` inline onto `.flow-ribbon-cap` without adding any vertical row to `#flow_result`.

### R-FLOW-RPTB.24 — Flow Execution `≡ REPORT` card auto-wired section count and format display
- **Story:** `US-FLOW-RPT-4`
- **Statement:** When `FlowExecutionPanel` renders a lane containing a `ReportBlock`, the system shall render its card body with `<included>/<total> sec · <format>` (`MD`, `HTML`, or `MD+HTML`) on row 1 and the scrubbed custom title (or `→ reports/*` when untitled) on row 2.

### R-FLOW-RPTB.25 — Flow Execution per-lane Chain-Set Report inclusion toggle and `?` help coverage
- **Story:** `US-FLOW-RPT-4`
- **Statement:** When `FlowExecutionPanel` mounts a lane, the system shall display a focusable `FlowChip` (`#fx_rpt_<index>`, default `"Set Report: on"`) on the lane's 1-row header that toggles between `"Set Report: on"` (`in_set_report=True`) and `"Set Report: off"` (`in_set_report=False`) via click, `Enter`, or `Space`, and `WINDOW_HELP_SECTIONS["flow_execution"]` shall document `Set Report`.

### R-FLOW-RPTB.26 — Chain-Set Report structured Check verdicts, lane reports, and per-lane inclusion filtering
- **Story:** `US-FLOW-RPT-4`
- **Statement:** When `compose_chain_set_report` composes a chain-set report, the system shall filter the emitted chain sections to `included_chains` when specified (recording `Included chains` alongside `Chains` when filtered) and shall emit `## Check verdicts` whenever any included outcome carries `check_records` plus `## Lane reports` whenever any included outcome carries `report_paths`.

### R-FLOW-RPTB.27 — Flow Execution multi-lane auto-reporting and thread-safe parallel report emission
- **Story:** `US-FLOW-RPT-4`
- **Statement:** When the operator presses `Run` (`#fx_run`) in `FlowExecutionPanel` across Check-Only and mixed lanes in either `sequential` or `parallel` mode, the system shall execute `run_chain_set` with `auto_report=True` and `included_chains` from the active lane toggles while serializing report filename allocation so every lane produces collision-free per-lane report file(s) and the chain-set report includes only the lanes toggled `"Set Report: on"`.

### R-FLOW-RPTB.28 — Hostile text scrubbing and Flow Execution geometry preservation
- **Story:** `US-FLOW-RPT-4`
- **Statement:** If a lane name, check parameter name, or `ReportBlock.title` contains Rich markup tags or ASCII/C1 control bytes, then `FlowExecutionPanel` and `compose_chain_set_report` shall scrub or escape the text literally without injecting style spans or wrapping/overflowing `#fx_panel` at `118x54`.
