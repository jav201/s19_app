# Inc 2 Requirements — Structured Flow Report Composer (MD + HTML + Fused + Reports Hub)

- **Batch:** `2026-12-08-flow-report-block`
- **Increment:** `inc-2`
- **User Story:** `US-FLOW-RPT-2`
- **US-FLOW-RPT-2:** The flow report composer (Markdown, HTML, Fused, and Reports Hub) renders per-operation sections controlled by `≡ REPORT` block exclusions and facet toggles with safe escaping and byte-budget bounding.
- **Target Source Files (4/4):**
  - `s19_app/tui/services/flow_report_service.py`
  - `s19_app/tui/services/flow_execution_service.py`
  - `s19_app/tui/services/flow_fused_report_service.py`
  - `s19_app/tui/services/report_hub_service.py`

## EARS Requirements

### R-FLOW-RPTB.9 — Check-Only and mixed-flow structured `Check verdicts` reporting
- **Story:** `US-FLOW-RPT-2`
- **Statement:** When `compose_flow_report` composes a report whose run state includes one or more non-excluded `FlowCheckRecord` items (including a Check-Only flow with zero patches), the system shall emit a `## Check verdicts` section listing each check block's aggregate counts and (when `verdicts` or `details` is enabled) its per-entry verdict rows (address, length, expected/actual hex bytes when `bytes` is enabled, verdict, linkage symbol, and uncheckable reason), bounded per block by `MAX_REPORT_CHECK_ENTRIES_PER_BLOCK` with an explicit omission notice.

### R-FLOW-RPTB.10 — Default structured reporting for Source, CRC, A2B, External Step, Write-Out, and Paused status
- **Story:** `US-FLOW-RPT-2`
- **Statement:** When `compose_flow_report` composes a report carrying non-excluded `FlowSourceRecord`, `FlowCrcRecord`, `FlowA2BRecord`, `FlowExternalRecord`, or `FlowWriteRecord` entries, the system shall emit the corresponding structured sections (`## Source provenance`, `## CRC computation`, `## A2B image delta`, `## External step evidence`, and enriched `## Written files`) with all file-derived values rendered through `_md_safe`, and if `state.paused` is `True` (without `aborted`), the system shall render header status `PAUSED`.

### R-FLOW-RPTB.11 — F2 `ReportBlock` exclusions, per-facet toggles, presets, and custom title
- **Story:** `US-FLOW-RPT-2`
- **Statement:** When `FlowReportState.report_block` specifies `excluded_blocks`, `facet_overrides` over `("ledger", "details", "verdicts", "bytes", "findings")`, presets (`checks_only`, `exec_summary`), or a non-empty `title`, the system shall omit excluded blocks' rows and sections, honor each block's resolved facet flags across both Markdown and HTML composition, and render the custom title safely in the report header.

### R-FLOW-RPTB.12 — Self-contained, XSS-safe, byte-bounded HTML flow report composer
- **Story:** `US-FLOW-RPT-2`
- **Statement:** When `compose_flow_report_html(state, generated_at)` composes a flow report, the system shall emit a self-contained HTML5 document (zero external URLs/scripts) mirroring all active F2 sections with every untrusted text value HTML-escaped (`quote=True`), absolute host paths redacted from findings/diagnostics, and total UTF-8 output bounded by `FLOW_REPORT_MAX_TOTAL_BYTES`.

### R-FLOW-RPTB.13 — Multi-format report emission (`md`, `html`, `both`) in `write_flow_report_outputs` and `run_flow`
- **Story:** `US-FLOW-RPT-2`
- **Statement:** When `run_flow` executes a `ReportBlock` (or trailing `auto_report`) configured with `report_format` in `{"md", "html", "both"}`, the system shall write the requested `.md` and/or `.html` files into `<project>/reports/` using collision-free timestamp filenames without overwriting existing files, record every written file in `FlowRunResult.report_paths`, and keep `written_paths` limited to image outputs.

### R-FLOW-RPTB.14 — Positional structured slicing (`D-2`) across mid-flow `ReportBlock`s
- **Story:** `US-FLOW-RPT-2`
- **Statement:** When a `ReportBlock` executes mid-flow in `run_flow`, the system shall pass only upstream blocks and structured records (`source_records`, `check_records`, `change_records`, `refusals`, `crc_records`, `a2b_records`, `external_records`, `write_records`) from block indices strictly before that `ReportBlock` into `FlowReportState`.

### R-FLOW-RPTB.15 — Fused multi-image structured summaries, variant filtering, and HTML export
- **Story:** `US-FLOW-RPT-2`
- **Statement:** When `build_fused_report_state` projects a `FusedFlowRunResult` (with optional `included_variants` filtering), the system shall carry per-variant check, change, and CRC summaries into `compose_fused_flow_report` and `compose_fused_flow_report_html`, recompute filtered rollup counts accurately, and support `"md"`, `"html"`, and `"both"` via `write_fused_flow_report_outputs`.

### R-FLOW-RPTB.16 — Unified Reports Hub dual-format `flow_run` generation
- **Story:** `US-FLOW-RPT-2`
- **Statement:** When `build_report_catalog` and `generate_selected_reports` process `flow_run` in `report_hub_service`, the system shall advertise `supports_md=True` and `supports_html=True`, forward all structured `FlowRunResult` records into `FlowReportState`, and atomically generate `.md`, `.html`, or both into the resolved destination directory.
