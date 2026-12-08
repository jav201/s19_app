# Inc 1 Requirements — Flow Report Block Model, Persistence & Execution Capture

- **Batch:** `2026-12-08-flow-report-block`
- **Increment:** `inc-1`
- **User Story:** `US-FLOW-RPT-1`
- **US-FLOW-RPT-1:** Every executed flow operation (`LOAD`, `CHECK`, `PATCH`, `CRC`, `A2B-DIFF`, `EXT-STEP`, `WRITE-OUT`) captures structured reportable data by default and feeds a configurable `≡ REPORT` block, including Check-Only flows with zero patches.
- **Target Source Files (3/4):**
  - `s19_app/tui/services/flow_model.py`
  - `s19_app/tui/services/flow_persistence_service.py`
  - `s19_app/tui/services/flow_execution_service.py`

## EARS Requirements

### R-FLOW-RPTB.1 — Configurable `ReportBlock` model with backward-compatible defaults
- **Story:** `US-FLOW-RPT-1`
- **Statement:** When a `ReportBlock` is instantiated without arguments, the system shall preserve default values (`kind="report"`, `report_format="md"`, `excluded_blocks=()`, `facet_overrides=()`, `title=""`), and when configured with format (`"md"`, `"html"`, or `"both"`), excluded upstream block indices, per-block facet overrides over `("ledger", "details", "verdicts", "bytes", "findings")`, or a custom report title, the system shall retain those fields immutably on the frozen dataclass.

### R-FLOW-RPTB.2 — Auto-wired default facet matrix and preset resolution
- **Story:** `US-FLOW-RPT-1`
- **Statement:** When `resolve_report_sources(report_block, upstream_blocks)` resolves a `ReportBlock` against its upstream blocks, the system shall include every non-report upstream block by default with its kind's default F2 facet flags (`build_default_report_facets`), apply `excluded_blocks` and `facet_overrides` deterministically, and support the three presets (`"all_auto"`, `"checks_only"`, `"exec_summary"`) via `apply_report_preset`.

### R-FLOW-RPTB.3 — Backward-compatible `ReportBlock` serialization and round-trip persistence
- **Story:** `US-FLOW-RPT-1`
- **Statement:** When `flow_to_dict` serializes a bare default `ReportBlock()`, the system shall emit `{"kind": "report"}` with no extra keys, and when `flow_to_dict` serializes a customized `ReportBlock`, the system shall emit only its non-default fields (`report_format`, `excluded_blocks`, `facet_overrides`, `title`) such that `dict_to_flow` round-trips an equal `ReportBlock`.

### R-FLOW-RPTB.4 — Fail-closed `ReportBlock` schema validation
- **Story:** `US-FLOW-RPT-1`
- **Statement:** If an untrusted flow payload contains an unknown field on a `report` block, an invalid `report_format`, an out-of-range / negative / boolean / duplicate index in `excluded_blocks`, a malformed / unknown-facet / non-boolean / duplicate entry in `facet_overrides`, or a non-string / over-cap / NUL-or-newline-bearing `title`, the system shall reject the whole flow fail-closed with `FLOW-BAD-FIELD`.

### R-FLOW-RPTB.5 — Per-entry `CheckBlock` verdict capture during `run_flow`
- **Story:** `US-FLOW-RPT-1`
- **Statement:** When `run_flow` executes a `CheckBlock` (including in a Check-Only flow with zero `PatchBlock`s), the system shall retain a `FlowCheckRecord` in `FlowRunResult.check_records` containing the aggregate counts and one `FlowCheckEntryRecord` per `CheckRunEntry` (address range, expected bytes, actual bytes, verdict, linkage, symbol, reason code, and reason) in document order.

### R-FLOW-RPTB.6 — Structured execution capture across all other flow operations
- **Story:** `US-FLOW-RPT-1`
- **Statement:** When `run_flow` executes `SourceBlock`, `CrcBlock`, `A2BBlock`, `ExternalStepBlock`, or `WriteOutBlock`, the system shall retain the corresponding structured record (`FlowSourceRecord`, `FlowCrcRecord`, `FlowA2BRecord`, `FlowExternalRecord`, `FlowWriteRecord`) on `FlowRunResult` in execution order and propagate those structured records onto `ChainRunOutcome` in `run_chain_set`.

### R-FLOW-RPTB.7 — Opt-in trailing auto-report preserving `AT-006` and `AMD-11`
- **Story:** `US-FLOW-RPT-1`
- **Statement:** When `run_flow` executes a non-empty flow with `FlowContext(auto_report=True, defer_report=False)` and no explicit `ReportBlock` ran, the system shall write one flow report under `<project>/reports/` and record its path in `FlowRunResult.report_paths` while keeping `len(result.block_results) == len(flow.blocks)` and `written_paths` free of report files; when `auto_report=False` (the default) and no `ReportBlock` is present, the system shall write zero reports.

### R-FLOW-RPTB.8 — Explicit `ReportBlock` path tracking and fused auto-report parity
- **Story:** `US-FLOW-RPT-1`
- **Statement:** When an explicit `ReportBlock` writes a report during `run_flow`, the system shall record each written path in `FlowRunResult.report_paths` without adding it to `written_paths`, and when `run_flow_over_variants` executes with `FlowContext(auto_report=True)` on a flow without an explicit `ReportBlock`, the system shall write the single fused report to `FusedFlowRunResult.report_path`.
