# Batch Plan — `2026-12-08-flow-report-block` (F2: Auto-Wired Facet Matrix)

- **Branch:** `feat/flow-report-block` (branched off merged `main` `2abf2838c`, PR #215)
- **Operator Verdict:** **F2 — Auto-Wired Facet Matrix** (`prototypes/flow_report_block_proto/VERDICT.md`, Notes: none)
- **Workflow:** Supervised Incremental `/dev-flow` (max 4 SOURCE files per increment; mandatory 7-section review packet and stop at every increment boundary)

## User Stories
- **US-FLOW-RPT-1:** As a calibration/release engineer building a flow (including a Check-Only flow with zero patches), I want every executed flow operation (`LOAD`, `CHECK`, `PATCH`, `CRC`, `A2B-DIFF`, `EXT-STEP`, `WRITE-OUT`) to capture structured reportable data by default and feed a configurable `≡ REPORT` block so nothing is silently omitted from reports.
- **US-FLOW-RPT-2:** As a calibration/release engineer, I want the flow report composer (Markdown + HTML + Fused + Reports Hub) to render per-operation sections controlled by the `≡ REPORT` block's exclusions and facet toggles (`Ledger`, `Details`, `Verdicts`, `Bytes`, `Findings`), with safe escaping and byte-budget bounding.
- **US-FLOW-RPT-3:** As a Flow Builder operator, I want `≡ REPORT` available as the 8th block in the Flow Builder palette with the approved F2 3-zone **Auto-Wired Facet Matrix** editor (upstream feeder tree, per-block × per-facet toggles + presets, output contract panel) and automatic default reporting when a flow executes.
- **US-FLOW-RPT-4:** As a Flow Execution operator, I want per-lane `≡ REPORT` status cards (`N/M` included sections + format tags), Check-Only and mixed-lane structured reports, and Fused Chain-Set per-lane inclusion toggles.

## Approved 4-Increment Split
1. **Inc 1 — Model, Persistence & Execution Structured Capture** *(APPROVED — active)*
   - Source files (3 / 4 max): `s19_app/tui/services/flow_model.py`, `s19_app/tui/services/flow_persistence_service.py`, `s19_app/tui/services/flow_execution_service.py`
   - Tests: `tests/test_flow_report_block_model.py` + `tests/test_id_registry.py` (`392 -> 393`)
   - Requirements: `R-FLOW-RPTB.1`..`R-FLOW-RPTB.8`
2. **Inc 2 — Structured Flow Report Composer (MD + HTML + Fused + Reports Hub)** *(pending Inc 1 approval & `AT-212` golden decision)*
   - Source files (3 / 4 max): `s19_app/tui/services/flow_report_service.py`, `s19_app/tui/services/flow_fused_report_service.py`, `s19_app/tui/services/report_hub_service.py`
3. **Inc 3 — Flow Builder F2 Auto-Wired Facet Matrix UI & `≡ REPORT` Palette Chip** *(pending Inc 2 approval)*
   - Source files (4 / 4 max): `s19_app/tui/flow_screens.py`, `s19_app/tui/app/flow.py`, `s19_app/tui/styles.tcss`, `s19_app/tui/window_help.py`
4. **Inc 4 — Flow Execution Multi-Lane Report Cards, Fused Toggles & Canon Fold** *(pending Inc 3 approval)*
   - Source files (3 / 4 max): `s19_app/tui/flow_screens.py`, `s19_app/tui/app/flow.py`, `s19_app/tui/app/project_load.py` + `REQUIREMENTS.md` canon fold + `trace_check.py --canon` + PR/CI

## Hard Guardrails
- Never touch frozen engine paths (`core.py`, `hexfile.py`, `range_index.py`, `validation/`, `tui/a2l.py`, `tui/mac.py`, `tui/color_policy.py`), `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `_FOCUS_TARGETS`.
- Service layer (`s19_app/tui/services/*`) remains 100% free of `textual` / `insight_style` imports (`C-7`).
- Bare `ReportBlock()` continues to serialize as `{"kind": "report"}` (`tests/test_flow_persistence.py:327`).
- Default `FlowContext(project_dir=...)` (`auto_report=False`) continues to write 0 reports when no `ReportBlock` is present (`tests/test_flow_report_wire.py::AT-006`).
- `len(result.block_results) == len(flow.blocks)` and `written_paths` image-only contract (`AMD-11`) stay invariant.
