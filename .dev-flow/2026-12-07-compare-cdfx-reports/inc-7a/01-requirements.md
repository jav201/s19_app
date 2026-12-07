# INC 7a — Unified Reports Hub Service & Wave 4 Prototype Verdict (Wave 4.1): Requirements (E1)

Batch `2026-12-07-compare-cdfx-reports`, increment 7a. Canon module: **S12** (`REQUIREMENTS.md`). Plan: `../PLAN.md`. Interfaces: `../interfaces.md`.

## Wave 4 `/tui-design` Prototype Round & Ruling

Three layout variants (`R1` single-column checklist + bottom log, `R2` live session catalog + selection & recent history split, `R3` 3×2 availability cards grid) were built in `prototypes/reports_hub_proto/`, audited with `tui_lint --strict` (`0/0`) and `tui_audit --sizes 80x24,120x34 --strict` (`0/0` across all 3 variants), and rendered to `prototypes/reports_hub_proto/reports_hub_decision.html`.
- **Selected variant: `R2` (Live Session Catalog + Selection & Recent History Split)** — lowest ink at `120x34` (`25.5%`), matches `s19_app`'s left-list / right-detail workbench idiom, shows unavailable reasons alongside recent generated reports simultaneously, and stays clean at `80x24`.

## User Stories

### US-CMP-08 — Unified Reports Hub
As an operator finishing an analysis session, I want a dedicated Reports Hub page showing every report available from live session state (available vs unavailable with clear reason), format selection (`MD`, `HTML`, `Both`), destination folder, batch generation of any/all selected reports, and a recent-reports history list, so I can deliver a complete evidence pack in one action.

## Scope & Slice

- **Source file (1 / 4 max):**
  - `s19_app/tui/services/report_hub_service.py` (`ReportSessionSnapshot`, `ReportCatalogEntry`, `ReportBatchItemOutcome`, `BatchReportOutcome`, `REPORT_HUB_IDS`, `build_report_catalog`, `collect_recent_reports`, `generate_selected_reports`)
- **Out of scope:** Reports Hub TUI panel (`inc-7b`); modifying frozen engine files.

## Requirements

| Id | Form | Requirement | Numeric pass threshold | Negative control planned for E4 | US |
|---|---|---|---|---|---|
| R-RPT-HUB.1 | When | When the system builds the session report catalog from a `ReportSessionSnapshot`, the system shall evaluate all 7 report kinds (`project`, `before_after`, `ab_diff`, `mac_diff`, `a2l_diff`, `cdfx_import`, `flow_run`) and mark each entry `available=True` only when its required live session artifact is present and non-refused, supplying an explicit non-empty `reason` for every entry. | 7/7 report IDs present in deterministic order; empty snapshot yields 0/7 available with non-empty reasons; populated snapshot yields 7/7 available | Mark `mac_diff` available even when `mac_compare_result is None` → empty-snapshot check fails → RED | US-CMP-08 |
| R-RPT-HUB.2 | When | When the operator requests batch generation of selected report IDs in format `md`, `html`, or `both`, the system shall generate every selected available report in the requested format(s) into `<project_dir>/reports/` or an explicit existing `dest_input` without overwriting existing files. | 3/3 format modes (`md` only, `html` only, `both`) across MAC/A2L/CDFX reports produce exact matching file extensions | Ignore `fmt="md"` and always write HTML too → `md`-only test finds unexpected `.html` → RED | US-CMP-08 |
| R-RPT-HUB.3 | If | If a batch request includes an unavailable or unknown report ID, then the system shall record that item as skipped with an explicit reason and continue generating all other selected available reports. | 2/2 (unavailable + unknown ID skipped while sibling available report succeeds) | Abort entire batch on first unavailable ID → sibling available report not generated → RED | US-CMP-08 |
| R-RPT-HUB.4 | If | If a batch request selects zero report IDs, passes an invalid format token outside `{"md", "html", "both"}`, or omits a valid destination when `project_dir is None`, then the system shall refuse the batch cleanly with zero files written. | 4/4 (empty selection, invalid format, empty no-project dest, non-existent/NUL dest) | Allow empty selection with `refused=False` → empty-selection refusal fails → RED | US-CMP-08 |
| R-RPT-HUB.5 | When | When the system scans a reports directory via `collect_recent_reports`, the system shall aggregate recent generated Markdown and HTML reports across all report families newest-first while excluding symlinks and non-regular files. | 3/3 (aggregates MAC/A2L/CDFX/project/diff reports, newest-first order, excludes symlinks) | Include symlinks in `collect_recent_reports` → symlink appears in list → RED | US-CMP-08 |
| R-RPT-HUB.6 | If | If an underlying single-report writer raises an unexpected exception during a batch run, then the system shall isolate that failure into a failed `ReportBatchItemOutcome` and still complete the remaining selected reports without raising. | 2/2 (failing item recorded `ok=False`, sibling item succeeds `ok=True`) | Remove per-item `try/except` in `generate_selected_reports` → exception aborts batch → RED | US-CMP-08 |
| R-RPT-HUB.7 | While | While executing any Report Hub service function, the system shall keep `report_hub_service.py` free of `textual`, `rich`, `insight_style`, or `logging` imports. | 1/1 AST purity scan confirms 0 forbidden imports | Add `import textual` → AST check fails → RED | US-CMP-08 |
