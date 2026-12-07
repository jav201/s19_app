# INC 7b — Unified Reports Hub R2 TUI Page (Wave 4.2): Requirements (E1)

Batch `2026-12-07-compare-cdfx-reports`, increment 7b. Canon module: **S12** (`REQUIREMENTS.md`). Plan: `../PLAN.md`. Interfaces: `../interfaces.md`.

## User Stories

### US-CMP-08 — Unified Reports Hub
As an operator finishing an analysis session, I want a dedicated Reports Hub page showing every report available from live session state (available vs unavailable with clear reason), format selection (`MD`, `HTML`, `Both`), destination folder, batch generation of any/all selected reports, and a recent-reports history list, so I can deliver a complete evidence pack in one action.

## Scope & Slice

- **Source files (4 / 4 max):**
  - `s19_app/tui/screens_directionb/report_hub.py` (`ReportHubPanel`, R2 layout with `DEFAULT_CSS`, zero service imports)
  - `s19_app/tui/app/core.py` (mount `#screen_reports_hub` alongside `#screen_split_join`, add `("Reports Hub", "open_reports_hub")` to `EXTRA_PALETTE_ENTRIES`)
  - `s19_app/tui/app/navigation.py` (`action_open_reports_hub`, hide `#screen_reports_hub` on `action_show_screen`)
  - `s19_app/tui/app/reports.py` (`_build_report_session_snapshot`, `_refresh_reports_hub`, `on_report_hub_panel_generate_requested`, `on_report_hub_panel_refresh_requested`, `on_report_hub_panel_close_requested`)
- **Out of scope:** Touching `S19TuiApp.BINDINGS` or `SCREEN_CONTAINER_IDS` ten-rail census; frozen engine files.

## Requirements

| Id | Form | Requirement | Numeric pass threshold | Negative control planned for E4 | US |
|---|---|---|---|---|---|
| R-RPT-HUB.8 | When | When the operator invokes `open_reports_hub` from the `Ctrl+K` palette, the system shall display `#screen_reports_hub` exclusively and refresh the live 7-report catalog, and when the operator switches to any Rail screen or clicks Close, the system shall hide `#screen_reports_hub`. | 3/3 (`open_reports_hub` shows hub, `action_show_screen` hides hub, Close button hides hub) | Omit hiding `#screen_reports_hub` in `action_show_screen` → hub stays visible after rail switch → RED | US-CMP-08 |
| R-RPT-HUB.9 | When | When `#report_hub_panel` refreshes from live session state, the system shall populate all 7 catalog rows with selection toggles (`[x]` / `[ ]`), `READY`/`N/A` status, and reasons, plus the right-hand selection detail and recent reports list. | 3/3 (7 catalog rows, toggling selection updates selected set, right detail reflects highlighted report) | Skip toggling selection in `action_toggle_selection` → toggle button leaves selection unchanged → RED | US-CMP-08 |
| R-RPT-HUB.10 | When | When the operator selects format (`md`, `html`, or `both`) and clicks Generate Selected or Generate All Available, the system shall invoke `generate_selected_reports`, write the selected reports, refresh recent reports, log metadata-only events via `_log_report_event(ok=...)`, and report written counts in `#rpt_hub_status`. | 3/3 (batch writes `.md` + `.html`, recent list updates, status reports written count) | Skip calling `generate_selected_reports` in handler → 0 files written → RED | US-CMP-08 |
| R-RPT-HUB.11 | If | If a batch generation request has zero selected available reports or an invalid no-project destination, then the system shall surface the refusal diagnostic in `#rpt_hub_status` without crashing or writing files. | 2/2 (empty selection refusal + invalid dest refusal reported in status) | Drop refusal status update in `on_report_hub_panel_generate_requested` → refusal status missing → RED | US-CMP-08 |
| R-RPT-HUB.12 | When | When hostile Rich markup appears in report reasons or recent filenames and when the terminal is sized at `80x24` or `120x34`, the system shall render brackets literally (`C-17`, `Text(...)` border titles) and maintain non-zero table & detail geometry at both sizes. | 3/3 (literal markup + zero `@click` spans, non-zero geometry at `80x24` & `120x34`, `tui_audit 0/0`) | Assign plain `str` to `border_title` → `@click` span injects → RED | US-CMP-08 |
| R-RPT-HUB.13 | While | While `#report_hub_panel` is mounted, `report_hub.py` shall import zero service modules (`C-7`) and use only `OsClipboardInput` for destination text input. | 2/2 (AST check: 0 service imports, 0 stock `Input()` calls) | Import `report_hub_service` in `report_hub.py` → C-7 check fails → RED | US-CMP-08 |
