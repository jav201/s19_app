# Code-Wire Graph — INC 7b Unified Reports Hub R2 TUI Page

Batch `2026-12-07-compare-cdfx-reports`, increment 7b.

## Nodes

ReportHubPanel
req: R-RPT-HUB.8, R-RPT-HUB.9, R-RPT-HUB.10, R-RPT-HUB.11, R-RPT-HUB.12, R-RPT-HUB.13
in: Sequence[ReportCatalogEntry] catalog; Sequence[Path] recent_reports
out: Message GenerateRequested; Message RefreshRequested; Message CloseRequested
func: presentational R2 Live Session Catalog + Selection & Recent History split panel with `OsClipboardInput` destination, format buttons (`Both`/`MD`/`HTML`), `Toggle`, `Select All`, `Generate`, `Generate All`, `Refresh`, `Close`, `Text(...)` border titles, `safe_text` escaping, narrow class below 85 cols; zero service imports (C-7).
module: s19_app/tui/screens_directionb/report_hub.py
examples: (R-RPT-HUB.9/1) renders 7 rows and updates right detail pane on row highlight

action_open_reports_hub
req: R-RPT-HUB.8
in: S19TuiApp self
out: None
func: hides other `#screen_*` containers, shows `#screen_reports_hub`, and triggers `_refresh_reports_hub`.
module: s19_app/tui/app/navigation.py
examples: (R-RPT-HUB.8/1) shows `#screen_reports_hub` and `action_show_screen` hides it

_build_report_session_snapshot
req: R-RPT-HUB.9, R-RPT-HUB.10
in: S19TuiApp self
out: ReportSessionSnapshot snapshot
func: snapshots live session artifacts (loaded file, project dir, validation report, patch summary, A2B diff, MAC compare, A2L compare, CDFX plan, flow run).
module: s19_app/tui/app/reports.py
examples: (R-RPT-HUB.9/1) reflects active MAC & A2L compare results as `available=True`

on_report_hub_panel_generate_requested
req: R-RPT-HUB.10, R-RPT-HUB.11
in: ReportHubPanel.GenerateRequested event
out: None
func: invokes `generate_selected_reports`, logs metadata-only event via `_log_report_event(ok=...)`, refreshes recent list, and updates `#rpt_hub_status`.
module: s19_app/tui/app/reports.py
examples: (R-RPT-HUB.10/1) generates all selected reports into destination and reports count

## Edges

action_open_reports_hub ──▶ _build_report_session_snapshot
action_open_reports_hub ──▶ ReportHubPanel
ReportHubPanel ──▶ on_report_hub_panel_generate_requested
on_report_hub_panel_generate_requested ──▶ _build_report_session_snapshot
