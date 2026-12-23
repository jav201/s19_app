# Requirements, TUI Design 0.8.0 Batch 3, increment 5

## User stories

**US-TB3-5.** As an engineer auditing or generating release dossiers in Reports Hub, I want Status and format columns readable at narrow widths, compact single-line recent reports, relative destination resolution anchored to base_dir, async batch generation, and accurate help and KeyBar hints, so that reporting stays fast, clear, and discoverable.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB3.16 | When Reports Hub renders across 80x24, 104x30, 120x34, and 200x44 terminals, the system shall stack the catalog pane above the detail and recent panes below 110 columns preserving the narrow class below 85 columns so Status and format columns never clip horizontally, highlight the primary generation CTA, and cap desktop destination input width. [US-TB3-5] | 6/6 compact vertical split, zero catalog horizontal overflow, narrow class parity, primary CTA, and desktop destination cap checks pass | a mutant that omits the compact split below 110 columns leaving Status and Fmt clipped at 80x24 |
| R-TB3.17 | When Reports Hub displays recent report files or receives keyboard navigation inside the recent reports pane, the system shall render every recent report entry on a single non-wrapping line preserving full filenames, dock the recent reports pane cleanly beside the catalog at 120 columns or wider, and open the selected non-symlink report file in the report viewer on Enter. [US-TB3-5] | 6/6 single-line non-wrapping recents, full filename preservation, wide docking, cursor move, and Enter open checks pass | a mutant that wraps recent filenames across multiple lines or ignores Enter on the recent reports pane |
| R-TB3.18 | When Reports Hub resolves a relative destination path or runs batch report generation, the system shall resolve relative destination paths against the application base directory rejecting symlink traversal, execute batch report generation in a non-blocking exclusive worker off the Textual event loop with stale-completion dropping on close or superseding request, and report bounded exception class names on unexpected failures. [US-TB3-5] | 6/6 base_dir relative resolution, symlink rejection, off-thread non-blocking worker, stale-completion drop, and bounded exception checks pass | a mutant that ignores base_dir on relative paths, runs batch generation synchronously on the event-loop thread, or leaks raw exception text |
| R-TB3.19 | When the help catalog and sub-view key bar tables load for Reports Hub and CDFX Import, the system shall expose an authored Reports Hub help section mapped in the help key window table with overflow-scrolling step copy, populate CDFX Import sub-view key bar entries from live panel bindings, provide distinct scroll and accented focus cues in Reports Hub, and introduce zero raw hex color literals. [US-TB3-5] | 6/6 Reports Hub help section, help key window mapping, CDFX Import sub-view key bar, scroll and accented focus delta, and zero-hex checks pass | a mutant that omits the Reports Hub help section, empties CDFX Import sub-view keys, omits focus cues, or injects a raw hex literal |

## Slice

| Function | File | Requirements |
|---|---|---|
| `ReportHubPanel.compose` | `s19_app/tui/screens_directionb/report_hub.py` | R-TB3.16, R-TB3.17 |
| `ReportHubPanel._apply_width_class` | `s19_app/tui/screens_directionb/report_hub.py` | R-TB3.16, R-TB3.17 |
| `ReportHubPanel.invalidate_gen` | `s19_app/tui/screens_directionb/report_hub.py` | R-TB3.18 |
| `ReportHubPanel._render_recent` | `s19_app/tui/screens_directionb/report_hub.py` | R-TB3.17 |
| `ReportHubPanel.on_key` | `s19_app/tui/screens_directionb/report_hub.py` | R-TB3.17 |
| `ReportsMixin._resolve_reports_hub_dest_input` | `s19_app/tui/app/reports.py` | R-TB3.18 |
| `ReportsMixin._is_reports_hub_symlink_or_reparse` | `s19_app/tui/app/reports.py` | R-TB3.17, R-TB3.18 |
| `ReportsMixin._resolve_reports_hub_scan_dir` | `s19_app/tui/app/reports.py` | R-TB3.18 |
| `ReportsMixin._build_report_session_snapshot` | `s19_app/tui/app/reports.py` | R-TB3.18 |
| `ReportsMixin._refresh_reports_hub` | `s19_app/tui/app/reports.py` | R-TB3.18 |
| `ReportsMixin.on_report_hub_panel_generate_requested` | `s19_app/tui/app/reports.py` | R-TB3.18 |
| `ReportsMixin.on_report_hub_panel_open_recent_requested` | `s19_app/tui/app/reports.py` | R-TB3.17 |
| `ReportsMixin.on_report_hub_panel_close_requested` | `s19_app/tui/app/reports.py` | R-TB3.18 |
| `WINDOW_HELP_SECTIONS` | `s19_app/tui/window_help.py` | R-TB3.19 |
| `HELP_KEY_WINDOW` | `s19_app/tui/window_help.py` | R-TB3.19 |
| `SUBVIEW_KEYS` | `s19_app/tui/window_help.py` | R-TB3.19 |
| `_container_id` | `s19_app/tui/window_help.py` | R-TB3.19 |
| `b3_reports_hub_css` | `s19_app/tui/styles.tcss` | R-TB3.16, R-TB3.17, R-TB3.19 |
