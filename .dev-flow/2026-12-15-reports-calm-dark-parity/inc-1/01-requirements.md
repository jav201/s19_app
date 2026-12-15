# Requirements, reports calm-dark parity, increment 1

## User stories

**US-1.** As an ECU calibration engineer reviewing reports on screen and printing PDFs for release sign-off, I want all HTML reports to use the Calm Dark palette on screen and switch automatically to Paper Light when printed, with zero scripts and zero external URLs, so that screen and print outputs stay readable and safe.

**US-4.** As a calibration engineer importing CDFX files or comparing MAC and A2L artifacts, I want filled semantic pills, a status bar, inline limit gauges, a diverging 2D map heatmap, progressive disclosure cards, and zero-JS status filters, so that blocked and warning items stand out at once.

**US-6.** As an auditor comparing reports from one session, I want one canonical UTC timestamp format (`YYYY-MM-DD HH:MM:SS UTC`), consistent colored check verdict pills, and succinct ASD-STE100 copy across all reports, so that audits stay fast and unambiguous.

**US-7.** As a maintainer, I want the shared report style module to stay pure Python standard library with zero TUI imports, pass the hue census and markup safety checks, and leave all engine-frozen paths untouched, so that architecture invariants remain intact.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-RPT-THEME.1 | The system shall build the shared HTML report styling module using only Python standard library imports with zero Textual, Rich, insight style, or render format imports. [US-7] | 4/4 forbidden import families absent | a mutant that imports insight style inside the report style module |
| R-RPT-THEME.2 | When rendering a standard HTML report document, the system shall embed the Calm Dark screen palette tokens `#0a0e1b`, `#0f1525`, `#e9e9e9`, and `#91abec` plus an `@media print` Paper Light override `#ffffff` and `#0f172a` with zero script tags and zero external URLs. [US-1] | 6/6 token and safety checks | a mutant that drops the `@media print` override from the base stylesheet |
| R-RPT-THEME.3 | Where Print-First Paper Light mode is enabled for a document, the system shall emit Paper Light root color tokens on screen and preserve the shared print rules with zero script tags. [US-1] | 3/3 light-mode checks | a mutant that ignores the light default flag and omits light root tokens |
| R-RPT-THEME.4 | When formatting a report timestamp, the system shall convert timezone-aware timestamps to UTC, treat naive timestamps as UTC, and emit the exact `YYYY-MM-DD HH:MM:SS UTC` format. [US-6] | 3/3 timezone cases | a mutant that outputs ISO format with offset instead of UTC string |
| R-RPT-THEME.5 | If hostile HTML markup, dropped Unicode control categories, non-positive truncation limits, or style-closing sequences appear in report fields or extra CSS, then the system shall escape HTML characters, substitute the replacement glyph for dropped categories, clamp non-positive limits to empty output, and neutralize style-tag breakouts. [US-7] | 5/5 hostile payload classes | a mutant that skips HTML escaping or leaves closing style tags intact |
| R-RPT-THEME.6 | When rendering report header, table of contents, KPI strip, semantic pill, callout, or footer blocks, the system shall escape every supplied text label and normalize unrecognized tones or anchor identifiers to safe defaults. [US-1] | 6/6 component builders | a mutant that passes raw unescaped anchor or tone strings into attributes |
| R-RPT-THEME.7 | When rendering an inline SVG stacked bar or limit-ruler gauge, the system shall apply semantic CSS classes, show explicit overflow indicators outside legal limits, and render zero-total or non-finite inputs without raising an exception or emitting NaN coordinates. [US-4] | 4/4 geometry and edge cases | a mutant that omits overflow markers or divides by zero on empty totals |
| R-RPT-THEME.8 | When rendering a diverging 2D calibration heatmap, the system shall classify finite signed deltas into symmetric negative, zero, and positive cell classes and render missing or non-finite cells as neutral without raising an exception. [US-4] | 5/5 delta classes and edge cases | a mutant that assigns positive class to negative deltas or fails on NaN |
| R-RPT-THEME.9 | When rendering progressive disclosure item cards and status filter controls, the system shall emit native `<details>` cards obeying caller open policy and pure-CSS radio filter rules that unhide every item under `@media print` with zero script tags. [US-4] | 4/4 disclosure and filter checks | a mutant that drops the open attribute or omits the print unhide rule |
| R-RPT-THEME.10 | The system shall classify every browser-surface hex color literal introduced in the shared report style module inside the hue completeness census exclusions with zero unaccounted or stale literals. [US-7] | 1/1 hue census pass | a mutant that introduces an unregistered hex literal in report style |

## Slice

| Function | File | Requirements |
|---|---|---|
| format_report_utc | s19_app/tui/services/report_style.py | R-RPT-THEME.1, R-RPT-THEME.4 |
| escape_html | s19_app/tui/services/report_style.py | R-RPT-THEME.1, R-RPT-THEME.5 |
| render_html_document | s19_app/tui/services/report_style.py | R-RPT-THEME.2, R-RPT-THEME.3, R-RPT-THEME.5, R-RPT-THEME.10 |
| render_report_header | s19_app/tui/services/report_style.py | R-RPT-THEME.6 |
| render_toc | s19_app/tui/services/report_style.py | R-RPT-THEME.6 |
| render_kpi_strip | s19_app/tui/services/report_style.py | R-RPT-THEME.6 |
| render_pill | s19_app/tui/services/report_style.py | R-RPT-THEME.6 |
| render_callout | s19_app/tui/services/report_style.py | R-RPT-THEME.6 |
| render_footer | s19_app/tui/services/report_style.py | R-RPT-THEME.6 |
| render_stacked_bar_svg | s19_app/tui/services/report_style.py | R-RPT-THEME.7 |
| render_limit_gauge_svg | s19_app/tui/services/report_style.py | R-RPT-THEME.7 |
| render_diverging_heatmap | s19_app/tui/services/report_style.py | R-RPT-THEME.8 |
| render_details_card | s19_app/tui/services/report_style.py | R-RPT-THEME.9 |
| render_status_filter | s19_app/tui/services/report_style.py | R-RPT-THEME.9 |
