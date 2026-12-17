# Requirements, reports calm-dark parity, increment 1

## User stories

**US-1.** As an ECU calibration engineer reviewing reports on screen and printing PDFs for release sign-off, I want all HTML reports to use the Calm Dark palette on screen and switch automatically to Paper Light when printed, with zero scripts and zero external URLs, so that screen and print outputs stay readable and safe.

**US-4.** As a calibration engineer importing CDFX files or comparing MAC and A2L artifacts, I want filled semantic pills, a status bar, inline limit gauges, a diverging 2D map heatmap, progressive disclosure cards, and zero-JS status filters, so that blocked and warning items stand out at once.

**US-6.** As an auditor comparing reports from one session, I want one canonical UTC timestamp format (`YYYY-MM-DD HH:MM:SS UTC`), consistent colored check verdict pills, and succinct ASD-STE100 copy across all reports, so that audits stay fast and unambiguous.

**US-7.** As a maintainer, I want the shared report style module to stay pure Python standard library with zero TUI imports, pass the hue census and markup safety checks, and leave all engine-frozen paths untouched, so that architecture invariants remain intact.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-RPT-THEME.1 | The system shall build the shared HTML report styling module using only absolute Python standard library imports outside `logging` with zero relative imports, zero `s19_app` package imports, zero Textual imports, and zero Rich imports. [US-7] | 6/6 import purity checks | a mutant that imports `logging` or `insight_style` inside the report style module |
| R-RPT-THEME.2 | When rendering a standard HTML report document, the system shall emit Calm Dark screen tokens (`#0a0e1b`, `#0f1525`, `#e9e9e9`, `#91abec`), an `@media print` Paper Light override (`color-scheme: light`, `#ffffff`, `#0f172a`, and dark print semantic hues), zero script tags, zero inline `xmlns` URLs, and zero external URLs. [US-1] | 10/10 token and safety checks | a mutant that drops the `@media print` semantic light override from the base stylesheet |
| R-RPT-THEME.3 | Where Print-First Paper Light mode is enabled for a document, the system shall emit Paper Light root tokens and `color-scheme: light` outside `@media print` after Calm Dark root tokens and preserve the shared print rules with zero script tags. [US-1] | 4/4 light-mode cascade checks | a mutant that omits the screen Paper Light root override block |
| R-RPT-THEME.4 | When formatting a report timestamp or defaulting a missing timestamp to current UTC time, the system shall convert timezone-aware timestamps to UTC, treat naive timestamps with absent UTC offset as UTC, and emit the exact `YYYY-MM-DD HH:MM:SS UTC` format. [US-6] | 4/4 timestamp cases | a mutant that calls local astimezone on naive input or emits ISO offset format |
| R-RPT-THEME.5 | If hostile HTML markup, dropped Unicode categories (`Cc`, `Cf`, `Cs`, `Zl`, `Zp` except preserved `\n` and `\t`), non-positive truncation limits, or style-breakout, CSS backslash-escaped, and external CSS directives (`</style`, `<script`, `@import`, CSS `url` functions, CSS `expression` functions, `http://`, `https://`, `file://`, `data:`, `//`) appear in report fields or extra CSS, then the system shall escape HTML characters, substitute the replacement glyph in fields and extra CSS, truncate positive limits to `limit` characters plus `...` with bounded pre-scan, clamp non-positive limits to empty output, and neutralize CSS breakouts without reassembly or corrupting adjacent CSS comments. [US-7] | 11/11 hostile payload checks | a mutant that leaves nested `</st</styleyle>`, CSS backslash-escaped `@import`, or lone surrogates intact in extra CSS |
| R-RPT-THEME.6 | When rendering report header, table of contents, KPI strip, semantic pill, callout, or footer blocks, the system shall escape every supplied label and normalize unrecognized tones or non-conforming anchor identifiers to safe defaults (`sec-` prefix for anchors failing `^[A-Za-z][A-Za-z0-9_-]*$`). [US-1] | 7/7 component builders | a mutant that emits raw unescaped TOC labels, anchor ids, or tone attributes |
| R-RPT-THEME.7 | When rendering an inline SVG stacked bar or limit-ruler gauge, the system shall escape all labels and symbols, whitelist SVG bar classes with neutral fallback, support single-value and extended-limit gauges with explicit overflow indicators and `Limit gauge for` aria labels, and handle zero totals, equal or inverted limits, float span overflow, and non-finite inputs without raising an exception or emitting NaN or `xmlns` URLs. [US-4] | 8/8 SVG geometry and safety checks | a mutant that omits overflow cues or produces NaN on huge finite limit spans |
| R-RPT-THEME.8 | When rendering a diverging 2D calibration heatmap inside `.hm-card` and `table.hm-tbl`, the system shall escape all text headers, classify finite deltas against zero epsilon `1e-12` and strong cutoff `0.5` of max absolute delta, preserve finite calibration values for missing deltas, and handle ragged shapes, short headers, all-zero deltas, and non-finite entries without raising an exception. [US-4] | 7/7 heatmap classification and edge checks | a mutant that overwrites finite values with dash on missing deltas or flips delta classes |
| R-RPT-THEME.9 | When rendering progressive disclosure item cards and status filter controls, the system shall emit native `<details>` cards obeying caller open policy, preserve `[a-z0-9_-]+` status tokens across cards and filter match rules, scope each filter inside `.filter-group` with collision-free radio IDs and escaped labels, and unhide `tr` and `details` elements with native display types under `@media print` with zero script tags. [US-4] | 7/7 disclosure, filter, and print checks | a mutant that strips underscores from status tokens or uses `display: block` on filtered table rows |
| R-RPT-THEME.10 | The system shall classify every new browser-surface hex literal introduced by the shared report style module inside the hue completeness census exclusions without duplicating claimed TUI hues or leaving stale exclusions. [US-7] | 1/1 hue census pass | a mutant that adds an unregistered hex literal to the report style module |
| R-RPT-THEME.11 | The system shall keep the minimal stylesheet at or under 4096 UTF-8 bytes and the base stylesheet at or under 14336 UTF-8 bytes with LF-only line endings and preserve Calm Dark root tokens, `@media print` Paper Light overrides, and core flow/project layout classes in both stylesheets. [US-1] | 4/4 stylesheet budget and LF checks | a mutant that exceeds the 4096-byte minimal CSS cap or injects CRLF line endings |

## Slice

| Function | File | Requirements |
|---|---|---|
| format_report_utc | s19_app/tui/services/report_style.py | R-RPT-THEME.1, R-RPT-THEME.4 |
| escape_html | s19_app/tui/services/report_style.py | R-RPT-THEME.1, R-RPT-THEME.5 |
| sanitize_extra_css | s19_app/tui/services/report_style.py | R-RPT-THEME.2, R-RPT-THEME.5 |
| render_html_document | s19_app/tui/services/report_style.py | R-RPT-THEME.2, R-RPT-THEME.3, R-RPT-THEME.5, R-RPT-THEME.10, R-RPT-THEME.11 |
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
