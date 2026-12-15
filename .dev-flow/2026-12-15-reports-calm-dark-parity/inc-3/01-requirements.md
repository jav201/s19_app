# Requirements, reports calm-dark parity, increment 3

## User stories

**US-1.** As an ECU calibration engineer reviewing reports on screen and printing PDFs for release sign-off, I want all HTML reports to use the Calm Dark palette on screen and switch automatically to Paper Light when printed, with zero scripts and zero external URLs, so that screen and print outputs stay readable and safe.

**US-4.** As a calibration engineer importing CDFX files or comparing MAC and A2L artifacts, I want filled semantic pills, a status bar, inline limit gauges, a diverging 2D map heatmap, progressive disclosure cards, and zero-JS status filters, so that blocked and warning items stand out at once.

**US-6.** As an auditor comparing reports from one session, I want one canonical UTC timestamp format (`YYYY-MM-DD HH:MM:SS UTC`), consistent colored check verdict pills, and succinct ASD-STE100 copy across all reports, so that audits stay fast and unambiguous.

**US-7.** As a maintainer, I want report services to pass the hue census, import purity, and markup safety checks while leaving all engine-frozen paths untouched, so that architecture invariants remain intact.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-RPT-THEME.20 | When rendering a MAC comparison HTML report, the system shall render via the shared Calm Dark and `@media print` Paper Light stylesheet, emit executive `<header>`, `<nav class="toc">`, MAC A and B provenance cards, 4 KPI cards, inline SVG status breakdown bar, filled semantic status pills, a zero-JS CSS-only status filter on non-empty rows (omitted on empty rows, normalizing row status against the MAC status allowlist failing closed to `unchanged`), native `<details>` cards for raw source line diffs with rose deletion and teal addition classes, pre-escaped diagnostics callout, footer carrying `Tool version: <version>`, zero script tags, and zero external template URLs. [US-1] | 10/10 MAC HTML theme, filter, and safety checks | a mutant that drops the CSS status filter bar or omits `@media print` from MAC HTML |
| R-RPT-THEME.21 | When rendering an A2L comparison HTML report, the system shall render via the shared Calm Dark and `@media print` Paper Light stylesheet, emit executive `<header>`, `<nav class="toc">`, A2L A and B provenance cards, 4 KPI cards, inline SVG risk breakdown bar, filled semantic risk and block-status pills, a zero-JS CSS-only risk filter on non-empty rows (omitted on empty rows, normalizing row risk against the A2L risk allowlist failing closed to `meta`), supporting block diffs table, pre-escaped diagnostics callout, footer carrying `Tool version: <version>`, zero script tags, and zero external template URLs. [US-1] | 10/10 A2L HTML theme, filter, and safety checks | a mutant that drops the zero-JS risk filter or omits the SVG risk bar from A2L HTML |
| R-RPT-THEME.22 | When rendering a CDFX calibration import HTML report, the system shall render via the shared Calm Dark and `@media print` Paper Light stylesheet, emit executive `<header>`, `<nav class="toc">`, origin provenance cards with traversal warning badge, 4 KPI cards (`Ready`, `Warning`, `Blocked`, `Unchanged`), inline SVG status breakdown bar, a compact 7-column summary table (`Status`, `Symbol`, `Category`, `Address / Len`, `Values / Gauge`, `Units`, `Notes & Flags`), a zero-JS CSS-only status filter on non-empty items (`All` checked by default, `Action Needed`, `Blocked`, `Warning`, `Ready`, `Unchanged`, omitted on empty items, normalizing status against the CDFX status allowlist failing closed to `blocked`), pre-escaped diagnostics callout, footer carrying `Tool version: <version>`, zero script tags, and zero external template URLs. [US-4] | 10/10 CDFX HTML theme, table, and filter checks | a mutant that leaves 12 columns in the CDFX summary table or omits the status filter |
| R-RPT-THEME.23 | When rendering CDFX HTML item gauges, 2D maps, and detail disclosure cards, the system shall emit inline SVG limit-ruler gauges (using supplied A2L limits or soft-limit warning bounds, showing out-of-limits `.svg-dot-err` overflow markers), emit a diverging 2D map heatmap for finite numeric 2D maps (capped at 64x64 cells), and render every item detail inside a native `<details>` card opened by default for `blocked` or `warning` and collapsed by default for `ready` or `unchanged` carrying pre-escaped long name, feature, variant, encoded hex, axes, flags, warnings, block reason, and history. [US-4] | 8/8 gauge, heatmap, and disclosure checks | a mutant that opens `ready` CDFX `<details>` cards by default or omits the 2D heatmap |
| R-RPT-THEME.24 | When rendering the Full Calibration Set Release Dossier HTML report, the system shall render via the shared stylesheet with Print-First Paper Light screen default enabled, share Paper Light root tokens and `@media print` rules from the shared style module without duplicating root CSS tokens, preserve executive sign-off boxes, binary coverage SVG, limit gauge SVGs, map heatmaps, curve polylines, MAC drift, unattributed spans, and `<details>` appendices, and emit zero script tags and zero external template URLs. [US-1] | 9/9 H2 Print-First token sharing and structure checks | a mutant that disables `light_default` on the Full Calibration Dossier HTML |
| R-RPT-THEME.25 | When rendering MAC Diff, A2L Diff, CDFX Import, and Full Calibration Set Markdown and HTML reports, the system shall emit generated body timestamps in canonical `YYYY-MM-DD HH:MM:SS UTC` form (preserving `YYYYMMDDTHHMMSSZ` report filenames unchanged) and emit succinct ASD-STE100 headings and empty-state prose of at most 20 words per sentence. [US-6] | 8/8 body UTC timestamp and STE100 copy checks | a mutant that emits legacy `T..Z` ISO timestamps in MAC, A2L, CDFX, or Full Calibration bodies |
| R-RPT-THEME.26 | The system shall delete the legacy artifact HTML stylesheet and remove retired hex literal `#98a9c8` from source modules and from the hue completeness census exclusions with zero unaccounted or stale literals and zero forbidden imports. [US-7] | 2/2 hue census and import purity checks | a mutant that leaves retired `#98a9c8` in source comments or exclusions |

## Slice

| Function | File | Requirements |
|---|---|---|
| _render_mac_markdown | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.25 |
| _render_mac_html_row | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.20 |
| _render_mac_html | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.20, R-RPT-THEME.25, R-RPT-THEME.26 |
| _render_a2l_markdown | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.25 |
| _render_a2l_html_row | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.21 |
| _render_a2l_html_block_row | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.21 |
| _render_a2l_html | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.21, R-RPT-THEME.25, R-RPT-THEME.26 |
| _render_cdfx_markdown | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.25 |
| _render_cdfx_limit_gauge | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.23 |
| _render_cdfx_map_heatmap | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.23 |
| _render_cdfx_html_row | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.22, R-RPT-THEME.23 |
| _render_cdfx_html_detail | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.22, R-RPT-THEME.23 |
| _render_cdfx_html | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.22, R-RPT-THEME.23, R-RPT-THEME.25, R-RPT-THEME.26 |
| generate_cdfx_import_report_html | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.22, R-RPT-THEME.23 |
| _render_full_cal_html | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.24, R-RPT-THEME.25 |
| _render_full_cal_markdown | s19_app/tui/services/artifact_diff_report_service.py | R-RPT-THEME.25 |
