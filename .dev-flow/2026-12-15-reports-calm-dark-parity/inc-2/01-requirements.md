# Requirements, reports calm-dark parity, increment 2

## User stories

**US-1.** As an ECU calibration engineer reviewing reports on screen and printing PDFs for release sign-off, I want all HTML reports to use the Calm Dark palette on screen and switch automatically to Paper Light when printed, with zero scripts and zero external URLs, so that screen and print outputs stay readable and safe.

**US-2.** As a calibration reviewer reading A2B or Before-After reports, I want Before bytes marked in rose and After bytes marked in teal, with KPI cards, attribution bar, table of contents, and A2L multi-base signed delta breakdowns whenever an A2L is loaded, so that every byte change is clear.

**US-4.** As a calibration engineer importing CDFX files or comparing MAC and A2L artifacts, I want filled semantic pills, a status bar, inline limit gauges, a diverging 2D map heatmap, progressive disclosure cards, and zero-JS status filters, so that blocked and warning items stand out at once.

**US-6.** As an auditor comparing reports from one session, I want one canonical UTC timestamp format (`YYYY-MM-DD HH:MM:SS UTC`), consistent colored check verdict pills, and succinct ASD-STE100 copy across all reports, so that audits stay fast and unambiguous.

**US-7.** As a maintainer, I want report services to pass the hue census, import purity, and markup safety checks while leaving all engine-frozen paths untouched, so that architecture invariants remain intact.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-RPT-THEME.12 | When generating an A2B or Before-After HTML diff report, the system shall render the document via the shared Calm Dark and `@media print` Paper Light stylesheet with zero Solarized color literals, an executive header, a section table of contents, four KPI cards, an inline SVG byte-attribution bar, semantic classification and check-verdict pills, zero script tags, and zero external URLs. [US-1] | 9/9 structure and safety checks | a mutant that restores Solarized background CSS or omits the KPI strip and SVG bar |
| R-RPT-THEME.13 | When rendering side-by-side HTML hex diff panes for changed runs, the system shall highlight differing Before bytes with rose `.byte-del` inside `.pane-del` and differing After bytes with teal `.byte-add` inside `.pane-add`, escape every byte and ASCII-gutter character before span wrapping, and emit zero yellow `#ffd54d` spans. [US-2] | 5/5 pane and escaping checks | a mutant that applies identical byte highlight class to both Before and After panes |
| R-RPT-THEME.14 | When rendering the HTML A2L multi-base run breakdown table, the system shall compute and render signed numeric delta and percent change with semantic delta classes for finite scalar Before and After pairs and render a neutral dash for non-scalar, zero-baseline percent, or missing values without raising an exception. [US-2] | 5/5 delta and fallback checks | a mutant that omits the Delta column or divides by zero on zero baseline |
| R-RPT-THEME.15 | When generating a Before-After report with loaded A2L data, the system shall forward `a2l_data` into both Markdown and HTML diff generators to render the A2L multi-base run breakdown and preserve no-A2L Markdown output byte-identical on omitted `a2l_data`. [US-2] | 3/3 forwarding and parity checks | a mutant that drops `a2l_data` from the Before-After generator keyword dictionary |
| R-RPT-THEME.16 | When generating a Check Report HTML document, the system shall render via the shared Calm Dark and `@media print` Paper Light stylesheet with zero retired GitHub-Dark hex literals, an executive header, a section table of contents, four KPI cards, an inline SVG verdict bar, semantic verdict pills, zero script tags, and zero external URLs. [US-1] | 9/9 Check HTML theme and safety checks | a mutant that leaves GitHub-Dark background `#0f131a` or omits `@media print` |
| R-RPT-THEME.17 | When rendering Check Report HTML rows and A2L parameter details, the system shall wrap check rows in a zero-JS CSS-only status filter (`All`, `Action Needed`, `Failed`, `Uncheckable`, `Passed`) with `data-status` attributes and render A2L parameter details inside native `<details>` cards opened for `fail` or `uncheckable` and collapsed for `pass`. [US-4] | 6/6 filter and disclosure checks | a mutant that opens `pass` detail cards by default or drops `data-status` attributes |
| R-RPT-THEME.18 | When rendering Diff HTML, Before-After HTML, Check HTML, and Check Markdown body timestamps and headings, the system shall emit `YYYY-MM-DD HH:MM:SS UTC` timestamps and succinct ASD-STE100 prose of at most 20 words per sentence, preserving pinned batch-35 and diff Markdown golden outputs unchanged. [US-6] | 6/6 timestamp, copy, and golden checks | a mutant that emits ISO `+00:00` timestamps in Diff HTML or Check HTML |
| R-RPT-THEME.19 | The system shall remove all 19 retired Solarized and GitHub-Dark hex literals from the hue completeness census exclusions with zero unaccounted or stale literals. [US-7] | 1/1 hue census pass | a mutant that leaves a retired Solarized or GitHub-Dark literal in exclusions |

## Slice

| Function | File | Requirements |
|---|---|---|
| _html_header | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12, R-RPT-THEME.18 |
| _html_stats | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12 |
| _html_run_rows | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12, R-RPT-THEME.18 |
| _html_a2l_run_breakdown | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.14 |
| _html_check_addendum | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12, R-RPT-THEME.18 |
| _html_hex_row | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.13 |
| _html_side_by_side_pane | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.13 |
| _html_hex_windows | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.13, R-RPT-THEME.18 |
| generate_diff_report_html | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12, R-RPT-THEME.13, R-RPT-THEME.14, R-RPT-THEME.18, R-RPT-THEME.19 |
| generate_before_after_report | s19_app/tui/services/before_after_service.py | R-RPT-THEME.15 |
| generate_check_report_md | s19_app/tui/services/check_report_service.py | R-RPT-THEME.18 |
| generate_check_report_html | s19_app/tui/services/check_report_service.py | R-RPT-THEME.16, R-RPT-THEME.17, R-RPT-THEME.18, R-RPT-THEME.19 |
