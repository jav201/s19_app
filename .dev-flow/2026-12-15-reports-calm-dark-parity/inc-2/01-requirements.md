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
| R-RPT-THEME.12 | When generating an A2B or Before-After HTML diff report, the system shall render via the shared Calm Dark and `@media print` Paper Light stylesheet with zero Solarized color literals in code or comments, emit `<header>` then optional filter audit callout (omitted from the TOC so the filter heading appears once) then `<nav class="toc">` then provenance, linkage, stats (4 KPI cards plus diff-classification SVG bar `Changed` / `Only in A` / `Only in B`), runs, hex windows, flow attribution, checks, and footer carrying `Tool version: <version>`, pre-escape every file-derived value before any raw-HTML sink, keep plain `<td>` cells in the runs table and literal `<h2>` headings, and emit zero script tags and zero external template URLs. [US-1] | 12/12 structure, S-F6, and safety checks | a mutant that restores Solarized CSS, omits the SVG bar, or duplicates the filter heading in TOC |
| R-RPT-THEME.13 | When rendering HTML hex windows for changed or single-side runs, the system shall highlight differing Before bytes with rose `.byte-del` inside `.pane-del` and differing After bytes with teal `.byte-add` inside `.pane-add` (defaulting invalid diff classes to `byte-del`), escape every byte and ASCII-gutter character before span wrapping, preserve newlines in single-side `<pre>` panes via multiline escaping, and emit zero yellow `#ffd54d` spans. [US-2] | 6/6 pane, newline, and escaping checks | a mutant that uses identical highlight class on both panes or collapses newlines in single-side `<pre>` |
| R-RPT-THEME.14 | When rendering the HTML A2L multi-base run breakdown table, the system shall compute signed numeric delta and percent change using same-base scalar parsing (`Phys:` strictly on both sides without `Dec:` fallback, or single-scalar `Dec:` only on absent `Phys:`), divide percent change by absolute baseline value, style zero delta as `.delta-mod` (`0`), and emit a neutral dash for enums, strings, arrays, non-finite values, or missing values without raising an exception. [US-2] | 7/7 same-base delta and fallback checks | a mutant that falls back from enum `Phys:` to `Dec:` or divides by zero on zero baseline |
| R-RPT-THEME.15 | When composing a Before-After report with loaded A2L data, the system shall forward `a2l_data` into both Markdown and HTML diff generators to render the A2L multi-base run breakdown and omit `a2l_data` from generator kwargs on absent `a2l_data` so no-A2L Markdown output stays byte-identical. [US-2] | 3/3 forwarding and parity checks | a mutant that drops `a2l_data` from the Before-After generator keyword dictionary |
| R-RPT-THEME.16 | When generating a Check Report HTML document, the system shall render via the shared Calm Dark and `@media print` Paper Light stylesheet with zero retired GitHub-Dark hex literals in code or comments, emit executive header, TOC, 4 KPI cards (`Passed`, `Failed`, `Uncheckable`, `Total`), inline SVG verdict bar (`svg-ok`, `svg-err`, `svg-warn`), pre-escaped blocked callout and declaration issues section, filled verdict pills, zero script tags, and zero external template or CSS URLs. [US-1] | 10/10 Check HTML theme and safety checks | a mutant that leaves GitHub-Dark background `#0f131a` or drops `@media print` |
| R-RPT-THEME.17 | When rendering non-empty Check Report HTML rows and A2L parameter details, the system shall normalize every row verdict against `{"pass", "fail", "uncheckable"}` (failing closed to `uncheckable`), wrap check rows in a zero-JS CSS-only status filter (`All` checked by default, `Action Needed`, `Failed`, `Uncheckable`, `Passed`), omit the filter bar on empty rows, and render A2L parameter details inside native `<details>` cards opened for `fail` or `uncheckable` and collapsed for `pass` with pre-escaped summary and body text. [US-4] | 8/8 filter, allowlist, and disclosure checks | a mutant that opens `pass` detail cards by default or omits verdict allowlist normalization |
| R-RPT-THEME.18 | When rendering Diff HTML, Before-After HTML, Check HTML, and Check Markdown generated timestamps and headings, the system shall emit `YYYY-MM-DD HH:MM:SS UTC` for `generated_at` and succinct ASD-STE100 prose of at most 20 words per sentence, preserve caller-supplied `provenance.applied_at_utc` verbatim, preserve pinned batch-35, diff, and check-addendum Markdown golden outputs byte-identical, and re-baseline the batch-35 HTML golden with `Tool version: <TOOL-VERSION>` intact. [US-6] | 7/7 timestamp, copy, and golden checks | a mutant that emits ISO `+00:00` for `generated_at` in Diff HTML or Check HTML |
| R-RPT-THEME.19 | The system shall remove all 19 retired Solarized and GitHub-Dark hex literals from source modules and from the hue completeness census exclusions with zero unaccounted or stale literals. [US-7] | 1/1 hue census pass | a mutant that leaves a retired Solarized or GitHub-Dark literal in source or exclusions |

## Slice

| Function | File | Requirements |
|---|---|---|
| _html_header | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12, R-RPT-THEME.18 |
| _html_audit_header | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12 |
| _html_provenance | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12, R-RPT-THEME.18 |
| _html_linkage | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12, R-RPT-THEME.18 |
| _html_stats | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12 |
| _html_run_rows | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12, R-RPT-THEME.18 |
| _html_a2l_run_breakdown | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.14 |
| _html_flow_change_attribution | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12, R-RPT-THEME.18 |
| _html_check_addendum | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12, R-RPT-THEME.18 |
| _html_hex_row | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.13 |
| _html_side_by_side_pane | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.13 |
| _html_hex_windows | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.13, R-RPT-THEME.18 |
| generate_diff_report_html | s19_app/tui/services/diff_report_service.py | R-RPT-THEME.12, R-RPT-THEME.13, R-RPT-THEME.14, R-RPT-THEME.18, R-RPT-THEME.19 |
| compose_before_after_report | s19_app/tui/services/before_after_service.py | R-RPT-THEME.15 |
| generate_check_report_md | s19_app/tui/services/check_report_service.py | R-RPT-THEME.18 |
| generate_check_report_html | s19_app/tui/services/check_report_service.py | R-RPT-THEME.16, R-RPT-THEME.17, R-RPT-THEME.18, R-RPT-THEME.19 |
