# Requirements, reports calm-dark parity, increment 5

## User stories

**US-1.** As an ECU calibration engineer reviewing reports on screen and printing PDFs for release sign-off, I want all HTML reports to use the Calm Dark palette on screen and switch automatically to Paper Light when printed, with zero scripts and zero external URLs, so that screen and print outputs stay readable and safe.

**US-2.** As a calibration reviewer reading A2B or Before-After reports, I want Before bytes marked in rose and After bytes marked in teal, with KPI cards, attribution bar, table of contents, and A2L multi-base signed delta breakdowns whenever an A2L is loaded, so that every byte change is clear.

**US-3.** As a release engineer auditing Flow and Fused Flow HTML reports, I want Not applied, Refusals, enriched Written files metadata, per-variant Findings, A2L enrichment, and cut notes rendered in HTML identically to Markdown, so that HTML reports omit no safety fact.

**US-5.** As an operator using the Reports Hub, I want Check Report in the catalog, check-report and flow-a2b files in Recent Reports, and HTML counterparts for Project Summary and Chain-Set reports, so that every report family supports Markdown and HTML.

**US-6.** As an auditor comparing reports from one session, I want one canonical UTC timestamp format (`YYYY-MM-DD HH:MM:SS UTC`), consistent colored check verdict pills, and succinct ASD-STE100 copy across all reports, so that audits stay fast and unambiguous.

**US-7.** As a maintainer, I want `report_style` to stay pure Python standard library with zero TUI imports, pass the hue census, binary-write law, staging allowlist, and markup safety checks, and leave all engine-frozen paths untouched, so that architecture invariants remain intact.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-RPT-THEME.34 | When generating a Project Summary HTML report, the system shall compose a self-contained Calm Dark and `@media print` Paper Light compact HTML document with bounded raw titles, executive `<header>`, dynamic `<nav class="toc">` matching emitted `<section id="...">` elements, 4 KPI cards (`Variants`, `Applied`, `Checks`, `Errors`), S-F6 filter audit callout first after header on active `ReportFilterMatcher` (filtering Modifications, Checklists, and Memory regions), variant inventory, overview, optional legend, per-variant modifications, declaration errors, checklists with exact verdict pills, bounded hexdumps, optional entropy, optional declared-region addendum, truncation appendix and budget disclosures, and footer carrying `Tool version: <version>` and canonical UTC, stay strictly within `REPORT_MAX_TOTAL_BYTES` via exact shell, CSS, footer, and truncation callout reservation, write in binary mode via a dangling-symlink-safe filename helper (`os.path.lexists`), emit zero script tags and zero external template URLs, and leave Markdown project report output byte-identical. [US-5] | 12/12 Project HTML theme, S-F6 filter, budget, symlink, and parity checks | a mutant that exceeds a 16 KiB test byte cap, collides with a dangling symlink, or omits the S-F6 filter audit callout |
| R-RPT-THEME.35 | When generating a Before-After or A2B Image Diff report from the Unified Reports Hub with loaded A2L data on the session snapshot, the system shall forward `snapshot.a2l_data` into both Markdown and HTML diff report generators so Hub-generated reports render the same A2L multi-base and signed delta enrichment as direct panel runs. [US-2] | 4/4 Hub A2L forwarding checks for before_after and ab_diff | a mutant that drops `a2l_data` from `_generate_before_after_item` or `_generate_ab_diff_item` |
| R-RPT-THEME.36 | When building a Flow report state from a Unified Reports Hub snapshot with loaded A2L data, the system shall attach `snapshot.a2l_data` onto the constructed `FlowReportState` and preserve any pre-attached `a2l_data` on a pre-built `FlowReportState` so Hub-generated Flow reports include A2L multi-base check enrichment. [US-3] | 3/3 Hub flow_run A2L forwarding checks | a mutant that omits `a2l_data` in `_build_flow_report_state` |
| R-RPT-THEME.37 | When evaluating the Reports Hub catalog, running batch generation, scanning recent reports, or capturing a live TUI session snapshot, the system shall expose all 9 canonical report families (`project`, `before_after`, `ab_diff`, `check_report`, `mac_diff`, `a2l_diff`, `full_cal_compare`, `cdfx_import`, `flow_run`) with both Markdown and HTML enabled on all 9 entries, evaluate `check_report` fail-closed on missing or refused check runs, dispatch `check_report` (`md`, `html`, `both`) and `project` (`md`, `html`, `both`, including symlink-safe explicit-destination staging) via atomic binary writes, discover `check-report`, `flow-a2b`, and `chain-set-report` Markdown and HTML files via `collect_recent_reports`, and capture live check run state in the TUI session snapshot builder. [US-5] | 12/12 Reports Hub 9-entry catalog, dispatch, discovery, and snapshot checks | a mutant that drops `check_report` from `REPORT_HUB_IDS`, keeps `project` Markdown-only, or omits `flow-a2b` from recent-report discovery |
| R-RPT-THEME.38 | When rendering all 11 generated HTML report families plus `flow-a2b` HTML under hostile XSS and bidi payloads, the system shall emit Calm Dark `#0a0e1b` on all 11 dark-default reports, Print-First Paper Light (`color-scheme: light`, `#ffffff`) on the Full Calibration Release Dossier, `@media print` and `Tool version: <version>` on all 12, valid HTML5 tag nesting, zero script tags, zero inline event handlers, zero `javascript:` URIs, zero external template URLs, escaped markup and scrubbed bidi characters, and zero-JS CSS radio filter pills plus `<details>` disclosure on all 4 dense multi-item reports (`cdfx_import`, `check_report`, `a2l_diff`, `mac_diff`). [US-1] | 12/12 cross-report theme, print, HTML5, security, and widget parity checks | a mutant that injects an unescaped `<script>` or drops `@media print` in any of the 12 report types |
| R-RPT-THEME.39 | When rendering all 11 generated HTML report families plus `flow-a2b` HTML, the system shall emit canonical `YYYY-MM-DD HH:MM:SS UTC` body timestamps with zero ISO `T..Z` body stamps and keep headings, callouts, and empty-state prose in active-voice ASD-STE100 sentences of at most 20 words. [US-6] | 12/12 cross-report UTC and ASD-STE100 brevity checks | a mutant that emits an ISO `T..Z` body timestamp or a >20-word empty-state sentence |
| R-RPT-THEME.40 | The system shall keep the shared report stylesheet module free of TUI and Rich imports, keep the Reports Hub service free of UI and logging imports, pass the hue completeness census with zero unaccounted or stale literals, enforce binary-only writes and staging allowlist alignment for `generate_project_report_html`, preserve the TUI `deps` seam law and Markdown field-census guards, and leave all engine-frozen paths untouched. [US-7] | 8/8 architectural purity, census, staging, seam, and engine checks | a mutant that removes `generate_project_report_html` from the staging allowlist or adds a TUI import to the hub service |

## Slice

| Function | File | Requirements |
|---|---|---|
| _report_filename | s19_app/tui/services/report_service.py | R-RPT-THEME.34 |
| generate_project_report_html | s19_app/tui/services/report_service.py | R-RPT-THEME.34, R-RPT-THEME.38, R-RPT-THEME.39, R-RPT-THEME.40 |
| _evaluate_project_entry | s19_app/tui/services/report_hub_service.py | R-RPT-THEME.37 |
| _evaluate_check_report_entry | s19_app/tui/services/report_hub_service.py | R-RPT-THEME.37 |
| build_report_catalog | s19_app/tui/services/report_hub_service.py | R-RPT-THEME.37 |
| _generate_project_item | s19_app/tui/services/report_hub_service.py | R-RPT-THEME.37 |
| _generate_before_after_item | s19_app/tui/services/report_hub_service.py | R-RPT-THEME.35 |
| _generate_ab_diff_item | s19_app/tui/services/report_hub_service.py | R-RPT-THEME.35 |
| _generate_check_report_item | s19_app/tui/services/report_hub_service.py | R-RPT-THEME.37 |
| _build_flow_report_state | s19_app/tui/services/report_hub_service.py | R-RPT-THEME.36 |
| _dispatch_single_report | s19_app/tui/services/report_hub_service.py | R-RPT-THEME.37 |
| ReportsMixin._build_report_session_snapshot | s19_app/tui/app/reports.py | R-RPT-THEME.37, R-RPT-THEME.40 |
