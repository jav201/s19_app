# Increment plan

Commission (operator, 2026-12-15): unify all 11 generated HTML reports onto one Calm Dark screen palette with automatic `@media print` Paper Light styling, fix four verified Markdown-HTML and Reports Hub parity bugs, keep H2 Full Calibration Release Dossier Print-First Paper Light with shared tokens and unified UTC timestamps, add zero-JS `<details>` progressive disclosure and CSS-only status filter pills on dense multi-item reports, and keep all new and updated report copy succinct and compliant with ASD-STE100.

Locked decisions:
- D1 = A: Calm Dark screen (`#0a0e1b` TUI palette) plus automatic `@media print` Paper Light override (`#ffffff` / `#0f172a`).
- D2 = A: H2 Full Calibration Release Dossier (`full_cal_compare`) keeps Print-First Paper Light default on screen while sourcing Paper Light tokens, print rules, and unified UTC timestamp from `report_style.py`.
- D3 = A: `<details>` progressive disclosure (open for `blocked` or `warning`, collapsed for `ready` or `unchanged`) plus zero-JS CSS-only radio status filter pills on `cdfx_import`, `check_report`, `a2l_diff`, and `mac_diff`, with zero `<script>` tags and zero external URLs.
- D4 = A: unify HTML body timestamps to `YYYY-MM-DD HH:MM:SS UTC` across all 11 report families, unify unpinned Markdown timestamps and glyphs, and keep pinned Markdown goldens (`tests/goldens/batch71/ac6-unscoped-flow-report.md`, `batch35` MD) intact.
- ASD-STE100 copy: short active-voice sentences (at most 20 words), one fact per sentence, plain controlled verbs, consistent technical nouns, zero filler.

| Increment | Stories | Scope | Order | Shared interfaces |
|---|---|---|---|---|
| inc-1 | US-1, US-7 | Create pure-stdlib `s19_app/tui/services/report_style.py` shared design system (Calm Dark and `@media print` Paper Light tokens, unified UTC formatter, XSS-safe HTML chrome, KPI strip, pills, callouts, SVG stacked bar, limit gauge, diverging heatmap, progressive disclosure cards, CSS-only status filter bar) and register browser-surface hex tokens in the hue census | 1 | `s19_app/tui/services/report_style.py` public contract consumed by inc-2..5 |
| inc-2 | US-1, US-2, US-6 | Migrate `diff_report_service.py`, `before_after_service.py`, and `check_report_service.py` to `report_style.py` (Calm Dark plus print CSS, rose vs teal byte-diff panes, KPI strip, SVG attribution bar, TOC, unified UTC timestamp, CSS filter bar on Check report, ASD-STE100 copy) and fix Bug 3a (`a2l_data` forwarding in `before_after_service.py`) | 2 | Consumes `report_style.py`; keeps `generate_diff_report*` and `generate_check_report*` signatures backward-compatible |
| inc-3 | US-1, US-4, US-6 | Migrate MAC Diff, A2L Diff, CDFX Import, and H2 Full Calibration Release Dossier in `artifact_diff_report_service.py` to `report_style.py` (filled pills, KPI strips, TOC, CDFX compact table with inline SVG limit gauges, 2D diverging heatmap, `<details>` disclosure, CSS status filters on MAC/A2L/CDFX, H2 Print-First token and UTC sharing, ASD-STE100 copy) | 3 | Consumes `report_style.py` |
| inc-4 | US-1, US-3, US-5, US-6 | Migrate `flow_report_service.py`, `flow_fused_report_service.py`, and `flow_execution_service.py` to `report_style.py`; fix Bug 1 (`Not applied`, `Refusals`, enriched `Written files`, `external_records` exclusion in Flow HTML), Bug 2 (Fused Flow HTML parity and `write_fused_flow_report_outputs` wiring), and Bug 4b (`compose_chain_set_report_html`, `write_chain_set_report_outputs`, and `flow-a2b` HTML) | 4 | Consumes `report_style.py`; preserves `write_fused_flow_report` and `write_chain_set_report` MD wrappers |
| inc-5 | US-1, US-2, US-3, US-5, US-7 | Add `generate_project_report_html` in `report_service.py` (Bug 4c), forward `a2l_data` in `report_hub_service.py` (Bug 3b), add `check_report` and `flow-a2b` to Reports Hub catalog, snapshot, and filename regex in `report_hub_service.py` and `s19_app/tui/app/reports.py` (Bug 4a), and add the 11-report parity, security, and ASD-STE100 battery in `tests/test_report_markup_safety.py` | 5 | Consumes `report_style.py`, `check_report_service.py`, and `report_service.py` |

## User stories

**US-1.** As an ECU calibration engineer reviewing reports on screen and printing PDFs for release sign-off, I want all HTML reports to use the Calm Dark palette on screen and switch automatically to Paper Light when printed, with zero scripts and zero external URLs, so that screen and print outputs stay readable and safe.

**US-2.** As a calibration reviewer reading A2B or Before-After reports, I want Before bytes marked in rose and After bytes marked in teal, with KPI cards, attribution bar, table of contents, and A2L multi-base signed delta breakdowns whenever an A2L is loaded, so that every byte change is clear.

**US-3.** As a release engineer auditing Flow and Fused Flow HTML reports, I want Not applied, Refusals, enriched Written files metadata, per-variant Findings, and cut notes rendered in HTML identically to Markdown, and Fused Flow runs to honor the configured output format, so that HTML reports omit no safety fact.

**US-4.** As a calibration engineer importing CDFX files or comparing MAC and A2L artifacts, I want filled semantic pills, a status bar, inline limit gauges, a diverging 2D map heatmap, progressive disclosure cards, and zero-JS status filters, so that blocked and warning items stand out at once.

**US-5.** As an operator using the Reports Hub, I want Check Report in the catalog, check-report and flow-a2b files in Recent Reports, and HTML counterparts for Project Summary and Chain-Set reports, so that every report family supports Markdown and HTML.

**US-6.** As an auditor comparing reports from one session, I want one canonical UTC timestamp format (`YYYY-MM-DD HH:MM:SS UTC`), consistent colored check verdict pills, and succinct ASD-STE100 copy across all reports, so that audits stay fast and unambiguous.

**US-7.** As a maintainer, I want `report_style.py` to stay pure Python standard library with zero TUI imports, pass the hue census and markup safety checks, and leave all engine-frozen paths untouched, so that architecture invariants remain intact.
