# Requirements, reports calm-dark parity, increment 4

## User stories

**US-1.** As an ECU calibration engineer reviewing reports on screen and printing PDFs for release sign-off, I want all HTML reports to use the Calm Dark palette on screen and switch automatically to Paper Light when printed, with zero scripts and zero external URLs, so that screen and print outputs stay readable and safe.

**US-3.** As a release engineer auditing Flow and Fused Flow HTML reports, I want Not applied, Refusals, enriched Written files metadata, per-variant Findings, and cut notes present in HTML identically to Markdown, and I want Fused Flow runs to honor the configured format, so that safety omissions never slip past HTML reviewers.

**US-5.** As an operator using the Unified Reports Hub and Flow Builder, I want HTML counterparts generated for Chain-Set and flow-a2b reports so that every report family supports Markdown and HTML.

**US-6.** As an auditor comparing reports from one session, I want one canonical UTC timestamp format (`YYYY-MM-DD HH:MM:SS UTC`), consistent colored check verdict pills, and succinct ASD-STE100 copy across all reports, so that audits stay fast and unambiguous.

**US-7.** As a maintainer, I want report services to pass the hue census, import purity, binary-write law, and markup safety checks while leaving all engine-frozen paths untouched, so that architecture invariants remain intact.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-RPT-THEME.27 | When composing a single-image Flow HTML report, the system shall render via the shared Calm Dark and `@media print` Paper Light compact stylesheet, emit executive `<header>`, 4 KPI cards (`Blocks`, `Checks`, `Applied`, `Findings`), filled semantic pills on ledger statuses and check verdicts (`PASS`, `FAIL`, `UNCHECKABLE`), a truncation callout on budget overflow, and footer carrying `Tool version: <version>`, keep total UTF-8 output within the flow report byte budget, escape and Unicode-scrub all file-derived values, emit zero script tags, zero external template URLs, and zero U+2716 glyphs, and leave single-image Flow Markdown output byte-identical. [US-1] | 10/10 Flow HTML theme, budget, and safety checks | a mutant that exceeds the 16 KiB test byte budget or omits `@media print` |
| R-RPT-THEME.28 | When composing a single-image Flow HTML report, the system shall always render `<h2>Not applied</h2>` (emitting `none` on empty non-applied records or an amber callout plus table of Patch, Change document, Address, and Disposition pill on non-empty records filtered by block inclusion) and `<h2>Refusals</h2>` (emitting `none` on empty refusals or a rose callout plus table of Patch, Change document, Code, and Detail on non-empty refusals filtered by block inclusion), exclude excluded write-record and external-step output filenames from `<h2>Written files</h2>`, and render enriched write metadata (`fmt`, range count, byte count, and verified or read-back mismatch pill) for written files under active write-out details facet. [US-3] | 8/8 Flow HTML parity checks | a mutant that drops `Not applied`, drops `Refusals`, or leaks excluded external output filenames in HTML |
| R-RPT-THEME.29 | When composing a Fused Flow HTML report, the system shall render via the shared Calm Dark and `@media print` Paper Light compact stylesheet with executive `<header>`, 4 KPI cards (`Variants`, `OK`, `Issues`, `Errors`), filled semantic pills, and footer carrying `Tool version: <version>`, preserve every executed variant section structurally, render per-variant `Written files`, per-variant producer-capped redacted `Findings` and `Diagnostics`, and per-variant `cut_notes` callouts matching Markdown parity, strictly stay within the document byte budget with a truncation callout on overflow, and emit zero script tags and zero external template URLs. [US-3] | 9/9 Fused Flow HTML theme and parity checks | a mutant that drops per-variant `Written files`, `Findings`, or `cut_notes` from Fused Flow HTML |
| R-RPT-THEME.30 | When executing a variant-scoped flow with a report block or auto-report enabled, the system shall write fused report outputs honoring the flow report block format (`md`, `html`, or `both`, defaulting to `md` on absent report block or unrecognized format) using binary-mode writes and record the primary written path on the fused run result. [US-3] | 4/4 fused format wiring checks | a mutant that hardcodes Markdown-only fused writes and ignores `report_format="both"` |
| R-RPT-THEME.31 | When composing or writing a Chain-Set report or running a flow A2B block under an HTML-enabled flow report format, the system shall provide a Calm Dark and `@media print` Paper Light Chain-Set HTML composer and binary-mode paired output writer (emitting executive `<header>`, `<nav class="toc">`, 4 KPI cards, Chain ledger with semantic status pills, Input provenance with rebound-copy notes, Written files, Not applied, Refusals callout, Notices, Check verdicts with colored verdict pills, Lane reports, footer carrying `Tool version: <version>`, zero script tags, and zero external template URLs), emit paired Markdown and HTML Chain-Set reports on chain-set runs and preserve the Markdown primary report path and Markdown wrapper, and emit a paired `flow-a2b` HTML report alongside Markdown on flows declaring HTML or both report format without aborting on HTML write failure. [US-5] | 10/10 Chain-Set HTML and flow-a2b pairing checks | a mutant that omits Chain-Set HTML emission on `run_chain_set` or omits `flow-a2b` HTML on a flow requesting `both` |
| R-RPT-THEME.32 | When composing Flow HTML, Fused Flow HTML, and Chain-Set HTML reports, the system shall emit canonical `YYYY-MM-DD HH:MM:SS UTC` body timestamps and active-voice ASD-STE100 headings and empty-state prose of at most 20 words per sentence, and preserve the pinned unscoped Flow Markdown golden byte-identical. [US-6] | 6/6 UTC, STE100 copy, and golden checks | a mutant that emits non-canonical UTC timestamps or alters the pinned AC-6 Flow Markdown golden |
| R-RPT-THEME.33 | The system shall remove the legacy inline flow HTML stylesheet and all 8 retired Flow CSS hex literals (`#111829`, `#123829`, `#1c2c48`, `#3b3012`, `#3d1820`, `#72c7ff`, `#f2c94c`, `#ff6b6b`) from source modules and from the hue completeness census exclusions with zero unaccounted or stale literals, binary-only report writes, staging allowlist parity, and import purity. [US-7] | 4/4 hue census, binary write, staging, and import checks | a mutant that leaves any of the 8 retired Flow CSS hexes in source or exclusions |

## Slice

| Function | File | Requirements |
|---|---|---|
| _h | s19_app/tui/services/flow_report_service.py | R-RPT-THEME.27 |
| compose_flow_report_html | s19_app/tui/services/flow_report_service.py | R-RPT-THEME.27, R-RPT-THEME.28, R-RPT-THEME.32, R-RPT-THEME.33 |
| compose_fused_flow_report_html | s19_app/tui/services/flow_fused_report_service.py | R-RPT-THEME.29, R-RPT-THEME.32, R-RPT-THEME.33 |
| run_flow | s19_app/tui/services/flow_execution_service.py | R-RPT-THEME.31 |
| run_flow_over_variants | s19_app/tui/services/flow_execution_service.py | R-RPT-THEME.30 |
| run_chain_set | s19_app/tui/services/flow_execution_service.py | R-RPT-THEME.31 |
| compose_chain_set_report_html | s19_app/tui/services/flow_execution_service.py | R-RPT-THEME.31, R-RPT-THEME.32 |
| _chain_set_report_filename | s19_app/tui/services/flow_execution_service.py | R-RPT-THEME.31 |
| write_chain_set_report_outputs | s19_app/tui/services/flow_execution_service.py | R-RPT-THEME.31, R-RPT-THEME.33 |
| write_chain_set_report | s19_app/tui/services/flow_execution_service.py | R-RPT-THEME.31 |
