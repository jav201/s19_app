# Reports calm-dark parity, increment 2 graph

Prototype of differences from `inc-1` (`0220b4ed2`) across `diff_report_service.py`, `before_after_service.py`, and `check_report_service.py`. Updated after E3 review (F-1 through F-10 fixed). All 19 retired Solarized and GitHub-Dark hex literals (and `_HTML_KIND_COLOUR` / `_HTML_CHANGED_BYTE_STYLE`) are removed from code, comments, and docstrings.

## Nodes

_html_header
req: R-RPT-THEME.12, R-RPT-THEME.18
in: ComparisonResult comparison; datetime generated_at; str title
out: List[str] lines
func: returns `[header_html, prov_grid_html]` where index 0 is `report_style.render_report_header` with `format_report_utc(generated_at)`, run/byte summary metadata, and status stamp (tool version is emitted by `render_footer`), and index 1 is a `.prov-grid` pair showing escaped Image A and Image B identities, paths, parse-error counts, and artifact-usage notes
examples: (T-1) `generated_at=datetime(2026,6,11,12,0,0,tzinfo=timezone.utc)` -> index 0 is `<header ...>` containing `2026-06-11 12:00:00 UTC` and index 1 is `.prov-grid` with escaped Image A/B details
module: s19_app/tui/services/diff_report_service.py

_html_audit_header
req: R-RPT-THEME.12
in: str filter_name; Optional[Tuple[int, int]] linkage_counts; Tuple[int, int] run_counts
out: List[str] lines
func: renders the S-F6 filter audit block via `report_style.render_callout("Report filter applied", body_html, tone="info")` with pre-escaped `filter_name` (`escape_html(_strip_ctl(filter_name))`), linkage/run counts, and succinct merged-context note; never linked from `render_toc` so `"Report filter applied"` appears once
examples: (T-2a) `filter_name="<b>cal</b>", run_counts=(1, 3)` -> `.callout-info` with `&lt;b&gt;cal&lt;/b&gt;` and exact single heading `"Report filter applied"`
module: s19_app/tui/services/diff_report_service.py

_html_provenance
req: R-RPT-THEME.12, R-RPT-THEME.18
in: BeforeAfterProvenance provenance
out: List[str] lines
func: renders `<section id="provenance"><h2>Before/after provenance</h2>` inside a `.prov-card` with pre-escaped `original_path`, `saved_path`, `change_doc_path` (or `(in-memory document)`), and caller-supplied `applied_at_utc` preserved verbatim after `_strip_ctl` + `escape_html`
examples: (T-2b) `applied_at_utc="2026-07-02T09:00:00+00:00"` -> preserved verbatim inside `<section id="provenance">`
module: s19_app/tui/services/diff_report_service.py

_html_linkage
req: R-RPT-THEME.12, R-RPT-THEME.18
in: Sequence[ChangeSummaryEntry] entries
out: List[str] lines
func: renders `<section id="linkage"><h2>Change-entry linkage</h2>` with succinct `No entries.` when empty or `.table-wrap` + `table.data` preserving plain `<td>` cells for symbol/address compatibility, semantic disposition pills, and escaped values
examples: (T-2c) empty -> `No entries.`; entry with `disposition="applied"` -> `.pill-ok` inside `table.data`
module: s19_app/tui/services/diff_report_service.py

_html_stats
req: R-RPT-THEME.12
in: ComparisonResult comparison
out: List[str] lines
func: renders `<section id="statistics"><h2>Statistics</h2>` with a 4-card KPI strip (`Changed bytes`, `Only in A`, `Only in B`, `Total runs`), an inline SVG stacked diff-classification byte bar (`Changed` `svg-warn`, `Only in A` `svg-err`, `Only in B` `svg-info`), and `.table-wrap` + `table.data` with filled semantic classification pills
examples: (T-2) 1 changed run (4 B), 0 only-in-A, 0 only-in-B -> 4 `.kpi-card` tiles, `<svg role="img"`, `.pill-warn`, zero `#b58900`
module: s19_app/tui/services/diff_report_service.py

_html_run_rows
req: R-RPT-THEME.12, R-RPT-THEME.18
in: ComparisonResult comparison; Sequence[Tuple[int, ...]] symbol_addresses; Optional[Sequence[DiffRun]] runs = None
out: List[str] lines
func: renders `<section id="runs"><h2>Runs</h2>` with succinct empty state `No differing runs. Images are identical.` or `.table-wrap` + `table.data` preserving plain `<tr><td>0x...</td><td>0x...</td><td>{len}</td><td>{pill}</td><td>{syms}</td></tr>` cells for downstream test parsers
examples: (T-3) empty runs -> `No differing runs. Images are identical.`; changed run -> `<tr><td>0x00000100</td><td>0x00000104</td><td>4</td><td><span class="pill pill-warn">changed</span></td><td>-</td></tr>`
module: s19_app/tui/services/diff_report_service.py

_html_a2l_run_breakdown
req: R-RPT-THEME.14
in: Sequence[_RunBreakdownRow] rows
out: List[str] lines
func: renders `<section id="a2l-breakdown"><h2>A2L &amp; multi-base run breakdown</h2>` as `.table-wrap` + `table.data` with `#`, `Range`, `Kind`, `Symbol`, `A2L metadata`, `Before (A)`, `After (B)`, and `Delta` columns; parses same-base finite scalars (`Phys:` strictly on both sides without `Dec:` fallback when either side contains `Phys:`, else full single-scalar `Dec:` rejecting arrays/enums/strings/`(u32)`/`be=`), formats `abs(delta) <= 1e-12` as `0` (`.delta-mod`), non-zero as signed `+`/`-` (`.delta-pos`/`.delta-neg`) plus `({pct:+.1f}%)` using `abs(before)` when `before != 0` and finite, and `—` otherwise
examples: (T-4) `Phys: 40 rpm` -> `Phys: 50 rpm` => `.delta-pos` `+10 (+25.0%)`; `Phys: -10` -> `Phys: -5` => `+5 (+50.0%)`; `Phys: ON` (enum) -> `—`; `Phys: nan` -> `—`; `Phys: 0` -> `Phys: 5` => `+5`
module: s19_app/tui/services/diff_report_service.py

_html_flow_change_attribution
req: R-RPT-THEME.12, R-RPT-THEME.18
in: FlowChangeAttribution attribution; Sequence[DiffRun] runs
out: List[str] lines
func: renders `<section id="flow-attribution"><h2>Flow change attribution</h2>` with `.table-wrap` + `table.data` for flow records (semantic disposition pills, escaped fields), unattributed run notes, and refusal callouts (`render_callout`) with pre-escaped fields
examples: (T-4b) records + refusals -> literal `<h2>Flow change attribution</h2>`, `table.data`, escaped refusal text
module: s19_app/tui/services/diff_report_service.py

_html_check_addendum
req: R-RPT-THEME.12, R-RPT-THEME.18
in: ChangeDocument check_spec; str check_spec_name; Sequence[Tuple[int, ...]] symbol_addresses; Optional[Dict[int, int]] mem_map_a = None; Optional[Dict[int, int]] mem_map_b = None; Optional[dict] a2l_data = None
out: List[str] lines
func: renders `<section id="checks"><h2>Checks</h2>` using succinct ASD-STE100 summary (`0 byte changes. Image unchanged.`), `.table-wrap` + `table.data` tables, and filled semantic verdict pills (`PASS` ok, `FAIL` err, `UNCHECKABLE` warn) on live A/B evaluation rows (leaving Markdown `_check_addendum_lines` untouched)
examples: (T-5) live row `verdict_a="PASS"`, `verdict_b="FAIL"` -> `.pill-ok` and `.pill-err` inside `table.data`
module: s19_app/tui/services/diff_report_service.py

_html_hex_row
req: R-RPT-THEME.13
in: Dict[int, int] mem_map; Dict[int, int] other_map; int base; str diff_class = "byte-del"
out: str row_html
func: builds one 16-byte HTML hex row escaping each byte and ASCII character first before wrapping differing present bytes in `<span class="{cls}">` with `cls` validated against `{"byte-del", "byte-add"}` (fail-closed fallback `"byte-del"`)
examples: (T-6) differing A byte -> `<span class="byte-del">AA</span>`; differing B byte -> `<span class="byte-add">BB</span>`; invalid `diff_class="bad"` -> `byte-del`; ASCII `<` -> `<span class="byte-del">&lt;</span>`
module: s19_app/tui/services/diff_report_service.py

_html_side_by_side_pane
req: R-RPT-THEME.13
in: Dict[int, int] mem_map_a; Dict[int, int] mem_map_b; int low; int high; int top_a; int top_b
out: List[str] lines
func: renders `<div class="diff-panes">` with left `.hex-pane.pane-del` (`Before (A)`, `_html_hex_row(..., diff_class="byte-del")`) and right `.hex-pane.pane-add` (`After (B)`, `_html_hex_row(..., diff_class="byte-add")`)
examples: (T-7) changed window -> `.pane-del` + `.byte-del` on left and `.pane-add` + `.byte-add` on right, zero `#ffd54d`
module: s19_app/tui/services/diff_report_service.py

_html_hex_windows
req: R-RPT-THEME.13, R-RPT-THEME.18
in: ComparisonResult comparison; Dict[int, int] mem_map_a; Dict[int, int] mem_map_b; int context_bytes; Optional[Sequence[DiffRun]] runs = None
out: List[str] lines
func: renders `<section id="hex-windows"><h2>Hex windows</h2>` with succinct empty notices, semantic pill headers per merged window, `.diff-panes` for changed runs, and `.hex-pane.pane-del` / `.pane-add` using `_window_rows` + `escape_html(body, preserve_newlines=True)` (zero extra leading/trailing newlines) for single-side runs
examples: (T-8) empty runs -> `No differing runs.`; only-in-A run -> `.pane-del` preserving multi-line `<pre>` rows; changed run -> `.diff-panes`
module: s19_app/tui/services/diff_report_service.py

generate_diff_report_html
req: R-RPT-THEME.12, R-RPT-THEME.13, R-RPT-THEME.14, R-RPT-THEME.18, R-RPT-THEME.19
in: ComparisonResult comparison; Dict[int, int] mem_map_a; Dict[int, int] mem_map_b; Optional[Path] project_dir = None; Optional[str] dest_input = None; Optional[Sequence[dict]] a2l_records = None; Optional[Sequence[dict]] mac_records = None; Optional[dict] a2l_data = None; int context_bytes = REPORT_CONTEXT_BYTES_DEFAULT; Optional[NowFn] now_fn = None; Optional[BeforeAfterProvenance] provenance = None; Optional[Sequence[ChangeSummaryEntry]] linkage_entries = None; Optional[str] filename_stem = None; Optional[ReportFilterMatcher] report_filter = None; Optional[FlowChangeAttribution] flow_changes = None; Optional[ChangeDocument] check_spec = None; str check_spec_name = ""
out: DiffReportResult result
func: composes the complete self-contained HTML diff or before/after report via `report_style.render_html_document` in strict top-down order: `<header>` -> optional audit callout (S-F6, never in TOC) -> `<nav class="toc">` -> `.prov-grid` -> provenance/linkage/statistics/runs/A2L breakdown/hex windows/flow attribution/checks sections -> `render_footer` carrying `f"Tool version: {__version__}"` and canonical UTC timestamp; keeps Markdown `generate_diff_report` backward-compatible
examples: (T-9) unfiltered diff -> Calm Dark `#0a0e1b`, `@media print`, `#ffffff`, `2026-06-11 12:00:00 UTC`, `Tool version: `, `<nav class="toc">`, `.byte-del`/`.byte-add`, zero `#fdf6e3`, zero `#ffd54d`, zero `<script>`
module: s19_app/tui/services/diff_report_service.py

compose_before_after_report
req: R-RPT-THEME.15
in: Optional[ChangeSummary] summary; Optional[Path] loaded_path; Optional[Path] project_dir; Path workarea; Optional[NowFn] now_fn = None; Optional[ReportFilterMatcher] report_filter = None; Optional[dict] a2l_data = None; Optional[Sequence[dict]] a2l_records = None; Optional[Sequence[dict]] mac_records = None
out: BeforeAfterReportResult result
func: forwards `a2l_data` into `kwargs` whenever `a2l_data is not None` alongside `a2l_records` and `mac_records` before calling `generate_diff_report` and `generate_diff_report_html`, preserving the exact no-A2L `kwargs` shape when `a2l_data is None`
examples: (T-10) `a2l_data` loaded -> both `.md` and `.html` include `A2L & multi-base run breakdown`; `a2l_data=None` -> `a2l_data` omitted from `kwargs` and MD output byte-identical
module: s19_app/tui/services/before_after_service.py

generate_check_report_md
req: R-RPT-THEME.18
in: CheckRunResult result; Optional[ChangeDocument] document = None; Optional[dict] a2l_data = None; str spec_name = ""; str image_name = ""; str a2l_name = ""; Optional[datetime] generated_at = None; Optional[List[_RenderedCheckRow]] _prepared_rows = None
out: str markdown_text
func: emits Markdown Check Report using canonical `format_report_utc(ts)` (`YYYY-MM-DD HH:MM:SS UTC`) and succinct ASD-STE100 wording (`0 byte changes. Image unchanged.`), preserving all existing 4-base decode and Mode-A escaping guarantees
examples: (T-11) `generated_at=datetime(2026,12,11,18,30,0,tzinfo=timezone.utc)` -> `- Generated UTC: 2026-12-11 18:30:00 UTC`
module: s19_app/tui/services/check_report_service.py

generate_check_report_html
req: R-RPT-THEME.16, R-RPT-THEME.17, R-RPT-THEME.18, R-RPT-THEME.19
in: CheckRunResult result; Optional[ChangeDocument] document = None; Optional[dict] a2l_data = None; str spec_name = ""; str image_name = ""; str a2l_name = ""; Optional[datetime] generated_at = None; Optional[List[_RenderedCheckRow]] _prepared_rows = None
out: str html_text
func: renders self-contained HTML Check Report via `report_style.render_html_document` (Calm Dark + `@media print` Paper Light, zero GitHub-Dark literals), `render_report_header` (`format_report_utc(ts)`, `0 byte changes. Image unchanged.`), `render_toc`, 4 KPI cards (`Passed` ok, `Failed` err, `Uncheckable` warn, `Total` neutral), inline SVG verdict bar (`svg-ok`, `svg-err`, `svg-warn`), pre-escaped blocked callout and `Declaration issues` section, zero-JS `render_status_filter` (`All` default=True, `Action Needed` `("fail","uncheckable")`, `Failed`, `Uncheckable`, `Passed`) over non-empty `<tr data-status="...">` rows (verdicts normalized against `{"pass","fail","uncheckable"}` -> default `"uncheckable"`, omitted when `not rows`), and `<section id="a2l-details">` `<details>` cards (`open_by_default=(verdict != "pass")`, pre-escaped summary/body) plus footer
examples: (T-12) 5 pass, 1 fail, 1 uncheckable -> Calm Dark `#0a0e1b`, `@media print`, `2026-12-11 18:30:00 UTC`, `.filter-group` with `All` checked, `<details ... open` for fail/uncheckable, collapsed for pass, zero `#0f131a`, zero `<script>`; empty rows -> no `.filter-group`
module: s19_app/tui/services/check_report_service.py
