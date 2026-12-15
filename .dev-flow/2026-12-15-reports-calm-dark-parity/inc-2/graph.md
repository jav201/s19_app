# Reports calm-dark parity, increment 2 graph

Prototype of differences from `inc-1` (`0220b4ed2`) across `diff_report_service.py`, `before_after_service.py`, and `check_report_service.py`. Extraction of `inc-1` (`inc-2/extract/extract.json`) completed cleanly with 15 marks, 0 findings, 0 parse failures.

## Nodes

_html_header
req: R-RPT-THEME.12, R-RPT-THEME.18
in: ComparisonResult comparison; datetime generated_at; str title
out: List[str] lines
func: renders executive `<header class="report-header">` via `report_style.render_report_header` with `format_report_utc(generated_at)`, tool version, status stamp, and a `.prov-grid` provenance pair showing escaped Image A and Image B identities, paths, parse-error counts, and artifact-usage notes
examples: (T-1) `generated_at=datetime(2026,6,11,12,0,0,tzinfo=timezone.utc)` -> emits `2026-06-11 12:00:00 UTC` inside `.report-header` and escaped Image A/B metadata
module: s19_app/tui/services/diff_report_service.py

_html_stats
req: R-RPT-THEME.12
in: ComparisonResult comparison; Sequence[Tuple[int, ...]] symbol_addresses = ()
out: List[str] lines
func: renders a 4-card KPI strip (`Changed bytes`, `Only in A`, `Only in B`, `Total runs`), an inline SVG stacked byte-attribution bar (`render_stacked_bar_svg`), and the `table.data` statistics table with filled semantic classification pills (`changed` warn, `only in A` err, `only in B` info)
examples: (T-2) 1 changed run (4 B), 0 only-in-A, 0 only-in-B -> 4 `.kpi-card` tiles, `<svg role="img"`, `.pill-warn` for `changed`, zero `#b58900`
module: s19_app/tui/services/diff_report_service.py

_html_run_rows
req: R-RPT-THEME.12, R-RPT-THEME.18
in: ComparisonResult comparison; Sequence[Tuple[int, ...]] symbol_addresses; Optional[Sequence[DiffRun]] runs = None
out: List[str] lines
func: renders `<section id="runs"><h2>Runs</h2>` with succinct ASD-STE100 empty state `No differing runs. Images are identical.` or a `table.data` table using filled semantic classification pills and escaped symbol annotations
examples: (T-3) empty runs -> `No differing runs. Images are identical.`; changed run -> `table.data` row with `.pill-warn`
module: s19_app/tui/services/diff_report_service.py

_html_a2l_run_breakdown
req: R-RPT-THEME.14
in: Sequence[_RunBreakdownRow] rows
out: List[str] lines
func: renders `<section id="a2l-breakdown"><h2>A2L &amp; multi-base run breakdown</h2>` as `table.data` with `#`, `Range`, `Kind`, `Symbol`, `A2L metadata`, `Before (A)`, `After (B)`, and `Delta` columns; parses finite scalar values from `before_text` and `after_text` (preferring physical value then raw decimal) to compute signed delta (`+` / `-`) and `%` change (omitting `%` when baseline is zero) styled `.delta-pos` / `.delta-neg` / `.delta-mod`, falling back to `—` for non-scalar or missing values
examples: (T-4) Before `Phys: 40 rpm` After `Phys: 50 rpm` -> `.delta-pos` `+10 (+25.0%)`; Before `Phys: 0` After `Phys: 5` -> `+5` without division by zero; array/missing -> `—`
module: s19_app/tui/services/diff_report_service.py

_html_check_addendum
req: R-RPT-THEME.12, R-RPT-THEME.18
in: ChangeDocument check_spec; str check_spec_name; Sequence[Tuple[int, ...]] symbol_addresses; Optional[Dict[int, int]] mem_map_a = None; Optional[Dict[int, int]] mem_map_b = None; Optional[dict] a2l_data = None
out: List[str] lines
func: renders `<section id="checks"><h2>Checks</h2>` using succinct ASD-STE100 summary (`0 byte changes. Image unchanged.`), `table.data` tables, and filled semantic verdict pills (`PASS` ok, `FAIL` err, `UNCHECKABLE` warn) on live A/B evaluation rows
examples: (T-5) live row `verdict_a="PASS"`, `verdict_b="FAIL"` -> `.pill-ok` and `.pill-err` in `table.data`
module: s19_app/tui/services/diff_report_service.py

_html_hex_row
req: R-RPT-THEME.13
in: Dict[int, int] mem_map; Dict[int, int] other_map; int base; str diff_class = "byte-del"
out: str row_html
func: builds one 16-byte HTML hex row escaping each byte and ASCII character first before wrapping differing present bytes in `<span class="{diff_class}">` (`byte-del` rose for Before, `byte-add` teal for After; validated against `{"byte-del", "byte-add"}`)
examples: (T-6) byte differs on A with `diff_class="byte-del"` -> `<span class="byte-del">AA</span>`; byte differs on B with `diff_class="byte-add"` -> `<span class="byte-add">BB</span>`; ASCII `<` -> `<span class="byte-del">&lt;</span>`
module: s19_app/tui/services/diff_report_service.py

_html_side_by_side_pane
req: R-RPT-THEME.13
in: Dict[int, int] mem_map_a; Dict[int, int] mem_map_b; int low; int high; int top_a; int top_b
out: List[str] lines
func: renders `<div class="diff-panes">` with left `.hex-pane.pane-del` (`Before (A)`, `_html_hex_row(..., diff_class="byte-del")`) and right `.hex-pane.pane-add` (`After (B)`, `_html_hex_row(..., diff_class="byte-add")`)
examples: (T-7) changed window -> `.pane-del` with `.byte-del` on left and `.pane-add` with `.byte-add` on right, zero `#ffd54d`
module: s19_app/tui/services/diff_report_service.py

_html_hex_windows
req: R-RPT-THEME.13, R-RPT-THEME.18
in: ComparisonResult comparison; Dict[int, int] mem_map_a; Dict[int, int] mem_map_b; int context_bytes; Optional[Sequence[DiffRun]] runs = None
out: List[str] lines
func: renders `<section id="hex-windows"><h2>Hex windows</h2>` with succinct empty notices, semantic pill headers per merged window, `.diff-panes` for changed runs, and `.hex-pane.pane-del` / `.pane-add` for only-in-A / only-in-B runs with zero Solarized inline colors
examples: (T-8) empty runs -> `No differing runs.`; only-in-A run -> `.pane-del`; changed run -> `.diff-panes`
module: s19_app/tui/services/diff_report_service.py

generate_diff_report_html
req: R-RPT-THEME.12, R-RPT-THEME.13, R-RPT-THEME.14, R-RPT-THEME.18, R-RPT-THEME.19
in: ComparisonResult comparison; Dict[int, int] mem_map_a; Dict[int, int] mem_map_b; Optional[Path] project_dir = None; Optional[str] dest_input = None; Optional[Sequence[dict]] a2l_records = None; Optional[Sequence[dict]] mac_records = None; Optional[dict] a2l_data = None; int context_bytes = REPORT_CONTEXT_BYTES_DEFAULT; Optional[NowFn] now_fn = None; Optional[BeforeAfterProvenance] provenance = None; Optional[Sequence[ChangeSummaryEntry]] linkage_entries = None; Optional[str] filename_stem = None; Optional[ReportFilterMatcher] report_filter = None; Optional[FlowChangeAttribution] flow_changes = None; Optional[ChangeDocument] check_spec = None; str check_spec_name = ""
out: DiffReportResult result
func: composes the complete self-contained HTML diff or before/after report using `report_style.render_html_document`, `render_toc`, executive header, audit callout (when filtered), provenance/linkage/stats/runs/A2L breakdown/hex windows/flow attribution/checks sections, and footer; retires all 8 Solarized hex literals while keeping Markdown `generate_diff_report` backward-compatible
examples: (T-9) unfiltered diff -> Calm Dark `#0a0e1b`, `@media print`, `#ffffff`, `2026-06-11 12:00:00 UTC`, `<nav class="toc">`, `.byte-del`/`.byte-add`, zero `#fdf6e3`, zero `#ffd54d`, zero `<script>`
module: s19_app/tui/services/diff_report_service.py

generate_before_after_report
req: R-RPT-THEME.15
in: Path original_path; Optional[ChangeSummary] summary; Optional[Path] project_dir; Path workarea; Optional[dict] a2l_data = None; Optional[Sequence[dict]] a2l_records = None; Optional[Sequence[dict]] mac_records = None; Optional[NowFn] now_fn = None; Optional[ReportFilterMatcher] report_filter = None
out: BeforeAfterReportResult result
func: forwards `a2l_data` into `kwargs` whenever `a2l_data is not None` alongside `a2l_records` and `mac_records` before calling `generate_diff_report` and `generate_diff_report_html`, unlocking A2L multi-base run breakdowns while leaving `a2l_data=None` kwargs unchanged
examples: (T-10) `a2l_data` loaded -> both `.md` and `.html` include `A2L & multi-base run breakdown`; `a2l_data=None` -> MD output unchanged
module: s19_app/tui/services/before_after_service.py

generate_check_report_md
req: R-RPT-THEME.18
in: CheckRunResult result; Optional[ChangeDocument] document = None; Optional[dict] a2l_data = None; str spec_name = ""; str image_name = ""; str a2l_name = ""; Optional[datetime] generated_at = None; Optional[List[_PreparedCheckRow]] _prepared_rows = None
out: str markdown_text
func: emits Markdown Check Report using canonical `format_report_utc(ts)` (`YYYY-MM-DD HH:MM:SS UTC`) and succinct ASD-STE100 metadata wording (`0 byte changes. Image unchanged.`), preserving all existing 4-base decode and Mode-A escaping guarantees
examples: (T-11) `generated_at=datetime(2026,12,11,18,30,0,tzinfo=timezone.utc)` -> `- Generated UTC: 2026-12-11 18:30:00 UTC`
module: s19_app/tui/services/check_report_service.py

generate_check_report_html
req: R-RPT-THEME.16, R-RPT-THEME.17, R-RPT-THEME.18, R-RPT-THEME.19
in: CheckRunResult result; Optional[ChangeDocument] document = None; Optional[dict] a2l_data = None; str spec_name = ""; str image_name = ""; str a2l_name = ""; Optional[datetime] generated_at = None; Optional[List[_PreparedCheckRow]] _prepared_rows = None
out: str html_text
func: renders self-contained HTML Check Report via `report_style.render_html_document` (Calm Dark + `@media print` Paper Light, zero GitHub-Dark literals), `render_report_header` with `format_report_utc(ts)`, `render_toc`, 4 KPI cards, inline SVG verdict bar, callout for blocked runs, `render_status_filter` (`All`, `Action Needed`, `Failed`, `Uncheckable`, `Passed`) over `<tr data-status="pass|fail|uncheckable">` rows with filled verdict pills, and `render_details_card` for A2L parameter details (`open_by_default=(row.verdict != "pass")`)
examples: (T-12) 5 pass, 1 fail, 1 uncheckable -> Calm Dark `#0a0e1b`, `@media print`, `2026-12-11 18:30:00 UTC`, `.filter-group` with 5 pills, `<details ... open` for fail/uncheckable, collapsed `<details` for pass, zero `#0f131a`, zero `<script>`
module: s19_app/tui/services/check_report_service.py
