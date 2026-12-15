# Reports calm-dark parity, increment 3 graph

Prototype of differences from `inc-1` + `inc-2` across `s19_app/tui/services/artifact_diff_report_service.py` (1 source file). Legacy `_HTML_CSS` (including `#98a9c8`) is deleted; MAC Diff, A2L Diff, and CDFX Import migrate to `report_style.py` Calm Dark + `@media print` Paper Light with zero-JS CSS status filters; CDFX adds inline SVG limit gauges, diverging 2D map heatmaps, and `<details>` progressive disclosure; H2 Full Calibration Release Dossier shares Paper Light tokens via `render_html_document(..., light_default=True)` per D2 = A.

## Nodes

_render_mac_markdown
req: R-RPT-THEME.25
in: MacCompareResult comparison; datetime timestamp
out: str markdown
func: emits MAC comparison Markdown with canonical UTC body timestamp via `format_report_utc(timestamp)` and succinct ASD-STE100 empty-state prose while preserving Mode-A `md_safe` escaping
examples: (T-1) `timestamp=datetime(2026,12,7,19,0,0,tzinfo=timezone.utc)` -> body contains `2026-12-07 19:00:00 UTC` and omits `2026-12-07T19:00:00Z`
module: s19_app/tui/services/artifact_diff_report_service.py

_render_mac_html_row
req: R-RPT-THEME.20
in: MacDiffRow row; bool a2l_checked; bool mem_checked
out: str html_row
func: normalizes `row.status` against `MAC_STATUS_ORDER` (failing closed to `MAC_STATUS_UNCHANGED`), sets `<tr data-status="...">`, renders semantic `render_pill`, and escapes every field via `escape_html`
examples: (T-2) `row.status="moved"` -> `<tr data-status="moved">` with `pill-accent`; hostile `row.status='x" onclick=1'` -> `<tr data-status="unchanged">` with zero `onclick`
module: s19_app/tui/services/artifact_diff_report_service.py

_render_mac_html
req: R-RPT-THEME.20, R-RPT-THEME.25, R-RPT-THEME.26
in: MacCompareResult comparison; datetime timestamp
out: str html_doc
func: renders MAC comparison HTML via `report_style` (`render_report_header`, `render_toc`, MAC A/B `.prov-grid`, 4 `KpiCard`s, `render_stacked_bar_svg`, summary counts `table.data`, `render_status_filter` on non-empty rows omitted when empty, `<details>` cards for raw line diffs with `.byte-del`/`.byte-add`, `render_callout` diagnostics, `render_footer` with `Tool version: <version>` + `format_report_utc(timestamp)`, wrapped in `render_html_document`)
examples: (T-3) non-empty rows -> `#0a0e1b`, `@media print`, `class="filter-group"`, `2026-12-07 19:00:00 UTC`, zero `#98a9c8`; empty rows -> omits `class="filter-group"`
module: s19_app/tui/services/artifact_diff_report_service.py

_render_a2l_markdown
req: R-RPT-THEME.25
in: A2lCompareResult comparison; datetime timestamp
out: str markdown
func: emits A2L comparison Markdown with canonical UTC body timestamp via `format_report_utc(timestamp)` and succinct ASD-STE100 empty-state prose while preserving Mode-A `md_safe` escaping
examples: (T-4) `timestamp=datetime(2026,12,7,19,0,0,tzinfo=timezone.utc)` -> body contains `2026-12-07 19:00:00 UTC`
module: s19_app/tui/services/artifact_diff_report_service.py

_render_a2l_html_row
req: R-RPT-THEME.21
in: A2lCompareRow row
out: str html_row
func: normalizes `row.risk_tier` against `A2L_RISK_ORDER` (failing closed to `A2L_RISK_META`), sets `<tr data-status="...">`, renders semantic `render_pill`, and escapes every field and changed-field tuple via `escape_html`
examples: (T-5) `row.risk_tier="breaking"` -> `<tr data-status="breaking">` with `pill-err`; unknown tier -> `<tr data-status="meta">`
module: s19_app/tui/services/artifact_diff_report_service.py

_render_a2l_html_block_row
req: R-RPT-THEME.21
in: A2lBlockDiffRow blk
out: str html_row
func: renders one supporting block diff `<tr>` using filled `render_pill` for `blk.status` and `escape_html` on all fields
examples: (T-6) `blk.status="added"` -> `<tr>` with `pill-ok` and escaped block name/summaries
module: s19_app/tui/services/artifact_diff_report_service.py

_render_a2l_html
req: R-RPT-THEME.21, R-RPT-THEME.25, R-RPT-THEME.26
in: A2lCompareResult comparison; datetime timestamp
out: str html_doc
func: renders A2L comparison HTML via `report_style` (`render_report_header`, `render_toc`, A2L A/B `.prov-grid`, 4 `KpiCard`s, `render_stacked_bar_svg`, summary counts `table.data`, `render_status_filter` on non-empty rows omitted when empty, supporting block diffs `table.data`, `render_callout` diagnostics, `render_footer`, wrapped in `render_html_document`)
examples: (T-7) breaking + unchanged rows -> `class="filter-group"`, `svg-err`, `No supporting block differences.` when empty blocks, `2026-12-07 19:00:00 UTC`
module: s19_app/tui/services/artifact_diff_report_service.py

_render_cdfx_markdown
req: R-RPT-THEME.25
in: CdfxImportPlan plan; datetime timestamp
out: str markdown
func: emits CDFX calibration import Markdown with canonical UTC body timestamp via `format_report_utc(timestamp)` and succinct ASD-STE100 copy while preserving Mode-A `md_safe` escaping
examples: (T-8) `timestamp=datetime(2026,12,7,19,0,0,tzinfo=timezone.utc)` -> body contains `2026-12-07 19:00:00 UTC`
module: s19_app/tui/services/artifact_diff_report_service.py

_render_cdfx_limit_gauge
req: R-RPT-THEME.23
in: CdfxImportItem item; Optional[Tuple[Optional[float], Optional[float]]] a2l_limits
out: str cell_html
func: renders an inline SVG limit-ruler gauge via `render_limit_gauge_svg` when scalar numeric value and finite lower/upper bounds are available (from `a2l_limits` or parsed soft-limit warnings), including out-of-limits `.svg-dot-err` overflow marker; falls back cleanly to escaped value preview for non-scalar or unbounded items
examples: (T-9) scalar `150` with `a2l_limits=(0.0, 100.0)` -> inline `<svg>` containing `svg-dot-err` overflow indicator; non-numeric string -> escaped `values_preview` with no exception
module: s19_app/tui/services/artifact_diff_report_service.py

_render_cdfx_map_heatmap
req: R-RPT-THEME.23
in: CdfxImportItem item
out: str heatmap_html
func: renders a diverging 2D map heatmap via `render_diverging_heatmap` when `item` has valid `axis_x` and `axis_y` matching `len(item.values_raw)` with finite numeric values (capped safely at 64x64 cells); returns empty string otherwise
examples: (T-10) 2x2 MAP with `values_raw=("10","20","30","40")` -> `<table class="hm">` with `hm-pos`/`hm-neg` diverging cells; scalar or >64x64 map -> `""`
module: s19_app/tui/services/artifact_diff_report_service.py

_render_cdfx_html_row
req: R-RPT-THEME.22, R-RPT-THEME.23
in: CdfxImportItem item; Optional[Tuple[Optional[float], Optional[float]]] a2l_limits
out: str html_row
func: renders one compact 7-column CDFX summary `<tr>` (`Status`, `Symbol`, `Category`, `Address / Len`, `Values / Gauge`, `Units`, `Notes & Flags`) with normalized `data-status` (failing closed to `blocked`), filled `render_pill`, `_render_cdfx_limit_gauge`, and full `escape_html` escaping
examples: (T-11) `item.status="warning"` -> 7 `<td>` cells inside `<tr data-status="warning">` with `pill-warn`
module: s19_app/tui/services/artifact_diff_report_service.py

_render_cdfx_html_detail
req: R-RPT-THEME.22, R-RPT-THEME.23
in: CdfxImportItem item
out: str card_html
func: renders one native `<details>` card via `render_details_card` with `open_by_default=(norm_status in ("blocked", "warning"))` and `status_attr=norm_status`, carrying pre-escaped long name, feature ref, variant id, encoded hex, axes, flags, warnings, block reason, history, and `_render_cdfx_map_heatmap(item)`
examples: (T-12) `status="blocked"` -> `<details class="item-card card-err" open data-status="blocked">`; `status="ready"` -> collapsed `<details class="item-card card-ok" data-status="ready">`
module: s19_app/tui/services/artifact_diff_report_service.py

_render_cdfx_html
req: R-RPT-THEME.22, R-RPT-THEME.23, R-RPT-THEME.25, R-RPT-THEME.26
in: CdfxImportPlan plan; datetime timestamp; Optional[dict] a2l_data
out: str html_doc
func: renders CDFX import HTML via `report_style` (`render_report_header`, `render_toc`, origin `.prov-grid`, 4 `KpiCard`s, `render_stacked_bar_svg`, compact 7-column summary table + `<details>` cards wrapped in `render_status_filter` on non-empty items and omitted when empty, `render_callout` diagnostics, `render_footer`, wrapped in `render_html_document`)
examples: (T-13) plan with blocked + warning + ready + MAP items -> 7-col table, `class="filter-group"`, `svg-ok`/`svg-warn`/`svg-err`, open blocked/warning `<details>`, collapsed ready `<details>`, 2D heatmap, `2026-12-07 19:00:00 UTC`
module: s19_app/tui/services/artifact_diff_report_service.py

generate_cdfx_import_report_html
req: R-RPT-THEME.22, R-RPT-THEME.23
in: CdfxImportPlan plan; Optional[Path] project_dir; Optional[str] dest_input; Clock clock; Optional[dict] a2l_data
out: ArtifactReportOutcome outcome
func: preserves refusal/destination/collision/atomic-write discipline and passes optional `a2l_data` into `_render_cdfx_html` so scalar items receive exact A2L limit gauges when A2L data is supplied
examples: (T-14) `a2l_data` provided -> written HTML contains limit gauge SVGs; `a2l_data=None` -> backward-compatible output written cleanly
module: s19_app/tui/services/artifact_diff_report_service.py

_render_full_cal_html
req: R-RPT-THEME.24, R-RPT-THEME.25
in: FullCalCompareResult result; datetime timestamp
out: str html_doc
func: renders the Option H2 Full Calibration Release Dossier via `render_html_document(..., extra_css=_H2_EXTRA_CSS, light_default=True)` sharing Paper Light tokens and `@media print` rules from `report_style.py`, emitting canonical `format_report_utc(timestamp)` in the dossier header alongside the `DOC:` identifier, and preserving all H2 SVG coverage, limit gauge, heatmap, curve polyline, MAC drift, unattributed spans, `<details>` appendices, and sign-off boxes
examples: (T-15) valid `FullCalCompareResult` -> Paper Light screen default (`light_default=True`), `@media print`, `2026-12-07 19:00:00 UTC`, `Binary diff coverage bar`, `Calibration Engineer`, zero `<script>`
module: s19_app/tui/services/artifact_diff_report_service.py

_render_full_cal_markdown
req: R-RPT-THEME.25
in: FullCalCompareResult result; datetime timestamp
out: str markdown
func: emits Full Calibration Set Comparison Markdown with canonical UTC body timestamp via `format_report_utc(timestamp)` and succinct ASD-STE100 copy
examples: (T-16) `timestamp=datetime(2026,12,7,19,0,0,tzinfo=timezone.utc)` -> body contains `2026-12-07 19:00:00 UTC`
module: s19_app/tui/services/artifact_diff_report_service.py
