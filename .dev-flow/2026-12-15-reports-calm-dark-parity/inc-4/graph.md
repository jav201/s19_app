# Reports calm-dark parity, increment 4 graph

Prototype of differences from `inc-1..inc-3` across `flow_report_service.py`, `flow_fused_report_service.py`, and `flow_execution_service.py` (3 source files). Legacy `_HTML_STYLESHEET`, `_status_css_class`, unused `import html`, and all 8 retired Flow CSS hex literals (`#111829`, `#123829`, `#1c2c48`, `#3b3012`, `#3d1820`, `#72c7ff`, `#f2c94c`, `#ff6b6b`) are deleted; Flow HTML and Fused Flow HTML migrate to `report_style.py` (`compact_css=True`) with exact shell+CSS+footer+truncation `_ByteBudget` enforcement and bounded raw titles; Bug #1 (`Not applied`, `Refusals`, enriched `Written files`, `external_records` exclusion, plus facet/blocked/notice parity), Bug #2 (Fused HTML per-variant `Written files`, `islice`-capped redacted `Findings`/`Diagnostics`, `cut_notes`, strict budget split, and `run_flow_over_variants` locked format wiring), and Bug #4b (`compose_chain_set_report_html` with `compact_css=False` and dynamic TOC, `lexists`-guarded `_chain_set_report_filename`, binary `write_chain_set_report_outputs`, isolated MD+HTML `run_chain_set`, and locked non-fatal `flow-a2b` HTML) are fixed.

## Nodes

_h
req: R-RPT-THEME.27, R-RPT-THEME.33
in: object value; int limit = MAX_REPORT_CELL_CHARS
out: str escaped
func: maps `None` to `""`, truncates `str(value)` to `limit` with `_TRUNCATION_MARKER`, and escapes + Unicode-scrubs via `report_style.escape_html` (replacing bidi/format `Cf` characters with U+FFFD and stripping NUL/CR, removing raw `html.escape`)
examples: (T-1) `value="<script>\u202e</script>"` -> `"&lt;script&gt;\ufffd&lt;/script&gt;"` with zero `\u202e`; `value=None` -> `""`
module: s19_app/tui/services/flow_report_service.py

compose_flow_report_html
req: R-RPT-THEME.27, R-RPT-THEME.28, R-RPT-THEME.32, R-RPT-THEME.33
in: FlowReportState state; datetime generated_at
out: str html_doc
func: truncates raw `header_title`/`flow_name` to `MAX_REPORT_CELL_CHARS` before `report_style` single-pass escaping; renders single-image Flow HTML via `render_html_document(..., compact_css=True)`, `render_report_header`, 4 `KpiCard`s (`Blocks`, `Checks`, `Applied`, `Findings`), filled `render_pill` on ledger statuses and exact-matched check verdicts (`pass`->`PASS`/`ok`, `fail`->`FAIL`/`err`, `uncheckable`->`UNCHECKABLE`/`warn`, neutral fallback) and dispositions, `render_callout` for `Not applied`, `Refusals`, and byte-capped truncation, and `render_footer` carrying `Tool version: <version>` + `format_report_utc(generated_at)`; reserves exact `shell_overhead + footer_bytes + max_trunc_callout_bytes` in `_ByteBudget` and charges header/KPIs so UTF-8 output never exceeds `FLOW_REPORT_MAX_TOTAL_BYTES`; always emits `<h2>Not applied</h2>` and `<h2>Refusals</h2>` (filtered by `is_included`, host paths redacted), excludes excluded `write_records` and `external_records` filenames from `<h2>Written files</h2>`, shows enriched `write_records` metadata (`fmt`, ranges, bytes, verified vs read-back mismatch pill), and closes MD parity for facet-hidden `Change attribution` summaries, check `run_blocked_reason`, source `integrity_notice_count`, suppressed findings notices, A2B byte gating + artifact names, and external step facet gating + copied output names
examples: (T-2) state with non-applied entry, refusal, excluded external output, verified write record, and hostile 500-quote title -> HTML carries `<h2>Not applied</h2>`, `<h2>Refusals</h2>`, verified pill, excludes excluded external output, `@media print`, `YYYY-MM-DD HH:MM:SS UTC`, zero `\u2716`, and stays <= `16_384` B under tiny cap
module: s19_app/tui/services/flow_report_service.py

compose_fused_flow_report_html
req: R-RPT-THEME.29, R-RPT-THEME.32, R-RPT-THEME.33
in: FusedFlowReportState state; datetime generated_at
out: str html_doc
func: truncates raw `flow_name`/`variant_id` before `report_style` single-pass escaping; renders Fused Flow HTML via `render_html_document(..., compact_css=True)`, `render_report_header`, 4 `KpiCard`s (`Variants`, `OK`, `Issues`, `Errors`), filled `render_pill` on statuses, `render_callout` on per-variant `cut_notes` and byte-capped truncation, and `render_footer` carrying `Tool version: <version>` + `format_report_utc(generated_at)`; reserves exact `shell_overhead + footer_bytes + max_trunc_callout_bytes` in `_ByteBudget` and charges header/KPIs/summary so total UTF-8 output never exceeds `FLOW_REPORT_MAX_TOTAL_BYTES`; splits each variant into (a) compact stub (`<h3>` + status pill + footprint), (b) budgeted detail batch (`Written files`, `islice`-capped ledger table, Check/CRC summaries, `islice`-capped redacted `Findings`/`Diagnostics` sharing one `remaining = MAX_FUSED_FINDINGS_PER_VARIANT` counter with O(1) `len()` drop count), and (c) budgeted `cut_notes` callout (appending `"detail table omitted (document byte budget)"` on detail overflow, dropping surplus variant stubs into the truncation callout only under extreme budgets)
examples: (T-3) fused state with written path, redacted finding, and >cap ledger rows -> HTML carries written path, finding, `cut_notes` callout, `@media print`, `YYYY-MM-DD HH:MM:SS UTC`; 30-variant state under `16_384` B cap -> total UTF-8 bytes <= `16_384` with truncation callout
module: s19_app/tui/services/flow_fused_report_service.py

run_flow
req: R-RPT-THEME.31
in: Flow flow; FlowContext ctx
out: FlowRunResult result
func: preserves full flow execution semantics and, inside the A2B block under `with _REPORT_WRITE_LOCK:`, calls `generate_diff_report` and then emits a paired `flow-a2b` HTML report via `generate_diff_report_html(..., filename_stem="flow-a2b")` whenever `flow.blocks` contains a `ReportBlock` with `report_format in (REPORT_FMT_HTML, REPORT_FMT_BOTH)`; on either `not html_report.written` or `except Exception`, degrades non-fatally to `BLOCK_STATUS_NOTICES` (never `BLOCK_STATUS_ERROR`, `aborted` unchanged) with `Finding(FINDING_WARN, _redact_absolute_paths(...))` while keeping `BlockResult.summary = f"wrote reports/{report.path.name}"` and `FlowA2BRecord.report_name = report.path.name`
examples: (T-4) flow with `A2BBlock` + `ReportBlock(report_format="both")` -> writes both `*flow-a2b.md` and `*flow-a2b.html`; HTML refusal/exception -> keeps MD `summary` + `report_name`, sets `BLOCK_STATUS_NOTICES` with redacted WARN finding; `report_format="md"` -> writes `*flow-a2b.md` only
module: s19_app/tui/services/flow_execution_service.py

run_flow_over_variants
req: R-RPT-THEME.30
in: Flow flow; FlowContext ctx; Optional['ProjectVariantSet'] variant_set = None; Optional[object] manifest = None; str scope = SCOPE_ALL; Optional[Iterable['VariantDescriptor']] plan = None; Optional[Callable[[Flow, FlowContext], FlowRunResult]] run_one = None
out: FusedFlowRunResult fused
func: runs every planned variant in isolation and writes fused report outputs under `with _REPORT_WRITE_LOCK:` via `write_fused_flow_report_outputs(..., report_format=fmt)` using the last `ReportBlock.report_format` (defaulting to `REPORT_FMT_MD` when absent or unrecognized), setting `fused.report_path` to the primary written path
examples: (T-5) variant flow with `ReportBlock(report_format="both")` -> writes both `.md` and `.html` fused reports under `reports/` and sets `fused.report_path` to the `.md` report; unrecognized format -> falls back to `.md`
module: s19_app/tui/services/flow_execution_service.py

run_chain_set
req: R-RPT-THEME.31
in: Sequence[ChainSpec] chains; FlowContext ctx; str mode = CHAIN_RUN_SEQUENTIAL; str set_name = 'chain-set'; Optional[Sequence[str]] included_chains = None; Optional[Callable[[Flow, FlowContext], FlowRunResult]] run_one = None; Optional[Callable[[], float]] clock = None
out: ChainSetRunRecord record
func: executes every chain lane sequentially or in parallel and under `with _REPORT_WRITE_LOCK:` captures one UTC timestamp, writes Markdown first via `write_chain_set_report_outputs(..., report_format=REPORT_FMT_MD)` to set `record.report_path`, and writes paired HTML via `write_chain_set_report_outputs(..., report_format=REPORT_FMT_HTML)` using the same timestamp, degrading HTML failure non-fatally into redacted `record.diagnostics` without losing `record.report_path`
examples: (T-6) `run_chain_set([spec], ctx, set_name="demo")` -> writes both `*-chain-set-report.md` and `*-chain-set-report.html` and sets `record.report_path` to the `.md` path; injected HTML write error -> preserves `record.report_path` and records redacted diagnostic
module: s19_app/tui/services/flow_execution_service.py

compose_chain_set_report_html
req: R-RPT-THEME.31, R-RPT-THEME.32
in: ChainSetRunRecord record; str set_name; datetime generated_at; Optional[Sequence[str]] included_chains = None
out: str html_doc
func: renders a self-contained Calm Dark + `@media print` Paper Light (`compact_css=False`) Chain-Set HTML report via `report_style.py` (`render_report_header` with bounded raw `set_name`, dynamic `render_toc` listing only rendered `<section id="...">` elements, 4 `KpiCard`s, Chain ledger `table.data` with semantic status pills and ASD-STE100 empty state when `outcomes` is empty, Input provenance including rebound-copy notes, Written files, Not applied, host-path-redacted Refusals callout/list, host-path-redacted Notices, `MAX_CHAIN_SET_CHECK_ENTRIES_PER_BLOCK`-capped Check verdicts with exact-matched colored `PASS`/`FAIL`/`UNCHECKABLE`/neutral pills and 32-byte capped hex previews, Lane reports, `render_footer` carrying `Tool version: <version>` + `format_report_utc(generated_at)`), escaping all file-derived values via `escape_html` (including pre-escaped `body_html` inside callouts), with zero script tags and zero external template URLs
examples: (T-7) chain-set record with check verdicts (`pass`/`fail`/`unpassed`), refusal with `/home/user/secret`, and rebound input -> HTML carries `#0a0e1b`, `@media print`, `pill-ok`/`pill-err`/`pill-neutral`, zero host path, dynamic TOC matching section IDs, `YYYY-MM-DD HH:MM:SS UTC`, and zero `<script>`
module: s19_app/tui/services/flow_execution_service.py

_chain_set_report_filename
req: R-RPT-THEME.31
in: Path dest_dir; datetime timestamp; str ext = ".md"
out: str filename
func: selects a collision-free `<YYYYMMDDTHHMMSSZ>[-NN]-chain-set-report<ext>` filename in `dest_dir` checking `not os.path.lexists(dest_dir / candidate)` so existing files and dangling symlinks are never overwritten or followed
examples: (T-8) `ext=".html"` -> `20261207T190000Z-chain-set-report.html`; dangling symlink at first candidate -> skips to `-01-chain-set-report.html`
module: s19_app/tui/services/flow_execution_service.py

write_chain_set_report_outputs
req: R-RPT-THEME.31, R-RPT-THEME.33
in: ChainSetRunRecord record; str set_name; Path project_dir; str report_format = REPORT_FMT_BOTH; Optional[Callable[[], datetime]] now_fn = None; Optional[Sequence[str]] included_chains = None
out: Tuple[Path, ...] written
func: normalizes unrecognized `report_format` to `REPORT_FMT_MD`, composes requested Markdown and/or HTML chain-set documents, and writes them under `<project_dir>/reports/` using binary mode `write_bytes(document_bytes(...))` and `lexists`-guarded collision-free filenames, returning written paths in order (`.md` first when both)
examples: (T-9) `report_format="both"` -> returns `(md_path, html_path)`; `report_format="unknown"` -> falls back to `(md_path,)`
module: s19_app/tui/services/flow_execution_service.py

write_chain_set_report
req: R-RPT-THEME.31
in: ChainSetRunRecord record; str set_name; Path project_dir; Optional[Callable[[], datetime]] now_fn = None; Optional[Sequence[str]] included_chains = None
out: Path path
func: backward-compatible Markdown wrapper delegating to `write_chain_set_report_outputs(..., report_format=REPORT_FMT_MD)` and returning the `.md` path
examples: (T-10) `write_chain_set_report(record, "s", proj)` -> writes and returns `*-chain-set-report.md`
module: s19_app/tui/services/flow_execution_service.py
