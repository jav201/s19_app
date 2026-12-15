# Reports calm-dark parity, increment 4 graph

Prototype of differences from `inc-1..inc-3` across `flow_report_service.py`, `flow_fused_report_service.py`, and `flow_execution_service.py` (3 source files). Legacy `_HTML_STYLESHEET`, `_status_css_class`, and all 8 retired Flow CSS hex literals (`#111829`, `#123829`, `#1c2c48`, `#3b3012`, `#3d1820`, `#72c7ff`, `#f2c94c`, `#ff6b6b`) are deleted; Flow HTML and Fused Flow HTML migrate to `report_style.py` with `compact_css=True` and strict `_ByteBudget` enforcement; Bug #1 (`Not applied`, `Refusals`, enriched `Written files` & `external_records` exclusion), Bug #2 (Fused HTML `Written files`, `Findings`/`Diagnostics`, `cut_notes`, and `run_flow_over_variants` format wiring), and Bug #4b (`compose_chain_set_report_html`, `write_chain_set_report_outputs`, and `flow-a2b` paired HTML) are fixed.

## Nodes

_h
req: R-RPT-THEME.27
in: object value; int limit = MAX_REPORT_CELL_CHARS
out: str escaped
func: truncates `str(value)` to `limit` with `_TRUNCATION_MARKER` and escapes + Unicode-scrubs via `report_style.escape_html` (eliminating raw `html.escape` and preserving NUL/CR/bidi scrubbing)
examples: (T-1) `value="<script>\u202e</script>"` -> `"&lt;script&gt;&lt;/script&gt;"` with zero `\u202e`
module: s19_app/tui/services/flow_report_service.py

compose_flow_report_html
req: R-RPT-THEME.27, R-RPT-THEME.28, R-RPT-THEME.32, R-RPT-THEME.33
in: FlowReportState state; datetime generated_at
out: str html_doc
func: renders single-image Flow HTML via `report_style` (`render_html_document(..., compact_css=True)`, `render_report_header`, 4 `KpiCard`s, filled `render_pill` on ledger/verdicts/dispositions, `render_callout` for `Not applied`, `Refusals`, and truncation, `render_footer` carrying `Tool version: <version>` + `format_report_utc(generated_at)`), reserving exact shell+CSS+footer+truncation bytes in `_ByteBudget` so UTF-8 output never exceeds `FLOW_REPORT_MAX_TOTAL_BYTES`, always emitting `<h2>Not applied</h2>` and `<h2>Refusals</h2>` (filtered by `is_included`), excluding excluded `write_records` and `external_records` names from `<h2>Written files</h2>`, and showing enriched `write_records` metadata (`fmt`, ranges, bytes, verified vs read-back mismatch pill)
examples: (T-2) state with non-applied entry, refusal, excluded external output, and verified write record -> HTML carries `<h2>Not applied</h2>`, `<h2>Refusals</h2>`, verified metadata pill, excludes excluded external output, `@media print`, `YYYY-MM-DD HH:MM:SS UTC`, and stays <= `16_384` B under tiny cap
module: s19_app/tui/services/flow_report_service.py

compose_fused_flow_report_html
req: R-RPT-THEME.29, R-RPT-THEME.32, R-RPT-THEME.33
in: FusedFlowReportState state; datetime generated_at
out: str html_doc
func: renders Fused Flow HTML via `report_style` (`render_html_document(..., compact_css=True)`, `render_report_header`, 4 `KpiCard`s `Variants`/`OK`/`Issues`/`Errors`, filled `render_pill` on statuses, `render_callout` on per-variant `cut_notes` and budget truncation, `render_footer` carrying `Tool version: <version>` + `format_report_utc(generated_at)`), restoring per-variant `Written files`, producer-capped redacted `Findings`/`Diagnostics`, and `cut_notes` matching Markdown parity while accounting for shell+CSS+footer bytes in `_ByteBudget`
examples: (T-3) fused state with written path, redacted finding, and >cap ledger rows -> HTML carries written path, finding, `cut_notes` callout, `@media print`, `YYYY-MM-DD HH:MM:SS UTC`, and stays within `FLOW_REPORT_MAX_TOTAL_BYTES`
module: s19_app/tui/services/flow_fused_report_service.py

run_flow
req: R-RPT-THEME.31
in: Flow flow; FlowContext ctx
out: FlowRunResult result
func: preserves full flow execution semantics and, inside the A2B block after `generate_diff_report` succeeds, emits a paired `flow-a2b` HTML report via `generate_diff_report_html(..., filename_stem="flow-a2b")` whenever `flow.blocks` contains a `ReportBlock` with `report_format in (REPORT_FMT_HTML, REPORT_FMT_BOTH)`, degrading non-fatally into a warning finding on HTML refusal or error without losing the Markdown report
examples: (T-4) flow with `A2BBlock` + `ReportBlock(report_format="both")` -> writes both `*flow-a2b.md` and `*flow-a2b.html`; flow with `ReportBlock(report_format="md")` -> writes `*flow-a2b.md` only
module: s19_app/tui/services/flow_execution_service.py

run_flow_over_variants
req: R-RPT-THEME.30
in: Flow flow; FlowContext ctx; Optional['ProjectVariantSet'] variant_set = None; Optional[object] manifest = None; str scope = SCOPE_ALL; Optional[Iterable['VariantDescriptor']] plan = None; Optional[Callable[[Flow, FlowContext], FlowRunResult]] run_one = None
out: FusedFlowRunResult fused
func: runs every planned variant in isolation and writes fused report outputs via `write_fused_flow_report_outputs(..., report_format=fmt)` using the last `ReportBlock.report_format` (defaulting to `REPORT_FMT_MD` when absent or unrecognized), setting `fused.report_path` to the primary written path
examples: (T-5) variant flow with `ReportBlock(report_format="both")` -> writes both `.md` and `.html` fused reports under `reports/` and sets `fused.report_path` to the `.md` report
module: s19_app/tui/services/flow_execution_service.py

run_chain_set
req: R-RPT-THEME.31
in: Sequence[ChainSpec] chains; FlowContext ctx; str mode = CHAIN_RUN_SEQUENTIAL; str set_name = 'chain-set'; Optional[Sequence[str]] included_chains = None; Optional[Callable[[Flow, FlowContext], FlowRunResult]] run_one = None; Optional[Callable[[], float]] clock = None
out: ChainSetRunRecord record
func: executes every chain lane sequentially or in parallel and writes paired Markdown and HTML chain-set reports via `write_chain_set_report_outputs(..., report_format=REPORT_FMT_BOTH)`, setting `record.report_path` to the `.md` Path
examples: (T-6) `run_chain_set([spec], ctx, set_name="demo")` -> writes both `*-chain-set-report.md` and `*-chain-set-report.html` and sets `record.report_path` to the `.md` path
module: s19_app/tui/services/flow_execution_service.py

compose_chain_set_report_html
req: R-RPT-THEME.31, R-RPT-THEME.32
in: ChainSetRunRecord record; str set_name; datetime generated_at; Optional[Sequence[str]] included_chains = None
out: str html_doc
func: renders a self-contained Calm Dark + `@media print` Paper Light Chain-Set HTML report via `report_style.py` (`render_report_header`, `render_toc`, 4 `KpiCard`s, Chain ledger `table.data` with semantic status pills, Input provenance including rebound copy notes, Written files, Not applied, Refusals callout/list, Notices, Check verdicts with colored `PASS`/`FAIL`/`UNCHECKABLE` pills, Lane reports, `render_footer` carrying `Tool version: <version>` + `format_report_utc(generated_at)`), escaping all file-derived values via `escape_html`, with zero script tags and zero external template URLs
examples: (T-7) chain-set record with check verdicts, refusal, and rebound input -> HTML carries `#0a0e1b`, `@media print`, `pill-ok`/`pill-err`, `YYYY-MM-DD HH:MM:SS UTC`, escaped hostile text, and zero `<script>`
module: s19_app/tui/services/flow_execution_service.py

_chain_set_report_filename
req: R-RPT-THEME.31
in: Path dest_dir; datetime timestamp; str ext = ".md"
out: str filename
func: selects a collision-free `<YYYYMMDDTHHMMSSZ>[-NN]-chain-set-report<ext>` filename in `dest_dir` without overwriting existing files
examples: (T-8) `ext=".html"` -> `20261207T190000Z-chain-set-report.html`, then `-01-chain-set-report.html` on collision
module: s19_app/tui/services/flow_execution_service.py

write_chain_set_report_outputs
req: R-RPT-THEME.31, R-RPT-THEME.33
in: ChainSetRunRecord record; str set_name; Path project_dir; str report_format = REPORT_FMT_BOTH; Optional[Callable[[], datetime]] now_fn = None; Optional[Sequence[str]] included_chains = None
out: Tuple[Path, ...] written
func: writes Markdown and/or HTML chain-set reports under `<project_dir>/reports/` using binary mode `write_bytes(document_bytes(...))` and collision-free filenames, returning written paths in order (`.md` first when both)
examples: (T-9) `report_format="both"` -> returns `(md_path, html_path)` both existing on disk
module: s19_app/tui/services/flow_execution_service.py

write_chain_set_report
req: R-RPT-THEME.31
in: ChainSetRunRecord record; str set_name; Path project_dir; Optional[Callable[[], datetime]] now_fn = None; Optional[Sequence[str]] included_chains = None
out: Path path
func: backward-compatible Markdown wrapper delegating to `write_chain_set_report_outputs(..., report_format=REPORT_FMT_MD)` and returning the `.md` path
examples: (T-10) `write_chain_set_report(record, "s", proj)` -> writes and returns `*-chain-set-report.md`
module: s19_app/tui/services/flow_execution_service.py
