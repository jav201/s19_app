# Reports calm-dark parity, increment 5 graph

Prototype of differences from `inc-1..inc-4` across `report_service.py`, `report_hub_service.py`, and `s19_app/tui/app/reports.py` (3 source files). Adds `generate_project_report_html` (Bug #4c, keyword-only `*, variant_set, now_fn=None`) and `os.path.lexists`-guarded `_report_filename(..., ext=".md")` in `report_service.py`; adds defaulted `check_run_result`, `check_document`, `check_spec_name`, and `a2l_name` fields on `ReportSessionSnapshot`, forwards `snapshot.a2l_data` (when non-None) across `before_after`, `ab_diff`, `cdfx_import:html`, and immutable `flow_run` (Bug #3b), adds `check_report` (9-entry `REPORT_HUB_IDS`, atomic `Path`-returning MD/HTML writers, fail-closed on missing/refused/blocked/malformed results), flips `project` to `supports_html=True` (removing stale `"(Markdown only)"` text in `_extract_project_execution` and `_generate_project_item`), and extends `REPORT_HUB_FILENAME_REGEX` with `check-report` and `flow-a2b` in `report_hub_service.py` (Bug #4a); captures provenance-gated (`check_run_is_current()`) live check state and `a2l_name` in `ReportsMixin._build_report_session_snapshot` (keyword-only `*, dest_input=None`) in `s19_app/tui/app/reports.py`; and adds the cross-cutting 11-report (+ `flow-a2b`) parity, security, HTML5, UTC, and ASD-STE100 verification battery in `tests/test_report_markup_safety.py`.

## Nodes

_report_filename
req: R-RPT-THEME.34
in: Path reports_dir; datetime timestamp; str ext = ".md"
out: str filename
func: builds a collision-free `<YYYYMMDDTHHMMSSZ>[-NN]-report<ext>` filename inside `reports_dir`, probing `not os.path.lexists(reports_dir / candidate)` so existing files and dangling symlinks are never overwritten or followed
examples: (T-1) `ext=".html"` -> `20261207T190000Z-report.html`; dangling symlink at first slot -> skips to `20261207T190000Z-01-report.html`
module: s19_app/tui/services/report_service.py

generate_project_report_html
req: R-RPT-THEME.34, R-RPT-THEME.38, R-RPT-THEME.39, R-RPT-THEME.40
in: Path project_dir; Sequence[VariantExecutionResult] variant_results; ReportOptions options; ProjectVariantSet variant_set; Optional[NowFn] now_fn = None
out: Path target
func: keyword-only `*, variant_set, now_fn=None` mirroring `generate_project_report`; composes a self-contained Calm Dark + `@media print` Paper Light (`compact_css=True` + CSS-variable-only `pre.hex` `extra_css` with zero hex literals) Project Summary HTML report via `report_style.py`, bounding raw title exclusively from `variant_set.project_name` to 240 chars, emitting executive `<header>`, S-F6 `ReportFilterMatcher` audit callout first after header (excluded from TOC, filtering Modifications/Checklists/Memory regions), post-budgeted constant-size dynamic `<nav class="toc">` matching only admitted top-level `<section id="...">` anchors (`inventory`, `overview`, optional `legend`, `variants`, optional `addendum`, optional `truncation-appendix`), 4 `KpiCard`s (`Variants`/`Applied`/`Checks`/`Errors`), balanced `<section id="variants">` with per-variant Modified files / Modifications (`MAX_REPORT_ROWS_PER_VARIANT` cap) / Declaration errors (`MAX_REPORT_ISSUES_PER_VARIANT` cap) / Checklists (`MAX_REPORT_ROWS_PER_VARIANT` cap, exact normalized verdict pills) / HTML-escaped (`escape_html(..., preserve_newlines=True)`) `<pre class="hex">` hexdumps (`REPORT_MAX_REGIONS_PER_VARIANT` cap) / optional Entropy, optional bounded Declared-region addendum (`MAX_ADDENDUM_HITS_PER_CLASS_PER_REGION`), budgeted Truncation appendix, byte-capped (`<= 180` UTF-8 B) truncation callout, and `render_footer` (`Tool version: <__version__>`, `format_report_utc(generated_at)`); reserves exact `shell_overhead + extra_css + max_toc_bytes + footer_bytes + max_trunc_callout_bytes` in `_ByteBudget` so total UTF-8 output stays strictly <= `REPORT_MAX_TOTAL_BYTES`; uses `escape_html` only (never `md_safe`/`md_code`); writes binary `document_bytes(html_doc)` via `_report_filename(..., ext=".html")` without modifying Markdown `generate_project_report`
examples: (T-2) project with applied changes, `<script>` byte payload in hexdump gutter, check verdicts (`pass`/`fail`/`uncheckable`/`unpassed`), active filter, and 400-quote project name -> writes `*-report.html` carrying `#0a0e1b`, `@media print`, S-F6 filter audit callout, 4 KPI cards, exact verdict pills, escaped `&lt;script&gt;`, `YYYY-MM-DD HH:MM:SS UTC`, `Tool version:`, zero `<script>`, and stays <= `16_384` B under tiny budget cap
module: s19_app/tui/services/report_service.py

_evaluate_project_entry
req: R-RPT-THEME.37
in: ReportSessionSnapshot snapshot
out: ReportCatalogEntry entry
func: evaluates `project` catalog availability via `_extract_project_execution(snapshot)` (with concise ASD-STE100 reason omitting stale `"(Markdown only)"`) and advertises both `supports_md=True` and `supports_html=True`
examples: (T-3) populated project snapshot -> `ReportCatalogEntry("project", ..., available=True, supports_md=True, supports_html=True)`
module: s19_app/tui/services/report_hub_service.py

_evaluate_check_report_entry
req: R-RPT-THEME.37
in: ReportSessionSnapshot snapshot
out: ReportCatalogEntry entry
func: evaluates `check_report` availability fail-closed (unavailable when `snapshot.check_run_result is None`, `getattr(res, "refused", False)`, `bool(getattr(res, "run_blocked_reason", None))`, or missing `aggregates`/`entries`; available otherwise with concise passed/failed/uncheckable count summary) and advertises `supports_md=True` and `supports_html=True`
examples: (T-4) snapshot with valid `CheckRunResult` -> `available=True`, `supports_md=True`, `supports_html=True`; missing, blocked, or refused check run -> `available=False`
module: s19_app/tui/services/report_hub_service.py

build_report_catalog
req: R-RPT-THEME.37
in: ReportSessionSnapshot snapshot
out: Tuple[ReportCatalogEntry, ...] catalog
func: returns the deterministic 9-entry catalog tuple in exact `REPORT_HUB_IDS` order (`project`, `before_after`, `ab_diff`, `check_report`, `mac_diff`, `a2l_diff`, `full_cal_compare`, `cdfx_import`, `flow_run`), all 9 supporting both Markdown and HTML
examples: (T-5) `len(build_report_catalog(ReportSessionSnapshot())) == 9` and all entries have `supports_md is True` and `supports_html is True`
module: s19_app/tui/services/report_hub_service.py

_generate_project_item
req: R-RPT-THEME.37
in: ReportSessionSnapshot snapshot; str fmt; Path dest_dir; bool use_explicit_dest; Clock clock; Mapping[str, Callable[..., Any]] writers; List[Path] written_paths
out: ReportBatchItemOutcome outcome
func: generates Project Summary Markdown and/or HTML reports honoring `fmt in ("md", "html", "both")` via `generate_project_report` (`project:md`) and `generate_project_report_html` (`project:html`), staging through a temporary directory and writing atomically into `dest_dir` when `use_explicit_dest` is True so symlinked `project_dir/reports` is never touched, without emitting any obsolete Markdown-only note
examples: (T-6) `fmt="both"` with explicit `dest_dir` -> writes both `*-report.md` and `*-report.html` into `dest_dir` and leaves symlinked `project_dir/reports` untouched
module: s19_app/tui/services/report_hub_service.py

_generate_before_after_item
req: R-RPT-THEME.35
in: ReportSessionSnapshot snapshot; str fmt; Path dest_dir; bool use_explicit_dest; Clock clock; Mapping[str, Callable[..., Any]] writers; List[Path] written_paths
out: ReportBatchItemOutcome outcome
func: validates before/after prerequisites, runs `compare_images`, and includes `"a2l_data": snapshot.a2l_data` in kwargs when `snapshot.a2l_data is not None` (alongside `a2l_records` and `mac_records`) into `generate_diff_report` and `generate_diff_report_html`
examples: (T-7) snapshot with loaded `a2l_data` -> `before_after` HTML carries A2L `Phys:` / `Delta:` enrichment identical to direct panel runs
module: s19_app/tui/services/report_hub_service.py

_generate_ab_diff_item
req: R-RPT-THEME.35
in: ReportSessionSnapshot snapshot; str fmt; Path dest_dir; bool use_explicit_dest; Clock clock; Mapping[str, Callable[..., Any]] writers; List[Path] written_paths
out: ReportBatchItemOutcome outcome
func: includes `"a2l_data": snapshot.a2l_data` in kwargs when `snapshot.a2l_data is not None` (alongside `a2l_records`, `mac_records`, and `check_spec`) into `generate_diff_report` and `generate_diff_report_html` for requested formats
examples: (T-8) snapshot with loaded `a2l_data` -> `ab_diff` HTML carries A2L `Phys:` / `Delta:` enrichment
module: s19_app/tui/services/report_hub_service.py

_generate_check_report_item
req: R-RPT-THEME.37
in: ReportSessionSnapshot snapshot; str fmt; Path dest_dir; bool use_explicit_dest; Clock clock; Mapping[str, Callable[..., Any]] writers; List[Path] written_paths
out: ReportBatchItemOutcome outcome
func: wraps `generate_check_report_md` and `generate_check_report_html` in atomic binary `Path`-returning writers (`_write_check_report_md_atomic` / `_write_check_report_html_atomic` using `dest_dir.mkdir(parents=True, exist_ok=True)`, `_next_report_filename(..., "check-report")`, and `_write_bytes_atomic`) honoring `fmt in ("md", "html", "both")` and `check_report:md` / `check_report:html` overrides, threading `snapshot.check_document`, `snapshot.a2l_data`, `snapshot.check_spec_name`, loaded image name, resolved `a2l_name`, and injectable `clock`
examples: (T-9) `fmt="both"` with `CheckRunResult` and loaded `a2l_data` -> writes `*-check-report.md` and `*-check-report.html` into `dest_dir` with Calm Dark + `@media print`, CSS filter pills, and A2L name
module: s19_app/tui/services/report_hub_service.py

_build_flow_report_state
req: R-RPT-THEME.36
in: ReportSessionSnapshot snapshot
out: FlowReportState state
func: converts `snapshot.flow_run_result` into `FlowReportState` forwarding `a2l_data=snapshot.a2l_data`, and when `snapshot.flow_run_result` is already a `FlowReportState` with `res.a2l_data is None` and `snapshot.a2l_data is not None` returns `dataclasses.replace(res, a2l_data=snapshot.a2l_data)` without mutating the caller's object (preserving any pre-attached `a2l_data` including `{}`)
examples: (T-10) `FlowRunResult` + `snapshot.a2l_data={"x": 1}` -> `state.a2l_data == {"x": 1}`; pre-built `FlowReportState(a2l_data={})` -> returns intact `{}`; pre-built `FlowReportState(a2l_data=None)` -> returns copy with `a2l_data={"x": 1}` while original stays `None`
module: s19_app/tui/services/report_hub_service.py

_dispatch_single_report
req: R-RPT-THEME.35, R-RPT-THEME.37
in: str report_id; ReportSessionSnapshot snapshot; str fmt; Path dest_dir; bool use_explicit_dest; Clock clock; Mapping[str, Callable[..., Any]] writers; List[Path] written_paths
out: ReportBatchItemOutcome outcome
func: routes every valid report ID including `"check_report"` to its dedicated generator (respecting whole-report `writers[report_id]` overrides) and forwards `a2l_data` to `cdfx_import:html` when `snapshot.a2l_data is not None`
examples: (T-11) `report_id="check_report"` dispatches to `_generate_check_report_item`; `report_id="cdfx_import"` forwards `a2l_data` to HTML writer when present
module: s19_app/tui/services/report_hub_service.py

ReportsMixin._build_report_session_snapshot
req: R-RPT-THEME.37, R-RPT-THEME.40
in: Optional[str] dest_input = None
out: ReportSessionSnapshot snapshot
func: keyword-only `*, dest_input=None`; captures live session state including `check_run_result`, `check_document`, and `check_spec_name` from `self._change_service` strictly gated on `change_service.check_run_is_current()` (returning `None` fail-closed when stale) plus `a2l_name` from `self.current_a2l_path.name` when present, without mutating app state or bypassing `deps` seam rules
examples: (T-12) live app with current `change_service.last_check_result` -> `check_report` `available=True`; after loading a new image (`check_run_is_current() is False`) -> `check_run_result is None` and `check_report` `available=False`
module: s19_app/tui/app/reports.py
