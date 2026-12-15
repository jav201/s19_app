# Reports calm-dark parity, increment 5 graph

Prototype of differences from `inc-1..inc-4` across `report_service.py`, `report_hub_service.py`, and `s19_app/tui/app/reports.py` (3 source files). Adds `generate_project_report_html` (Bug #4c) and `os.path.lexists`-guarded `_report_filename(..., ext=".md")` in `report_service.py`; forwards `snapshot.a2l_data` across `before_after`, `ab_diff`, and `flow_run` (Bug #3b) and adds `check_report`, `project` HTML, and `check-report`/`flow-a2b` regex discovery in `report_hub_service.py` (Bug #4a); captures live check state in `ReportsMixin._build_report_session_snapshot` in `s19_app/tui/app/reports.py`; and adds the cross-cutting 11-report (+ `flow-a2b`) parity, security, HTML5, UTC, and ASD-STE100 verification battery in `tests/test_report_markup_safety.py`.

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
func: composes a self-contained Calm Dark + `@media print` Paper Light (`compact_css=True`) Project Summary HTML report via `report_style.py` (`render_report_header` with bounded raw project name, dynamic `render_toc` matching emitted `<section id="...">`, 4 `KpiCard`s `Variants`/`Applied`/`Checks`/`Errors`, S-F6 `ReportFilterMatcher` audit callout first after header filtering Modifications/Checklists/Memory regions, Variant inventory, Consolidated overview, optional Legend, per-variant Modified files / Modifications (`MAX_REPORT_ROWS_PER_VARIANT` cap) / Declaration errors (`MAX_REPORT_ISSUES_PER_VARIANT` cap) / Checklists (`MAX_REPORT_ROWS_PER_VARIANT` cap, exact verdict pills) / bounded `<pre class="hex">` hexdumps (`REPORT_MAX_REGIONS_PER_VARIANT` cap) / optional Entropy, optional Declared-region addendum, Truncation appendix, and `render_footer` carrying `Tool version: <__version__>` + `format_report_utc(generated_at)`), reserving exact `shell_overhead + footer_bytes + max_trunc_callout_bytes` inside `_ByteBudget` so total UTF-8 bytes stay strictly <= `REPORT_MAX_TOTAL_BYTES`, and writes binary `document_bytes(html_doc)` via `_report_filename(..., ext=".html")` without altering `generate_project_report` Markdown output
examples: (T-2) project with applied changes, check verdicts, active filter, and hostile project name -> writes `*-report.html` carrying `#0a0e1b`, `@media print`, S-F6 filter audit callout, 4 KPI cards, exact verdict pills, `YYYY-MM-DD HH:MM:SS UTC`, `Tool version:`, zero `<script>`, and stays <= `16_384` B under tiny budget cap
module: s19_app/tui/services/report_service.py

_evaluate_project_entry
req: R-RPT-THEME.37
in: ReportSessionSnapshot snapshot
out: ReportCatalogEntry entry
func: evaluates `project` catalog availability via `_extract_project_execution(snapshot)` and advertises both `supports_md=True` and `supports_html=True` with concise ASD-STE100 reason text (no longer Markdown-only)
examples: (T-3) populated project snapshot -> `ReportCatalogEntry("project", ..., available=True, supports_md=True, supports_html=True)`
module: s19_app/tui/services/report_hub_service.py

_evaluate_check_report_entry
req: R-RPT-THEME.37
in: ReportSessionSnapshot snapshot
out: ReportCatalogEntry entry
func: evaluates `check_report` availability fail-closed (unavailable when `snapshot.check_run_result is None` or refused, available otherwise with passed/failed/uncheckable count summary) and advertises `supports_md=True` and `supports_html=True`
examples: (T-4) snapshot with valid `CheckRunResult` -> `available=True`, `supports_md=True`, `supports_html=True`; missing or refused check run -> `available=False`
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
func: generates Project Summary Markdown and/or HTML reports honoring `fmt in ("md", "html", "both")` via `generate_project_report` (`project:md`) and `generate_project_report_html` (`project:html`), staging through a temporary directory and writing atomically into `dest_dir` when `use_explicit_dest` is True so symlinked `project_dir/reports` is never touched
examples: (T-6) `fmt="both"` with explicit `dest_dir` -> writes both `*-report.md` and `*-report.html` into `dest_dir` and leaves symlinked `project_dir/reports` untouched
module: s19_app/tui/services/report_hub_service.py

_generate_before_after_item
req: R-RPT-THEME.35
in: ReportSessionSnapshot snapshot; str fmt; Path dest_dir; bool use_explicit_dest; Clock clock; Mapping[str, Callable[..., Any]] writers; List[Path] written_paths
out: ReportBatchItemOutcome outcome
func: validates before/after prerequisites, runs `compare_images`, and forwards `a2l_data=snapshot.a2l_data` (alongside `a2l_records` and `mac_records`) into `generate_diff_report` and `generate_diff_report_html` so Hub-generated before/after reports carry full A2L multi-base signed deltas
examples: (T-7) snapshot with loaded `a2l_data` -> `before_after` HTML carries A2L `Phys:` / `Delta:` enrichment identical to direct panel runs
module: s19_app/tui/services/report_hub_service.py

_generate_ab_diff_item
req: R-RPT-THEME.35
in: ReportSessionSnapshot snapshot; str fmt; Path dest_dir; bool use_explicit_dest; Clock clock; Mapping[str, Callable[..., Any]] writers; List[Path] written_paths
out: ReportBatchItemOutcome outcome
func: forwards `a2l_data=snapshot.a2l_data` (alongside `a2l_records`, `mac_records`, and `check_spec`) into `generate_diff_report` and `generate_diff_report_html` for requested formats
examples: (T-8) snapshot with loaded `a2l_data` -> `ab_diff` HTML carries A2L `Phys:` / `Delta:` enrichment
module: s19_app/tui/services/report_hub_service.py

_generate_check_report_item
req: R-RPT-THEME.37
in: ReportSessionSnapshot snapshot; str fmt; Path dest_dir; bool use_explicit_dest; Clock clock; Mapping[str, Callable[..., Any]] writers; List[Path] written_paths
out: ReportBatchItemOutcome outcome
func: composes and atomically writes Check Report Markdown and/or HTML (`*-check-report.md` / `*-check-report.html`) honoring `fmt in ("md", "html", "both")` via `generate_check_report_md` / `generate_check_report_html` (supporting `check_report:md` / `check_report:html` overrides), threading `snapshot.check_document`, `snapshot.a2l_data`, `snapshot.check_spec_name`, loaded image name, and injectable `clock`
examples: (T-9) `fmt="both"` with `CheckRunResult` -> writes `*-check-report.md` and `*-check-report.html` into `dest_dir` with Calm Dark + `@media print` and CSS filter pills
module: s19_app/tui/services/report_hub_service.py

_build_flow_report_state
req: R-RPT-THEME.36
in: ReportSessionSnapshot snapshot
out: FlowReportState state
func: converts `snapshot.flow_run_result` into `FlowReportState` forwarding `a2l_data=snapshot.a2l_data`, and when `snapshot.flow_run_result` is already a `FlowReportState` without `a2l_data` attaches `snapshot.a2l_data` (preserving any pre-attached `a2l_data` on the state)
examples: (T-10) `FlowRunResult` + `snapshot.a2l_data={"x": 1}` -> `state.a2l_data == {"x": 1}`; pre-built `FlowReportState(a2l_data={"y": 2})` -> keeps `{"y": 2}`
module: s19_app/tui/services/report_hub_service.py

_dispatch_single_report
req: R-RPT-THEME.37
in: str report_id; ReportSessionSnapshot snapshot; str fmt; Path dest_dir; bool use_explicit_dest; Clock clock; Mapping[str, Callable[..., Any]] writers; List[Path] written_paths
out: ReportBatchItemOutcome outcome
func: routes every valid report ID including `"check_report"` to its dedicated generator (respecting whole-report `writers[report_id]` overrides)
examples: (T-11) `report_id="check_report"` dispatches to `_generate_check_report_item`
module: s19_app/tui/services/report_hub_service.py

ReportsMixin._build_report_session_snapshot
req: R-RPT-THEME.37, R-RPT-THEME.40
in: Optional[str] dest_input = None
out: ReportSessionSnapshot snapshot
func: captures live session state including `check_run_result`, `check_document`, and `check_spec_name` from `self._check_last_result` or `self._change_service.last_check_result` (and associated document/source filename) without mutating app state or bypassing `deps` seam rules
examples: (T-12) live app with `change_service.last_check_result` -> snapshot carries `check_run_result`, making `check_report` `available=True` in `build_report_catalog(snapshot)`
module: s19_app/tui/app/reports.py
