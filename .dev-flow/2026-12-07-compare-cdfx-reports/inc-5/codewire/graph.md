# Code-Wire Graph — INC 5 CDFX Reader, Reconciler, Adapters & Reports (post-E3 rulings)

Batch `2026-12-07-compare-cdfx-reports`, increment 5.

## Nodes

parse_cdfx_file
req: R-CDFX.1, R-CDFX.2, R-CDFX.3, R-CDFX.4, R-CDFX.5, R-CDFX.16
in: Union[str, Path] raw_path; int max_bytes = DEFAULT_CDFX_MAX_BYTES; int max_depth = DEFAULT_CDFX_MAX_DEPTH
out: CdfxDocument doc
func: rejects symlinks (`lstat` + `O_NOFOLLOW`), non-regular files (`fstat` `S_ISREG`), and `> max_bytes` via TOCTOU-safe bounded chunk read; single-pass `expat.ParserCreate(namespace_separator="}")` driving `ET.TreeBuilder()` with all 5 DTD/entity rejection handlers, depth guard (`0 < max_depth <= 256`), `CurrentLineNumber`, and `<MSRSW>` root validation; normalizes `<SW-INSTANCE-TREE-ORIGIN>` purely as strings; extracts all 7 categories + `<VF>` + flags + history + collect-don't-abort diagnostics.
module: s19_app/tui/services/cdfx_reader.py
examples: (R-CDFX.1/1) XML with `<!DOCTYPE>` or UTF-16 DOCTYPE → `refused=True`, 0 instances
examples: (R-CDFX.3/1) 7-category namespaced CDFX → all 7 categories extracted with `line_no > 0`

reconcile_cdfx_with_a2l
req: R-CDFX.6, R-CDFX.7, R-CDFX.8, R-CDFX.12, R-CDFX.16
in: CdfxDocument doc; Optional[dict] a2l_data; Optional[Mapping[int, int]] mem_map = None
out: CdfxImportPlan plan
func: refuses refused docs or missing/error `a2l_data`; describes symbols via `a2l_definition.describe_definitions`; blocks missing, `MEASUREMENT`, `Definition.refusal`, `shared_with`, `bit_mask` or embedded `STD_AXIS` omitting CDFX axis points without full `mem_map` span, standalone `COM_AXIS`, duplicates, and shape/category mismatches; seeds working buffer when `mem_map is None`; encodes physical values (using limit-relaxed copy for soft-limit warnings so raw bytes still emit); classifies into `ready`, `warning`, `blocked`, or `unchanged`.
module: s19_app/tui/services/cdfx_import_service.py
examples: (R-CDFX.7/1) out-of-limits scalar/curve or `LOCKED` flag → `warning` with non-empty `encoded_bytes`
examples: (R-CDFX.8/1) `LEGACY_OBSOLETE_CALIB_PARAM`, `MEASUREMENT`, or `A2L-DEF-ALIGNMENT` → `blocked`, `encoded_bytes == ()`

build_patch_change_document
req: R-CDFX.9
in: CdfxImportPlan plan; Optional[Sequence[str]] selected_names = None
out: ChangeDocument doc
func: converts selected non-blocked items into canonical v2.0 `ChangeDocument(format=FORMAT_ID, version=FORMAT_VERSION, kind="change", encoding="utf-8", value_mode="text")`, `entry_type="bytes"`, stamping `symbol` only when raw A2L tag has matching address & length, filtering colliding overlaps via `collision_issues`.
module: s19_app/tui/services/cdfx_import_service.py
examples: (R-CDFX.9/1) excludes blocked items and round-trips `serialize_change_document`/`parse_change_document(..., a2l_context=a2l_data)`

build_check_change_document
req: R-CDFX.10
in: CdfxImportPlan plan; Optional[Sequence[str]] selected_names = None
out: ChangeDocument doc
func: converts selected non-blocked items into canonical v2.0 `ChangeDocument(..., kind="check")` compatible with `.chk.json` and `changes.check.run_check_document`.
module: s19_app/tui/services/cdfx_import_service.py
examples: (R-CDFX.10/1) `doc.kind == "check"` and `run_check_document` evaluates pass/fail cleanly

build_watchlist_symbols
req: R-CDFX.11
in: CdfxImportPlan plan; Optional[Sequence[str]] selected_names = None
out: Tuple[str, ...] symbols
func: returns ordered deduplicated tuple of A2L-present symbol names from selected items.
module: s19_app/tui/services/cdfx_import_service.py
examples: (R-CDFX.11/1) drops absent symbol, deduplicates repeated symbol names

generate_cdfx_import_report
req: R-CDFX.13, R-CDFX.14, R-CDFX.15, R-CDFX.16
in: CdfxImportPlan plan; Optional[Path] project_dir = None; Optional[str] dest_input = None; Clock clock = _utc_now
out: ArtifactReportOutcome outcome
func: writes complete Mode-A `md_safe`-escaped Markdown report (full encoded hex & history, zero `md_code` inside table cells) atomically with `-01..-99` non-overwrite suffix.
module: s19_app/tui/services/artifact_diff_report_service.py
examples: (R-CDFX.13/1) >50 items + MAP hex written twice → base + `-01` both complete

generate_cdfx_import_report_html
req: R-CDFX.13, R-CDFX.14, R-CDFX.15, R-CDFX.16
in: CdfxImportPlan plan; Optional[Path] project_dir = None; Optional[str] dest_input = None; Clock clock = _utc_now
out: ArtifactReportOutcome outcome
func: writes self-contained Calm Dark HTML CDFX import report using `_esc` (`_normalise` + `html.escape`), zero `<script>`, zero external URLs.
module: s19_app/tui/services/artifact_diff_report_service.py
examples: (R-CDFX.15/1) hostile `<script>` + BiDi in all surfaces escaped & normalized

list_cdfx_import_reports
req: R-CDFX.13
in: Path directory
out: List[Path] paths
func: lists regular non-symlink `*-cdfx-import-report.md` files newest-first with numeric `-NN` suffix ordering.
module: s19_app/tui/services/artifact_diff_report_service.py
examples: (R-CDFX.13/1) `-10` sorts ahead of `-02` and base

## Edges

reconcile_cdfx_with_a2l ──▶ parse_cdfx_file
build_patch_change_document ──▶ reconcile_cdfx_with_a2l
build_check_change_document ──▶ reconcile_cdfx_with_a2l
build_watchlist_symbols ──▶ reconcile_cdfx_with_a2l
generate_cdfx_import_report ──▶ reconcile_cdfx_with_a2l
generate_cdfx_import_report_html ──▶ reconcile_cdfx_with_a2l
