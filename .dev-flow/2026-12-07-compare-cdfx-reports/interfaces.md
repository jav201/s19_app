# Shared Interfaces — Batch `2026-12-07-compare-cdfx-reports`

Pinned by the conductor at E0. Worker increments propose amendments here; no increment alters a shared contract unilaterally.

## 1. Cross-Platform OS Clipboard Seam (`s19_app/tui/os_clipboard_input.py`)
- `read_os_clipboard(strategies=None) -> Optional[str]`:
  - Windows: Win32 `CF_UNICODETEXT` → PowerShell cascade (unchanged).
  - Linux (`sys.platform.startswith("linux")`): if neither `WAYLAND_DISPLAY` nor `DISPLAY` is set, return `None` immediately (zero subprocess spawns). Otherwise probe trusted system binary dirs `("/usr/bin", "/bin", "/usr/local/bin")`: `wl-paste --no-newline` when `WAYLAND_DISPLAY` is set, then `xclip -selection clipboard -o` and `xsel --clipboard --output` when `DISPLAY` is set. Serialized under `_LINUX_SUBPROCESS_LOCK`, read timeout `0.8s`.
- `write_os_clipboard(text: str, strategies=None) -> bool`:
  - Linux: same display gate + trusted dirs (`wl-copy`, `xclip -selection clipboard -i`, `xsel --clipboard --input`), `stdout=DEVNULL, stderr=DEVNULL` to prevent daemon pipe hangs, timeout `1.5s`.
  - `_mirror_and_write_os_clipboard` notifies with `markup=False`.

## 2. Artifact Diff & Import Report Writers (`s19_app/tui/services/artifact_diff_report_service.py`)
Pure headless service (zero `textual` / `insight_style` imports). Reuses `markdown_safety.md_safe` / `md_code` / `_normalise` and `html.escape`. All outputs write atomically (`.part` + `os.replace`) with `-01..-99` non-overwrite counter (checking `exists() or is_symlink()`) into `<project_dir>/reports/` or an explicit existing directory (`dest_input`). Zero external `<script>` or CDN links in HTML. Zero logging.
- Inc 2a:
  - `generate_mac_diff_report(comparison, *, project_dir=None, dest_input=None, clock=_utc_now) -> ArtifactReportOutcome`
  - `generate_mac_diff_report_html(comparison, *, project_dir=None, dest_input=None, clock=_utc_now) -> ArtifactReportOutcome`
  - `list_mac_diff_reports(directory) -> List[Path]`
- Inc 3:
  - `generate_a2l_diff_report(comparison, *, project_dir=None, dest_input=None, clock=_utc_now) -> ArtifactReportOutcome`
  - `generate_a2l_diff_report_html(comparison, *, project_dir=None, dest_input=None, clock=_utc_now) -> ArtifactReportOutcome`
  - `list_a2l_diff_reports(directory) -> List[Path]`
- Inc 5:
  - `generate_cdfx_import_report(plan, *, project_dir=None, dest_input=None, clock=_utc_now) -> ArtifactReportOutcome`
  - `generate_cdfx_import_report_html(plan, *, project_dir=None, dest_input=None, clock=_utc_now) -> ArtifactReportOutcome`
  - `list_cdfx_import_reports(directory) -> List[Path]`

## 3. Compare Hub Shell (`#screen_diff`)
- `DiffHubHeader(Horizontal)` (`id="diff_hub_header"`, height `1`, `margin-bottom: 1`): hosts title + three `TabChip`s (`images`, `a2l`, `mac`). Posts `DiffHubHeader.ModeSelected(mode: str)`.
- Zero vertical rows stolen from `#ab_diff_panel` (`_DIFF_MIN_H = 29` preserved).
- `ChecksDiffMixin` owns `_set_diff_hub_mode(mode: str)` and all panel message handlers; presentational panels (`MacComparePanel`, `A2lComparePanel`) import zero services (C-7).

## 4. A2L Compare Contract (`s19_app/tui/services/a2l_compare_service.py`)
Pure headless service consuming frozen `parse_a2l_file()` and `extract_memory_segments()`. Zero `logging` calls.
- `DEFAULT_A2L_MAX_BYTES = 256 * 1024 * 1024`.
- `A2lFileRef`: `label`, `path`, `total_symbols`, `parse_errors`, `duplicate_names: Tuple[str, ...]`.
- `A2lCompareRow`: `name`, `kind` (`CHARACTERISTIC`/`MEASUREMENT`/`AXIS_PTS`; uses `sym_b["section"]` when `section` changed), `risk_tier` (`breaking` | `removed` | `address` | `limits` | `meta` | `added` | `unchanged`), `addr_a`, `addr_b`, `addr_offset` (signed `addr_b - addr_a`), `changed_fields: Tuple[Tuple[str, str, str], ...]`, `attrs_a: Dict[str, str]`, `attrs_b: Dict[str, str]` (1:1 key match with `changed_fields[i][0]`; `{}` on absent side), `note: str`.
- `A2lBlockDiffRow`: `block_type` (`COMPU_METHOD`/`RECORD_LAYOUT`/`COMPU_TAB`/`MEMORY_SEGMENT`), `name`, `status` (`added`/`removed`/`changed`), `summary_a`, `summary_b`.
- `A2lCompareResult`: `a2l_a: A2lFileRef`, `a2l_b: A2lFileRef`, `rows: Tuple[A2lCompareRow, ...]`, `block_diffs: Tuple[A2lBlockDiffRow, ...]`, `counts: Dict[str, int]`, `errors_a: Tuple[str, ...]`, `errors_b: Tuple[str, ...]`, `addr_min: Optional[int]`, `addr_max: Optional[int]`, `diagnostics: Tuple[str, ...]`, `refused: bool`, plus compatibility properties `path_a`, `path_b`, `refusal_reason`, `parse_errors_a`, `parse_errors_b`.
- `compare_a2l_files(raw_path_a, raw_path_b, *, base_dir=None, max_bytes=DEFAULT_A2L_MAX_BYTES, allow_same_file=False, resolver=None, parser=parse_a2l_file) -> A2lCompareResult` (enforces `S_ISREG`, `max_bytes`, same-file realpath guard, parser exception & silent fatal-parse isolation).

## 5. CDFX Reader & Reconciler Contract (`cdfx_reader.py`, `cdfx_import_service.py`)
Pure headless stdlib XML services (zero third-party XML deps, zero `textual`/`insight_style` imports, zero payload logging).
- `cdfx_reader.parse_cdfx_file(path, *, max_bytes=32*1024*1024, max_depth=64) -> CdfxDocument`:
  - Rejects symlinks (`lstat` + `O_NOFOLLOW`), non-regular files (`S_ISREG`), size > `max_bytes` via TOCTOU-safe bounded chunk read (`max_bytes + 1`).
  - Single-pass `expat.ParserCreate(namespace_separator="}")` + `ET.TreeBuilder()` with all 5 DTD/entity handlers (`StartDoctypeDeclHandler`, `EntityDeclHandler`, `UnparsedEntityDeclHandler`, `NotationDeclHandler`, `ExternalEntityRefHandler`), depth cap (`0 < max_depth <= 256`), accurate `CurrentLineNumber`, and `<MSRSW>` root validation.
  - Pure string/`PureWindowsPath` `<SW-INSTANCE-TREE-ORIGIN>` normalization (zero FS calls, UNC/drive/traversal neutralization).
  - Extracts `CdfxInstance` (`short_name`, `long_name`, `category` in `VALUE`/`BOOLEAN`/`ASCII`/`VAL_BLK`/`CURVE`/`MAP`/`COM_AXIS`/`UNSUPPORTED`, `feature_ref`, `unit`, `values`, `axis_x`, `axis_y`, `flags`, `history`, `variant_id`, `line_no`), and collect-don't-abort `diagnostics`.
- `cdfx_import_service.reconcile_cdfx_with_a2l(doc, a2l_data, mem_map=None) -> CdfxImportPlan`:
  - Refuses `doc.refused` or missing/error `a2l_data`; uses `a2l_definition.describe_definitions` + `encode_definition`/`encode_values`.
  - Classifies each item into `ready`, `warning` (soft out-of-limits / non-placeholder unit mismatch / `LOCKED` flag), `blocked` (missing in A2L, `MEASUREMENT`, `Definition.refusal`, `shared_with`, `bit_mask` without `mem_map`, standalone `COM_AXIS`, category/shape mismatch, duplicate `SHORT-NAME`, unsupported category, encode error), or `unchanged` (matches `mem_map` with zero warnings).
  - Three target builders (pure, canonical v2.0 `s19app-changeset`):
    1. `build_patch_change_document(plan, selected_names=None) -> ChangeDocument` (`kind="change"`, `entry_type="bytes"`, `encoding="utf-8"`, `value_mode="text"`, collision-checked)
    2. `build_check_change_document(plan, selected_names=None) -> ChangeDocument` (`kind="check"`, compatible with `.chk.json` & `run_check_document`)
    3. `build_watchlist_symbols(plan, selected_names=None) -> Tuple[str, ...]` (ordered deduplicated A2L-present symbols)

## 6. Unified Reports Hub Contract (`s19_app/tui/services/report_hub_service.py`)
Pure headless service (zero `textual`/`rich`/`insight_style`/`logging` imports).
- `ReportSessionSnapshot`: immutable snapshot of live session availability aligned with real `S19TuiApp` & report service contracts (post-E3 ruling):
  - `project_dir: Optional[Path] = None`
  - `workarea: Optional[Path] = None`
  - `loaded_file: Any = None`
  - `variant_set: Any = None`
  - `last_execution: Any = None` (`(project_dir, ..., variant_results)`)
  - `declared_regions: Tuple[Any, ...] = ()`
  - `change_summary: Any = None` (`ChangeSummary` with `saved_path is not None`)
  - `a2l_data: Optional[dict] = None`
  - `a2l_records: Any = None`
  - `mac_records: Any = None`
  - `ab_diff_result: Any = None` (`ComparisonResult`)
  - `ab_diff_mem_map_a: Optional[Mapping[int, int]] = None`
  - `ab_diff_mem_map_b: Optional[Mapping[int, int]] = None`
  - `ab_diff_check_spec: Any = None`
  - `ab_diff_check_spec_name: str = ""`
  - `mac_compare_result: Any = None` (`MacCompareResult`)
  - `a2l_compare_result: Any = None` (`A2lCompareResult`)
  - `cdfx_import_plan: Any = None` (`CdfxImportPlan`)
  - `flow_run_result: Any = None` (`FlowRunResult`)
  - `flow_run_name: str = "flow"`
  - `recent_reports: Tuple[Path, ...] = ()`
- `ReportCatalogEntry`: `report_id`, `title`, `category`, `available: bool`, `reason: str`, `supports_md: bool`, `supports_html: bool` (`project` & `flow_run` are MD-only: `supports_md=True, supports_html=False`; all other 5 support both MD & HTML).
- `build_report_catalog(snapshot) -> Tuple[ReportCatalogEntry, ...]`
- `collect_recent_reports(directory: Optional[Path], *, limit: int = 50) -> Tuple[Path, ...]` (scans regular non-symlink `.md`/`.html` reports across all families newest-first by `(timestamp, counter)`).
- `generate_selected_reports(snapshot, report_ids, *, fmt="both", dest_input=None, clock=None, writers=None) -> BatchReportOutcome` (generates every selected available report in requested format(s) without leaking unwanted sibling extensions, skips unavailable/unknown IDs or unsupported formats with explicit reasons, isolates per-item exceptions, never overwrites).
