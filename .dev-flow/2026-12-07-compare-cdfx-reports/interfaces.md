# Shared Interfaces — Batch `2026-12-07-compare-cdfx-reports`

Pinned by the conductor at E0. Worker increments propose amendments here; no increment alters a shared contract unilaterally.

## 1. Cross-Platform OS Clipboard Seam (`s19_app/tui/os_clipboard_input.py`)
- `read_os_clipboard(app=None) -> str`:
  - Windows: Win32 `CF_UNICODETEXT` → PowerShell → tkinter cascade (unchanged).
  - Linux (`sys.platform.startswith("linux")`): if neither `WAYLAND_DISPLAY` nor `DISPLAY` is set, return `""` immediately (zero subprocess spawns). Otherwise probe trusted system binary dirs `("/usr/bin", "/bin", "/usr/local/bin")`: `wl-paste --no-newline` when `WAYLAND_DISPLAY` is set, then `xclip -selection clipboard -o` and `xsel --clipboard --output` when `DISPLAY` is set. Serialized under `_LINUX_SUBPROCESS_LOCK`, read timeout `0.8s`.
- `write_os_clipboard(text: str, app=None) -> bool`:
  - Linux: same display gate + trusted dirs (`wl-copy`, `xclip -selection clipboard`, `xsel --clipboard --input`), `stdout=DEVNULL, stderr=DEVNULL` to prevent daemon pipe hangs, timeout `1.5s`.
  - `_mirror_and_write_os_clipboard` notifies with `markup=False`.

## 2. Artifact Diff & Import Report Writers (`s19_app/tui/services/artifact_diff_report_service.py`)
Pure headless service (zero `textual` / `insight_style` imports). Reuses `markdown_safety.md_safe` / `md_code` and `html.escape`. All outputs write atomically (`.part` + `os.replace`) with `-01..-99` non-overwrite counter into `<project_dir>/reports/` or an explicit existing directory. Zero external `<script>` or CDN links in HTML.
- Inc 2a:
  - `generate_mac_diff_report(result, dest_dir=None, project_dir=None) -> MacDiffReportOutcome`
  - `generate_mac_diff_report_html(result, dest_dir=None, project_dir=None) -> MacDiffReportOutcome`
  - `list_mac_diff_reports(directory) -> List[Path]`
- Inc 3:
  - `generate_a2l_diff_report(result, dest_dir=None, project_dir=None) -> ArtifactReportOutcome`
  - `generate_a2l_diff_report_html(result, dest_dir=None, project_dir=None) -> ArtifactReportOutcome`
  - `list_a2l_diff_reports(directory) -> List[Path]`
- Inc 5:
  - `generate_cdfx_import_report(plan, dest_dir=None, project_dir=None) -> ArtifactReportOutcome`
  - `generate_cdfx_import_report_html(plan, dest_dir=None, project_dir=None) -> ArtifactReportOutcome`
  - `list_cdfx_import_reports(directory) -> List[Path]`

## 3. Compare Hub Shell (`#screen_diff`)
- `DiffHubHeader(Horizontal)` (`id="diff_hub_header"`, height `1`, `margin-bottom: 1`): hosts title + three `TabChip`s (`images`, `a2l`, `mac`). Posts `DiffHubHeader.ModeSelected(mode: str)`.
- Zero vertical rows stolen from `#ab_diff_panel` (`_DIFF_MIN_H = 29` preserved).
- `ChecksDiffMixin` owns `_set_diff_hub_mode(mode: str)` and all panel message handlers; presentational panels (`MacComparePanel`, `A2lComparePanel`) import zero services (C-7).

## 4. A2L Compare Contract (`s19_app/tui/services/a2l_compare_service.py`)
Pure headless service consuming frozen `parse_a2l_file()`.
- `A2lCompareRow`: `name`, `kind` (`CHARACTERISTIC`/`MEASUREMENT`/`AXIS_PTS`), `risk_tier` (`breaking` | `removed` | `address` | `limits` | `meta` | `added` | `unchanged`), `addr_a`, `addr_b`, `addr_offset`, `changed_fields: Tuple[Tuple[str, str, str], ...]`, `attrs_a: Dict[str, str]`, `attrs_b: Dict[str, str]`, `note: str`.
- `A2lBlockDiffRow`: `block_type` (`COMPU_METHOD`/`RECORD_LAYOUT`/`COMPU_TAB`/`MEMORY_SEGMENT`), `name`, `status` (`added`/`removed`/`changed`), `summary_a`, `summary_b`.
- `A2lCompareResult`: `path_a`, `path_b`, `refused: bool`, `refusal_reason: str`, `rows: Tuple[A2lCompareRow, ...]`, `block_diffs: Tuple[A2lBlockDiffRow, ...]`, `counts: Dict[str, int]`, `parse_errors_a: int`, `parse_errors_b: int`, `addr_min: Optional[int]`, `addr_max: Optional[int]`.
- `compare_a2l_files(path_a, path_b) -> A2lCompareResult` (refuses missing files, directories, same-file realpath, oversized files > cap, parse failure).

## 5. CDFX Reader & Reconciler Contract (`cdfx_reader.py`, `cdfx_import_service.py`)
Pure headless stdlib XML services (zero third-party XML deps, zero `textual` imports).
- `cdfx_reader.parse_cdfx_file(path, *, max_bytes=32*1024*1024, max_depth=64) -> CdfxDocument`:
  - Hardened expat pre-scan / parser rejecting `<!DOCTYPE`, `<!ENTITY`, excessive size, excessive nesting depth, invalid XML, missing file, directory path.
  - Extracts `CdfxOrigin` (normalized cross-platform POSIX/basename paths for A2L/HEX/S19 refs), `CdfxInstance` (`short_name`, `category` in `VALUE`/`BOOLEAN`/`ASCII`/`VAL_BLK`/`CURVE`/`MAP`/`COM_AXIS`/`UNSUPPORTED`, `feature_ref`, `unit`, `values`, `axis_x`, `axis_y`, `flags`, `history`, `variant_id`, `line_no`), and collect-don't-abort `diagnostics`.
- `cdfx_import_service.reconcile_cdfx_with_a2l(doc, a2l_data, mem_map=None) -> CdfxImportPlan`:
  - Uses `a2l_definition.describe_definitions` + physical-to-raw encoding; classifies each instance as `ready`, `warning` (out-of-limits / unit mismatch / `LOCKED` flag), `blocked` (missing in A2L, unsupported category, encode error, overlap refusal), or `unchanged`.
  - Three target builders (pure, return data structures or write atomically when invoked):
    1. `build_patch_change_document(plan, selected_names, source_name="") -> ChangeDocument`
    2. `build_check_spec(plan, selected_names, *, title="CDFX Import Check") -> Dict[str, Any]` (`.chk.json` schema compatible with `check_spec_io`)
    3. `build_watchlist_entries(plan, selected_names) -> List[str]` (A2L Explorer filter/watchlist symbols)

## 6. Unified Reports Hub Contract (`s19_app/tui/services/report_hub_service.py`)
Pure headless service (zero `textual` imports).
- `ReportSessionSnapshot`: immutable snapshot of live session availability (`loaded_file`, `project_dir`, `validation_report`, `before_after_result`, `ab_diff_result`, `mac_compare_result`, `a2l_compare_result`, `cdfx_import_plan`, `flow_run_result`, `recent_reports`).
- `ReportCatalogEntry`: `report_id`, `title`, `category`, `available: bool`, `reason: str`, `supports_md: bool`, `supports_html: bool`.
- `build_report_catalog(snapshot) -> Tuple[ReportCatalogEntry, ...]`
- `generate_selected_reports(snapshot, report_ids, *, fmt="both", dest_dir=None) -> BatchReportOutcome` (generates every selected available report, skips unavailable with explicit reason, never overwrites, returns per-report paths + errors).
