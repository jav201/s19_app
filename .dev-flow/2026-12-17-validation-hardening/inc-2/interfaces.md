# Interfaces, s19_app validation hardening, increment 2

This file pins all shared data structures, signatures, and invariants for `inc-2` (`s19_app/folio_plugin/engine.py`, `s19_app/folio_plugin/dossier.py`, `s19_app/folio_plugin/screen.py`, `s19_app/render/hexview.py`), updated for all E3 review rulings (`F-1` through `F-6`), consuming `inc-1`'s hardened `S19File` and `IntelHexFile` APIs without breaking `tests/test_render_hexview.py` (`TC-651`), `tests/test_import_census.py` (`TC-653`), or `tests/test_deps_seam_law.py`.

## §1 `s19_app/folio_plugin/engine.py`

### Removed Duplication & Clean Imports (`F-6`)
- `_replay_hex_records` is deleted completely; unused `HexRecord` import from `..hexfile` is removed.
- Keeps `from ..render.hexview import _hex_byte_style, build_mem_map_s19` intact so `tests/test_render_hexview.py::MEASURED_CONSUMERS` (`TC-651`) stays green without modifying the import census guard.
- Imports `_format_single_overlap_detail` from `..core` for O(`_ERROR_SAMPLE_CAP`) bounded overlap sample formatting (`F-3`).

### Dataclass Extensions (strictly backward compatible via trailing defaults)
- `SegmentInfo`:
  - Existing fields preserved in order: `start: int`, `end: int`, `byte_count: int`, `has_overlap: bool`, `overlap_count: int`, `occupancy_ratio: float`.
  - Additive trailing defaults: `has_conflict_overlap: bool = False`, `has_identical_overlap: bool = False`.
- `ImageSnapshot`:
  - Existing 19 fields preserved in exact order (`path` through `head_sample`).
  - Additive trailing defaults:
    - `conflict_overlap_addresses: frozenset[int] = frozenset()`
    - `identical_overlap_addresses: frozenset[int] = frozenset()`
    - `warning_count: int = 0`
    - `warning_samples: tuple[str, ...] = ()`
    - `info_count: int = 0`

### `_format_warning_samples(warnings: Sequence[Mapping[str, object]]) -> tuple[str, ...]` (`F-6`)
- Formats up to `_ERROR_SAMPLE_CAP` (5) sanitized non-empty single-line ASD-STE100 warning summaries via `sanitize_query_label(..., max_len=_ERROR_TEXT_MAX_LEN)`.
- Prefixes `L<line_number>: ` ONLY when `line_number is not None` AND `re.search(r"\blines?\s+\d+", message, re.IGNORECASE)` is `None` (avoiding redundant `L2: ... (lines 1 (S1), 2 (S1))` or `L2: ... at line 2`).

### `_build_segments(ranges, total_bytes, sorted_overlaps, sorted_conflicts=(), sorted_identical=()) -> tuple[SegmentInfo, ...]` (`F-6`)
- Positional-or-keyword optional parameters `sorted_conflicts: Sequence[int] = ()` and `sorted_identical: Sequence[int] = ()`.
- Computes `overlap_count` across `sorted_overlaps`, `has_conflict_overlap` via `bisect_left` over `sorted_conflicts`, `has_identical_overlap` via `bisect_left` over `sorted_identical`, and sets `has_overlap = overlap_count > 0 or has_conflict_overlap or has_identical_overlap`.

### `load_image_snapshot(path: Path, max_bytes: int = MAX_IMAGE_FILE_BYTES) -> ImageLoadResult` (`F-3`)
- S19 branch (`S19File(str(read_path))`) and Intel HEX branch (`IntelHexFile(str(read_path))`) share identical post-parse identity check and 4-tier metric extraction:
  - Rejects binary non-UTF-8 garbage with 0 parsed records: if `len(loader.records) == 0` and any `str(err.get("segment") or "").lower() == "format" and str(err.get("error") or "").startswith("Invalid UTF-8")` for `err in loader.get_errors()`, returns `ImageLoadResult(snapshot=None, error=sanitize_query_label(f"Failed to load {format_name} image: Invalid UTF-8", max_len=_ERROR_TEXT_MAX_LEN))` (preserving `test_r_fplg_018_binary_non_utf8_s19_rejected` without misclassifying valid-UTF-8 ASCII lines containing the text `"Invalid UTF-8"`, `F-7`).
  - `all_errors = loader.get_errors()`; `error_tier = [e for e in all_errors if e.get("severity", "error") == "error"]`.
  - `conflict_overlap_addresses = frozenset(loader.get_conflict_overlap_addresses())`
  - `identical_overlap_addresses = frozenset(loader.get_identical_overlap_addresses())`
  - `overlap_addresses = conflict_overlap_addresses | identical_overlap_addresses`
  - `out_of_order_count = len(loader.get_out_of_order_records())`
  - `raw_mem_map`: S19 uses `build_mem_map_s19(s19, include_invalid=False)`; HEX uses `hex_file.get_validated_memory_map()`.
  - **O(`_ERROR_SAMPLE_CAP`) bounded overlap sample extraction (`F-3` DoS guard — NEVER calls `get_overlap_details()` or `get_warnings()` on large overlap sets!):**
    - `base_warnings = list(getattr(loader, "warnings", ()))`
    - `warning_count = len(base_warnings) + len(identical_overlap_addresses)` (exact parity with `loader.get_warnings()` in O(1) memory!).
    - `info_count = len(getattr(loader, "info_notices", ())) + out_of_order_count`.
    - `error_samples`: start with `_format_error_samples(error_tier)`; if `len(samples) < _ERROR_SAMPLE_CAP` and `conflict_overlap_addresses`, format at most `_ERROR_SAMPLE_CAP - len(samples)` sorted conflict addresses directly via `_format_single_overlap_detail(addr, overlap_state[addr], conflict_code=..., identical_code=...)["message"]` (falling back to `loader.get_overlap_details()` only if `_overlap_state` is absent).
    - `warning_samples`: start with `_format_warning_samples(base_warnings)`; if `len(samples) < _ERROR_SAMPLE_CAP` and `identical_overlap_addresses`, format at most `_ERROR_SAMPLE_CAP - len(samples)` sorted identical addresses directly via `_format_single_overlap_detail(...)["message"]` (sanitized via `sanitize_query_label`).
  - `checksum_error_count`: count of checksum errors in `error_tier`.
  - `integrity_notice_count`: count of `segment == "integrity"` entries in `error_tier`.
  - `error_count`: `len(error_tier)`.

### `load_a2l_index(a2l_path: Path, snapshot: ImageSnapshot, max_bytes: int = MAX_A2L_FILE_BYTES) -> A2LLoadResult` (`F-1`)
- Computes `overlap_conflict` per enriched tag strictly from `snapshot.conflict_overlap_addresses` when overlap classification fields are populated, falling back to `snapshot.overlap_addresses` only when both `conflict_overlap_addresses` and `identical_overlap_addresses` are empty (preserving legacy synthetic snapshot tests).
- Existing A2L overlap test fixtures (`tests/test_folio_plugin_engine.py:301`, `tests/test_folio_plugin_screen.py:294`) are updated in E4 to overwrite `0x8004` with a conflicting byte (`b"\x05"` instead of identical `b"\x04"`), per E3 ruling `F-1` / `R-FPLG-027`.

## §2 `s19_app/folio_plugin/dossier.py`

### `compute_snapshot_status_badge(snapshot: ImageSnapshot) -> tuple[str, str, int, int, int]` (`F-5`)
- Single shared status-badge rule used by BOTH `render_compact_dossier` and `screen._compute_crc_badge`:
  - Inputs clamped `>= 0`: `record_count`, `error_count`, `crc_errs`, `integrity_errs`, `other_errs = max(0, error_count - crc_errs - integrity_errs)`, `conflict_count = len(snapshot.conflict_overlap_addresses)`, `has_errors = error_count > 0 or integrity_errs > 0 or conflict_count > 0`.
  - Returns `(status_label, status_role, other_errs, integrity_errs, conflict_count)`:
    1. If `crc_errs > 0`: `(f"CRC {crc_errs} ERR", "alert", ...)`
    2. Else if `record_count == 0`: `("CRC N/A", "alert" if has_errors else "dim", ...)`
    3. Else if `has_errors`: `("IMG ERR", "alert", ...)` — **NEVER emits `"CRC OK"` when parse errors, integrity errors, or conflicting overlaps exist!**
    4. Else: `("CRC OK", "ready", ...)`

### `render_compact_dossier(...) -> Text` (`F-5`)
- Uses `compute_snapshot_status_badge(snapshot)` for the primary status badge.
- Diagnostic badges line:
  - `other_errs > 0` -> `(f"{other_errs} parse err", "alert")`
  - `conflict_count > 0` -> `(f"{conflict_count} ovl conflict", "alert")`
  - `integrity_errs > 0` -> `(f"{integrity_errs} integrity", "warn")`
  - `identical_count = len(snapshot.identical_overlap_addresses)`: if `identical_count > 0` -> `(f"{identical_count} dup ovl", "warn")`
  - `other_warnings = max(0, snapshot.warning_count - identical_count)`: if `other_warnings > 0` -> `(f"{other_warnings} warn", "warn")`
  - `ooo_count > 0` -> `(f"{ooo_count} out-of-order", "dim")` (**INFO tier — `dim`, NEVER `warn` or `alert`**).
- Error & warning sample lines (`F-5`):
  - Pre-sanitize `snapshot.error_samples` and drop empty-after-sanitization items; render up to `MAX_DOSSIER_ERROR_SAMPLES` (2) non-empty samples with `"! "` in `alert`.
  - When zero non-empty error samples were rendered AND `error_count == 0 and crc_errs == 0 and integrity_errs == 0 and conflict_count == 0`: pre-sanitize `snapshot.warning_samples`, drop empties, and render the first non-empty warning sample with `"~ "` in `warn` (`F-8`).
- Segment rows (`_append_segment_narrow` and `_append_segment_rows`):
  - Keep exact `_OVL_BADGE = " !OVL"` text for any `seg.has_overlap`.
  - Style `_OVL_BADGE` with `styles["warn"]` when `seg.has_identical_overlap and not seg.has_conflict_overlap`; otherwise style with `styles["alert"]`.

## §3 `s19_app/folio_plugin/screen.py`

### `_compute_crc_badge(snapshot: ImageSnapshot) -> tuple[str, str, int, int]` (`F-6`)
- Delegates directly to `compute_snapshot_status_badge(snapshot)` and returns `(label, role, other_errs, integrity_errs)`.

### `S19InspectorScreen._build_header_text(self) -> Text` (`F-6`)
- Calls `_compute_crc_badge(snap)` (retaining live call edge) and reads `conflict_count = len(snap.conflict_overlap_addresses)`, `identical_count = len(snap.identical_overlap_addresses)`, `other_warnings = max(0, snap.warning_count - identical_count)`, `ooo_count = max(0, snap.out_of_order_count)`.
- Appends badges when non-zero: `parse err` (`alert`), `ovl conflict` (`alert`), `integrity` (`warn`), `dup ovl` (`warn`), `warn` (`warn`), `out-of-order` (`dim`).

### `S19InspectorScreen._build_load_diagnostic_status(self, snapshot: ImageSnapshot) -> Text | None` (`F-5`)
- Pre-sanitizes all items in `snapshot.error_samples` via `sanitize_query_label(str(s), max_len=_MAX_DIAG_LEN)` and filters to non-empty strings `clean_errors`.
  - If `clean_errors`: returns `Text(f"! {clean_errors[0]}" + (f" (+{len(clean_errors) - 1} more)" if len(clean_errors) > 1 else ""), style=Style(color=pal["alert"]), no_wrap=True)`.
- Otherwise, ONLY when `snapshot.error_count <= 0 and snapshot.checksum_error_count <= 0 and snapshot.integrity_notice_count <= 0 and not snapshot.conflict_overlap_addresses` (`F-8`), pre-sanitizes `snapshot.warning_samples` and filters to non-empty strings `clean_warnings`.
  - If `clean_warnings`: returns `Text(f"~ {clean_warnings[0]}" + (f" (+{len(clean_warnings) - 1} more)" if len(clean_warnings) > 1 else ""), style=Style(color=pal["warn"]), no_wrap=True)`.
- Else returns `None`.

### `S19InspectorScreen._on_initial_load_complete(...)` and `S19InspectorScreen._on_a2l_load_complete(...)` (`F-2`)
- In `_on_initial_load_complete`, when `not self._pending_query_run and not self._a2l_loading`: check `diag = self._build_load_diagnostic_status(snapshot)`; if non-None, display `diag` in `#s19-status-strip` instead of generic `"Ready · enter query lines..."`.
- In `_on_a2l_load_complete`, after single-sibling (or manual) A2L finishes attaching with no pending/active query (`not self._pending_query_run and not has_query_text and self._last_result is None and self._snapshot is not None`): check `diag = self._build_load_diagnostic_status(self._snapshot)`; if non-None, display `diag` in `#s19-status-strip` so offending image diagnostics are never swallowed by `"A2L attached: ..."` (which already appears in `#s19-header`).

## §4 `s19_app/render/hexview.py` (`F-4`)

### `build_mem_map_s19(s19: S19File, *, include_invalid: bool = True) -> Dict[int, int]`
- If `callable(getattr(s19, "get_memory_map", None))`: delegates directly to `s19.get_memory_map(include_invalid=include_invalid)`.
- Fallback for legacy `SimpleNamespace(records=...)` stubs: applies valid `_is_data_record(r)` (`getattr(r, "valid", True)`) last-writer-wins into `mem_map`, snapshots `valid_addrs = set(mem_map.keys())`, then when `include_invalid=True` applies invalid data records last-writer-wins ONLY at addresses `addr not in valid_addrs`.

### `build_range_validity_s19(s19: S19File, ranges: List[Tuple[int, int]]) -> List[bool]`
- Collects invalid addresses from `s19.invalid_addresses` if `hasattr(s19, "invalid_addresses")`, else from `_is_data_record(r) and not getattr(r, "valid", True)`.
- Sorts `invalid_sorted = sorted(invalid_addrs)`. For each `(start, end)` in `ranges`: if `not invalid_sorted or end <= start`, appends `True`; else checks `idx = bisect.bisect_left(invalid_sorted, start)` and appends `not (idx < len(invalid_sorted) and invalid_sorted[idx] < end)`.

### `build_range_validity_hex(hex_file: IntelHexFile, ranges: List[Tuple[int, int]]) -> List[bool]`
- If `hasattr(hex_file, "invalid_addresses")`: sorts `hex_file.invalid_addresses` once and marks each `(start, end)` using `bisect_left` (with `end <= start` -> `True`).
- Else if `hasattr(hex_file, "records")`: collects invalid addresses from records where `getattr(rec, "record_type", None) == 0x00 and not getattr(rec, "valid", True)`, using `base = getattr(rec, "resolved_base", None); base = rec.address if base is None else base`, then checks each `(start, end)` via `bisect_left`.
- Else (minimal legacy `SimpleNamespace(get_errors=...)` stub): falls back to `[not bool(hex_file.get_errors()) for _ in ranges]`.
