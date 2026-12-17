# Interfaces, s19_app validation hardening, increment 2

This file pins all shared data structures, signatures, and invariants for `inc-2` (`s19_app/folio_plugin/engine.py`, `s19_app/folio_plugin/dossier.py`, `s19_app/folio_plugin/screen.py`, `s19_app/render/hexview.py`), consuming `inc-1`'s hardened `S19File` and `IntelHexFile` APIs without breaking `tests/test_render_hexview.py` (`TC-651`), `tests/test_import_census.py` (`TC-653`), or `tests/test_deps_seam_law.py`.

## §1 `s19_app/folio_plugin/engine.py`

### Removed Duplication
- `_replay_hex_records` is deleted completely; `load_image_snapshot` delegates all overlap, validated memory, out-of-order, warning, and error-sample queries to `S19File` and `IntelHexFile`.
- Keeps `from ..render.hexview import _hex_byte_style, build_mem_map_s19` intact so `tests/test_render_hexview.py::MEASURED_CONSUMERS` (`TC-651`) stays green without modifying the import census guard.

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

### `_format_warning_samples(warnings: Sequence[Mapping[str, object]]) -> tuple[str, ...]`
- Formats up to `_ERROR_SAMPLE_CAP` (5) sanitized single-line ASD-STE100 warning summaries via `sanitize_query_label(..., max_len=_ERROR_TEXT_MAX_LEN)`, prefixing `L<line_number>: ` when `line_number` is present and not already cited in `message`.

### `_build_segments(ranges, total_bytes, sorted_overlaps, *, sorted_conflicts=(), sorted_identical=()) -> tuple[SegmentInfo, ...]`
- Computes `overlap_count` across `sorted_overlaps`, plus `has_conflict_overlap` via `bisect_left` over `sorted_conflicts` and `has_identical_overlap` via `bisect_left` over `sorted_identical`.

### `load_image_snapshot(path: Path, max_bytes: int = MAX_IMAGE_FILE_BYTES) -> ImageLoadResult`
- S19 branch:
  - `s19 = S19File(str(read_path))`
  - Post-parse identity check unchanged.
  - Rejects binary non-UTF-8 garbage with 0 parsed records: if `len(s19.records) == 0` and any `"Invalid UTF-8"` in `str(err.get("error") or "")` for `err in s19.get_errors()`, returns `ImageLoadResult(snapshot=None, error=sanitize_query_label("Failed to load S19 image: Invalid UTF-8", max_len=_ERROR_TEXT_MAX_LEN))` (preserving `test_r_fplg_018_binary_non_utf8_s19_rejected`).
  - `all_errors = s19.get_errors()`; `error_tier = [e for e in all_errors if e.get("severity", "error") == "error"]`.
  - `conflict_overlap_addresses = frozenset(s19.get_conflict_overlap_addresses())`
  - `identical_overlap_addresses = frozenset(s19.get_identical_overlap_addresses())`
  - `overlap_addresses = conflict_overlap_addresses | identical_overlap_addresses`
  - `overlap_details = s19.get_overlap_details()`
  - `conflict_samples = [d for d in overlap_details if d.get("kind") == "conflict"]`
  - `warnings = s19.get_warnings()`
  - `info_notices = s19.get_info_notices()`
  - `out_of_order_count = len(s19.get_out_of_order_records())`
  - `raw_mem_map = build_mem_map_s19(s19, include_invalid=False)`
- Intel HEX branch:
  - `hex_file = IntelHexFile(str(read_path))`
  - Post-parse identity check unchanged.
  - Binary non-UTF-8 zero-record rejection symmetric with S19 branch (`Failed to load HEX image: Invalid UTF-8`).
  - Uses `hex_file.get_errors()`, `hex_file.get_conflict_overlap_addresses()`, `hex_file.get_identical_overlap_addresses()`, `hex_file.get_overlap_details()`, `hex_file.get_warnings()`, `hex_file.get_info_notices()`, `hex_file.get_out_of_order_records()`, `raw_mem_map = hex_file.get_validated_memory_map()`.
- Metrics populated on `ImageSnapshot`:
  - `checksum_error_count`: count of checksum errors in `error_tier`.
  - `integrity_notice_count`: count of `segment == "integrity"` entries in `error_tier`.
  - `error_count`: `len(error_tier)` (preserving exact load/integrity/checksum error count semantics for `R-FPLG-017`/`R-FPLG-033`; conflict overlaps are tracked in `conflict_overlap_addresses` and surfaced in `error_samples` when space permits up to `_ERROR_SAMPLE_CAP`).
  - `error_samples`: up to `_ERROR_SAMPLE_CAP` sanitized samples from `error_tier` followed by conflict overlap messages (`d["message"]`).
  - `warning_count`: `len(warnings)` (includes identical overlaps, wraps, nonzero control addr, multiple S5/S6, trailing non-record padding).
  - `warning_samples`: `_format_warning_samples(warnings)`.
  - `info_count`: `len(info_notices)`.

### `load_a2l_index(a2l_path: Path, snapshot: ImageSnapshot, max_bytes: int = MAX_A2L_FILE_BYTES) -> A2LLoadResult`
- Computes `overlap_conflict` per enriched tag from `snapshot.conflict_overlap_addresses` when overlap classification fields are populated, falling back to `snapshot.overlap_addresses` only when both `conflict_overlap_addresses` and `identical_overlap_addresses` are empty (preserving legacy synthetic snapshot tests).

## §2 `s19_app/folio_plugin/dossier.py`

### `compute_snapshot_status_badge(snapshot: ImageSnapshot) -> tuple[str, str, int, int, int]`
- Single shared status-badge rule used by BOTH `render_compact_dossier` and `screen._compute_crc_badge`:
  - Inputs clamped `>= 0`: `record_count`, `error_count`, `crc_errs`, `integrity_errs`, `other_errs = max(0, error_count - crc_errs - integrity_errs)`, `conflict_count = len(snapshot.conflict_overlap_addresses)`.
  - Returns `(status_label, status_role, other_errs, integrity_errs, conflict_count)`:
    1. If `crc_errs > 0`: `(f"CRC {crc_errs} ERR", "alert", ...)`
    2. Else if `record_count == 0`: `("CRC N/A", "alert" if error_count > 0 else "dim", ...)`
    3. Else if `error_count > 0 or conflict_count > 0`: `("IMG ERR", "alert", ...)` — **NEVER emits `"CRC OK"` when parse errors, integrity errors, or conflicting overlaps exist!**
    4. Else: `("CRC OK", "ready", ...)`

### `render_compact_dossier(...) -> Text`
- Uses `compute_snapshot_status_badge(snapshot)` for the primary status badge.
- Diagnostic badges line:
  - `other_errs > 0` -> `(f"{other_errs} parse err", "alert")`
  - `conflict_count > 0` -> `(f"{conflict_count} ovl conflict", "alert")`
  - `integrity_errs > 0` -> `(f"{integrity_errs} integrity", "warn")` (preserving existing `test_r_fplg_033` integrity color check)
  - `identical_count = len(snapshot.identical_overlap_addresses)`: if `identical_count > 0` -> `(f"{identical_count} dup ovl", "warn")`
  - `other_warnings = max(0, snapshot.warning_count - identical_count)`: if `other_warnings > 0` -> `(f"{other_warnings} warn", "warn")`
  - `ooo_count > 0` -> `(f"{ooo_count} out-of-order", "dim")` (**INFO tier — `dim`, NEVER `warn` or `alert`**).
- Error & warning sample lines:
  - Renders up to `MAX_DOSSIER_ERROR_SAMPLES` (2) sanitized `snapshot.error_samples` with `"! "` in `alert`.
  - When `not snapshot.error_samples` and `snapshot.warning_samples`: renders 1 sanitized leading `snapshot.warning_samples[0]` with `"~ "` in `warn`.
- Segment rows (`_append_segment_narrow` and `_append_segment_rows`):
  - Keep exact `_OVL_BADGE = " !OVL"` text for any `seg.has_overlap`.
  - When `seg.has_identical_overlap and not seg.has_conflict_overlap`, style `_OVL_BADGE` with `styles["warn"]` and bar with `styles["warn"]`; otherwise style `_OVL_BADGE` with `styles["alert"]` (preserving all `test_r_fplg_034` assertions on conflict & legacy segments).

## §3 `s19_app/folio_plugin/screen.py`

### `_compute_crc_badge(snapshot: ImageSnapshot) -> tuple[str, str, int, int]`
- Delegates directly to `compute_snapshot_status_badge(snapshot)` (returning the 4-tuple `(label, role, other_errs, integrity_errs)` for backward compatibility with existing callers).

### `S19InspectorScreen._build_header_text(self) -> Text`
- Uses `compute_snapshot_status_badge(snap)` so header NEVER prints `"CRC OK"` when `error_count > 0` or `conflict_count > 0`.
- Appends badges when non-zero:
  - `other_errs > 0` -> `f"{other_errs} parse err"` (`alert`)
  - `conflict_count > 0` -> `f"{conflict_count} ovl conflict"` (`alert`)
  - `integrity_errs > 0` -> `f"{integrity_errs} integrity"` (`warn`)
  - `identical_count > 0` -> `f"{identical_count} dup ovl"` (`warn`)
  - `other_warnings > 0` -> `f"{other_warnings} warn"` (`warn`)
  - `ooo_count > 0` -> `f"{ooo_count} out-of-order"` (`dim` INFO)

### `S19InspectorScreen._build_load_diagnostic_status(self, snapshot: ImageSnapshot) -> Text | None`
- Returns a sanitized Rich `Text(no_wrap=True)` for `#s19-status-strip` when the loaded snapshot carries diagnostics:
  - If `snapshot.error_samples`: leading sanitized sample (`sanitize_query_label(..., max_len=_MAX_DIAG_LEN)`) prefixed `"! "` plus `f" (+{len(samples) - 1} more)"` when `len > 1`, styled in `pal["alert"]`.
  - Else if `snapshot.warning_samples`: leading sanitized sample prefixed `"~ "` plus `f" (+{len(samples) - 1} more)"` when `len > 1`, styled in `pal["warn"]`.
  - Else: `None`.
- Called inside `_on_initial_load_complete` whenever `not self._pending_query_run and not self._a2l_loading`: if non-None, displays it in `#s19-status-strip` instead of generic `"Ready · enter query lines..."` (preserving sibling-A2L note when clean).

## §4 `s19_app/render/hexview.py`

### `build_mem_map_s19(s19: S19File, *, include_invalid: bool = True) -> Dict[int, int]`
- If `hasattr(s19, "get_memory_map")`: delegates directly to `s19.get_memory_map(include_invalid=include_invalid)` so valid bytes ALWAYS dominate corrupt-checksum bytes while keeping invalid-only addresses visible by default (`R-VAL.57`).
- Fallback for legacy `SimpleNamespace(records=...)` stubs lacking `get_memory_map`: applies valid `_is_data_record` records (`getattr(r, "valid", True)`) first, then invalid-only addresses when `include_invalid=True`.

### `build_range_validity_s19(s19: S19File, ranges: List[Tuple[int, int]]) -> List[bool]`
- Extracts invalid addresses from `s19.invalid_addresses` when present on real `S19File` (or collects from `_is_data_record(r) and not getattr(r, "valid", True)` on legacy stubs).
- Sorts invalid addresses once and checks each `[start, end)` via `bisect_left` in O(log I) time (`False` iff any invalid address satisfies `start <= addr < end`).

### `build_range_validity_hex(hex_file: IntelHexFile, ranges: List[Tuple[int, int]]) -> List[bool]`
- If `hasattr(hex_file, "invalid_addresses")`: sorts `hex_file.invalid_addresses` once and marks each `[start, end)` `False` iff any invalid address lies in `[start, end)` via `bisect_left` (eliminating blanket invalidation of unrelated valid HEX ranges!).
- Else if `hasattr(hex_file, "records")`: collects invalid addresses from `rec.record_type == 0x00 and not rec.valid` using `rec.resolved_base if rec.resolved_base is not None else rec.address` and checks each range via `bisect_left`.
- Else (minimal legacy `SimpleNamespace(get_errors=...)` stub with neither `invalid_addresses` nor `records`): falls back to `[not bool(hex_file.get_errors()) for _ in ranges]`.
