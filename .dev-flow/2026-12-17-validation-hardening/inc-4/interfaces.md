# Interfaces, s19_app validation hardening, increment 4

All standing repository laws MUST stay green:
- LOCKED engine tests (`tests/test_validation_a2l.py`, `tests/test_validation_engine.py`, `tests/test_validation_mac.py`) MUST NOT be edited and MUST pass 100%.
- `CoverageMetrics` declared fields in `s19_app/validation/model.py` MUST NOT change (`test_coverage_metrics_no_undeclared_fields_on_engine_output`).
- `s19_app/tui/app/mac_view.py` MUST access `IntelHexFile` strictly via `deps.IntelHexFile` (`tests/test_deps_seam_law.py`) and MUST NOT import `safe_text` or define `_CONTROL_SCRUB` (`tests/test_import_census.py`) or introduce `#RRGGBB` literals (`test_tc079_5c_hue_census_is_complete`).
- Performance: `validate_a2l_structure` and `validate_artifact_consistency` MUST stay O(N log N) and deterministic (`TestEngineDeterminism`) with bounded issue caps per tier/family so 220k-tag A2Ls never stall.

## 1. `s19_app/validation/model.py` (`R-VH-020`)

- `_scrub_issue_message(message: str, max_length: int = _DEFAULT_MESSAGE_MAX_LENGTH) -> str`:
  - Raises `TypeError` when `not isinstance(message, str)`.
  - Strips in order:
    1. 7-bit OSC sequences (`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)`) and 8-bit OSC (`\x9d[^\x07\x9c]*(?:\x07|\x9c|$)`).
    2. 7-bit DCS/SOS/PM/APC string sequences (`\x1b[PX^_][^\x1b]*(?:\x1b\\|$)`) and 8-bit equivalents (`[\x90\x98\x9e\x9f][^\x9c]*(?:\x9c|$)`).
    3. 7-bit CSI (`\x1b\[[0-?]*[ -/]*[@-~]`) and 8-bit CSI (`\x9b[0-?]*[ -/]*[@-~]`).
    4. Remaining 2-byte ESC sequences (`\x1b[@-Z\\-_]`) and bare `\x1b`.
    5. C0 (`\x00-\x1f`), DEL (`\x7f`), C1 (`\x80-\x9f`), Unicode line/paragraph separators (`\u2028`, `\u2029`), and bidi override/isolate controls (`\u061c`, `\u200e-\u200f`, `\u202a-\u202e`, `\u2066-\u2069`).
  - Preserves exact 500-char cap with `…[truncated]` suffix, idempotency, and unmodified benign ASCII strings (`TC-090.a/b`).

## 2. `s19_app/validation/rules.py` (`R-VH-021`, `R-VH-022`, `R-VAL.31`, `R-VAL.33`)

- `MAX_AUDIT_ISSUES_PER_KIND = 500` (deterministic per-category cap preventing DoS on pathological 220k-tag A2Ls).
- `_bitmask_byte_bits(address: int, byte_length: int, endian: str, bit_mask: int) -> Optional[dict[int, int]]`:
  - Maps positive scalar `BIT_MASK` bits onto ECU byte addresses across all 4 ASAP2 1.7 byte orders:
    - `""`, `"little"`, `"MSB_LAST"`, `"LITTLE_ENDIAN"` -> `mem_off = v`
    - `"big"`, `"MSB_FIRST"`, `"BIG_ENDIAN"` -> `mem_off = byte_length - 1 - v`
    - `"msb_first_msw_last"`, `"MSB_FIRST_MSW_LAST"` -> `0 if byte_length == 1 else (v ^ 1)` (odd `byte_length > 1` -> `None`)
    - `"msb_last_msw_first"`, `"MSB_LAST_MSW_FIRST"` -> `0 if byte_length == 1 else ((byte_length - 1 - v) ^ 1)` (odd `byte_length > 1` -> `None`)
  - Returns `None` (fail-safe full unmasked span) if `bool` args, `byte_length <= 0`, `byte_length > 8`, `bit_mask <= 0`, `bit_mask.bit_length() > 8 * byte_length`, odd word-swapped size `> 1`, or unknown endian.
- `_classify_overlap_pair(a: dict[str, Any], b: dict[str, Any], seg_name: str) -> Optional[tuple[ValidationSeverity, str, str]]`:
  - Returns `None` for same-name same-module duplicates (handled by `A2L_DUPLICATE_SYMBOL`), non-overlapping spans, or disjoint `BIT_MASK` footprints (including 1-masked + 1-unmasked where the masked bits do not touch the unmasked span).
  - Writability helper `_is_writable(sym)`: `CHARACTERISTIC` and `AXIS_PTS` are writable unless `access` in `{"read_only", "READ_ONLY"}`; `MEASUREMENT` is read-only unless `access` in `{"read_write", "READ_WRITE", "calibratable", "CALIBRATABLE"}`.
  - 8-case exhaustive rubric with ASD-STE100 messages:
    1. Both masked & share bits: `WARNING A2L_OVERLAP_BITFIELD_RW` (both writable) else `INFO A2L_BITFIELD_VIEW`.
    2. One masked enclosed inside unmasked & shares bits: `WARNING A2L_OVERLAP_BITFIELD_RW` (both writable) else `INFO A2L_BITFIELD_VIEW`.
    3. Exact span (`a_start == b_start and a_end == b_end`):
       - Same non-empty `symbol_link` -> `INFO A2L_OVERLAP_ALIAS`.
       - Axis ref parent-child (`b_name in a_axis_pts_refs` or vice versa) -> `INFO A2L_SUBVIEW`.
       - Both read-only -> `INFO A2L_OVERLAP_ALIAS`.
       - Cal/axis + read-only `MEASUREMENT` mirror -> `INFO A2L_OVERLAP_ALIAS`.
       - Otherwise (two writable exact collision) -> `WARNING A2L_OVERLAP_CAL_EXACT`.
    4. Partial/enclosing non-exact span:
       - Enclosed & axis ref parent-child or struct `symbol_link` prefix (`b_link.startswith(a_link + ".")` or `a_link + "["`) -> `INFO A2L_SUBVIEW`.
       - Two read-only `MEASUREMENT`s -> `WARNING A2L_OVERLAP_PARTIAL_MEAS`.
       - Any writable partial/nested conflict -> `ERROR A2L_OVERLAP_CONFLICT`.
- `_check_a2l_overlaps(symbols: list[dict[str, Any]], seg_name_by_sym: dict[int, str]) -> list[ValidationIssue]`:
  - Partitions non-virtual, non-zero, known-span symbols by `(module_index, address_extension)`.
  - Uses deterministic O(N log N) sweep-line (`sorted` by `(start, end, name, section)` with min-heap expiration), capped at `MAX_AUDIT_ISSUES_PER_KIND` emitted issues.
- `_check_a2l_segments_and_metadata(a2l_data: dict, symbols: list[dict[str, Any]], sections: list[dict]) -> tuple[list[ValidationIssue], dict[int, str]]`:
  - Builds valid segments from `a2l_data.get("memory_segments")` (or extracts from `sections` if `memory_segments` key absent and `sections` contains `MEMORY_SEGMENT`/`MEMORY_LAYOUT`).
  - Per `(module_index, address_extension)` segment overlap sweep: overlapping segments without distinct non-None mirror `offset` -> `WARNING A2L_SEGMENT_OVERLAP` (capped).
  - For each module having at least 1 non-virtual addressed symbol:
    - If zero valid segments declared in that module -> emits one `INFO A2L_NO_MEMORY_SEGMENTS` for that module (zero `A2L_UNMAPPED_ADDR` spam!).
    - Else checks each non-virtual non-zero addressed symbol against same `(module_index, address_extension)` segments via binary search:
      - Start inside segment & `end > seg_end` -> `ERROR A2L_SEGMENT_OVERFLOW`.
      - Outside all same-scope segments -> `WARNING A2L_UNMAPPED_ADDR`.
      - Fully inside segment -> records `seg_name_by_sym[idx] = seg_name`.
  - Checks `size_unknown is True` (non-virtual) -> `WARNING A2L_UNKNOWN_SIZE` (carrying `size_reason`).
  - Checks `a2l_data.get("unresolved_includes")` -> `WARNING A2L_UNRESOLVED_INCLUDE` (carrying `line_number` and target).
  - Checks finite numeric `lower_limit > upper_limit` on `symbols` -> `WARNING A2L_INVERTED_LIMITS`.
  - Checks duplicate `RECORD_LAYOUT`, `COMPU_METHOD`, `COMPU_TAB`/`COMPU_VTAB`/`COMPU_VTAB_RANGE`, and `MEMORY_SEGMENT` names within the same `MODULE` -> `WARNING A2L_DUPLICATE_DEFINITION`.
- `_collect_group_function_refs(sections: list[dict], known_by_module: dict[int, set[str]], global_known: set[str]) -> list[ValidationIssue]`:
  - Walks `sections` tracking enclosing `module_index` (`-1` outside any `MODULE`).
  - Inside `GROUP` and `FUNCTION`:
    - Scans inline `section["lines"]` for leading `REFERENCE_KEYWORDS` (`REF_CHARACTERISTIC`, `REF_MEASUREMENT`, `DEF_CHARACTERISTIC`, `IN_MEASUREMENT`, `OUT_MEASUREMENT`, `LOC_MEASUREMENT`).
    - Scans nested child sections whose uppercase name is in `REFERENCE_KEYWORDS`, extracting tokens from both `child["meta"]` and `child["lines"]`.
  - Ignores `NO_INPUT_QUANTITY` and `NO_COMPU_METHOD`, checks case-sensitively against `known_by_module[mod_idx]` (falling back to `global_known` when `mod_idx == -1`), and emits `WARNING A2L_BROKEN_REFERENCE` with `message=f"{section_name} references unknown symbol '{symbol}'."` (exact locked `R-VAL.33` message contract!).
- `validate_a2l_structure(a2l_data: dict, tags: Optional[list[dict]] = None) -> list[ValidationIssue]`:
  - Preserves exact 2-arg signature `(a2l_data, tags=None)`!
  - Preserves `A2L_STRUCTURE_ERROR`, `A2L_INVALID_ADDRESS` (including `isinstance(addr, bool)` or `< 0` or `>= 2**64`), `A2L_UNRECOGNIZED_BLOCK` (skipping `IF_DATA` subtrees).
  - Combines `effective_tags` (`MEASUREMENT`/`CHARACTERISTIC`) with `a2l_data.get("axis_pts") or []` (avoiding double-counting if caller already included `AXIS_PTS` in `tags`).
  - Emits `INFO A2L_ZERO_ADDRESS` for non-virtual symbols with effective/raw address `== 0`.
  - Case-sensitive per-`MODULE` duplicate detection (`(module_index, exact_name)` -> `ERROR A2L_DUPLICATE_SYMBOL`, `R-VAL.31`).
  - Adds `a2l_data.get("declared_spans")` (`BLOB`/`INSTANCE`) names (scoped by module when present, else global) into `known_by_module`/`global_known` for `_collect_group_function_refs` (`R-VAL.33`).
  - Calls `_check_a2l_segments_and_metadata` and `_check_a2l_overlaps` and appends deterministic findings.

## 3. `s19_app/validation/engine.py` (`R-VH-023`, `R-VH-024`)

- `_span_first_overlap(start: int, length: int, sorted_overlaps: list[int]) -> Optional[int]`:
  - Uses `bisect_left(sorted_overlaps, start)` in O(log M): if `idx < len(sorted_overlaps)` and `sorted_overlaps[idx] < start + max(1, length)`, returns `sorted_overlaps[idx]`, else `None`.
- `firmware_findings_to_issues(findings: Sequence[Mapping[str, Any]], artifact: str = "s19", *, cap_per_severity: int = 500) -> list[ValidationIssue]`:
  - Maps `"ERROR"` -> `ValidationSeverity.ERROR`, `"WARNING"` -> `ValidationSeverity.WARNING`, `"INFO"` -> `ValidationSeverity.INFO`.
  - Preserves `code`, `line_number`, `address`, and `message` (auto-scrubbed by `ValidationIssue.__post_init__`).
  - Caps emitted issues per severity tier at `cap_per_severity` so pathological images never DoS the Issues view.
- `validate_artifact_consistency(mac_records, a2l_tags, a2l_data, s19_ranges, overlapped_addresses=None, alias_policy="warn", *, identical_overlapped_addresses=None, firmware_findings=None, firmware_artifact="s19") -> ValidationReport`:
  - All new params are keyword-only with defaults `None`/`"s19"` (100% compatible with existing 5/6-arg callers and locked `test_validation_engine.py`).
  - If `firmware_findings`: prepends `firmware_findings_to_issues(firmware_findings, artifact=firmware_artifact)`.
  - Pre-sorts `sorted_overlaps = sorted(overlap_set)` ONCE.
  - For each A2L tag with valid integer address (`not isinstance(addr, bool)`):
    - Uses `eff_addr = tag.get("effective_address") if isinstance(tag.get("effective_address"), int) and not isinstance(tag.get("effective_address"), bool) else addr`.
    - Uses `span = asam_len if (isinstance(asam_len, int) and not isinstance(asam_len, bool) and asam_len > 0) else (length if (isinstance(length, int) and not isinstance(length, bool) and length > 0) else 1)`.
    - If `tag.get("virtual") is True`: skip `CROSS_A2L_S19_OUT_OF_RANGE` and `CROSS_A2L_S19_OVERLAP_AMBIGUOUS`.
    - Else if `eff_addr == 0`: skip `CROSS_A2L_S19_OUT_OF_RANGE` and `CROSS_A2L_S19_OVERLAP_AMBIGUOUS`.
    - Else:
      - `is_ram = str(tag.get("memory_region") or "").strip().lower() == "ram"`.
      - Coverage + range check: if `range_in_sorted_ranges(eff_addr, span, range_index)`: `metrics.a2l_in_s19 += 1`; elif not `is_ram`: emit `WARNING CROSS_A2L_S19_OUT_OF_RANGE`.
      - Full-span overlap check: `hit_addr = _span_first_overlap(eff_addr, span, sorted_overlaps)`; if `hit_addr is not None`: emit `WARNING CROSS_A2L_S19_OVERLAP_AMBIGUOUS` with `address=hit_addr` and message `f"A2L symbol '{name or '?'}' points to overlapped S19 address 0x{hit_addr:08X}."`.
  - Preserves exact `CoverageMetrics` fields and `TestEngineDeterminism` repeatability.

## 4. `s19_app/tui/app/mac_view.py` (`R-VH-024`)

- `S19TuiApp._compute_mac_view_payload`:
  - Imports `firmware_findings_to_issues` from `...validation.engine` (no bare `IntelHexFile` import — uses `deps.IntelHexFile`!).
  - When `primary_file is not None` and `primary_file.file_type in {"s19", "hex"}`:
    - Loads `loader = S19File(str(primary_file.path))` for `"s19"` or `loader = deps.IntelHexFile(str(primary_file.path))` for `"hex"`.
    - Extracts `conflict_overlaps = set(loader.get_conflict_overlap_addresses())` (falling back to `set(loader.get_overlap_addresses())` only if a stub lacks `get_conflict_overlap_addresses`).
    - Extracts `fw_issues = firmware_findings_to_issues(loader.get_validation_findings(), artifact=primary_file.file_type)` (when `hasattr(loader, "get_validation_findings")`).
  - Passes `overlapped_addresses=conflict_overlaps` into `build_validation_report(...)`.
  - Merges `fw_issues` (plus existing `_INTEGRITY_NOTICE_CODES` entries from `loaded.errors` for any integrity code not already emitted by `fw_issues`) and runs `self._deduplicate_issues(...)` so `issues` and `report.issues` contain every per-line S19/HEX parse, checksum, integrity, conflict-overlap, identical-overlap, and non-monotonic finding without duplicates.
