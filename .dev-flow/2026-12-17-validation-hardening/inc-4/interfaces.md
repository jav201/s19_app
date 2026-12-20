# Interfaces, s19_app validation hardening, increment 4

All standing repository laws MUST stay green:
- LOCKED engine tests (`tests/test_validation_a2l.py`, `tests/test_validation_engine.py`, `tests/test_validation_mac.py`) MUST NOT be edited and MUST pass 100%.
- `CoverageMetrics` declared fields in `s19_app/validation/model.py` MUST NOT change (`test_coverage_metrics_no_undeclared_fields_on_engine_output`).
- `s19_app/tui/app/mac_view.py` MUST keep `S19File` bare, access `IntelHexFile` strictly via `deps.IntelHexFile` (`tests/test_deps_seam_law.py`), MUST NOT import `safe_text` or define `_CONTROL_SCRUB` (`tests/test_import_census.py`), and MUST NOT introduce `#RRGGBB` literals (`test_tc079_5c_hue_census_is_complete`).
- `s19_app/validation/*` MUST NOT import from `s19_app.tui` (zero circular imports; `s19_app/tui/a2l.py` already imports `validate_a2l_structure`).
- Performance: `validate_a2l_structure` and `validate_artifact_consistency` MUST stay O(N log N), deterministic (`TestEngineDeterminism`), and respect `engine.SORT_SLICE` (4096) for every `sorted()` call in `engine.py` (`test_r_a2l_refresh_050_validation_sorts_names_in_slices`).

## 1. `s19_app/validation/model.py` (`R-VH-020`)

- `_scrub_issue_message(message: str, max_length: int = _DEFAULT_MESSAGE_MAX_LENGTH) -> str`:
  - Raises `TypeError` when `not isinstance(message, str)`.
  - Strips in order with non-backtracking lookahead-bounded patterns (0.3 ms on 100 KB inputs, zero leaked payloads before ESC, handles 8-bit OSC with 7-bit ST `\x1b\\`):
    1. 7-bit OSC: `r"\x1b\][^\x07\x9c\x1b]*(?:\x07|\x9c|\x1b\\|(?=\x1b)|$)"`
    2. 8-bit OSC: `r"\x9d[^\x07\x9c\x1b]*(?:\x07|\x9c|\x1b\\|(?=\x1b)|$)"`
    3. 7-bit DCS/SOS/PM/APC: `r"\x1b[PX^_][^\x9c\x1b]*(?:\x9c|\x1b\\|(?=\x1b)|$)"`
    4. 8-bit DCS/SOS/PM/APC: `r"[\x90\x98\x9e\x9f][^\x9c\x1b]*(?:\x9c|\x1b\\|(?=\x1b)|$)"`
    5. 7-bit CSI: `r"\x1b\[[0-?]*[ -/]*[@-~]"` and 8-bit CSI: `r"\x9b[0-?]*[ -/]*[@-~]"`
    6. Remaining 2-byte ESC sequences (`r"\x1b[@-~]"`, covering ECMA-48 Fe and Fs sequences such as `\x1bc` RIS) and bare `\x1b`.
    7. C0 (`\x00-\x1f`), DEL (`\x7f`), C1 (`\x80-\x9f`), Unicode LS/PS (`\u2028`, `\u2029`), and bidi controls (`\u061c`, `\u200e-\u200f`, `\u202a-\u202e`, `\u2066-\u2069`).
  - Returns `""` when `max_length <= 0`, preserves exact 500-char cap with `…[truncated]` suffix, idempotency, and unchanged benign ASCII text.

## 2. `s19_app/validation/rules.py` (`R-VH-021`, `R-VH-022`, `R-VAL.31`, `R-VAL.33`)

- `MAX_AUDIT_ISSUES_PER_KIND = 500` and `MAX_OVERLAP_PAIR_CHECKS = 200_000`.
- `_parse_bit_mask(sym: dict[str, Any]) -> tuple[bool, Optional[int]]`:
  - Checks `sym.get("bit_mask")` first, then `sym.get("bit_org")`.
  - Returns `(False, None)` when neither key is present / value is `None` or empty string.
  - Rejects `bool`; parses strict ASCII `0x`/`0X` hex (`1..16` hex digits) or base-10 digits (`1..20` digits, never Python `int(..., 0)` octal pitfalls).
  - Returns `(True, int_val)` if valid positive int, or `(True, None)` if malformed/zero/negative (so caller knows a mask was declared and fails closed to full unmasked span!).
- `_resolve_endian(sym: dict[str, Any]) -> str`:
  - Returns `str(sym.get("asam_byte_order") or sym.get("effective_byte_order") or sym.get("endian") or "").strip()`.
- `_bitmask_byte_bits(address: int, byte_length: int, endian: str, bit_mask: int) -> Optional[dict[int, int]]`:
  - Maps positive scalar `BIT_MASK` bits onto ECU byte addresses across all 4 ASAP2 1.7 byte orders:
    - `""`, `"LITTLE"`, `"MSB_LAST"`, `"LITTLE_ENDIAN"` -> `mem_off = v`
    - `"BIG"`, `"MSB_FIRST"`, `"BIG_ENDIAN"` -> `mem_off = byte_length - 1 - v`
    - `"MSB_FIRST_MSW_LAST"` -> `0 if byte_length == 1 else (v ^ 1)` (odd `byte_length > 1` -> `None`)
    - `"MSB_LAST_MSW_FIRST"` -> `0 if byte_length == 1 else ((byte_length - 1 - v) ^ 1)` (odd `byte_length > 1` -> `None`)
  - Returns `None` (fail-safe full unmasked span) if `bool` args, `byte_length <= 0`, `byte_length > 8`, `bit_mask <= 0`, `bit_mask.bit_length() > 8 * byte_length`, odd word-swapped size `> 1`, or unknown endian.
- `_classify_overlap_pair(a: dict[str, Any], b: dict[str, Any], seg_name: str) -> Optional[tuple[ValidationSeverity, str, str]]`:
  - Returns `None` for same-name same-module duplicates, non-overlapping spans, or disjoint `BIT_MASK` footprints (including 1-masked + 1-unmasked where the masked bits do not touch the unmasked span).
  - Writability `_is_writable(sym)`: `CHARACTERISTIC` and `AXIS_PTS` are writable unless `access` in `{"read_only", "READ_ONLY", "NO_CALIBRATION", "OFFLINE_CALIBRATION"}`; `MEASUREMENT` is read-only unless `access` in `{"read_write", "READ_WRITE", "calibratable", "CALIBRATABLE"}`.
  - 8-case exhaustive rubric with concise ASD-STE100 messages:
    1. Both masked & share bits: `WARNING A2L_OVERLAP_BITFIELD_RW` (both writable) else `INFO A2L_BITFIELD_VIEW`.
    2. One masked enclosed inside unmasked & shares bits: `WARNING A2L_OVERLAP_BITFIELD_RW` (both writable) else `INFO A2L_BITFIELD_VIEW`.
    3. Exact span (`a_start == b_start and a_end == b_end`):
       - Same non-empty `symbol_link` -> `INFO A2L_OVERLAP_ALIAS`.
       - Axis ref parent-child in either direction (`b_name in a_axis_pts_refs` or `a_name in b_axis_pts_refs`) -> `INFO A2L_SUBVIEW`.
       - Both read-only -> `INFO A2L_OVERLAP_ALIAS`.
       - Cal/axis + read-only `MEASUREMENT` mirror -> `INFO A2L_OVERLAP_ALIAS`.
       - Otherwise (two writable exact collision) -> `WARNING A2L_OVERLAP_CAL_EXACT`.
    4. Non-exact span:
       - Enclosed in either direction AND (`axis_pts_refs` parent-child OR non-empty `a_link == b_link` OR struct `symbol_link` prefix `child_link.startswith(parent_link + ".")` / `parent_link + "["`) -> `INFO A2L_SUBVIEW`.
       - Both read-only (`not a_rw and not b_rw`) -> `WARNING A2L_OVERLAP_PARTIAL_MEAS`.
       - Any writable partial/nested conflict -> `ERROR A2L_OVERLAP_CONFLICT`.
- `_check_a2l_overlaps(symbols: list[dict[str, Any]], seg_name_by_sym: dict[int, str]) -> list[ValidationIssue]`:
  - Partitions non-virtual, non-zero, known-span symbols by `(module_index, address_extension)`.
  - Deduplicates identical `(name, start, end, raw_mask_key)` within each partition before sweeping to prevent O(N^2) DoS on duplicate clusters.
  - Sorts deterministically by `(start, end, name, section, sym_idx)` and sweeps with `heapq` storing `(end, sort_idx, sym)` (never comparing `dict` objects!).
  - Exits cleanly when `len(issues) >= MAX_AUDIT_ISSUES_PER_KIND` OR pair checks exceed `MAX_OVERLAP_PAIR_CHECKS`.
- `_check_a2l_segments_and_metadata(a2l_data: dict, symbols: list[dict[str, Any]], sections: list[dict]) -> tuple[list[ValidationIssue], dict[int, str]]`:
  - Reads valid segments from `a2l_data.get("memory_segments")` (falling back to a self-contained parser over `sections` if `memory_segments` key is absent — NEVER imports `s19_app.tui`).
  - Per `(module_index, address_extension)` segment overlap sweep: treats `offset in (None, -1)` as no mirror offset; exempts overlapping segments ONLY when both carry valid non-negative int offsets `off_a != off_b`, or one has `offset > 0` and the other is `in (None, -1, 0)`; emits `WARNING A2L_SEGMENT_OVERLAP` (capped at `MAX_AUDIT_ISSUES_PER_KIND`).
  - Per `(module_index, address_extension)` segment lookup precomputes `seg_bases` and `prefix_max_end[i] = max(s_end for s in segs[:i+1])` and scans backward from `bisect_right(seg_bases, sym_start) - 1` while `i >= 0 and prefix_max_end[i] > sym_start`:
    - If a module with >= 1 non-virtual addressed symbol declares zero valid segments -> emits ONE `INFO A2L_NO_MEMORY_SEGMENTS` for that module (zero `A2L_UNMAPPED_ADDR` spam!).
    - Else for each non-virtual non-zero addressed symbol: if any covering segment satisfies `seg_base <= sym_start < sym_end <= seg_end`, records `seg_name_by_sym[sym_idx] = seg_name`; else if any segment satisfies `seg_base <= sym_start < seg_end < sym_end`, emits `ERROR A2L_SEGMENT_OVERFLOW`; else emits `WARNING A2L_UNMAPPED_ADDR`.
  - Checks `size_unknown is True` (non-virtual) -> `WARNING A2L_UNKNOWN_SIZE` carrying `size_reason` (capped at `MAX_AUDIT_ISSUES_PER_KIND`).
  - Checks `a2l_data.get("unresolved_includes")` -> `WARNING A2L_UNRESOLVED_INCLUDE` reading `line` (fallback `line_number`, validated non-bool `int`) and `target`.
  - Checks finite numeric `lower_limit > upper_limit` on `symbols` -> `WARNING A2L_INVERTED_LIMITS`.
  - Checks per-`MODULE` duplicate definitions across `RECORD_LAYOUT`, `COMPU_METHOD`, unified `COMPU_TAB`/`COMPU_VTAB`/`COMPU_VTAB_RANGE`, and `MEMORY_SEGMENT` (from `memory_segments` where `source_section == "MEMORY_SEGMENT"` and `block_name` is non-empty, skipping `MEMORY_LAYOUT` and `IF_DATA`) -> `WARNING A2L_DUPLICATE_DEFINITION`.
- `_collect_group_function_refs(sections: list[dict], known_by_module: dict[int, set[str]], global_known: set[str], unscoped_known: Optional[set[str]] = None) -> list[ValidationIssue]`:
  - Walks `sections` tracking enclosing `module_index` (`-1` outside any `MODULE`).
  - Inside `GROUP` and `FUNCTION`:
    - Scans inline `section["lines"]` for leading `REFERENCE_KEYWORDS` (`REF_CHARACTERISTIC`, `REF_MEASUREMENT`, `DEF_CHARACTERISTIC`, `IN_MEASUREMENT`, `OUT_MEASUREMENT`, `LOC_MEASUREMENT`).
    - Scans nested child sections whose uppercase name is in `REFERENCE_KEYWORDS`, extracting tokens from both `child["meta"]` and `child["lines"]` (whitespace-split preserving brackets for `_HOSTILE_REF_A2L` compatibility while stripping outer quotes only when whole token is quoted).
  - Ignores `NO_INPUT_QUANTITY` and `NO_COMPU_METHOD`; checks case-sensitively against `(known_by_module[mod_idx] | unscoped_known)` (or `global_known` when `mod_idx == -1`), emitting `WARNING A2L_BROKEN_REFERENCE` with `message=f"{section_name} references unknown symbol '{symbol}'."`.
- `validate_a2l_structure(a2l_data: dict, tags: Optional[list[dict]] = None) -> list[ValidationIssue]`:
  - Preserves exact 2-arg signature `(a2l_data, tags=None)`!
  - Walks `sections` once to:
    1. Emit `A2L_UNRECOGNIZED_BLOCK` (skipping `IF_DATA` subtrees).
    2. Collect per-module `BLOB` and `INSTANCE` names into `known_by_module[mod_idx]` (`F-5`).
    3. Backfill `READ_WRITE`/`READ_ONLY`/`CALIBRATION_ACCESS` on `MEASUREMENT`/`CHARACTERISTIC`/`AXIS_PTS` and `SYMBOL_LINK` on `AXIS_PTS` (`F-4`, zero edit to `a2l.py`!).
  - Combines `effective_tags` with `a2l_data.get("axis_pts") or []` (deduping if caller included `AXIS_PTS` in `tags`).
  - Builds `known_by_module` / `global_known` from the union of `effective_tags`, `a2l_data.get("tags") or []`, `a2l_data.get("axis_pts") or []`, `BLOB`/`INSTANCE` sections, and unscoped `declared_spans` (`F-5`, `F-6`).
  - Emits `ERROR A2L_INVALID_ADDRESS` ONLY for non-None invalid addresses (`bool`, non-int, `< 0`, `>= 2**64` — NEVER for `address is None`, preserving `AT-036a`!).
  - Emits `INFO A2L_ZERO_ADDRESS` (capped at `MAX_AUDIT_ISSUES_PER_KIND`) for non-virtual symbols with effective/raw address `== 0`.
  - Case-sensitive per-`MODULE` duplicate detection (`(module_index, exact_name)` -> `ERROR A2L_DUPLICATE_SYMBOL`, `R-VAL.31`).
  - Calls `_collect_group_function_refs`, `_check_a2l_segments_and_metadata`, and `_check_a2l_overlaps`.

## 3. `s19_app/validation/engine.py` (`R-VH-023`, `R-VH-024`)

- `_span_first_overlap(start: int, length: int, sorted_overlaps: list[int]) -> Optional[int]`:
  - Uses `bisect_left(sorted_overlaps, start)` in O(log M): returns `sorted_overlaps[idx]` if `idx < len(sorted_overlaps)` and `sorted_overlaps[idx] < start + max(1, length)`, else `None`.
- `firmware_findings_to_issues(findings: Sequence[Mapping[str, Any]], artifact: str = "s19", *, cap_per_severity: int = 500) -> list[ValidationIssue]`:
  - Normalizes `sev_key = str(entry.get("severity") or "").strip().upper()` (`"ERROR"` -> `ERROR`, `"WARNING"` -> `WARNING`, `"INFO"` -> `INFO`, defaulting unrecognized non-empty to `WARNING`).
  - Validates `line_number` and `address` as `isinstance(v, int) and not isinstance(v, bool)`.
  - Forwards stringified `details` dict entries when present, and caps each severity tier at `cap_per_severity`.
- `validate_artifact_consistency(mac_records, a2l_tags, a2l_data, s19_ranges, overlapped_addresses=None, alias_policy="warn", *, identical_overlapped_addresses=None, firmware_findings=None, firmware_artifact="s19") -> ValidationReport`:
  - Coerces `overlap_set = set(overlapped_addresses) if overlapped_addresses else set()` (accepting `list` or `set`, `F-10`).
  - Sorts `overlap_set` via `list(_sorted_in_slices(overlap_set))` (NEVER bare `sorted(overlap_set)` — respects `SORT_SLICE = 4096` spy!).
  - If `firmware_findings`: prepends `firmware_findings_to_issues(firmware_findings, artifact=firmware_artifact)`.
  - For each A2L tag with valid non-bool integer address:
    - `eff_addr` = valid non-bool int `effective_address` if present else `addr`.
    - `span` = valid positive non-bool int `asam_length` if present else valid positive non-bool int `length` else `1`.
    - If `tag.get("virtual") is True`: skip `CROSS_A2L_S19_OUT_OF_RANGE` and `CROSS_A2L_S19_OVERLAP_AMBIGUOUS`.
    - Else if `eff_addr == 0`: if `range_in_sorted_ranges(eff_addr, span, range_index)`, increment `metrics.a2l_in_s19 += 1` (preserving 100% coverage on `firmware.a2l`'s `boot` segment, `F-10`); skip out-of-range and overlap warnings.
    - Else:
      - `is_ram = str(tag.get("memory_region") or "").strip().lower() == "ram"`.
      - If `range_in_sorted_ranges(eff_addr, span, range_index)`: `metrics.a2l_in_s19 += 1`; elif not `is_ram`: emit `WARNING CROSS_A2L_S19_OUT_OF_RANGE`.
      - `hit_addr = _span_first_overlap(eff_addr, span, sorted_overlaps)`: if `hit_addr is not None`: emit `WARNING CROSS_A2L_S19_OVERLAP_AMBIGUOUS` with `address=hit_addr` and `message=f"A2L symbol '{name or '?'}' points to overlapped S19 address 0x{hit_addr:08X}."`.
  - Preserves exact `CoverageMetrics` fields and `TestEngineDeterminism`.

## 4. `s19_app/tui/app/mac_view.py` (`R-VH-024`)

- `S19TuiApp._compute_mac_view_payload(self, loaded: Optional[LoadedFile], a2l_data: Optional[dict], a2l_enriched_tags: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]`:
  - Imports `firmware_findings_to_issues` from `...validation.engine`; keeps `S19File` bare and uses `deps.IntelHexFile` (`test_deps_seam_law.py`).
  - When `primary_file is not None` and `primary_file.file_type in {"s19", "hex"}`:
    - Loads `loader = S19File(str(primary_file.path))` for `"s19"` or `loader = deps.IntelHexFile(str(primary_file.path))` for `"hex"`.
    - Extracts `conflict_overlaps = set(loader.get_conflict_overlap_addresses())` (fallback `set(loader.get_overlap_addresses())`).
    - Extracts `fw_issues = firmware_findings_to_issues(loader.get_validation_findings(), artifact=primary_file.file_type)`.
    - Normalizes HLR-154 integrity codes on `fw_issues`: `S19_NO_TERMINATOR -> S19-NO-TERMINATOR`, `S19_COUNT_MISMATCH -> S19-COUNT-MISMATCH`, `HEX_NO_EOF -> HEX-NO-EOF`.
  - Passes `overlapped_addresses=conflict_overlaps` into `build_validation_report(...)`.
  - Merges `fw_issues`, adds `_INTEGRITY_NOTICE_CODES` entries from `loaded.errors` ONLY for codes not already covered (`S19-AFTER-TERMINATOR` covered by `S19_TRAILING_RECORDS`/`S19_TRAILING_DATA`; `HEX-AFTER-EOF` covered by `HEX_TRAILING_RECORDS`/`HEX_TRAILING_DATA`; exact match for others), deduplicates via `self._deduplicate_issues(...)`, and updates `report.issues = issues` when `report is not None`.
