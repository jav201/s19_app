# s19_app validation hardening — increment 4 graph

## Nodes

_scrub_issue_message
req: R-VH-020
in: str message, int max_length=500
out: str cleaned
func: strips 7-bit and 8-bit ANSI CSI, OSC, DCS, APC, PM, SOS, ESC sequences, C0, DEL, C1, Unicode LS/PS, and bidi controls idempotently within max_length ending with truncation marker
examples: (T-1) `'\x1b]0;title\x07\x9b31m\u202eSYM\u2028OK'` -> `'SYMOK'`; (T-2) `'x' * 501` -> 500-char string ending `'…[truncated]'`
module: s19_app/validation/model.py

_bitmask_byte_bits
req: R-VH-021
in: int address, int byte_length, str endian, int bit_mask
out: Optional[dict] bits_by_address
func: maps scalar BIT_MASK bits onto ECU byte addresses across all four ASAP2 1.7 byte orders returning None fail-safe on invalid masks or odd word-swapped sizes
examples: (T-3) `_bitmask_byte_bits(0x1000, 4, 'MSB_FIRST_MSW_LAST', 0x000000FF)` -> `{0x1001: 0xFF}`; (T-4) `_bitmask_byte_bits(0x1000, 1, 'MSB_LAST', 0x100)` -> `None`
module: s19_app/validation/rules.py

_classify_overlap_pair
req: R-VH-021
in: dict a, dict b, str seg_name
out: Optional[tuple] classification
func: classifies two same-scope overlapping symbols into None for disjoint bitmasks or same-name duplicates, or one of seven 4-tier ASD-STE100 overlap findings
examples: (T-5) disjoint UWORD BIT_MASK `0x000F` and `0x00F0` at 0x1000 -> `None`; (T-6) writable UWORD at 0x1000 overlapping writable UBYTE at 0x1001 -> `(ERROR, 'A2L_OVERLAP_CONFLICT', ...)`
module: s19_app/validation/rules.py

_check_a2l_overlaps
req: R-VH-021
in: list symbols, dict seg_name_by_sym
out: list issues
func: runs deterministic O(N log N) sweep-line overlap detection partitioned by (module_index, address_extension) capped per category
examples: (T-7) two writable symbols at 0x1000 in modules 0 and 1 -> `[]`; (T-8) two symbols at 0x1000 in same module with partial overlap -> `[ValidationIssue(code='A2L_OVERLAP_CONFLICT', ...)]`
module: s19_app/validation/rules.py

_check_a2l_segments_and_metadata
req: R-VH-022
in: dict a2l_data, list symbols, list sections
out: tuple issues_and_seg_map
func: validates per-module memory segments (NO_MEMORY_SEGMENTS, UNMAPPED_ADDR, SEGMENT_OVERFLOW, SEGMENT_OVERLAP), UNKNOWN_SIZE, UNRESOLVED_INCLUDE, INVERTED_LIMITS, and DUPLICATE_DEFINITION
examples: (T-9) module with 3 addressed tags and 0 segments -> single `INFO A2L_NO_MEMORY_SEGMENTS` and zero `A2L_UNMAPPED_ADDR`; (T-10) 4-byte tag at 0x1FFE in segment `[0x1000, 0x2000)` -> `ERROR A2L_SEGMENT_OVERFLOW`
module: s19_app/validation/rules.py

_collect_group_function_refs
req: R-VAL.33
in: list sections, dict known_by_module, set global_known
out: list issues
func: scans inline lines and nested child REF/DEF/IN/OUT/LOC blocks inside GROUP and FUNCTION resolving case-sensitively per module against MEASUREMENT, CHARACTERISTIC, AXIS_PTS, BLOB, and INSTANCE names
examples: (T-11) `GROUP` with child `/begin REF_CHARACTERISTIC AX_1 MISSING_C /end REF_CHARACTERISTIC` where `AX_1` is an `AXIS_PTS` -> emits `A2L_BROKEN_REFERENCE` only for `MISSING_C`
module: s19_app/validation/rules.py

validate_a2l_structure
req: R-VH-021, R-VH-022, R-VAL.31, R-VAL.33
in: dict a2l_data, Optional[list] tags=None
out: list issues
func: orchestrates full 4-tier A2L structural, case-sensitive per-module duplicate, zero-address, reference, segment, metadata, and overlap validation
examples: (T-12) `RPM` and `rpm` in same module -> zero `A2L_DUPLICATE_SYMBOL`; (T-13) two `RPM` in same module -> one `ERROR A2L_DUPLICATE_SYMBOL`; (T-14) non-virtual tag at `0x0` -> `INFO A2L_ZERO_ADDRESS`
module: s19_app/validation/rules.py

_span_first_overlap
req: R-VH-023
in: int start, int length, list sorted_overlaps
out: Optional[int] hit_address
func: finds the first overlapped byte address inside `[start, start + max(1, length))` in O(log M) via binary search
examples: (T-15) `_span_first_overlap(0x1000, 8, [0x0FFF, 0x1004, 0x2000])` -> `0x1004`; (T-16) `_span_first_overlap(0x1000, 4, [0x1004])` -> `None`
module: s19_app/validation/engine.py

firmware_findings_to_issues
req: R-VH-024
in: Sequence findings, str artifact='s19', int cap_per_severity=500
out: list issues
func: converts hardened S19File and IntelHexFile get_validation_findings dicts into bounded severity-preserving ValidationIssue entries
examples: (T-17) 1 ERROR + 1 WARNING + 1 INFO finding dict -> 3 ValidationIssue records with matching severity, code, line_number, address, and scrubbed message
module: s19_app/validation/engine.py

validate_artifact_consistency
req: R-VH-023, R-VH-024
in: list mac_records, list a2l_tags, Optional[dict] a2l_data, list s19_ranges, Optional[set] overlapped_addresses=None, str alias_policy='warn', Optional[set] identical_overlapped_addresses=None, Optional[Sequence] firmware_findings=None, str firmware_artifact='s19'
out: ValidationReport report
func: validates cross-artifact consistency with Flash-vs-RAM range filtering, full-span O(log M) overlap checking, identical-overlap separation, and optional firmware finding forwarding
examples: (T-18) RAM MEASUREMENT outside S19 -> zero `CROSS_A2L_S19_OUT_OF_RANGE`; (T-19) 4-byte FLASH CHARACTERISTIC at 0x1000 with overlap at 0x1002 -> `CROSS_A2L_S19_OVERLAP_AMBIGUOUS` with `address=0x1002`
module: s19_app/validation/engine.py

S19TuiApp._compute_mac_view_payload
req: R-VH-024
in: list records, Optional[LoadedFile] loaded, Optional[LoadedFile] primary_file, Optional[dict] a2l_data, Optional[list] a2l_enriched_tags
out: dict payload
func: computes MAC and Issues view payload wiring S19File and deps.IntelHexFile conflict overlaps and per-line validation findings with deduplication and integrity-notice fallback
examples: (T-20) primary Intel HEX file with bad checksum and conflicting overlap -> Issues payload contains HEX checksum ERROR, HEX_OVERLAP_CONFLICT ERROR, and CROSS_A2L_S19_OVERLAP_AMBIGUOUS
module: s19_app/tui/app/mac_view.py
