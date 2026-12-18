# Requirements, s19_app validation hardening, increment 4

## User stories

**US-VH5.** As an automotive calibration engineer validating A2L integrity in `s19_app`, I want the A2L validator to apply the ratified 4-tier overlap, address, segment, duplicate, reference, and orphan policy with concise ASD-STE100 messages, so that packed bitfields and intentional aliases produce zero false alarms while real hazards stand out clearly.

**US-VH6.** As an automotive calibration engineer running cross-artifact consistency checks across A2L, MAC, S19, and Intel HEX in `s19_app`, I want Flash-vs-RAM range filtering, full-span S19 and HEX overlap detection, and per-line parse and checksum error reporting in the Issues view, so that every real discrepancy surfaces cleanly without RAM measurement false positives.

## Requirements

### R-VH-020 Extended ANSI, OSC, DCS, C1, bidi, and separator scrubbing on ValidationIssue messages

- **Story:** US-VH5
- **Statement:** When creating a `ValidationIssue` or scrubbing an issue message, the system shall strip 7-bit and 8-bit ANSI CSI, OSC, DCS, APC, PM, SOS, and bare ESC sequences, ASCII C0 and DEL control characters, C1 controls (`U+0080` to `U+009F`), Unicode line and paragraph separators (`U+2028`, `U+2029`), and bidirectional override and isolate controls (`U+061C`, `U+200E` to `U+200F`, `U+202A` to `U+202E`, `U+2066` to `U+2069`) idempotently, preserving the 500-character truncation cap with `…[truncated]` and unchanged benign ASCII text.
- **Pass threshold:** 6/6 csi-osc-dcs-8bit-csi-stripped, c0-del-c1-stripped, unicode-ls-ps-and-bidi-controls-stripped, truncation-at-500-chars-with-ellipsis-preserved, idempotent-scrubbing, and benign-ascii-unchanged cases
- **Negative control:** a mutant that strips only 7-bit CSI and ASCII C0 controls leaving OSC or bidi override controls intact

### R-VH-021 Four-tier A2L overlap classification with byte-order-aware disjoint BIT_MASK exemption

- **Story:** US-VH5
- **Statement:** When validating A2L symbol occupancy across `MEASUREMENT`, `CHARACTERISTIC`, and `AXIS_PTS` records per `(module_index, address_extension)`, the system shall exempt virtual symbols, `address == 0` symbols (emitting `INFO` `A2L_ZERO_ADDRESS`), invalid addresses, and unknown-size symbols (`size_unknown=True`), exempt disjoint `BIT_MASK` pairs across all four ASAP2 1.7 byte orders (`MSB_LAST`, `MSB_FIRST`, `MSB_FIRST_MSW_LAST`, `MSB_LAST_MSW_FIRST`) failing closed on malformed masks or odd multi-byte word-swapped spans, classify overlapping spans exhaustively into `A2L_BITFIELD_VIEW` (`INFO`), `A2L_OVERLAP_BITFIELD_RW` (`WARNING`), `A2L_OVERLAP_ALIAS` (`INFO`), `A2L_SUBVIEW` (`INFO`), `A2L_OVERLAP_CAL_EXACT` (`WARNING`), `A2L_OVERLAP_PARTIAL_MEAS` (`WARNING`), and `A2L_OVERLAP_CONFLICT` (`ERROR`) with ASD-STE100 messages naming both symbols, hex spans, overlap byte count, and segment, and cap overlap findings deterministically.
- **Pass threshold:** 9/9 disjoint-bitmask-all-four-byte-orders-clean, shared-bitmask-rw-warning-vs-ro-info, exact-alias-symbol-link-and-ro-and-cal-meas-mirror-info, exact-two-writable-warning, subview-axis-ref-and-struct-link-info, partial-ro-meas-warning-vs-writable-partial-error, virtual-and-zero-addr-and-unknown-size-exempt-from-overlaps, distinct-module-and-extension-isolated, and overlap-findings-capped-deterministically cases
- **Negative control:** a mutant that ignores `BIT_MASK` disjointness on big-endian or word-swapped bitfields or emits `A2L_OVERLAP_CONFLICT` for two symbols at `address == 0`

### R-VH-022 A2L memory segment, unknown-size, unresolved-include, inverted-limit, and duplicate-definition validation

- **Story:** US-VH5
- **Statement:** When validating A2L memory segments and metadata per module, the system shall emit one `INFO` `A2L_NO_MEMORY_SEGMENTS` notice for a module with addressed non-virtual symbols declaring zero valid segments rather than per-symbol unmapped warnings, emit `WARNING` `A2L_UNMAPPED_ADDR` for symbols outside declared same-scope segments, emit `ERROR` `A2L_SEGMENT_OVERFLOW` for symbols straddling a segment end boundary, emit `WARNING` `A2L_SEGMENT_OVERLAP` for overlapping same-scope segments lacking distinct mirror offsets, emit `WARNING` `A2L_UNKNOWN_SIZE` carrying `size_reason` for non-virtual unknown-size symbols, emit `WARNING` `A2L_UNRESOLVED_INCLUDE` for each unresolved `/include` directive, emit `WARNING` `A2L_INVERTED_LIMITS` for symbols whose finite numeric `lower_limit` exceeds `upper_limit`, and emit `WARNING` `A2L_DUPLICATE_DEFINITION` for duplicate `RECORD_LAYOUT`, `COMPU_METHOD`, conversion-table, or `MEMORY_SEGMENT` names within the same module.
- **Pass threshold:** 8/8 zero-segments-single-info-no-unmapped-spam, unmapped-addr-warning-with-declared-segments, segment-overflow-error-on-straddle, segment-overlap-warning-exempting-distinct-mirror-offsets, unknown-size-warning-with-reason, unresolved-include-warning-with-line-and-target, inverted-limits-warning, and duplicate-definition-per-module-warning cases
- **Negative control:** a mutant that emits per-symbol `A2L_UNMAPPED_ADDR` warnings for a module declaring zero memory segments or fails to emit `A2L_SEGMENT_OVERFLOW` on a straddling symbol

### R-VAL.31 Case-sensitive per-module A2L duplicate symbol detection

- **Story:** US-VH5
- **Statement:** When two or more A2L symbols (`MEASUREMENT`, `CHARACTERISTIC`, or `AXIS_PTS`) in the same `MODULE` declare the exact same case-sensitive name, the system shall emit one `ERROR` issue `A2L_DUPLICATE_SYMBOL` naming that symbol without raising duplicate errors for identifiers differing by letter case or belonging to separate `MODULE` blocks.
- **Pass threshold:** 4/4 same-module-exact-duplicate-emits-error, same-module-different-case-no-duplicate-error, cross-module-same-name-no-duplicate-error, and axis-pts-same-name-duplicate-emits-error cases
- **Negative control:** a mutant that lowercases symbol names before checking duplicates or ignores `module_index` boundaries

### R-VAL.33 Inline and child-block GROUP and FUNCTION reference validation covering AXIS_PTS, BLOB, and INSTANCE

- **Story:** US-VH5
- **Statement:** When validating `GROUP` and `FUNCTION` symbol references across inline lines and nested child blocks (`REF_CHARACTERISTIC`, `REF_MEASUREMENT`, `DEF_CHARACTERISTIC`, `IN_MEASUREMENT`, `OUT_MEASUREMENT`, `LOC_MEASUREMENT`), the system shall resolve references case-sensitively against per-module known `MEASUREMENT`, `CHARACTERISTIC`, `AXIS_PTS`, `BLOB`, and `INSTANCE` names ignoring `NO_INPUT_QUANTITY` and `NO_COMPU_METHOD`, and emit `WARNING` `A2L_BROKEN_REFERENCE` for each unresolved reference name.
- **Pass threshold:** 5/5 inline-broken-ref-warning-preserved, child-block-broken-ref-detected-including-meta, axis-pts-blob-instance-refs-accepted-without-false-positive, case-sensitive-and-module-scoped-resolution, and no-input-quantity-sentinel-ignored cases
- **Negative control:** a mutant that scans only inline `section["lines"]` ignoring nested `/begin REF_MEASUREMENT` child blocks or excludes `AXIS_PTS`/`BLOB`/`INSTANCE` from known symbols

### R-VH-023 Flash-vs-RAM cross-artifact range filtering and full-span S19 and HEX overlap detection

- **Story:** US-VH6
- **Statement:** When cross-checking A2L tags against firmware image ranges and overlap addresses, the system shall exempt `virtual=True` tags, `address == 0` tags, and tags classified as `"ram"` from `CROSS_A2L_S19_OUT_OF_RANGE` keeping `"flash"` and `"unknown"` tags checked, inspect every byte of each non-virtual non-zero tag's full span `[effective_address, effective_address + span)` against `overlapped_addresses` via binary search rather than only byte 0, report the exact first overlapped byte address in `CROSS_A2L_S19_OVERLAP_AMBIGUOUS`, and accept optional `identical_overlapped_addresses` without escalating identical-only overwrites into conflict overlap issues.
- **Pass threshold:** 6/6 ram-and-virtual-and-zero-addr-skip-out-of-range, flash-and-unknown-out-of-range-warning-preserved, multi-byte-span-mid-byte-overlap-detected-with-exact-hit-addr, calibration-offset-effective-address-checked, identical-overlaps-do-not-trigger-conflict-overlap-issue, and empty-and-coverage-metrics-contracts-preserved cases
- **Negative control:** a mutant that checks only `addr in overlap_set` missing a mid-span overlap byte or emits `CROSS_A2L_S19_OUT_OF_RANGE` for a RAM `MEASUREMENT`

### R-VH-024 Per-line S19 and Intel HEX validation finding forwarding into ValidationReport and TUI Issues pipeline

- **Story:** US-VH6
- **Statement:** When building validation reports or computing the TUI Issues payload for an S19 or Intel HEX primary image, the system shall convert hardened `S19File` and `IntelHexFile` validation finding entries into bounded severity-preserving `ValidationIssue` records (`ERROR`, `WARNING`, `INFO`) carrying code, line number, address, and sanitized ASD-STE100 message, pass conflicting-byte overlap addresses rather than identical overwrites from both S19 and Intel HEX loaders into cross-artifact overlap checks using `deps.IntelHexFile`, and retain `_INTEGRITY_NOTICE_CODES` fallback on loader inspection errors.
- **Pass threshold:** 6/6 firmware-findings-to-issues-maps-all-three-tiers-and-caps-per-tier, validate-artifact-consistency-forwards-firmware-findings, mac-view-s19-forwards-parse-crc-conflict-identical-and-info-findings, mac-view-hex-wires-conflict-overlaps-and-findings-via-deps, identical-only-hex-overlap-not-passed-as-conflict-overlap, and loader-exception-preserves-integrity-notice-fallback cases
- **Negative control:** a mutant that skips Intel HEX primary files in `mac_view` or drops `S19File`/`IntelHexFile` `get_validation_findings()` from the TUI Issues list

## Slice

| Function | File | Requirements |
|---|---|---|
| _scrub_issue_message | s19_app/validation/model.py | R-VH-020 |
| _bitmask_byte_bits | s19_app/validation/rules.py | R-VH-021 |
| _classify_overlap_pair | s19_app/validation/rules.py | R-VH-021 |
| _check_a2l_overlaps | s19_app/validation/rules.py | R-VH-021 |
| _check_a2l_segments_and_metadata | s19_app/validation/rules.py | R-VH-022 |
| _collect_group_function_refs | s19_app/validation/rules.py | R-VAL.33 |
| validate_a2l_structure | s19_app/validation/rules.py | R-VH-021, R-VH-022, R-VAL.31, R-VAL.33 |
| _span_first_overlap | s19_app/validation/engine.py | R-VH-023 |
| firmware_findings_to_issues | s19_app/validation/engine.py | R-VH-024 |
| validate_artifact_consistency | s19_app/validation/engine.py | R-VH-023, R-VH-024 |
| S19TuiApp._compute_mac_view_payload | s19_app/tui/app/mac_view.py | R-VH-024 |
