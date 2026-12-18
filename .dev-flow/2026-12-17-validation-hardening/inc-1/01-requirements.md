# Requirements, s19_app validation hardening, increment 1

## User stories

**US-VH1.** As an embedded calibration engineer, I want Motorola S-Record and Intel HEX parsers to enforce strict hex, checksum, address-space, wrap-around, payload, and terminator rules without mutating memory on corrupt records, so that malformed firmware files never pass validation silently.

**US-VH2.** As an embedded calibration engineer, I want S19 and Intel HEX validation and CLI verification to separate conflicting-byte overwrites (ERROR) from identical-byte overwrites (WARNING with ASD-STE100 address, byte, and line details) and non-monotonic ordering (INFO), so that engineering decisions are informed without false alarms.

## Requirements

### R-VH-001 Strict ASCII hexadecimal, payload, and address-ceiling S-record parsing

- **Story:** US-VH1
- **Statement:** If an S-record line contains non-hexadecimal characters including signs, spaces, underscores, hex prefixes, or non-ASCII digits in any hex field, carries non-ASCII whitespace or control characters around the record, lacks the S prefix, has fewer than 4 characters, uses an unsupported record type, fails length-versus-count checks, has a byte count smaller than its address width plus 1, carries non-empty data bytes in an S5, S6, S7, S8, or S9 record, or has an S1, S2, or S3 data span exceeding its 16-bit, 24-bit, or 32-bit address ceiling, then the system shall reject the line with a bounded sanitized diagnostic free of terminal escape and bidi control sequences without creating a record or mutating memory.
- **Pass threshold:** 10/10 signed-hex-rejected, space-or-underscore-or-unicode-hex-rejected, unsupported-s4-rejected, length-mismatch-rejected, short-count-rejected, s5-s6-payload-rejected, s7-s8-s9-payload-rejected, s1-s2-s3-address-overflow-rejected, hostile-ansi-bidi-oversized-line-sanitized-and-capped, and clean-valid-s1-s2-s3-accepted cases
- **Negative control:** a mutant that accepts signed negative hex tokens or permits non-empty data payloads on S7 or S5 records

### R-VH-002 S-record BOM, non-UTF-8 resilience, and corrupt-checksum memory protection

- **Story:** US-VH1
- **Statement:** When loading an S-record file with optional leading UTF-8 BOM, CR, LF, or CRLF line endings, non-UTF-8 bytes, or records failing one's-complement checksum verification, the system shall strip a leading UTF-8 BOM before line splitting, record a per-line diagnostic on invalid UTF-8 bytes before the terminator without aborting the load, prevent invalid-checksum records from entering validated memory, overwriting valid bytes, triggering termination, or updating S5 or S6 counts, and keep last-writer-wins agreement across memory map, record lookup, and word reads.
- **Pass threshold:** 7/7 utf8-bom-stripped, cr-lf-crlf-equivalence, non-utf8-before-terminator-recorded, bad-checksum-excluded-from-validated-memory, bad-checksum-never-overwrites-valid-byte, bad-checksum-terminator-or-count-ignored, and last-writer-wins-record-and-word-lookup cases
- **Negative control:** a mutant that lets a bad-checksum S3 record overwrite a valid byte in validated memory or uses first-writer-wins in record lookup

### R-VH-003 S-record empty-file, count, multiple-count, and post-terminator integrity classification

- **Story:** US-VH1
- **Statement:** When finalizing an S-record file load, the system shall attach error integrity notices for empty or BOM-only files, missing S7, S8, or S9 terminators, and S5 or S6 count mismatches within representable width, record an informational S19_S5_OVERFLOW_UNVERIFIABLE notice for S5 with more than 65535 data records, record a warning S19_MULTIPLE_COUNT_RECORDS notice for multiple valid S5 or S6 records, count parsed data records plus damaged S1, S2, or S3 lines without counting unrelated non-record garbage, and classify trailing non-empty lines after the first valid terminator as error trailing records for S0-through-S9-prefixed lines (after optional leading UTF-8 BOM) or warning trailing padding for raw non-record bytes preserving the S19-AFTER-TERMINATOR notice text.
- **Pass threshold:** 7/7 empty-and-bom-only-file-error, missing-terminator-error, s5-and-s6-count-mismatch-error, s5-above-65535-info-unverifiable, multiple-s5-or-s6-warning, trailing-s0-to-s9-records-error-vs-raw-padding-warning, and damaged-data-tally-without-garbage-inflation cases
- **Negative control:** a mutant that skips warning on multiple S5 records or classifies raw non-record trailing padding identically to concatenated S-records

### R-VH-004 Strict Intel HEX parsing, control-record length checks, and corrupt-checksum protection

- **Story:** US-VH1
- **Statement:** If an Intel HEX line before EOF contains invalid UTF-8 bytes, lacks the colon prefix, has fewer than 11 characters, contains non-hexadecimal characters including signs, spaces, underscores, hex prefixes, or non-ASCII digits, fails length-versus-count checks, uses an unsupported record type outside 00 through 05, carries a wrong data byte count for type 01, 02, 03, 04, or 05, or fails two's-complement checksum verification, then the system shall record a bounded sanitized per-line diagnostic, mark any constructed invalid-length or bad-checksum record invalid, and prevent corrupt or malformed records from entering validated memory, overwriting valid bytes, synthesizing addresses above 32 bits, or triggering EOF.
- **Pass threshold:** 9/9 signed-or-spaced-hex-rejected, short-or-missing-colon-rejected, unsupported-type-marked-invalid, type-01-nonzero-len-rejected, type-02-04-bad-len-marked-invalid, type-03-05-bad-len-marked-invalid, bad-checksum-excluded-from-validated-memory, bad-checksum-never-overwrites-valid-byte, and bad-checksum-eof-ignored cases
- **Negative control:** a mutant that accepts signed hex characters in Intel HEX fields or leaves type 01 records with non-empty data payloads marked valid

### R-HEX.10 Invalid Intel HEX address-base record isolation

- **Story:** US-VH1
- **Statement:** If an Intel HEX type 02 or type 04 address-base record fails checksum verification or payload length validation, then the system shall keep the previous extended address base unchanged without applying the corrupt record.
- **Pass threshold:** 3/3 bad-checksum-type-04-keeps-base, bad-checksum-type-02-keeps-base, and wrong-length-type-02-04-keeps-base cases
- **Negative control:** a mutant that applies a bad-checksum type 04 extended linear address record to subsequent data records

### R-VH-005 Intel HEX BOM, 64 KiB and 20-bit wrapping, control-address warnings, and EOF classification

- **Story:** US-VH1
- **Statement:** When loading an Intel HEX file with optional leading UTF-8 BOM, CR, LF, or CRLF line endings, type 00 data records crossing a 64 KiB or 20-bit extended-segment boundary, non-zero address fields on control records 01 through 05, or missing or post-EOF lines, the system shall strip a leading UTF-8 BOM before line splitting, wrap type 00 byte addresses modulo 65536 within the active base and modulo 1048576 under extended segment addressing without synthesizing 33-bit addresses recording a HEX_64K_WRAP or HEX_20BIT_WRAP warning, record a HEX_NONZERO_CTRL_ADDR warning for non-zero control addresses, record error integrity notices for empty or BOM-only files and missing EOF, and classify post-EOF lines as error trailing records for colon-prefixed lines (after optional leading UTF-8 BOM) or warning trailing padding for raw non-record bytes preserving the HEX-AFTER-EOF notice text.
- **Pass threshold:** 8/8 utf8-bom-stripped, linear-64k-wrap-no-33bit-and-warning, segment-64k-and-20bit-wrap-and-warning, nonzero-control-address-warning, empty-and-bom-only-file-error, missing-eof-error, trailing-hex-records-error-vs-raw-padding-warning, and cr-lf-crlf-equivalence cases
- **Negative control:** a mutant that writes addresses at or above 4294967296 across a 64 KiB boundary instead of wrapping modulo 65536

### R-VH-006 Conflicting-byte ERROR versus identical-byte WARNING overlap classification in S19 and Intel HEX

- **Story:** US-VH2
- **Statement:** When two or more valid data records in an S-record or Intel HEX file write to the same memory address, the system shall classify addresses with disagreeing valid byte values as ERROR conflicts (`S19_OVERLAP_CONFLICT` or `HEX_OVERLAP_CONFLICT`) and addresses with identical valid byte values as WARNING duplicates (`S19_OVERLAP_IDENTICAL` or `HEX_OVERLAP_IDENTICAL`), expose sorted overlap address lists and ASD-STE100 overlap detail entries citing exact hex address, byte values, 1-based line numbers, and record types on both loaders across more than 16 writers targeting one address, and emit bounded structured log entries for engineering triage.
- **Pass threshold:** 7/7 s19-conflict-error-with-details, s19-identical-warning-with-details-and-log, hex-conflict-error-with-details, hex-identical-warning-with-details-and-log, mixed-conflict-and-identical-separated, writer-17-conflict-after-16-identical-classified-conflict, and bad-checksum-record-excluded-from-valid-overlaps cases
- **Negative control:** a mutant that classifies identical-byte overwrites as ERROR conflicts or returns empty overlap details for Intel HEX overlaps

### R-VH-007 Informational non-monotonic record ordering excluding zero-length records

- **Story:** US-VH2
- **Statement:** When a non-empty valid data record in an S-record or Intel HEX file starts at a lower resolved address than the previous non-empty valid data record, the system shall report the out-of-order record with its exact 1-based file line number, current address, and previous address as an INFO finding (`S19_NON_MONOTONIC` or `HEX_NON_MONOTONIC`) without emitting an error or flagging zero-length data records.
- **Pass threshold:** 5/5 s19-non-monotonic-exact-line-number, hex-non-monotonic-exact-line-number, zero-length-s19-and-hex-data-exempt, monotonic-clean-zero-findings, and non-monotonic-does-not-populate-errors cases
- **Negative control:** a mutant that flags zero-length data records as out of order or reports record indices instead of 1-based file line numbers

### R-VH-008 Complete file validation verdict with optional strict warning gating

- **Story:** US-VH2
- **Statement:** When evaluating overall validity of a loaded S-record or Intel HEX file, the system shall return false on zero records, any invalid record, any error-tier load error, or any conflicting-byte overlap, return true on clean, informational, or non-strict warning results, and return false under strict mode on any warning finding.
- **Pass threshold:** 6/6 clean-and-info-only-true, empty-and-missing-terminator-false, parse-error-or-bad-checksum-false, conflict-overlap-false, identical-overlap-true-default-false-strict, and hex-validate-all-parity cases
- **Negative control:** a mutant that returns true from file validation on an empty file or a file carrying parse errors

### R-VH-009 CLI verify exit codes, strict gating, Intel HEX support, and ASD-STE100 diagnostics

- **Story:** US-VH2
- **Statement:** When the standalone CLI verification command runs on an S-record, Intel HEX, non-regular, or unreadable file with or without the strict flag, the system shall verify regular-file status non-blockingly across all extensions, report non-duplicated exact error, warning, and info counts with bounded sanitized ASD-STE100 stdout and stderr output free of terminal escape, bidi, and markup injection covering load errors, invalid checksums, conflicting-byte overlaps, identical-byte overwrite warnings with exact hex address, byte value, and 1-based line details, and informational non-monotonic notices, exit with code 1 on any error or non-regular read failure, exit with code 3 under strict mode on warnings with zero errors, and exit with code 0 on clean or informational-only files.
- **Pass threshold:** 9/9 clean-and-info-only-exit-0, parse-error-or-bad-checksum-exit-1-no-double-count, conflict-overlap-exit-1, identical-overlap-default-exit-0-with-ste100-details, identical-overlap-strict-exit-3, hex-file-verify-parity, missing-terminator-or-empty-exit-1, hostile-ansi-bidi-markup-stderr-and-capped-stdout-sanitized, and unreadable-or-non-regular-fifo-oserror-exit-1 cases
- **Negative control:** a mutant that returns exit code 0 from CLI verify on a file with syntax errors, missing terminator, or conflicting-byte overlaps

## Slice

| Function | File | Requirements |
|---|---|---|
| sanitize_diagnostic_text | s19_app/core.py | R-VH-001, R-VH-004, R-VH-009 |
| _compute_overlap_state | s19_app/core.py | R-VH-006 |
| SRecord.__init__ | s19_app/core.py | R-VH-001 |
| S19File._load | s19_app/core.py | R-VH-001, R-VH-002, R-VH-003, R-VH-006, R-VH-007 |
| S19File.get_memory_map | s19_app/core.py | R-VH-002 |
| S19File.get_validated_memory_map | s19_app/core.py | R-VH-002 |
| S19File.get_record_for_address | s19_app/core.py | R-VH-002 |
| S19File.set_bytes_at | s19_app/core.py | R-VH-002, R-VH-006 |
| S19File.set_string_at | s19_app/core.py | R-VH-002, R-VH-006 |
| S19File.get_overlap_details | s19_app/core.py | R-VH-006 |
| S19File.get_conflict_overlap_addresses | s19_app/core.py | R-VH-006 |
| S19File.get_identical_overlap_addresses | s19_app/core.py | R-VH-006 |
| S19File.get_overlap_addresses | s19_app/core.py | R-VH-006 |
| S19File.get_out_of_order_records | s19_app/core.py | R-VH-007 |
| S19File.get_warnings | s19_app/core.py | R-VH-003, R-VH-006, R-VH-008 |
| S19File.get_info_notices | s19_app/core.py | R-VH-003, R-VH-007 |
| S19File.get_validation_findings | s19_app/core.py | R-VH-006, R-VH-007, R-VH-008, R-VH-009 |
| S19File.validate_all | s19_app/core.py | R-VH-008 |
| _resolve_hex_addresses | s19_app/hexfile.py | R-VH-004, R-VH-005 |
| IntelHexFile._load | s19_app/hexfile.py | R-VH-004, R-VH-005, R-VH-006, R-VH-007, R-HEX.10 |
| IntelHexFile.get_validated_memory_map | s19_app/hexfile.py | R-VH-004 |
| IntelHexFile.get_overlap_details | s19_app/hexfile.py | R-VH-006 |
| IntelHexFile.get_conflict_overlap_addresses | s19_app/hexfile.py | R-VH-006 |
| IntelHexFile.get_identical_overlap_addresses | s19_app/hexfile.py | R-VH-006 |
| IntelHexFile.get_overlap_addresses | s19_app/hexfile.py | R-VH-006 |
| IntelHexFile.get_out_of_order_records | s19_app/hexfile.py | R-VH-007 |
| IntelHexFile.get_warnings | s19_app/hexfile.py | R-VH-005, R-VH-006, R-VH-008 |
| IntelHexFile.get_info_notices | s19_app/hexfile.py | R-VH-007 |
| IntelHexFile.get_validation_findings | s19_app/hexfile.py | R-VH-006, R-VH-007, R-VH-008, R-VH-009 |
| IntelHexFile.validate_all | s19_app/hexfile.py | R-VH-008 |
| _load_firmware_for_verify | s19_app/cli.py | R-VH-009 |
| build_parser | s19_app/cli.py | R-VH-009 |
| dispatch | s19_app/cli.py | R-VH-009 |
