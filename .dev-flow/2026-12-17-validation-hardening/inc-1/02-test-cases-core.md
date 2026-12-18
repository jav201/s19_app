# Cases, core

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VH-001/1 | T-5 signed hex `S105-001AABB55` and signed byte count, data, checksum tokens | test_r_vh_001_signed_hex_rejected | full |
| R-VH-001/2 | spaced, underscored, `0x`, Arabic-Indic digits, and non-ASCII whitespace around S-record | test_r_vh_001_non_ascii_hex_and_whitespace_rejected | full |
| R-VH-001/3 | unsupported `S4` record, missing `S` prefix, and under-4-char line | test_r_vh_001_unsupported_type_and_format_rejected | full |
| R-VH-001/4 | S1 line length shorter and longer than `4 + byte_count * 2` | test_r_vh_001_length_mismatch_rejected | full |
| R-VH-001/5 | S1 and S3 byte count smaller than `address_length + 1` | test_r_vh_001_short_count_rejected | full |
| R-VH-001/6 | S5 and S6 records carrying non-empty data payload bytes | test_r_vh_001_s5_s6_payload_rejected | full |
| R-VH-001/7 | T-6 `S70600001000AA00` plus S8 and S9 records carrying payload bytes | test_r_vh_001_s7_s8_s9_payload_rejected | full |
| R-VH-001/8 | T-7 `S105FFFFAABB00` plus S2 24-bit and S3 32-bit address ceiling overflows | test_r_vh_001_s1_s2_s3_address_overflow_rejected | full |
| R-VH-001/9 | T-1 and T-2 hostile ANSI, 8-bit C1, OSC, bidi, ALM, and 300-char line sanitized and capped at 256 | test_r_vh_001_hostile_ansi_bidi_oversized_sanitized_and_capped | full |
| R-VH-001/10 | T-8 `S1051234AABB4F` with `line_number` 2 plus valid S0, S2, S3, S5, S6, S7, S8, S9 | test_r_vh_001_clean_valid_s1_s2_s3_accepted | full |
| R-VH-002/1 | T-9 leading UTF-8 BOM before valid S1 and S9 records | test_r_vh_002_utf8_bom_stripped | full |
| R-VH-002/2 | identical S19 records with CR, LF, and CRLF line endings | test_r_vh_002_cr_lf_crlf_equivalence | full |
| R-VH-002/3 | T-11 non-UTF-8 byte line before valid S1 and S9 records | test_r_vh_002_non_utf8_before_terminator_recorded | full |
| R-VH-002/4 | T-15 and T-16 valid S1 at `0x1000` plus bad-checksum S1 at `0x2000` | test_r_vh_002_bad_checksum_excluded_from_validated_memory | full |
| R-VH-002/5 | T-14 valid S1/S3 at `0x1000` `0xAA` followed by bad-checksum `0x1000` `0xFF` | test_r_vh_002_bad_checksum_never_overwrites_valid_byte | full |
| R-VH-002/6 | bad-checksum S7, S8, S9, S5, and S6 ignored for terminator and count state | test_r_vh_002_bad_checksum_terminator_and_count_ignored | full |
| R-VH-002/7 | T-17 through T-21 last-writer-wins lookup, word read, and safe byte and string patching | test_r_vh_002_last_writer_wins_and_safe_mutation | full |
| R-VH-003/1 | T-10 empty, whitespace-only, and UTF-8 BOM-only S19 files | test_r_vh_003_empty_and_bom_only_file_error | full |
| R-VH-003/2 | valid S1 file without S7, S8, or S9 terminator | test_r_vh_003_missing_terminator_error | full |
| R-VH-003/3 | S5 and S6 count mismatch versus matching data record count | test_r_vh_003_s5_and_s6_count_mismatch_error | full |
| R-VH-003/4 | 65536 data records with S5 emitting `S19_S5_OVERFLOW_UNVERIFIABLE` info only | test_r_vh_003_s5_above_65535_info_unverifiable | full |
| R-VH-003/5 | T-12 duplicate valid S5 and duplicate valid S6 records emitting `S19_MULTIPLE_COUNT_RECORDS` | test_r_vh_003_multiple_s5_or_s6_warning | full |
| R-VH-003/6 | T-13 and T-29 trailing `S0` to `S9` and BOM-prefixed records error versus raw padding warning | test_r_vh_003_trailing_records_error_vs_padding_warning | full |
| R-VH-003/7 | damaged S1/S2/S3 counted toward S5/S6 tally without unrelated garbage inflation | test_r_vh_003_damaged_data_tally_without_garbage_inflation | full |
| R-VH-004/1 | T-37 `:01ZZ0000FE` header parse before length, signed/spaced/Unicode hex, non-UTF-8, and sanitization | test_r_vh_004_strict_hex_utf8_and_header_order | full |
| R-VH-004/2 | missing colon prefix, under-11-char line, and length mismatch | test_r_vh_004_short_missing_colon_and_length_mismatch | full |
| R-VH-004/3 | unsupported Intel HEX record type `06` and `FF` marked invalid | test_r_vh_004_unsupported_type_marked_invalid | full |
| R-VH-004/4 | Intel HEX type `01` EOF record with non-zero data payload rejected | test_r_vh_004_type_01_nonzero_len_rejected | full |
| R-VH-004/5 | Intel HEX type `02` and `04` with wrong payload length marked invalid | test_r_vh_004_type_02_04_bad_len_marked_invalid | full |
| R-VH-004/6 | Intel HEX type `03` and `05` with wrong payload length marked invalid | test_r_vh_004_type_03_05_bad_len_marked_invalid | full |
| R-VH-004/7 | T-41 bad-checksum type `00` excluded from validated memory and bounded under 33 bits | test_r_vh_004_bad_checksum_excluded_and_no_33bit | full |
| R-VH-004/8 | valid type `00` at `0x0010` `0xAA` preserved after bad-checksum `0x0010` `0xFF` | test_r_vh_004_bad_checksum_never_overwrites_valid_byte | full |
| R-VH-004/9 | bad-checksum type `01` EOF record ignored without terminating load | test_r_vh_004_bad_checksum_eof_ignored | full |
| R-HEX.10/1 | T-38 bad-checksum type `04` extended linear address preserves prior upper base | test_r_hex_10_bad_checksum_type_04_keeps_base | full |
| R-HEX.10/2 | bad-checksum type `02` extended segment address preserves prior segment base | test_r_hex_10_bad_checksum_type_02_keeps_base | full |
| R-HEX.10/3 | wrong-length type `02` and `04` records preserve prior extended base | test_r_hex_10_wrong_length_type_02_04_keeps_base | full |
| R-VH-005/1 | leading UTF-8 BOM before valid Intel HEX type `00` and `01` records | test_r_vh_005_utf8_bom_stripped | full |
| R-VH-005/2 | T-35 `upper_address` `0xFFFF` `address` `0xFFF0` len 32 wraps modulo 65536 with `HEX_64K_WRAP` | test_r_vh_005_linear_64k_wrap_no_33bit_and_warning | full |
| R-VH-005/3 | T-36 segment `0xFFFF0` plus `0x0010` len 4 wraps 20-bit and 64 KiB with warnings | test_r_vh_005_segment_64k_and_20bit_wrap_and_warning | full |
| R-VH-005/4 | T-39 non-zero address on control records `01` through `05` plus 32-bit `start_address` | test_r_vh_005_nonzero_control_address_and_start_address | full |
| R-VH-005/5 | empty, whitespace-only, and UTF-8 BOM-only Intel HEX files | test_r_vh_005_empty_and_bom_only_file_error | full |
| R-VH-005/6 | valid Intel HEX data file without type `01` EOF record | test_r_vh_005_missing_eof_error | full |
| R-VH-005/7 | T-40 trailing colon-prefixed and BOM-colon records error versus raw padding warning | test_r_vh_005_trailing_hex_records_error_vs_padding_warning | full |
| R-VH-005/8 | identical Intel HEX records with CR, LF, and CRLF line endings | test_r_vh_005_cr_lf_crlf_equivalence | full |
| R-VH-006/1 | T-22 S19 conflicting writes `0xAA` and `0xBB` at `0x1000` with details and ERROR log | test_r_vh_006_s19_conflict_error_with_details | full |
| R-VH-006/2 | T-23 S19 identical writes `0xAA` at `0x1000` with details and WARNING log | test_r_vh_006_s19_identical_warning_with_details_and_log | full |
| R-VH-006/3 | T-42 Intel HEX conflicting writes `0xAA` and `0xBB` at `0x1000` with details and ERROR log | test_r_vh_006_hex_conflict_error_with_details | full |
| R-VH-006/4 | T-43 Intel HEX identical writes `0xAA` at `0x1000` with details and WARNING log | test_r_vh_006_hex_identical_warning_with_details_and_log | full |
| R-VH-006/5 | T-24 through T-26 and T-44 through T-46 mixed conflict `0x1000` and identical `0x1004` separated | test_r_vh_006_mixed_conflict_and_identical_separated | full |
| R-VH-006/6 | T-3 and T-4 monotonic fast path and 16 identical writes plus 17th conflicting write at `0x1000` | test_r_vh_006_writer_17_conflict_after_16_identical | full |
| R-VH-006/7 | bad-checksum S19 and Intel HEX writers excluded from valid overlap sets | test_r_vh_006_bad_checksum_excluded_from_valid_overlaps | full |
| R-VH-007/1 | T-27 and T-30 S19 `0x2000` line 2 then `0x1000` line 5 with blank and corrupt lines between | test_r_vh_007_s19_non_monotonic_exact_line_number | full |
| R-VH-007/2 | T-47 and T-50 Intel HEX `0x2000` line 2 then `0x1000` line 4 and 20-bit wrapped `resolved_base` | test_r_vh_007_hex_non_monotonic_exact_line_number | full |
| R-VH-007/3 | T-28 and T-48 zero-length S1/S2/S3 and Intel HEX type `00` records exempt from ordering | test_r_vh_007_zero_length_s19_and_hex_exempt | full |
| R-VH-007/4 | strictly ascending monotonic S19 and Intel HEX files yield zero ordering findings | test_r_vh_007_monotonic_clean_zero_findings | full |
| R-VH-007/5 | non-monotonic S19 and Intel HEX files keep `get_errors()` empty and info-only findings | test_r_vh_007_non_monotonic_does_not_populate_errors | full |
| R-VH-008/1 | T-32 clean and non-monotonic-only S19 return True under default and strict modes | test_r_vh_008_clean_and_info_only_true | full |
| R-VH-008/2 | T-33 empty, BOM-only, and missing-terminator S19 return False | test_r_vh_008_empty_and_missing_terminator_false | full |
| R-VH-008/3 | T-31 and T-33 S19 parse error, bad checksum, and None-safe findings sort without duplication | test_r_vh_008_parse_error_bad_checksum_and_findings_sort | full |
| R-VH-008/4 | S19 conflicting-byte overlap returns False under default and strict modes | test_r_vh_008_conflict_overlap_false | full |
| R-VH-008/5 | T-34 S19 warning-only files return True by default and False under strict mode | test_r_vh_008_warnings_true_default_false_strict | full |
| R-VH-008/6 | T-49 and T-51 through T-54 Intel HEX `validate_all` parity and None-safe findings sort | test_r_vh_008_hex_validate_all_parity | full |
| R-VH-009/1 | T-57 and T-58 `build_parser` `--strict` and CLI verify on clean and info-only S19/HEX exits 0 | test_r_vh_009_clean_and_info_only_exit_0 | full |
| R-VH-009/2 | T-59 CLI verify on parse error and single bad checksum exits 1 without double counting | test_r_vh_009_parse_error_and_bad_checksum_no_double_count | full |
| R-VH-009/3 | T-59 CLI verify on S19 and Intel HEX conflicting-byte overlap exits 1 with details | test_r_vh_009_conflict_overlap_exit_1 | full |
| R-VH-009/4 | T-60 CLI verify on identical-byte overlap without `--strict` exits 0 with STE100 details | test_r_vh_009_identical_overlap_default_exit_0_ste100 | full |
| R-VH-009/5 | T-60 CLI verify on identical-byte overlap with `--strict` exits 3 and error+warning exits 1 | test_r_vh_009_identical_overlap_strict_exit_3 | full |
| R-VH-009/6 | T-55 and T-56 `.hex`, `.ihex`, BOM extensionless HEX, and corrupt colon `.s19` routing | test_r_vh_009_hex_routing_and_verify_parity | full |
| R-VH-009/7 | CLI verify on empty and missing-terminator S19 and Intel HEX files exits 1 | test_r_vh_009_missing_terminator_or_empty_exit_1 | full |
| R-VH-009/8 | 15 hostile ANSI, C1, OSC, bidi, Rich markup lines, 256-value conflict, and subprocess S0 escape sanitized on stdout and stderr | test_r_vh_009_hostile_sanitized_and_capped_stdout | full |
| R-VH-009/9 | T-59 and T-61 CLI verify subprocess on missing file, directory, POSIX FIFOs (.s19/.hex), and hostile path exits 1 cleanly | test_r_vh_009_unreadable_file_oserror_exit_1 | full |
