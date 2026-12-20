# Cases, plugin

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-VH-010/1 | T-5 Intel HEX bad-checksum type `04` and type `00` plus valid conflicting overlap at `0x08000010` uses validated memory and conflict set | test_r_vh_010_hex_uses_core_overlap_and_validated_memory | full |
| R-VH-010/2 | S19 valid `0x1000` dominating corrupt `0x1000`, corrupt-only `0x2000` excluded, conflicting overlap, and out-of-order notice | test_r_vh_010_s19_uses_core_overlap_and_validated_memory | full |
| R-VH-010/3 | T-3, T-4, and T-7 `_build_segments` plus S19 and Intel HEX snapshots separating conflict versus identical overlap flags on snapshot and segments | test_r_vh_010_conflict_vs_identical_separated_on_snapshot_and_segments | full |
| R-VH-010/4 | T-1, T-2, and T-7 `_format_warning_samples` ANSI/bidi stripping, no redundant line prefix, cap at 5, and populated error/warning/info counts and samples | test_r_vh_010_error_and_warning_samples_and_counts_populated | full |
| R-VH-010/5 | T-6 binary non-UTF-8 zero-record `.s19` and `.hex` return `snapshot=None` with structured error while partial non-UTF-8 with valid records loads | test_r_vh_010_binary_non_utf8_zero_record_returns_structured_error | full |
| R-VH-010/6 | `_replay_hex_records` and `HexRecord` absent from `engine` and 20-overlap S19/HEX load without calling `get_overlap_details` or `get_warnings` | test_r_vh_010_zero_duplicate_replay_and_bounded_overlap_extraction | full |
| R-VH-010/7 | T-8 and T-9 A2L `Cal_OverlapWord` has `overlap_conflict=False` on identical-only overwrite `0x04`, `True` on conflicting `0x05`, and legacy fallback | test_r_vh_010_a2l_tag_overlap_conflict_ignores_identical_only | full |
| R-FPLG-033/1 | T-10 and T-13 clean S19, clean HEX, and identical-only snapshot yield `CRC OK` in `ready` style with format, record count, bytes, and span | test_r_fplg_033_clean_and_identical_only_show_crc_ok_ready | full |
| R-FPLG-033/2 | bad-checksum S19 displays `CRC 2 ERR` in `alert` style, never `CRC OK`, with up to two sanitized error samples | test_r_fplg_033_crc_error_shows_crc_err_alert | full |
| R-FPLG-033/3 | zero-record error S19 shows `CRC N/A` in `alert` and zero-record clean snapshot shows `CRC N/A` in `dim`, never `CRC OK` | test_r_fplg_033_zero_record_shows_crc_na | full |
| R-FPLG-033/4 | T-11, T-12, and T-16 non-CRC parse error, integrity error, and conflict overlap render `IMG ERR` in `alert` and never `CRC OK` | test_r_fplg_033_non_crc_parse_integrity_or_conflict_shows_img_err | full |
| R-FPLG-033/5 | T-14 and T-15 conflict `!OVL` and `ovl conflict` in `alert` versus identical-only `!OVL` and `dup ovl` in `warn` at widths 28 and 60 | test_r_fplg_033_conflict_alert_vs_identical_warn_and_segment_cues | full |
| R-FPLG-033/6 | T-17 S19 with 3 out-of-order records renders `3 out-of-order` in `dim` style, never `warn` or `alert`, alongside `CRC OK` in `ready` | test_r_fplg_033_out_of_order_rendered_dim_never_warn | full |
| R-FPLG-033/7 | T-18 zero-error S19 with identical overwrite or warning renders `~` warning sample in `warn`, drops empty-after-sanitization items, and gates on zero errors | test_r_fplg_033_warning_sample_shown_when_zero_errors_and_filtered | full |
| R-VH-011/1 | clean S19 inspector screen header displays `CRC OK` in `ready` matching `compute_snapshot_status_badge` parity | test_r_vh_011_clean_header_crc_ok_ready | full |
| R-VH-011/2 | T-19 and T-20 parse-error and integrity-error S19 inspector screen headers show `IMG ERR` in `alert` and `parse err` or `integrity`, never `CRC OK` | test_r_vh_011_parse_or_integrity_error_header_img_err | full |
| R-VH-011/3 | T-21 conflicting-overlap S19 inspector screen header shows `IMG ERR` and `1 ovl conflict` in `alert`, never `CRC OK` | test_r_vh_011_conflict_overlap_header_alert_badge | full |
| R-VH-011/4 | identical-overlap plus duplicate-S5 warning S19 inspector screen header shows `CRC OK` in `ready` with `1 dup ovl` and `1 warn` in `warn` | test_r_vh_011_identical_overlap_and_warning_header_warn_badge | full |
| R-VH-011/5 | T-21 out-of-order-only and conflict-plus-out-of-order S19 inspector screen headers render `out-of-order` in `dim` style, never `warn` | test_r_vh_011_out_of_order_header_dim_info_badge | full |
| R-VH-012/1 | T-24 and T-25 clean snapshot returns `None` while error-bearing S19 without query surfaces leading `!` error sample in `alert` inside `#s19-status-strip` | test_r_vh_012_error_sample_surfaced_in_alert_status_strip | full |
| R-VH-012/2 | T-22 two-sample unit check and three-error S19 screen show `! <sample> (+N more)` in `alert` style inside `#s19-status-strip` | test_r_vh_012_multiple_error_samples_show_remaining_count | full |
| R-VH-012/3 | identical-overwrite S19 with zero errors surfaces `~` warning sample (and `(+1 more)` on two warnings) in `warn` style inside `#s19-status-strip` | test_r_vh_012_warning_sample_surfaced_in_warn_when_zero_errors | full |
| R-VH-012/4 | T-32 error-bearing and warning-only S19 with single auto-attached sibling `.a2l` preserve image diagnostic in `#s19-status-strip` | test_r_vh_012_single_sibling_a2l_autoload_preserves_diagnostic | full |
| R-VH-012/5 | T-23 hostile `[bold red]\x1b[31m\x1b]0;pwn\x07` and empty-after-sanitization samples render cleanly without `MarkupError` in unit and live screen | test_r_vh_012_hostile_sample_sanitized_and_empty_filtered | full |
| R-VH-013/1 | T-26 S19 valid `0x1000=0xAA` dominates corrupt `0x1000=0xFF` in both orders while preserving corrupt-only `0x2000=0xEE` by default | test_r_vh_013_s19_mem_map_valid_dominates_corrupt | full |
| R-VH-013/2 | T-27 `build_mem_map_s19` `include_invalid=False` omits corrupt-only bytes and legacy `SimpleNamespace` stub preserves valid dominance and invalid LWW | test_r_vh_013_s19_mem_map_valid_only_and_legacy_stub | full |
| R-VH-013/3 | T-28 `build_range_validity_s19` marks `[0x1000,0x1002)` `True` and `[0x1002,0x1003)` `False`, handles reversed/empty ranges, `invalid_addresses` bisect, and legacy stub | test_r_vh_013_s19_range_validity_per_range_bisect | full |
| R-VH-013/4 | T-29 `build_range_validity_hex` marks only corrupt Intel HEX ranges `False` (`[True, False, True]`), handles extended linear addresses and reversed/empty ranges | test_r_vh_013_hex_range_validity_marks_only_corrupt_range_false | full |
| R-VH-013/5 | T-30 `build_range_validity_hex` keeps valid range `[True]` when non-data `HEX-NO-EOF` or `HEX-AFTER-EOF` error exists | test_r_vh_013_hex_non_data_error_keeps_valid_ranges_true | full |
| R-VH-013/6 | T-31 `build_range_validity_hex` handles pre-inc-1 `SimpleNamespace(records=...)` without `resolved_base`, with `resolved_base`, and minimal `get_errors` fallback | test_r_vh_013_hex_legacy_stub_fallback | full |
