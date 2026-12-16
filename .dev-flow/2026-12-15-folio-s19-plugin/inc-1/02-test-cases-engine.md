# Test cases — folio S19 plugin engine

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-FPLG-014/1 | Image load error or corrupted S19 line carrying ANSI CSI/OSC escapes, C0 controls, and Unicode bidi override `\u202e` | `tests/test_folio_plugin_engine.py::test_r_fplg_014_image_errors_sanitized` | full |
| R-FPLG-014/2 | A2L `COMPU_METHOD` unit carrying ANSI CSI/OSC escapes, BEL, and Unicode bidi override `\u202e` | `tests/test_folio_plugin_engine.py::test_r_fplg_014_a2l_text_sanitized` | full |
| R-FPLG-014/3 | Flash run longer than 64 printable ASCII chars scanned by `extract_top_ascii` | `tests/test_folio_plugin_engine.py::test_r_fplg_014_top_ascii_sanitized_and_capped` | full |
| R-FPLG-014/4 | Flash bytes containing ESC (`0x1B`), CSI bytes, and control bytes matched by `hex:` in `run_query_list` | `tests/test_folio_plugin_engine.py::test_r_fplg_014_hit_previews_sanitized` | full |
| R-FPLG-014/5 | Hostile `0x1000 # ...` label with ANSI CSI/OSC escapes, C0 controls, bidi override `\u202e`, and length > 64 evaluated by `run_query_list` | `tests/test_folio_plugin_engine.py::test_r_fplg_014_nearby_label_sanitized_and_capped` | full |
| R-FPLG-016/1 | Valid multi-segment `.s19` file with S0 header, two non-overlapping segments, and S9 terminator | `tests/test_folio_plugin_engine.py::test_r_fplg_016_s19_valid_snapshot_and_readonly` | full |
| R-FPLG-016/2 | Motorola S19 family files with `.s19`, `.s28`, `.s37`, `.mot`, `.srec`, and uppercase `.S19` extensions | `tests/test_folio_plugin_engine.py::test_r_fplg_016_all_s19_family_extensions` | full |
| R-FPLG-016/3 | `.s19` file with two records overlapping at `0x1002..0x1004` | `tests/test_folio_plugin_engine.py::test_r_fplg_016_s19_overlap_detection` | full |
| R-FPLG-016/4 | `.s19` file containing one record with corrupted checksum | `tests/test_folio_plugin_engine.py::test_r_fplg_016_s19_bad_checksum` | full |
| R-FPLG-016/5 | `.s19` file with record at `0x2000` preceding record at `0x1000` | `tests/test_folio_plugin_engine.py::test_r_fplg_016_s19_out_of_order_count` | full |
| R-FPLG-016/6 | `.s19` file with missing terminator, mismatched S5 count, and >5 malformed lines | `tests/test_folio_plugin_engine.py::test_r_fplg_016_s19_integrity_notices_and_error_samples` | full |
| R-FPLG-017/1 | Valid `.hex` and `.ihex` (plus uppercase `.HEX`) files with `0x00` data and `0x01` EOF | `tests/test_folio_plugin_engine.py::test_r_fplg_017_hex_valid_snapshot_and_readonly` | full |
| R-FPLG-017/2 | Intel HEX using two `0x02` extended segment records resolving to the same physical address `0x10010` | `tests/test_folio_plugin_engine.py::test_r_fplg_017_hex_extended_segment_overlap` | full |
| R-FPLG-017/3 | Intel HEX using `0x04` extended linear address `0x0800` with overlapping data records | `tests/test_folio_plugin_engine.py::test_r_fplg_017_hex_extended_linear_overlap` | full |
| R-FPLG-017/4 | Intel HEX with bad-checksum data and extended-linear records alongside valid overlap | `tests/test_folio_plugin_engine.py::test_r_fplg_017_hex_bad_checksum_overlap_replay` | full |
| R-FPLG-017/5 | Intel HEX missing `:00000001FF` EOF record (`HEX-NO-EOF`) | `tests/test_folio_plugin_engine.py::test_r_fplg_017_hex_missing_eof_integrity_notice` | full |
| R-FPLG-018/1 | Non-existent `.s19` path passed to `load_image_snapshot` | `tests/test_folio_plugin_engine.py::test_r_fplg_018_missing_image_path` | full |
| R-FPLG-018/2 | Symlink pointing to a valid `.s19` file | `tests/test_folio_plugin_engine.py::test_r_fplg_018_symlink_image_rejected` | full |
| R-FPLG-018/3 | Directory named `dir.s19` and POSIX FIFO named `pipe.s19` | `tests/test_folio_plugin_engine.py::test_r_fplg_018_non_regular_image_rejected` | full |
| R-FPLG-018/4 | Valid `.s19` file larger than `max_bytes` (plus default 32 MiB cap constant) | `tests/test_folio_plugin_engine.py::test_r_fplg_018_oversized_image_rejected` | full |
| R-FPLG-018/5 | Existing file with unsupported extension `.bin` and `.txt` | `tests/test_folio_plugin_engine.py::test_r_fplg_018_unsupported_extension_rejected` | full |
| R-FPLG-018/6 | Binary non-UTF-8 byte sequence saved as `.s19` | `tests/test_folio_plugin_engine.py::test_r_fplg_018_binary_non_utf8_s19_rejected` | full |
| R-FPLG-018/7 | Valid `.s19` whose `st_ino` changes between open `fstat` and post-parse identity verification | `tests/test_folio_plugin_engine.py::test_r_fplg_018_identity_change_during_load_rejected` | partial |
| R-FPLG-018/8 | Image path containing an embedded NUL byte (`foo\x00bar.s19`) returns a structured error without raising | `tests/test_folio_plugin_engine.py::test_r_fplg_018_embedded_nul_path_rejected` | full |
| R-FPLG-019/1 | Plain ASCII literal matching case-insensitively across adjacent S19 records without bridging a memory gap | `tests/test_folio_plugin_engine.py::test_r_fplg_019_cross_record_ascii_and_no_gap_bridge` | full |
| R-FPLG-019/2 | `g:` glob matching cross-record printable runs, literal regex metachars, non-printable barrier, and adversarial `g:a*a*a*a*a*b` on 120 `a` bytes | `tests/test_folio_plugin_engine.py::test_r_fplg_019_glob_linear_and_adversarial` | full |
| R-FPLG-019/3 | `r:` case-insensitive and `r!:` case-sensitive regex matching across record boundaries without bridging gaps or null bytes | `tests/test_folio_plugin_engine.py::test_r_fplg_019_regex_case_and_boundaries` | full |
| R-FPLG-019/4 | Regex `r:a*` evaluated against `XYZaaW` skipping all zero-length matches | `tests/test_folio_plugin_engine.py::test_r_fplg_019_regex_skips_zero_length_matches` | full |
| R-FPLG-019/5 | Matches exceeding 128 bytes via `r:X.*W` (200 bytes) and 150-byte `txt:` capping `matched_bytes` at 128 | `tests/test_folio_plugin_engine.py::test_r_fplg_019_match_bytes_capped_at_128` | full |
| R-FPLG-019/6 | Glob exact 64 vs 65 span boundary, leading `*` after failed earlier anchor, and multi-segment adversarial linear scan with repeating tail segment | `tests/test_folio_plugin_engine.py::test_r_fplg_019_glob_span_boundary_leading_star_and_adversarial_linear` | full |
| R-FPLG-019/7 | Regex over >1024-byte printable run matching a 130-byte cross-boundary pattern without false internal `^` or `$` anchor hits | `tests/test_folio_plugin_engine.py::test_r_fplg_019_regex_long_run_crossing_window_and_anchors` | full |
| R-FPLG-020/1 | Exact `h:` hex pattern spanning adjacent S19 records | `tests/test_folio_plugin_engine.py::test_r_fplg_020_hex_cross_record_exact` | full |
| R-FPLG-020/2 | `h:` hex pattern with `??` wildcards matching variable middle bytes across records | `tests/test_folio_plugin_engine.py::test_r_fplg_020_hex_wildcards` | full |
| R-FPLG-020/3 | `h:` hex pattern matching bytes split by a memory gap returns zero hits | `tests/test_folio_plugin_engine.py::test_r_fplg_020_hex_never_bridges_gap` | full |
| R-FPLG-021/1 | Rule matching exactly `max_hits_per_rule` (both 5 and default 200) keeps `truncated=False` | `tests/test_folio_plugin_engine.py::test_r_fplg_021_exact_per_rule_cap_not_truncated` | full |
| R-FPLG-021/2 | Rule matching `max_hits_per_rule + 1` (both 6 and default 201) caps hits and marks `truncated=True` | `tests/test_folio_plugin_engine.py::test_r_fplg_021_per_rule_cap_plus_one_truncated` | full |
| R-FPLG-021/3 | Total hits exact cap vs cap+1 saturation while trailing `addr:` and `a2l:` rules still execute | `tests/test_folio_plugin_engine.py::test_r_fplg_021_total_cap_saturation_keeps_addr_and_a2l` | full |
| R-FPLG-022/1 | Multi-segment snapshot with gaps, hits, in-range pins, and overlaps binned at `width=16` | `tests/test_folio_plugin_engine.py::test_r_fplg_022_heatmap_multi_segment_metrics` | full |
| R-FPLG-022/2 | Heatmap `width` below 8 clamped to 8 and above 256 clamped to 256 | `tests/test_folio_plugin_engine.py::test_r_fplg_022_heatmap_width_clamping` | full |
| R-FPLG-022/3 | Single-byte snapshot (`min_addr == max_addr`) with 1 hit and 1 pin landing in the exact same bin | `tests/test_folio_plugin_engine.py::test_r_fplg_022_heatmap_single_byte_alignment` | full |
| R-FPLG-022/4 | Out-of-range pins (below `min_addr`, above `max_addr`, negative, `0xFFFFFFFF`) skipped safely | `tests/test_folio_plugin_engine.py::test_r_fplg_022_heatmap_out_of_range_pins_safe` | full |
| R-FPLG-023/1 | Zero-byte S19 (S0+S9 only) and zero-byte HEX (EOF only) returning `()` from `build_heatmap_bins` | `tests/test_folio_plugin_engine.py::test_r_fplg_023_empty_image_heatmap_empty` | full |
| R-FPLG-023/2 | Zero-byte snapshot passed to `run_query_list` and `extract_top_ascii` returning zero hits without error | `tests/test_folio_plugin_engine.py::test_r_fplg_023_empty_image_query_and_ascii` | full |
| R-FPLG-024/1 | `extract_top_ascii` with `min_len=5` filtering short strings and `min_len <= 0` clamped to 1 | `tests/test_folio_plugin_engine.py::test_r_fplg_024_min_len_clamp_and_filter` | full |
| R-FPLG-024/2 | `extract_top_ascii` with `limit <= 0` returning `()` and positive `limit` bounding results | `tests/test_folio_plugin_engine.py::test_r_fplg_024_limit_clamp` | full |
| R-FPLG-024/3 | 100-byte printable ASCII run capped at `MAX_TOP_ASCII_LEN = 64` with `length == len(text) == 64` | `tests/test_folio_plugin_engine.py::test_r_fplg_024_max_len_cap_and_length_invariant` | full |
| R-FPLG-024/4 | Deterministic ordering (alphanumeric preference, lower-address tie-break) and no cross-gap fusion | `tests/test_folio_plugin_engine.py::test_r_fplg_024_deterministic_order_and_gap_boundary` | full |
| R-FPLG-025/1 | Nearby regions for `OK`, `GAP`, and `OVERLAP` (over `GAP`), 16-byte alignment, and radius clamped to `0..256` | `tests/test_folio_plugin_engine.py::test_r_fplg_025_status_alignment_and_radius_clamp` | full |
| R-FPLG-025/2 | Byte at `0xFFFFFFFF` (`window_end == 0x100000000`) and out-of-32-bit `target_addr` returning `GAP` with empty cells | `tests/test_folio_plugin_engine.py::test_r_fplg_025_32bit_boundary_and_out_of_range` | full |
| R-FPLG-025/3 | 1 MiB `target_len` capping display cells at `<= 64 + 2*radius + 32` while classifying full-span `OVERLAP` and `GAP` | `tests/test_folio_plugin_engine.py::test_r_fplg_025_large_span_display_cap_and_full_status` | full |
| R-FPLG-025/4 | Per-byte `byte_class` (`gap`, `zero`, `ff`, `ascii`, `ctrl`, `high`) and `byte_style == ""` on `None` gaps without calling hex style on `None` | `tests/test_folio_plugin_engine.py::test_r_fplg_025_byte_classes_and_safe_gap_style` | full |
| R-FPLG-025/5 | `extract_nearby_region` called with `source_kind="hit"`, `rule_line`, and `label` | `tests/test_folio_plugin_engine.py::test_r_fplg_025_source_kind_hit` | full |
| R-FPLG-026/1 | Labeled `0x1008 # CalEntry` pins `0x1008` on heatmap and emits labeled `NearbyRegion(source_kind="addr")` | `tests/test_folio_plugin_engine.py::test_r_fplg_026_addr_labeled_pin_and_region` | full |
| R-FPLG-026/2 | Unlabeled `addr:0x1010` pins `0x1010` and emits `NearbyRegion` labeled with formatted hex address | `tests/test_folio_plugin_engine.py::test_r_fplg_026_addr_unlabeled_hex_label` | full |
| R-FPLG-027/1 | Real `.a2l` parse on cache miss enriches `raw_value`, `physical_value`, `unit` fallback to `compu_method_unit`, `value_outside_limits`, `byte_size=None -> 0`, and never calls `store_entry` | `tests/test_folio_plugin_engine.py::test_r_fplg_027_a2l_parse_enrichment_and_readonly_cache` | full |
| R-FPLG-027/2 | Cache-hit load (`from_cache=True`) rebuilds layout/conversion/vtab maps from `sections` preserving `physical_value` and `unit` without calling `parse_a2l_file` or `store_entry` | `tests/test_folio_plugin_engine.py::test_r_fplg_027_a2l_cache_hit_rebuilds_conversion_maps` | full |
| R-FPLG-027/3 | `OSError` from `a2l_cache.read_entry` falls back transparently to `parse_a2l_file` without writing to cache | `tests/test_folio_plugin_engine.py::test_r_fplg_027_a2l_cache_oserror_fallback` | partial |
| R-FPLG-027/4 | Single-byte and multi-byte A2L tags spanning S19 overlap addresses report `overlap_conflict=True` while clean tags report `False` | `tests/test_folio_plugin_engine.py::test_r_fplg_027_a2l_true_overlap_conflict` | full |
| R-FPLG-028/1 | Missing `.a2l` path passed to `load_a2l_index` | `tests/test_folio_plugin_engine.py::test_r_fplg_028_missing_a2l_path` | full |
| R-FPLG-028/2 | Symlink pointing to a valid `.a2l` file | `tests/test_folio_plugin_engine.py::test_r_fplg_028_symlink_a2l_rejected` | full |
| R-FPLG-028/3 | Directory named `dir.a2l` and POSIX FIFO named `pipe.a2l` | `tests/test_folio_plugin_engine.py::test_r_fplg_028_non_regular_a2l_rejected` | full |
| R-FPLG-028/4 | Valid `.a2l` file larger than `max_bytes` (plus default 64 MiB cap constant) | `tests/test_folio_plugin_engine.py::test_r_fplg_028_oversized_a2l_rejected` | full |
| R-FPLG-028/5 | `.a2l` path whose `st_ino` changes on post-parse identity verification or raises `OSError` during read | `tests/test_folio_plugin_engine.py::test_r_fplg_028_a2l_identity_change_and_read_error` | partial |
| R-FPLG-028/6 | `.a2l` path containing an embedded NUL byte returns a structured error without raising | `tests/test_folio_plugin_engine.py::test_r_fplg_028_embedded_nul_a2l_path_rejected` | full |
| R-FPLG-029/1 | `a:` glob matches tags case-insensitively, pins valid 32-bit addresses, and emits `NearbyRegion(source_kind="a2l")` with full `a2l_symbol` fields | `tests/test_folio_plugin_engine.py::test_r_fplg_029_a2l_glob_pin_and_symbol_fields` | full |
| R-FPLG-029/2 | `a:` glob matching zero tags with attached A2L index records `status_code == "NO_MATCH"` | `tests/test_folio_plugin_engine.py::test_r_fplg_029_a2l_no_match_status` | full |
| R-FPLG-029/3 | Single `a:` rule matching 50 tags (no truncation) vs 60 tags capped at 50 with `regions_truncated=True` | `tests/test_folio_plugin_engine.py::test_r_fplg_029_a2l_per_rule_50_cap` | full |
| R-FPLG-029/4 | Multiple `a:`/`addr:` rules exceeding `max_total_regions` (small cap and default 200) cap `nearby_regions` and set `regions_truncated=True` | `tests/test_folio_plugin_engine.py::test_r_fplg_029_global_nearby_region_cap` | full |
| R-FPLG-029/5 | A2L tags with `address=None` or >32-bit address (`0x1_0000_0000`) are excluded from `pinned_addresses` while valid 32-bit tags pin cleanly | `tests/test_folio_plugin_engine.py::test_r_fplg_029_excludes_none_and_64bit_addresses_from_pins` | full |
| R-FPLG-030/1 | `a:` rule evaluated with `a2l_index=None` emits `status_code == "NO_A2L"` and non-empty diagnostic | `tests/test_folio_plugin_engine.py::test_r_fplg_030_no_a2l_diagnostic` | full |
| R-FPLG-030/2 | Valid `txt`, `hex:`, and `addr:` rules following an `a:` rule with `a2l_index=None` still execute cleanly | `tests/test_folio_plugin_engine.py::test_r_fplg_030_no_a2l_does_not_abort_other_rules` | full |
| R-FPLG-031/1 | Mixed query with syntax-error lines interleaved with valid `txt`, `hex:`, `addr:`, `a2l:`, and unmatched rules | `tests/test_folio_plugin_engine.py::test_r_fplg_031_mixed_valid_and_syntax_error_run` | full |
| R-FPLG-031/2 | Two identical runs over the same mixed query produce equal `QueryRunResult` objects | `tests/test_folio_plugin_engine.py::test_r_fplg_031_deterministic_result` | full |
| R-FPLG-031/3 | `QueryRunResult` and nested records are frozen immutable dataclasses with tuple collections | `tests/test_folio_plugin_engine.py::test_r_fplg_031_result_immutability` | full |
