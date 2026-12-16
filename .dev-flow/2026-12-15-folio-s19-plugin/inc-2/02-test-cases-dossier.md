# Test cases — folio plugin dossier and entry point

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-FPLG-032/1 | Partial `dict` override with lowercase `#aabbcc` and unknown key leaves caller `dict` unmutated, drops unknown key, normalizes `#AABBCC`, fills remaining defaults | `test_r_fplg_032_resolve_palette_dict_normalizes_drops_unknown_and_preserves_caller` | full |
| R-FPLG-032/2 | Read-only `MappingProxyType` light `ledger` palette with all twelve keys returns read-only normalized mapping of all twelve overrides | `test_r_fplg_032_resolve_palette_accepts_readonly_mapping_proxy` | full |
| R-FPLG-032/3 | Non-mapping inputs (`None`, `42`, `"red"`) fall back cleanly to all twelve built-in `DEFAULT_PALETTE` entries without raising | `test_r_fplg_032_resolve_palette_non_mapping_falls_back_to_defaults` | full |
| R-FPLG-032/4 | Malformed color overrides (`"#FFF"`, `"#112233\n"`, `"#GGGGGG"`, `"red"`, `123`) each fall back to `DEFAULT_PALETTE` | `test_r_fplg_032_resolve_palette_rejects_malformed_colors_and_trailing_newline` | full |
| R-FPLG-032/5 | Returned mapping from `resolve_palette` and built-in `DEFAULT_PALETTE` reject item assignment with `TypeError` | `test_r_fplg_032_resolve_palette_returns_readonly_mapping` | full |
| R-FPLG-033/1 | Clean S19 image loaded from disk displays `S19`, record count, `CRC OK` styled in `ready`, decoded byte count, and hex address span | `test_r_fplg_033_clean_s19_header_crc_ok_bytes_and_span` | full |
| R-FPLG-033/2 | Clean Intel HEX image loaded from disk displays `HEX`, record count, `CRC OK` styled in `ready`, decoded byte count, and hex address span | `test_r_fplg_033_clean_hex_header_crc_ok_bytes_and_span` | full |
| R-FPLG-033/3 | S19 image with bad record checksums displays `CRC <n> ERR` styled in `alert` and omits `CRC OK` | `test_r_fplg_033_bad_checksum_shows_crc_err_in_alert` | full |
| R-FPLG-033/4 | Zero-record garbage S19 file displays `CRC N/A`, never displays `CRC OK`, and surfaces non-CRC error count in `alert` | `test_r_fplg_033_zero_record_garbage_shows_crc_na_never_crc_ok` | full |
| R-FPLG-033/5 | Snapshot with non-CRC parse errors, integrity notices, and out-of-order records displays all three counts with `alert` and `warn` styles and does not style `CRC OK` as `ready` | `test_r_fplg_033_surfaces_parse_integrity_and_out_of_order_counts` | full |
| R-FPLG-033/6 | Snapshot with four error samples displays at most two sanitized samples (`MAX_DOSSIER_ERROR_SAMPLES`) | `test_r_fplg_033_renders_up_to_two_error_samples` | full |
| R-FPLG-034/1 | Snapshot with nine segments rendered with default and custom `max_segments` displays address ranges, sizes, and `+<k> more` overflow indicator | `test_r_fplg_034_segments_limit_and_overflow_indicator` | full |
| R-FPLG-034/2 | Segments with `0.0` versus `1.0` occupancy ratio render proportional occupancy bars reflecting the ratio difference within line bounds | `test_r_fplg_034_proportional_occupancy_bars` | full |
| R-FPLG-034/3 | Overlapping S19 snapshot rendered at narrow widths `20`, `24`, `32`, `40`, and `60` preserves unclipped `!OVL` within `cell_len <= width` | `test_r_fplg_034_overlap_marker_preserved_at_narrow_widths` | full |
| R-FPLG-034/4 | Non-finite (`NaN`, `+inf`, `-inf`) and out-of-range (`-0.5`, `1.5`) `occupancy_ratio` values render without raising and within width bounds | `test_r_fplg_034_non_finite_occupancy_ratio_guarded` | full |
| R-FPLG-034/5 | `max_segments=0` omits the segments section completely | `test_r_fplg_034_max_segments_zero_omits_section` | full |
| R-FPLG-035/1 | Non-empty S19 snapshot with six printable ASCII strings displays up to `max_ascii` strings matching `extract_top_ascii` | `test_r_fplg_035_top_ascii_strings_respect_max_ascii` | full |
| R-FPLG-035/2 | Non-empty snapshot with distinct head bytes rendered at widths `20`, `40`, `60`, and `80` shows both hex bytes and printable ASCII preview responsively without clipping | `test_r_fplg_035_head_sample_hex_and_ascii_responsive_across_widths` | full |
| R-FPLG-035/3 | `max_ascii=0` omits the Top ASCII section cleanly while retaining Head Sample | `test_r_fplg_035_max_ascii_zero_omits_ascii_section` | full |
| R-FPLG-035/4 | `max_head_bytes=0` omits the Head Sample section cleanly while retaining Top ASCII | `test_r_fplg_035_max_head_bytes_zero_omits_head_section` | full |
| R-FPLG-036/1 | Exact-int knob validation rejects `bool` (`True`, `False`), negative ints, `str`, and `None` across `width`, `max_lines`, `max_segments`, `max_ascii`, and `max_head_bytes` | `test_r_fplg_036_exact_int_knob_validation_rejects_bool_negative_str_none` | full |
| R-FPLG-036/2 | Wide CJK characters (`固件`) in filename and error samples stay within `rich.cells.cell_len(line) <= effective_width` at widths `20`, `24`, and clamped `< 20` | `test_r_fplg_036_display_cell_width_bounds_wide_cjk_chars` | full |
| R-FPLG-036/3 | Rendered `Text` sets `no_wrap=True` and does not right-pad short lines to `effective_width` | `test_r_fplg_036_no_wrap_true_and_no_right_padding` | full |
| R-FPLG-036/4 | Dense snapshot stays within `<= 40` lines (`MAX_DOSSIER_LINES`) by default and `<= 10` lines when `max_lines=10` | `test_r_fplg_036_line_cap_default_40_and_custom_10` | full |
| R-FPLG-036/5 | Every rendered line emits `<= 256` Rich segments and zero `Style.link` or `Style.meta` even with markup-like payload strings | `test_r_fplg_036_segment_cap_and_zero_style_link_or_meta` | full |
| R-FPLG-036/6 | Both dark and light (`ledger`) host palettes drive all emitted foreground colors with zero hardcoded color leakage | `test_r_fplg_036_host_palette_colors_applied_dark_and_light_ledger` | full |
| R-FPLG-037/1 | Clean zero-byte S19 snapshot (S0 and S9 only) renders concise empty-image summary without `ZeroDivisionError` | `test_r_fplg_037_empty_clean_s19_renders_without_zero_division` | full |
| R-FPLG-037/2 | Clean zero-byte Intel HEX snapshot (EOF record only) renders concise empty-image summary without `ZeroDivisionError` | `test_r_fplg_037_empty_clean_hex_renders_without_zero_division` | full |
| R-FPLG-037/3 | Zero-byte garbage error snapshot renders concise empty-image summary without `ZeroDivisionError`, never shows `CRC OK`, and surfaces error indicators | `test_r_fplg_037_empty_error_snapshot_no_false_crc_ok` | full |
| R-FPLG-038/1 | Missing supported `.s19` file returns compact sanitized `Text(no_wrap=True)` error notice without raising | `test_r_fplg_038_missing_file_returns_compact_error_notice` | full |
| R-FPLG-038/2 | Symlink named `File exceeds size limit (9 > 1 bytes).s19` returns compact error notice without raising and is not spoofed as oversize | `test_r_fplg_038_symlink_spoofed_name_not_misclassified_as_oversize` | full |
| R-FPLG-038/3 | POSIX FIFO named `pipe.s19` returns compact sanitized error notice without blocking or raising | `test_r_fplg_038_fifo_returns_compact_error_notice` | full |
| R-FPLG-038/4 | Valid `.s19` exceeding custom `max_file_bytes` skips parsing and returns sanitized oversize notice naming active cap and key `I` | `test_r_fplg_038_oversized_file_shows_active_cap_and_key_i` | full |
| R-FPLG-038/5 | Single-loader boundary with `os.stat`, `os.lstat`, `Path.stat`, `Path.lstat`, and `builtins.open` poisoned calls stubbed `load_image_snapshot` once with zero extra I/O | `test_r_fplg_038_single_loader_zero_direct_stat_or_lstat` | partial |
| R-FPLG-039/1 | Hostile filename with ANSI CSI, OSC-52, C0/C1 controls, and bidi `\u202e` is stripped clean in loaded Dossier and error notice | `test_r_fplg_039_hostile_filename_sanitized` | full |
| R-FPLG-039/2 | Hostile `error_samples` with ANSI CSI, OSC-52, C0/C1 controls, and bidi `\u202e` are stripped clean in rendered `Text.plain` | `test_r_fplg_039_hostile_error_samples_sanitized` | full |
| R-FPLG-039/3 | Hostile decoded ASCII strings (patched `extract_top_ascii` escape payload plus real ESC bytes) with ANSI CSI, OSC-52, C0/C1 controls, and bidi `\u202e` are stripped clean in rendered `Text.plain` | `test_r_fplg_039_hostile_decoded_ascii_sanitized` | partial |
| R-FPLG-040/1 | `S19FolioPlugin` class and instance expose `type(api_version) is int and api_version == 1`, `id == "s19"`, and `label == "S19 Inspector"` | `test_r_fplg_040_plugin_metadata_attributes` | full |
| R-FPLG-040/2 | `S19FolioPlugin` class and instance expose exact seven-element `extensions` tuple | `test_r_fplg_040_plugin_extensions_tuple` | full |
| R-FPLG-040/3 | `S19FolioPlugin` exposes callable `matches`, `render_dossier`, and `open_screen` methods | `test_r_fplg_040_plugin_required_methods_callable` | full |
| R-FPLG-041/1 | All seven supported extensions in lowercase match with strict `bool` `True` via `matches` and `is_supported_image_path` | `test_r_fplg_041_matches_all_seven_extensions_lowercase` | full |
| R-FPLG-041/2 | All seven supported extensions in uppercase and mixed case match with strict `bool` `True` | `test_r_fplg_041_matches_all_seven_extensions_upper_and_mixed_case` | full |
| R-FPLG-041/3 | Poisoning `os.stat`, `os.lstat`, `Path.stat`, `Path.lstat`, and `builtins.open` confirms zero filesystem I/O during `matches` across all seven extensions | `test_r_fplg_041_matches_zero_filesystem_io` | full |
| R-FPLG-042/1 | Non-`Path` inputs (`"fw.s19"`, `None`, `123`, `PurePosixPath("fw.s19")`) return strict `bool` `False` without raising | `test_r_fplg_042_non_path_inputs_return_strict_false` | full |
| R-FPLG-042/2 | Unsupported extensions (`fw.bin`, `fw.elf`, `fw.s19.bak`) return strict `bool` `False` | `test_r_fplg_042_unsupported_extensions_return_strict_false` | full |
| R-FPLG-042/3 | Empty-suffix and dotfile paths (`Path(".s19")`, `Path(".hex")`, `Path("firmware")`) return strict `bool` `False` | `test_r_fplg_042_empty_suffix_paths_return_strict_false` | full |
| R-FPLG-042/4 | Embedded NUL byte paths (`Path("a\x00.s19")`, `Path("dir\x00/fw.hex")`) return strict `bool` `False` without raising | `test_r_fplg_042_embedded_nul_paths_return_strict_false` | full |
| R-FPLG-042/5 | Hostile `Path` subclasses raising inside `.suffix` or `__fspath__` return strict `bool` `False` without raising | `test_r_fplg_042_hostile_path_subclass_raising_returns_strict_false` | full |
| R-FPLG-043/1 | Non-`Path` inputs (`"fw.s19"`, `None`, `PurePosixPath("fw.s19")`) return `None` from `render_dossier` and `render_dossier_for_path` without raising or disk I/O | `test_r_fplg_043_non_path_returns_none_without_io` | full |
| R-FPLG-043/2 | Embedded NUL byte path (`Path("a\x00.s19")`) returns `None` without raising or disk I/O | `test_r_fplg_043_embedded_nul_returns_none_without_io` | full |
| R-FPLG-043/3 | Empty-suffix path (`Path(".s19")`) returns `None` without raising or disk I/O | `test_r_fplg_043_empty_suffix_returns_none_without_io` | full |
| R-FPLG-043/4 | Unsupported `.bin` path (even when file exists on disk) returns `None` without calling loader, touching disk, or mutating host palette | `test_r_fplg_043_unsupported_bin_returns_none_without_io_or_mutation` | full |
| R-FPLG-044/1 | `create_plugin()` returns fresh distinct `S19FolioPlugin` instances matching plugin v1 metadata | `test_r_fplg_044_create_plugin_returns_fresh_instances` | full |
| R-FPLG-044/2 | `open_screen(path, pal)` returns `None` cleanly without raising on valid, missing, unsupported, and hostile inputs | `test_r_fplg_044_open_screen_returns_none_without_raising` | full |
| R-FPLG-044/3 | `pyproject.toml` parsed via `tomllib` and built wheel metadata `entry_points.txt` via `prepare_metadata_for_build_wheel` declare `[folio.plugins]` `s19 = s19_app.folio_plugin:create_plugin` | `test_r_fplg_044_pyproject_and_wheel_metadata_declare_folio_entry_point` | full |
| R-FPLG-045/1 | Clean subprocess importing `s19_app.folio_plugin` and `s19_app.folio_plugin.dossier` leaves `folio`, `textual`, and `s19_app.tui` absent from `sys.modules` | `test_r_fplg_045_import_plugin_package_no_forbidden_modules` | full |
| R-FPLG-045/2 | Clean subprocess running `create_plugin()`, `matches()`, `render_dossier()`, and `open_screen()` on a real `.s19` leaves `folio`, `textual`, and `s19_app.tui` absent from `sys.modules` | `test_r_fplg_045_execute_plugin_operations_no_forbidden_modules` | full |
