# Inc 1 Test Cases — Pure 4-Base Transcoder & Adaptive V2 Sheet Model

- **Batch:** `2026-12-08-patch-v2-and-nav-n1`
- **Increment:** `inc-1`
- **Test File:** `tests/test_patch_four_base.py`

| Case ID | Requirement | Test Function | What It Proves |
|---|---|---|---|
| `R-PE-V2.1/1` | `R-PE-V2.1` | `test_r_pe_v2_1_scalar_enum_and_bitmask_four_base_pair` | `four_base_for_row` computes synchronized `Before -> After` Physical, Raw Dec, Raw Hex, UTF-8, `changed`, and verdict across LINEAR scalar (`UWORD` little-endian `347190 -> 350000`, `9F 87 -> B8 88`), `FLOAT32_IEEE`, `enum`, and `bit mask` rows. |
| `R-PE-V2.2/1` | `R-PE-V2.2` | `test_r_pe_v2_2_ascii_text_four_base_and_nul_padding` | `four_base_for_row` formats ASCII text rows with decimal byte array, spaced uppercase hex, and quoted UTF-8 with `+<n> NUL` padding indicator. |
| `R-PE-V2.3/1` | `R-PE-V2.3` | `test_r_pe_v2_3_bench_curve_and_column_dir_map_cursor_cell` | `four_base_for_row` resolves exact cursor cell values, big-endian bytes, `COLUMN_DIR` address from `state.runs`, and `bench_tool` for `CURVE` and `MAP` rows. |
| `R-PE-V2.4/1` | `R-PE-V2.4` | `test_r_pe_v2_4_bidirectional_dec_hex_utf_transcoding` | `decode_base_input` converts `dec`, `hex` (both big-endian and little-endian), `utf`, and `FLOAT32_IEEE` hex into exact canonical physical/text values round-tripping through `encode_definition`. |
| `R-PE-V2.5/1` | `R-PE-V2.5` | `test_r_pe_v2_5_fail_closed_hostile_and_out_of_bounds_inputs` | Malformed hex, over-span hex, out-of-range raw dec, over-span UTF-8 return non-empty errors; C0/C1 control chars and Rich markup `[bold red]EVIL[/]` are scrubbed/literal (`C-17`). |
| `R-PE-V2.6/1` | `R-PE-V2.6` | `test_r_pe_v2_6_s19_memory_context_was_vs_now_and_unmapped` | `render_memory_context` emits 3 lines with lead/target/trail bytes, `--` for unmapped bytes, and changed-byte underline spans strictly on differing `NOW` bytes. |
| `R-PE-V2.7/1` | `R-PE-V2.7` | `test_r_pe_v2_7_v2_widths_header_rows_details_and_adaptive_limits` | Across view widths `52..140`, `fit_v2_widths`, `v2_header_line`, `v2_row_line`, `v2_detail_lines`, `adaptive_limits_cell`, and `compact_range_cell` never exceed `view_width` and switch cleanly between `├…┤` track (`w >= 15`) and compact `lo…hi`. |
| `R-PE-V2.8/1` | `R-PE-V2.8` | `test_r_pe_v2_8_pure_c7_isolation_and_zero_raw_hex_literals` | AST inspection of `s19_app/tui/patch_four_base.py` proves 0 `textual` imports and 0 raw `#RRGGBB` hex literals. |
