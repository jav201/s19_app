# Code-Wire extractor report

- Marks found: 90
- Graph nodes parsed: 91
- Real calls between marked nodes: 141
- Findings: 278 (244 drift, 34 info)
- Ambiguous call resolutions (a name matched several defs): 73
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 1 |
| Input in graph, not a parameter in code | 28 |
| Parameter in code, not an input in graph | 187 |
| Input type mismatch | 24 |
| Default value mismatch | 2 |
| Output type mismatch | 2 |
| Info: graph names the bare container only (loose match) | 34 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `IntelHexFile._load` | `_compute_overlap_state` | s19_app/hexfile.py:681 |
| `IntelHexFile._load` | `_resolve_hex_addresses` | s19_app/hexfile.py:481, s19_app/hexfile.py:534 |
| `IntelHexFile._load` | `sanitize_diagnostic_text` | s19_app/core.py:467, s19_app/hexfile.py:235, s19_app/hexfile.py:246, s19_app/hexfile.py:315, s19_app/hexfile.py:327, s19_app/hexfile.py:339, s19_app/hexfile.py:368, s19_app/hexfile.py:384, s19_app/hexfile.py:799, s19_app/hexfile.py:800, s19_app/hexfile.py:803 |
| `IntelHexFile.get_info_notices` | `IntelHexFile.get_out_of_order_records` | s19_app/hexfile.py:1124 |
| `IntelHexFile.get_info_notices` | `sanitize_diagnostic_text` | s19_app/hexfile.py:1116, s19_app/hexfile.py:1118 |
| `IntelHexFile.get_validation_findings` | `IntelHexFile.get_info_notices` | s19_app/hexfile.py:1233 |
| `IntelHexFile.get_validation_findings` | `IntelHexFile.get_overlap_details` | s19_app/hexfile.py:1210 |
| `IntelHexFile.get_validation_findings` | `IntelHexFile.get_warnings` | s19_app/hexfile.py:1232 |
| `IntelHexFile.get_validation_findings` | `sanitize_diagnostic_text` | s19_app/hexfile.py:1192, s19_app/hexfile.py:1194, s19_app/hexfile.py:1196, s19_app/hexfile.py:1205 |
| `IntelHexFile.get_warnings` | `IntelHexFile.get_overlap_details` | s19_app/hexfile.py:1063 |
| `IntelHexFile.get_warnings` | `sanitize_diagnostic_text` | s19_app/hexfile.py:1055, s19_app/hexfile.py:1057 |
| `IntelHexFile.validate_all` | `IntelHexFile.get_conflict_overlap_addresses` | s19_app/hexfile.py:1271 |
| `IntelHexFile.validate_all` | `IntelHexFile.get_warnings` | s19_app/hexfile.py:1274 |
| `S19File._load` | `SRecord.__init__` | s19_app/core.py:990 |
| `S19File._load` | `_compute_overlap_state` | s19_app/core.py:1098 |
| `S19File._load` | `sanitize_diagnostic_text` | s19_app/core.py:1006, s19_app/core.py:1034, s19_app/core.py:1036, s19_app/core.py:467, s19_app/core.py:914, s19_app/core.py:927, s19_app/core.py:934, s19_app/core.py:967, s19_app/core.py:996 |
| `S19File.get_conflict_overlap_addresses` | `_compute_overlap_state` | s19_app/core.py:1312 |
| `S19File.get_identical_overlap_addresses` | `_compute_overlap_state` | s19_app/core.py:1312 |
| `S19File.get_info_notices` | `S19File.get_out_of_order_records` | s19_app/core.py:1992 |
| `S19File.get_info_notices` | `sanitize_diagnostic_text` | s19_app/core.py:1984, s19_app/core.py:1986 |
| `S19File.get_overlap_addresses` | `_compute_overlap_state` | s19_app/core.py:1312 |
| `S19File.get_overlap_details` | `_compute_overlap_state` | s19_app/core.py:1312 |
| `S19File.get_validated_memory_map` | `S19File.get_memory_map` | s19_app/core.py:1692 |
| `S19File.get_validation_findings` | `S19File.get_info_notices` | s19_app/core.py:2099 |
| `S19File.get_validation_findings` | `S19File.get_overlap_details` | s19_app/core.py:2076 |
| `S19File.get_validation_findings` | `S19File.get_warnings` | s19_app/core.py:2098 |
| `S19File.get_validation_findings` | `sanitize_diagnostic_text` | s19_app/core.py:2058, s19_app/core.py:2060, s19_app/core.py:2062, s19_app/core.py:2071 |
| `S19File.get_warnings` | `S19File.get_overlap_details` | s19_app/core.py:1931 |
| `S19File.get_warnings` | `sanitize_diagnostic_text` | s19_app/core.py:1923, s19_app/core.py:1925 |
| `S19File.set_bytes_at` | `S19File.get_record_for_address` | s19_app/core.py:1506 |
| `S19File.set_bytes_at` | `_compute_overlap_state` | s19_app/core.py:1312 |
| `S19File.set_string_at` | `S19File.set_bytes_at` | s19_app/core.py:1444 |
| `S19File.validate_all` | `S19File.get_conflict_overlap_addresses` | s19_app/core.py:1350 |
| `S19File.validate_all` | `S19File.get_warnings` | s19_app/core.py:1353 |
| `S19InspectorScreen._build_header_text` | `_compute_crc_badge` | s19_app/folio_plugin/screen.py:2055 |
| `S19InspectorScreen._on_a2l_load_complete` | `S19InspectorScreen._build_header_text` | s19_app/folio_plugin/screen.py:2368 |
| `S19InspectorScreen._on_a2l_load_complete` | `S19InspectorScreen._build_load_diagnostic_status` | s19_app/folio_plugin/screen.py:1561 |
| `S19InspectorScreen._on_initial_load_complete` | `S19InspectorScreen._build_header_text` | s19_app/folio_plugin/screen.py:2368 |
| `S19InspectorScreen._on_initial_load_complete` | `S19InspectorScreen._build_load_diagnostic_status` | s19_app/folio_plugin/screen.py:1387 |
| `S19InspectorScreen._on_initial_load_complete` | `S19InspectorScreen._on_a2l_load_complete` | s19_app/folio_plugin/screen.py:1475 |
| `S19InspectorScreen._on_initial_load_complete` | `load_a2l_index` | s19_app/folio_plugin/screen.py:1461 |
| `SRecord.__init__` | `sanitize_diagnostic_text` | s19_app/core.py:632, s19_app/core.py:639, s19_app/core.py:646, s19_app/core.py:668, s19_app/core.py:696, s19_app/core.py:704 |
| `_append_segment_rows` | `_append_segment_narrow` | s19_app/folio_plugin/dossier.py:534, s19_app/folio_plugin/dossier.py:541 |
| `_check_a2l_overlaps` | `_classify_overlap_pair` | s19_app/validation/rules.py:1176 |
| `_classify_overlap_pair` | `_bitmask_byte_bits` | s19_app/validation/rules.py:898, s19_app/validation/rules.py:902 |
| `_compute_crc_badge` | `compute_snapshot_status_badge` | s19_app/folio_plugin/screen.py:150 |
| `_decode_raw_value` | `_decode_scalar` | s19_app/tui/a2l.py:4689, s19_app/tui/a2l.py:4693 |
| `_describe_array` | `_normalize_byte_order` | s19_app/tui/a2l.py:1376, s19_app/tui/a2l_definition.py:455 |
| `_describe_one` | `_describe_array` | s19_app/tui/a2l_definition.py:1543 |
| `_load_firmware_for_verify` | `IntelHexFile._load` | s19_app/hexfile.py:164 |
| `_load_firmware_for_verify` | `S19File._load` | s19_app/core.py:838 |
| `_load_firmware_for_verify` | `sanitize_diagnostic_text` | s19_app/core.py:1390, s19_app/core.py:1397, s19_app/core.py:844 |
| `_parse_record_layout_items` | `_a2l_number` | s19_app/tui/a2l.py:1860, s19_app/tui/a2l.py:1873, s19_app/tui/a2l.py:1912, s19_app/tui/a2l.py:1967, s19_app/tui/a2l.py:1968, s19_app/tui/a2l.py:2011, s19_app/tui/a2l.py:2042, s19_app/tui/a2l.py:2054 |
| `_shared_with` | `_selected_bits` | s19_app/tui/a2l_definition.py:4735, s19_app/tui/a2l_definition.py:4738 |
| `_walk_axis_pts_node` | `_a2l_number` | s19_app/tui/a2l_definition.py:433 |
| `_walk_declared_span` | `_a2l_number` | s19_app/tui/a2l_definition.py:433 |
| `_walk_nodes` | `_walk_axis_pts_node` | s19_app/tui/a2l_definition.py:973 |
| `_walk_nodes` | `_walk_declared_span` | s19_app/tui/a2l_definition.py:971 |
| `_walk_nodes` | `_walk_object_node` | s19_app/tui/a2l_definition.py:963 |
| `_walk_object_node` | `_a2l_number` | s19_app/tui/a2l_definition.py:433 |
| `build_describe_context` | `_describe_one` | s19_app/tui/a2l_definition.py:1200, s19_app/tui/a2l_definition.py:1228 |
| `build_describe_context` | `_normalize_byte_order` | s19_app/tui/a2l.py:1376, s19_app/tui/a2l_definition.py:455 |
| `build_describe_context` | `_walk_nodes` | s19_app/tui/a2l_definition.py:924 |
| `compute_asam_layout_span` | `_parse_record_layout_items` | s19_app/tui/a2l.py:3080 |
| `describe_definitions` | `_describe_one` | s19_app/tui/a2l_definition.py:799 |
| `describe_definitions` | `_normalize_byte_order` | s19_app/tui/a2l.py:1376, s19_app/tui/a2l_definition.py:455 |
| `describe_definitions` | `_shared_with` | s19_app/tui/a2l_definition.py:875, s19_app/tui/a2l_definition.py:885 |
| `describe_definitions` | `_walk_nodes` | s19_app/tui/a2l_definition.py:924 |
| `describe_in_context` | `_describe_one` | s19_app/tui/a2l_definition.py:1375 |
| `describe_in_context` | `_shared_with` | s19_app/tui/a2l_definition.py:1429, s19_app/tui/a2l_definition.py:1439 |
| `dispatch` | `IntelHexFile.get_validation_findings` | s19_app/cli.py:320 |
| `dispatch` | `S19File._load` | s19_app/core.py:838 |
| `dispatch` | `S19File.get_validation_findings` | s19_app/cli.py:320 |
| `dispatch` | `S19File.set_bytes_at` | s19_app/cli.py:476 |
| `dispatch` | `S19File.set_string_at` | s19_app/cli.py:443 |
| `dispatch` | `_load_firmware_for_verify` | s19_app/cli.py:307 |
| `dispatch` | `sanitize_diagnostic_text` | s19_app/cli.py:237, s19_app/cli.py:238, s19_app/cli.py:309, s19_app/cli.py:310, s19_app/core.py:1390, s19_app/core.py:1397, s19_app/core.py:844 |
| `encode_physical_to_raw_bytes` | `_encode_curve_record_bytes` | s19_app/tui/a2l.py:5336 |
| `extract_a2l_tags` | `_a2l_number` | s19_app/tui/a2l.py:5605, s19_app/tui/a2l.py:5765, s19_app/tui/a2l.py:5976 |
| `extract_a2l_tags` | `_normalize_byte_order` | s19_app/tui/a2l.py:1376, s19_app/tui/a2l.py:2134, s19_app/tui/a2l.py:5870, s19_app/tui/a2l.py:5891, s19_app/tui/a2l.py:809 |
| `extract_a2l_tags` | `_parse_bit_operation_block` | s19_app/tui/a2l.py:5983 |
| `extract_a2l_tags` | `_parse_record_layout_items` | s19_app/tui/a2l.py:2136 |
| `extract_a2l_tags` | `classify_address` | s19_app/tui/a2l.py:6101 |
| `extract_a2l_tags` | `compute_asam_layout_span` | s19_app/tui/a2l.py:6076 |
| `extract_a2l_tags` | `extract_memory_segments` | s19_app/tui/a2l.py:5478 |
| `extract_a2l_tags` | `extract_mod_common_alignments` | s19_app/tui/a2l.py:5483 |
| `extract_a2l_tags` | `extract_module_metadata` | s19_app/tui/a2l.py:5479 |
| `extract_axis_pts` | `_a2l_number` | s19_app/tui/a2l.py:3810, s19_app/tui/a2l.py:3827 |
| `extract_axis_pts` | `_normalize_byte_order` | s19_app/tui/a2l.py:1376, s19_app/tui/a2l.py:2134, s19_app/tui/a2l.py:3835, s19_app/tui/a2l.py:809 |
| `extract_axis_pts` | `_parse_record_layout_items` | s19_app/tui/a2l.py:2136 |
| `extract_axis_pts` | `classify_address` | s19_app/tui/a2l.py:3890 |
| `extract_axis_pts` | `compute_asam_layout_span` | s19_app/tui/a2l.py:3877 |
| `extract_axis_pts` | `extract_memory_segments` | s19_app/tui/a2l.py:3749 |
| `extract_axis_pts` | `extract_mod_common_alignments` | s19_app/tui/a2l.py:3754 |
| `extract_axis_pts` | `extract_module_metadata` | s19_app/tui/a2l.py:3750 |
| `extract_compu_tables` | `_a2l_number` | s19_app/tui/a2l.py:2399 |
| `extract_declared_spans` | `_a2l_number` | s19_app/tui/a2l.py:6292 |
| `extract_memory_segments` | `_a2l_number` | s19_app/tui/a2l.py:2548, s19_app/tui/a2l.py:2564, s19_app/tui/a2l.py:2619, s19_app/tui/a2l.py:2622, s19_app/tui/a2l.py:2672, s19_app/tui/a2l.py:2673 |
| `extract_mod_common_alignments` | `_a2l_number` | s19_app/tui/a2l.py:2850 |
| `extract_module_metadata` | `_a2l_number` | s19_app/tui/a2l.py:2767 |
| `extract_record_layouts` | `_normalize_byte_order` | s19_app/tui/a2l.py:1376, s19_app/tui/a2l.py:2134 |
| `extract_record_layouts` | `_parse_record_layout_items` | s19_app/tui/a2l.py:2136 |
| `load_a2l_index` | `_decode_raw_value` | s19_app/tui/a2l.py:6492 |
| `load_a2l_index` | `extract_compu_tables` | s19_app/folio_plugin/engine.py:1169 |
| `load_a2l_index` | `extract_record_layouts` | s19_app/folio_plugin/engine.py:1167 |
| `load_a2l_index` | `parse_a2l_file` | s19_app/folio_plugin/engine.py:1178 |
| `load_image_snapshot` | `IntelHexFile._load` | s19_app/hexfile.py:164 |
| `load_image_snapshot` | `IntelHexFile.get_conflict_overlap_addresses` | s19_app/folio_plugin/engine.py:991 |
| `load_image_snapshot` | `IntelHexFile.get_identical_overlap_addresses` | s19_app/folio_plugin/engine.py:992 |
| `load_image_snapshot` | `IntelHexFile.get_out_of_order_records` | s19_app/folio_plugin/engine.py:996 |
| `load_image_snapshot` | `IntelHexFile.get_overlap_details` | s19_app/folio_plugin/engine.py:705 |
| `load_image_snapshot` | `IntelHexFile.get_validated_memory_map` | s19_app/folio_plugin/engine.py:1001 |
| `load_image_snapshot` | `S19File._load` | s19_app/core.py:838 |
| `load_image_snapshot` | `S19File.get_conflict_overlap_addresses` | s19_app/folio_plugin/engine.py:991 |
| `load_image_snapshot` | `S19File.get_identical_overlap_addresses` | s19_app/folio_plugin/engine.py:992 |
| `load_image_snapshot` | `S19File.get_out_of_order_records` | s19_app/folio_plugin/engine.py:996 |
| `load_image_snapshot` | `S19File.get_overlap_details` | s19_app/folio_plugin/engine.py:705 |
| `load_image_snapshot` | `S19File.get_validated_memory_map` | s19_app/folio_plugin/engine.py:1001 |
| `load_image_snapshot` | `_build_segments` | s19_app/folio_plugin/engine.py:1045 |
| `load_image_snapshot` | `_format_warning_samples` | s19_app/folio_plugin/engine.py:1026 |
| `load_image_snapshot` | `build_mem_map_s19` | s19_app/folio_plugin/engine.py:999 |
| `load_image_snapshot` | `sanitize_diagnostic_text` | s19_app/core.py:1390, s19_app/core.py:1397, s19_app/core.py:844 |
| `parse_a2l_file` | `_build_section_tree_into` | s19_app/tui/a2l.py:6387 |
| `parse_a2l_file` | `_normalize_byte_order` | s19_app/tui/a2l.py:1376, s19_app/tui/a2l.py:2134 |
| `parse_a2l_file` | `_parse_record_layout_items` | s19_app/tui/a2l.py:2136 |
| `parse_a2l_file` | `classify_address` | s19_app/tui/a2l.py:6428 |
| `parse_a2l_file` | `extract_a2l_tags` | s19_app/tui/a2l.py:6411 |
| `parse_a2l_file` | `extract_axis_pts` | s19_app/tui/a2l.py:6397 |
| `parse_a2l_file` | `extract_compu_tables` | s19_app/tui/a2l.py:6393 |
| `parse_a2l_file` | `extract_declared_spans` | s19_app/tui/a2l.py:6422 |
| `parse_a2l_file` | `extract_memory_segments` | s19_app/tui/a2l.py:6394 |
| `parse_a2l_file` | `extract_mod_common_alignments` | s19_app/tui/a2l.py:6396 |
| `parse_a2l_file` | `extract_module_metadata` | s19_app/tui/a2l.py:6395 |
| `render_compact_dossier` | `_append_segment_rows` | s19_app/folio_plugin/dossier.py:1091 |
| `render_compact_dossier` | `compute_snapshot_status_badge` | s19_app/folio_plugin/dossier.py:992 |
| `validate_a2l_structure` | `_check_a2l_overlaps` | s19_app/validation/rules.py:2248 |
| `validate_a2l_structure` | `_check_a2l_segments_and_metadata` | s19_app/validation/rules.py:2244 |
| `validate_a2l_structure` | `_collect_group_function_refs` | s19_app/validation/rules.py:2240 |
| `validate_artifact_consistency` | `_span_first_overlap` | s19_app/validation/engine.py:339 |
| `validate_artifact_consistency` | `firmware_findings_to_issues` | s19_app/validation/engine.py:219 |
| `validate_artifact_consistency` | `validate_a2l_structure` | s19_app/validation/engine.py:232 |

Top-level sites (no marked node above them):

- `IntelHexFile.get_out_of_order_records`: s19_app/tui/services/load_service.py:84
- `IntelHexFile.get_overlap_addresses`: s19_app/tui/app/mac_view.py:640
- `S19File.get_memory_map`: s19_app/core.py:1698, s19_app/core.py:2109, s19_app/core.py:2145, s19_app/tui/app/deps.py:276, s19_app/tui/changes/verify.py:115, s19_app/tui/services/full_calibration_compare_service.py:369
- `S19File.get_out_of_order_records`: s19_app/tui/services/load_service.py:84
- `S19File.get_overlap_addresses`: s19_app/tui/app/mac_view.py:640
- `S19File.get_record_for_address`: s19_app/core.py:1606
- `S19File.set_bytes_at`: s19_app/core.py:1617
- `S19InspectorScreen._build_header_text`: s19_app/folio_plugin/screen.py:565
- `S19InspectorScreen._on_initial_load_complete`: s19_app/folio_plugin/screen.py:1242
- `_build_section_tree_into`: s19_app/tui/a2l.py:1057
- `_decode_scalar`: s19_app/tui/a2l.py:6570, s19_app/tui/a2l_definition.py:3765, s19_app/tui/a2l_definition.py:3932, s19_app/tui/a2l_definition.py:5362, s19_app/tui/definition_sheet.py:766 (ref)
- `_scrub_issue_message`: s19_app/tui/services/report_addendum.py:76, s19_app/validation/model.py:163
- `build_describe_context`: s19_app/tui/app/file_load.py:1156
- `build_mem_map_s19`: s19_app/tui/services/load_service.py:59
- `build_parser`: s19_app/cli.py:496
- `build_range_validity_hex`: s19_app/tui/services/load_service.py:115
- `build_range_validity_s19`: s19_app/tui/services/load_service.py:75
- `describe_definitions`: s19_app/tui/a2l_definition.py:761, s19_app/tui/a2l_parameter_picker.py:679, s19_app/tui/a2l_parameter_picker.py:826, s19_app/tui/services/artifact_diff_report_service.py:1878, s19_app/tui/services/cdfx_import_service.py:1525, s19_app/tui/services/cdfx_import_service.py:1884, s19_app/tui/services/check_report_service.py:291, s19_app/tui/services/full_calibration_compare_service.py:926, s19_app/tui/services/full_calibration_compare_service.py:927
- `describe_in_context`: s19_app/tui/a2l_parameter_picker.py:676, s19_app/tui/app/patch.py:1883
- `dispatch`: s19_app/cli.py:498
- `encode_physical_to_raw_bytes`: s19_app/tui/a2l_definition.py:4538, s19_app/tui/services/change_service.py:661
- `extract_compu_tables`: s19_app/tui/app/deps.py:102
- `extract_memory_segments`: s19_app/tui/segment_split_view.py:1615, s19_app/tui/services/a2l_compare_service.py:1278
- `extract_record_layouts`: s19_app/tui/app/deps.py:100
- `firmware_findings_to_issues`: s19_app/tui/app/mac_view.py:643
- `load_image_snapshot`: s19_app/folio_plugin/dossier.py:1196, s19_app/folio_plugin/screen.py:1216
- `parse_a2l_file`: docs/images/capture_readme_media.py:85, s19_app/tui/app/deps.py:242, s19_app/tui/app/deps.py:244, s19_app/tui/services/flow_execution_service.py:430, s19_app/tui/services/flow_execution_service.py:563, s19_app/tui/services/full_calibration_compare_service.py:840, s19_app/tui/services/full_calibration_compare_service.py:850, s19_app/tui/services/variant_execution_service.py:2665
- `render_compact_dossier`: s19_app/folio_plugin/dossier.py:1207
- `validate_a2l_structure`: s19_app/tui/a2l.py:7330
- `validate_artifact_consistency`: s19_app/tui/services/validation_service.py:321

## Graph node without mark (no code yet)

- `s19_app/tui/app/mac_view.py` — `S19TuiApp._compute_mac_view_payload`

## Input in graph, not a parameter in code

- `s19_app/core.py:129` — graph input `max_len=256` not a parameter of `sanitize_diagnostic_text`
- `s19_app/core.py:581` — graph input `line_number=None` not a parameter of `SRecord.__init__`
- `s19_app/core.py:1619` — graph input `include_invalid=True` not a parameter of `S19File.get_memory_map`
- `s19_app/core.py:1412` — graph input `encoding='ascii'` not a parameter of `S19File.set_string_at`
- `s19_app/core.py:1315` — graph input `strict=False` not a parameter of `S19File.validate_all`
- `s19_app/hexfile.py:1236` — graph input `strict=False` not a parameter of `IntelHexFile.validate_all`
- `s19_app/folio_plugin/engine.py:761` — graph input `sorted_identical=()` not a parameter of `_build_segments`
- `s19_app/folio_plugin/engine.py:871` — graph input `max_bytes=33554432` not a parameter of `load_image_snapshot`
- `s19_app/folio_plugin/engine.py:1082` — graph input `max_bytes=67108864` not a parameter of `load_a2l_index`
- `s19_app/folio_plugin/dossier.py:876` — graph input `max_lines=40` not a parameter of `render_compact_dossier`
- `s19_app/render/hexview.py:60` — graph input `include_invalid=True` not a parameter of `build_mem_map_s19`
- `s19_app/tui/a2l.py:1062` — graph input `unresolved_includes=None` not a parameter of `_build_section_tree_into`
- `s19_app/tui/a2l.py:2709` — graph input `address_extension=None` not a parameter of `classify_address`
- `s19_app/tui/a2l.py:2952` — graph input `record_layout_name=''` not a parameter of `compute_asam_layout_span`
- `s19_app/tui/a2l.py:3727` — graph input `mod_common_alignments=None` not a parameter of `extract_axis_pts`
- `s19_app/tui/a2l.py:4664` — graph input `decode_endian='little'` not a parameter of `_decode_raw_value`
- `s19_app/tui/a2l.py:5450` — graph input `memory_segments=None` not a parameter of `extract_a2l_tags`
- `s19_app/tui/a2l.py:6205` — graph input `include_metadata=False` not a parameter of `extract_declared_spans`
- `s19_app/tui/a2l.py:6366` — graph input `progress=None` not a parameter of `parse_a2l_file`
- `s19_app/tui/a2l_definition.py:929` — graph input `module_index=-1` not a parameter of `_walk_nodes`
- `s19_app/tui/a2l_definition.py:980` — graph input `module_index=0` not a parameter of `_walk_object_node`
- `s19_app/tui/a2l_definition.py:1025` — graph input `module_index=0` not a parameter of `_walk_declared_span`
- `s19_app/tui/a2l_definition.py:1051` — graph input `module_index=0` not a parameter of `_walk_axis_pts_node`
- `s19_app/tui/a2l_definition.py:5135` — graph input `own_scope=None` not a parameter of `_shared_with`
- `s19_app/validation/model.py:34` — graph input `max_length=500` not a parameter of `_scrub_issue_message`
- `s19_app/validation/rules.py:1966` — graph input `tags=None` not a parameter of `validate_a2l_structure`
- `s19_app/validation/engine.py:66` — graph input `cap_per_severity=500` not a parameter of `firmware_findings_to_issues`
- `s19_app/validation/engine.py:148` — graph input `firmware_artifact='s19'` not a parameter of `validate_artifact_consistency`

## Parameter in code, not an input in graph

- `s19_app/core.py:129` — parameter `text: str` not in graph
- `s19_app/core.py:129` — parameter `max_len: int` not in graph
- `s19_app/core.py:581` — parameter `raw_line: str` not in graph
- `s19_app/core.py:581` — parameter `line_number: Optional[int]` not in graph
- `s19_app/core.py:1619` — parameter `include_invalid: bool` not in graph
- `s19_app/core.py:1446` — parameter `address: int` not in graph
- `s19_app/core.py:1412` — parameter `address: int` not in graph
- `s19_app/core.py:1412` — parameter `text: str` not in graph
- `s19_app/core.py:1412` — parameter `encoding: str` not in graph
- `s19_app/core.py:1315` — parameter `strict: bool` not in graph
- `s19_app/hexfile.py:42` — parameter `address: int` not in graph
- `s19_app/hexfile.py:42` — parameter `data_len: int` not in graph
- `s19_app/hexfile.py:42` — parameter `use_segment: bool` not in graph
- `s19_app/hexfile.py:42` — parameter `upper_address: int` not in graph
- `s19_app/hexfile.py:1236` — parameter `strict: bool` not in graph
- `s19_app/cli.py:377` — parameter `args: argparse.Namespace` not in graph
- `s19_app/folio_plugin/engine.py:761` — parameter `ranges: Sequence[tuple[int, int]]` not in graph
- `s19_app/folio_plugin/engine.py:761` — parameter `total_bytes: int` not in graph
- `s19_app/folio_plugin/engine.py:761` — parameter `sorted_overlaps: Sequence[int]` not in graph
- `s19_app/folio_plugin/engine.py:761` — parameter `sorted_conflicts: Sequence[int]` not in graph
- `s19_app/folio_plugin/engine.py:761` — parameter `sorted_identical: Sequence[int]` not in graph
- `s19_app/folio_plugin/engine.py:871` — parameter `path: Path` not in graph
- `s19_app/folio_plugin/engine.py:871` — parameter `max_bytes: int` not in graph
- `s19_app/folio_plugin/engine.py:1082` — parameter `a2l_path: Path` not in graph
- `s19_app/folio_plugin/engine.py:1082` — parameter `snapshot: ImageSnapshot` not in graph
- `s19_app/folio_plugin/engine.py:1082` — parameter `max_bytes: int` not in graph
- `s19_app/folio_plugin/dossier.py:382` — parameter `lines: list[Text]` not in graph
- `s19_app/folio_plugin/dossier.py:382` — parameter `seg: SegmentInfo` not in graph
- `s19_app/folio_plugin/dossier.py:382` — parameter `range_str: str` not in graph
- `s19_app/folio_plugin/dossier.py:382` — parameter `size_str: str` not in graph
- `s19_app/folio_plugin/dossier.py:382` — parameter `width: int` not in graph
- `s19_app/folio_plugin/dossier.py:463` — parameter `lines: list[Text]` not in graph
- `s19_app/folio_plugin/dossier.py:463` — parameter `segments: Sequence[SegmentInfo]` not in graph
- `s19_app/folio_plugin/dossier.py:463` — parameter `max_segments: int` not in graph
- `s19_app/folio_plugin/dossier.py:463` — parameter `width: int` not in graph
- `s19_app/folio_plugin/dossier.py:876` — parameter `snapshot: ImageSnapshot` not in graph
- `s19_app/folio_plugin/dossier.py:876` — parameter `width: int` not in graph
- `s19_app/folio_plugin/dossier.py:876` — parameter `pal: Mapping[str, str] | None` not in graph
- `s19_app/folio_plugin/dossier.py:876` — parameter `max_segments: int` not in graph
- `s19_app/folio_plugin/dossier.py:876` — parameter `max_ascii: int` not in graph
- `s19_app/folio_plugin/dossier.py:876` — parameter `max_head_bytes: int` not in graph
- `s19_app/folio_plugin/dossier.py:876` — parameter `max_lines: int` not in graph
- `s19_app/folio_plugin/screen.py:1247` — parameter `load_gen: int` not in graph
- `s19_app/folio_plugin/screen.py:1247` — parameter `snapshot: ImageSnapshot | None` not in graph
- `s19_app/folio_plugin/screen.py:1247` — parameter `error: str | None` not in graph
- `s19_app/folio_plugin/screen.py:1247` — parameter `candidates: tuple[Path, ...]` not in graph
- `s19_app/folio_plugin/screen.py:1478` — parameter `agen: int` not in graph
- `s19_app/folio_plugin/screen.py:1478` — parameter `a2l_path: Path` not in graph
- `s19_app/folio_plugin/screen.py:1478` — parameter `index: A2LIndex | None` not in graph
- `s19_app/render/hexview.py:60` — parameter `s19: S19File` not in graph
- `s19_app/render/hexview.py:60` — parameter `include_invalid: bool` not in graph
- `s19_app/render/hexview.py:137` — parameter `s19: S19File` not in graph
- `s19_app/render/hexview.py:201` — parameter `hex_file: IntelHexFile` not in graph
- `s19_app/tui/a2l.py:1062` — parameter `path: Path` not in graph
- `s19_app/tui/a2l.py:1062` — parameter `progress: Optional[A2LProgress]` not in graph
- `s19_app/tui/a2l.py:1062` — parameter `errors: _CappedErrors` not in graph
- `s19_app/tui/a2l.py:1062` — parameter `unresolved_includes: Optional[list[dict]]` not in graph
- `s19_app/tui/a2l.py:2709` — parameter `address: Optional[int]` not in graph
- `s19_app/tui/a2l.py:2709` — parameter `segments: list[dict]` not in graph
- `s19_app/tui/a2l.py:2709` — parameter `module_index: Optional[int]` not in graph
- `s19_app/tui/a2l.py:2709` — parameter `address_extension: Optional[int]` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `section: str` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `kind: Optional[str]` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `layout_info: Optional[dict]` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `datatype: Optional[str]` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `address_type: str` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `virtual: bool` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `number_val: Optional[int]` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `matrix_dims: Optional[list[int]]` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `array_size: Optional[int]` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `axis_entries: Optional[list[tuple[str, Optional[int], str]]]` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `axis_pts_lookup: Optional[dict[tuple[int, str], int]]` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `module_index: int` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `mod_common_alignments: Optional[dict[str, int]]` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `max_pts: Optional[int]` not in graph
- `s19_app/tui/a2l.py:2952` — parameter `record_layout_name: str` not in graph
- `s19_app/tui/a2l.py:3727` — parameter `sections: list[dict]` not in graph
- `s19_app/tui/a2l.py:3727` — parameter `record_layouts_by_name: Optional[dict[str, dict]]` not in graph
- `s19_app/tui/a2l.py:3727` — parameter `compu_methods_by_name: Optional[dict[str, dict]]` not in graph
- `s19_app/tui/a2l.py:3727` — parameter `memory_segments: Optional[list[dict]]` not in graph
- `s19_app/tui/a2l.py:3727` — parameter `modules_info: Optional[list[dict]]` not in graph
- `s19_app/tui/a2l.py:3727` — parameter `mod_common_alignments: Optional[dict[str, dict[str, int]]]` not in graph
- `s19_app/tui/a2l.py:3727` — parameter `scoped_record_layouts: Optional[dict[tuple[int, str], dict]]` not in graph
- `s19_app/tui/a2l.py:4650` — parameter `raw: bytes` not in graph
- `s19_app/tui/a2l.py:4650` — parameter `decode_type: str` not in graph
- `s19_app/tui/a2l.py:4664` — parameter `raw_bytes: bytes` not in graph
- `s19_app/tui/a2l.py:4664` — parameter `decode_type: str` not in graph
- `s19_app/tui/a2l.py:4664` — parameter `element_count: int` not in graph
- `s19_app/tui/a2l.py:4664` — parameter `decode_endian: str` not in graph
- `s19_app/tui/a2l.py:5063` — parameter `tag: dict` not in graph
- `s19_app/tui/a2l.py:5063` — parameter `values: list[Any]` not in graph
- `s19_app/tui/a2l.py:5063` — parameter `compu_methods_by_name: Optional[dict]` not in graph
- `s19_app/tui/a2l.py:5063` — parameter `compu_tabs_by_name: Optional[dict]` not in graph
- `s19_app/tui/a2l.py:5241` — parameter `tag: dict` not in graph
- `s19_app/tui/a2l.py:5241` — parameter `physical_value: Any` not in graph
- `s19_app/tui/a2l.py:5241` — parameter `compu_methods_by_name: Optional[dict]` not in graph
- `s19_app/tui/a2l.py:5241` — parameter `compu_tabs_by_name: Optional[dict]` not in graph
- `s19_app/tui/a2l.py:5450` — parameter `sections: list[dict]` not in graph
- `s19_app/tui/a2l.py:5450` — parameter `record_layouts_by_name: Optional[dict[str, dict]]` not in graph
- `s19_app/tui/a2l.py:5450` — parameter `compu_methods_by_name: Optional[dict[str, dict]]` not in graph
- `s19_app/tui/a2l.py:5450` — parameter `errors: Optional[list[str]]` not in graph
- `s19_app/tui/a2l.py:5450` — parameter `axis_pts_list: Optional[list[dict]]` not in graph
- `s19_app/tui/a2l.py:5450` — parameter `modules_info: Optional[list[dict]]` not in graph
- `s19_app/tui/a2l.py:5450` — parameter `mod_common_alignments: Optional[dict[str, dict[str, int]]]` not in graph
- `s19_app/tui/a2l.py:5450` — parameter `memory_segments: Optional[list[dict]]` not in graph
- `s19_app/tui/a2l.py:5450` — parameter `scoped_record_layouts: Optional[dict[tuple[int, str], dict]]` not in graph
- `s19_app/tui/a2l.py:6205` — parameter `sections: list[dict]` not in graph
- `s19_app/tui/a2l.py:6205` — parameter `record_layouts_by_name: Optional[dict[str, dict]]` not in graph
- `s19_app/tui/a2l.py:6205` — parameter `include_metadata: bool` not in graph
- `s19_app/tui/a2l.py:6366` — parameter `path: Path` not in graph
- `s19_app/tui/a2l.py:6366` — parameter `progress: Optional[A2LProgress]` not in graph
- `s19_app/tui/a2l_definition.py:929` — parameter `nodes: Iterable[dict]` not in graph
- `s19_app/tui/a2l_definition.py:929` — parameter `mod_common: Optional[dict]` not in graph
- `s19_app/tui/a2l_definition.py:929` — parameter `walked: _DescribeMaps` not in graph
- `s19_app/tui/a2l_definition.py:929` — parameter `a2l_data: dict` not in graph
- `s19_app/tui/a2l_definition.py:929` — parameter `module_index: int` not in graph
- `s19_app/tui/a2l_definition.py:980` — parameter `node: dict` not in graph
- `s19_app/tui/a2l_definition.py:980` — parameter `node_name: str` not in graph
- `s19_app/tui/a2l_definition.py:980` — parameter `parsed: tuple` not in graph
- `s19_app/tui/a2l_definition.py:980` — parameter `position: int` not in graph
- `s19_app/tui/a2l_definition.py:980` — parameter `mod_common: Optional[dict]` not in graph
- `s19_app/tui/a2l_definition.py:980` — parameter `walked: _DescribeMaps` not in graph
- `s19_app/tui/a2l_definition.py:980` — parameter `module_index: int` not in graph
- `s19_app/tui/a2l_definition.py:1025` — parameter `node: dict` not in graph
- `s19_app/tui/a2l_definition.py:1025` — parameter `node_name: str` not in graph
- `s19_app/tui/a2l_definition.py:1025` — parameter `position: int` not in graph
- `s19_app/tui/a2l_definition.py:1025` — parameter `walked: _DescribeMaps` not in graph
- `s19_app/tui/a2l_definition.py:1025` — parameter `a2l_data: dict` not in graph
- `s19_app/tui/a2l_definition.py:1025` — parameter `module_index: int` not in graph
- `s19_app/tui/a2l_definition.py:1051` — parameter `node: dict` not in graph
- `s19_app/tui/a2l_definition.py:1051` — parameter `position: int` not in graph
- `s19_app/tui/a2l_definition.py:1051` — parameter `mod_common: Optional[dict]` not in graph
- `s19_app/tui/a2l_definition.py:1051` — parameter `walked: _DescribeMaps` not in graph
- `s19_app/tui/a2l_definition.py:1051` — parameter `a2l_data: dict` not in graph
- `s19_app/tui/a2l_definition.py:1051` — parameter `module_index: int` not in graph
- `s19_app/tui/a2l_definition.py:1448` — parameter `name: str` not in graph
- `s19_app/tui/a2l_definition.py:1448` — parameter `tags_by_name: dict[str, list[dict]]` not in graph
- `s19_app/tui/a2l_definition.py:1448` — parameter `object_sections_by_name: dict[str, list[dict]]` not in graph
- `s19_app/tui/a2l_definition.py:1448` — parameter `compu_methods_by_name: dict[str, dict]` not in graph
- `s19_app/tui/a2l_definition.py:1448` — parameter `compu_tables_by_name: dict[str, dict]` not in graph
- `s19_app/tui/a2l_definition.py:1448` — parameter `a2l_data: dict` not in graph
- `s19_app/tui/a2l_definition.py:2797` — parameter `tag: dict` not in graph
- `s19_app/tui/a2l_definition.py:2797` — parameter `section: Optional[dict]` not in graph
- `s19_app/tui/a2l_definition.py:2797` — parameter `a2l_data: dict` not in graph
- `s19_app/tui/a2l_definition.py:2797` — parameter `base: Definition` not in graph
- `s19_app/tui/a2l_definition.py:4668` — parameter `address: int` not in graph
- `s19_app/tui/a2l_definition.py:4668` — parameter `byte_length: int` not in graph
- `s19_app/tui/a2l_definition.py:4668` — parameter `byte_order: str` not in graph
- `s19_app/tui/a2l_definition.py:5135` — parameter `definition: Definition` not in graph
- `s19_app/tui/a2l_definition.py:5135` — parameter `index: _OccupancyIndex` not in graph
- `s19_app/tui/a2l_definition.py:5135` — parameter `own_position: Optional[int]` not in graph
- `s19_app/tui/a2l_definition.py:5135` — parameter `mask_of: Callable[[str], Optional[int]]` not in graph
- `s19_app/tui/a2l_definition.py:5135` — parameter `materialize: Callable[[tuple], tuple]` not in graph
- `s19_app/tui/a2l_definition.py:5135` — parameter `entry_scopes: Optional[Mapping[int, tuple[int, int]]]` not in graph
- `s19_app/tui/a2l_definition.py:5135` — parameter `own_scope: Optional[tuple[int, int]]` not in graph
- `s19_app/tui/a2l_definition.py:765` — parameter `names: Iterable[str]` not in graph
- `s19_app/tui/a2l_definition.py:1331` — parameter `a2l_data: dict` not in graph
- `s19_app/tui/a2l_definition.py:1388` — parameter `names: Iterable[str]` not in graph
- `s19_app/validation/model.py:34` — parameter `message: str` not in graph
- `s19_app/validation/model.py:34` — parameter `max_length: int` not in graph
- `s19_app/validation/rules.py:684` — parameter `address: int` not in graph
- `s19_app/validation/rules.py:684` — parameter `byte_length: int` not in graph
- `s19_app/validation/rules.py:684` — parameter `endian: str` not in graph
- `s19_app/validation/rules.py:853` — parameter `a: dict[str, Any]` not in graph
- `s19_app/validation/rules.py:853` — parameter `b: dict[str, Any]` not in graph
- `s19_app/validation/rules.py:1113` — parameter `symbols: list[dict[str, Any]]` not in graph
- `s19_app/validation/rules.py:1344` — parameter `a2l_data: dict` not in graph
- `s19_app/validation/rules.py:1344` — parameter `symbols: list[dict[str, Any]]` not in graph
- `s19_app/validation/rules.py:1790` — parameter `sections: list[dict]` not in graph
- `s19_app/validation/rules.py:1790` — parameter `known_by_module: dict[int, set[str]]` not in graph
- `s19_app/validation/rules.py:1790` — parameter `unscoped_known: Optional[set[str]]` not in graph
- `s19_app/validation/rules.py:1966` — parameter `a2l_data: dict` not in graph
- `s19_app/validation/rules.py:1966` — parameter `tags: Optional[list[dict]]` not in graph
- `s19_app/validation/engine.py:42` — parameter `start: int` not in graph
- `s19_app/validation/engine.py:42` — parameter `length: int` not in graph
- `s19_app/validation/engine.py:66` — parameter `findings: Sequence[Mapping[str, Any]]` not in graph
- `s19_app/validation/engine.py:66` — parameter `artifact: str` not in graph
- `s19_app/validation/engine.py:66` — parameter `cap_per_severity: int` not in graph
- `s19_app/validation/engine.py:148` — parameter `mac_records: list[dict]` not in graph
- `s19_app/validation/engine.py:148` — parameter `a2l_tags: list[dict]` not in graph
- `s19_app/validation/engine.py:148` — parameter `a2l_data: Optional[dict]` not in graph
- `s19_app/validation/engine.py:148` — parameter `s19_ranges: list[tuple[int, int]]` not in graph
- `s19_app/validation/engine.py:148` — parameter `overlapped_addresses: Optional[set[int]]` not in graph
- `s19_app/validation/engine.py:148` — parameter `alias_policy: str` not in graph
- `s19_app/validation/engine.py:148` — parameter `identical_overlapped_addresses: Optional[set[int]]` not in graph
- `s19_app/validation/engine.py:148` — parameter `firmware_findings: Optional[Sequence[Mapping[str, Any]]]` not in graph
- `s19_app/validation/engine.py:148` — parameter `firmware_artifact: str` not in graph

## Input type mismatch

- `s19_app/core.py:1446` — `byte_list`: graph `int address, list[int]` vs code `list[int]`
- `s19_app/hexfile.py:42` — `segment_base`: graph `int address, int data_len, bool use_segment, int upper_address, int` vs code `int`
- `s19_app/cli.py:377` — `parser`: graph `argparse.Namespace args, argparse.ArgumentParser` vs code `argparse.ArgumentParser`
- `s19_app/folio_plugin/dossier.py:382` — `styles`: graph `list lines, SegmentInfo seg, str range_str, str size_str, int width, Mapping` vs code `Mapping[str, Style]`
- `s19_app/folio_plugin/dossier.py:463` — `styles`: graph `list lines, Sequence segments, int max_segments, int width, Mapping` vs code `Mapping[str, Style]`
- `s19_app/folio_plugin/screen.py:1247` — `initial_bins`: graph `int load_gen, Optional[ImageSnapshot] snapshot, Optional[str] error, tuple candidates, tuple` vs code `tuple[HeatmapBin, ...]`
- `s19_app/folio_plugin/screen.py:1478` — `error`: graph `int agen, Optional[A2LIndex] index, Optional[str]` vs code `str | None`
- `s19_app/render/hexview.py:137` — `ranges`: graph `S19File s19, list` vs code `List[Tuple[int, int]]`
- `s19_app/render/hexview.py:201` — `ranges`: graph `IntelHexFile hex_file, list` vs code `List[Tuple[int, int]]`
- `s19_app/tui/a2l.py:4650` — `decode_endian`: graph `bytes raw, str decode_type, str` vs code `str`
- `s19_app/tui/a2l.py:5063` — `record_layouts_by_name`: graph `dict tag, Sequence physical_values, dict compu_methods_by_name, dict compu_tabs_by_name, dict` vs code `Optional[dict]`
- `s19_app/tui/a2l.py:5241` — `record_layouts_by_name`: graph `dict tag, Any physical_value, dict compu_methods_by_name, dict compu_tabs_by_name, dict` vs code `Optional[dict]`
- `s19_app/tui/a2l_definition.py:1448` — `maps`: graph `str name, dict tags_by_name, dict object_sections_by_name, dict compu_methods_by_name, dict compu_tables_by_name, dict a2l_data, dict` vs code `dict`
- `s19_app/tui/a2l_definition.py:2797` — `maps`: graph `dict tag, Optional[dict] section, dict a2l_data, Definition base, dict` vs code `dict`
- `s19_app/tui/a2l_definition.py:4668` — `bit_mask`: graph `int address, int byte_length, str byte_order, Optional[int]` vs code `Optional[int]`
- `s19_app/tui/a2l_definition.py:765` — `a2l_data`: graph `Iterable names, dict` vs code `dict`
- `s19_app/tui/a2l_definition.py:1331` — `names`: graph `dict a2l_data, Sequence` vs code `Sequence[str]`
- `s19_app/tui/a2l_definition.py:1388` — `context`: graph `Iterable names, DescribeContext` vs code `DescribeContext`
- `s19_app/validation/rules.py:684` — `bit_mask`: graph `int address, int byte_length, str endian, int` vs code `int`
- `s19_app/validation/rules.py:853` — `seg_name`: graph `dict a, dict b, str` vs code `str`
- `s19_app/validation/rules.py:1113` — `seg_name_by_sym`: graph `list symbols, dict` vs code `dict[int, str]`
- `s19_app/validation/rules.py:1344` — `sections`: graph `dict a2l_data, list symbols, list` vs code `list[dict]`
- `s19_app/validation/rules.py:1790` — `global_known`: graph `list sections, dict known_by_module, set` vs code `set[str]`
- `s19_app/validation/engine.py:42` — `sorted_overlaps`: graph `int start, int length, list` vs code `list[int]`

## Default value mismatch

- `s19_app/hexfile.py:42` — `segment_base`: graph no default vs code default `0`
- `s19_app/tui/a2l.py:5241` — `record_layouts_by_name`: graph no default vs code default `None`

## Output type mismatch

- `s19_app/core.py:581` — constructor node: graph `None` vs class `SRecord`
- `s19_app/validation/rules.py:853` — graph `Optional[tuple]` vs code `Optional[tuple[ValidationSeverity, str, str]]`

## Info: graph names the bare container only (loose match)

- `s19_app/core.py:184` — `spans`: graph `list` vs code `list[tuple[int, int, int, str, Sequence[int]]]`
- `s19_app/core.py:184` — output: graph `dict` vs code `dict[int, dict]`
- `s19_app/hexfile.py:42` — output: graph `tuple` vs code `tuple[list[tuple[int, int, int]], Optional[int], bool, bool]`
- `s19_app/folio_plugin/engine.py:577` — `warnings`: graph `Sequence` vs code `Sequence[Mapping[str, object]]`
- `s19_app/folio_plugin/dossier.py:795` — output: graph `tuple` vs code `tuple[str, str, int, int, int]`
- `s19_app/folio_plugin/screen.py:113` — output: graph `tuple` vs code `tuple[str, str, int, int]`
- `s19_app/tui/a2l.py:1062` — output: graph `list` vs code `list[dict]`
- `s19_app/tui/a2l.py:1826` — `lines`: graph `list` vs code `list[str]`
- `s19_app/tui/a2l.py:2161` — `sections`: graph `list` vs code `list[dict]`
- `s19_app/tui/a2l.py:2161` — output: graph `dict` vs code `dict[str, dict]`
- `s19_app/tui/a2l.py:2337` — `sections`: graph `list` vs code `list[dict]`
- `s19_app/tui/a2l.py:2337` — output: graph `dict` vs code `dict[str, dict]`
- `s19_app/tui/a2l.py:2574` — `sections`: graph `list` vs code `list[dict]`
- `s19_app/tui/a2l.py:2574` — output: graph `list` vs code `list[dict]`
- `s19_app/tui/a2l.py:2774` — `sections`: graph `list` vs code `list[dict]`
- `s19_app/tui/a2l.py:2774` — output: graph `list` vs code `list[dict]`
- `s19_app/tui/a2l.py:2821` — `sections`: graph `list` vs code `list[dict]`
- `s19_app/tui/a2l.py:2821` — output: graph `dict` vs code `dict[str, dict[str, int]]`
- `s19_app/tui/a2l.py:2952` — output: graph `tuple` vs code `tuple[Optional[int], bool, str]`
- `s19_app/tui/a2l.py:3727` — output: graph `list` vs code `list[dict]`
- `s19_app/tui/a2l.py:4664` — output: graph `tuple` vs code `tuple[Any, str]`
- `s19_app/tui/a2l.py:5063` — output: graph `tuple` vs code `tuple[Optional[tuple[int, ...]], Optional[str], list[str]]`
- `s19_app/tui/a2l.py:5241` — output: graph `tuple` vs code `tuple[Optional[tuple[int, ...]], Optional[str], list[str]]`
- `s19_app/tui/a2l.py:5450` — output: graph `list` vs code `list[dict]`
- `s19_app/tui/a2l.py:6205` — output: graph `list` vs code `list[dict]`
- `s19_app/tui/a2l_definition.py:4668` — output: graph `dict` vs code `dict[int, int]`
- `s19_app/tui/a2l_definition.py:765` — output: graph `dict` vs code `dict[str, Definition]`
- `s19_app/tui/a2l_definition.py:1388` — output: graph `dict` vs code `dict[str, Definition]`
- `s19_app/validation/rules.py:684` — output: graph `Optional[dict]` vs code `Optional[dict[int, int]]`
- `s19_app/validation/rules.py:1113` — output: graph `list` vs code `list[ValidationIssue]`
- `s19_app/validation/rules.py:1344` — output: graph `tuple` vs code `tuple[list[ValidationIssue], dict[int, str]]`
- `s19_app/validation/rules.py:1790` — output: graph `list` vs code `list[ValidationIssue]`
- `s19_app/validation/rules.py:1966` — output: graph `list` vs code `list[ValidationIssue]`
- `s19_app/validation/engine.py:66` — output: graph `list` vs code `list[ValidationIssue]`
