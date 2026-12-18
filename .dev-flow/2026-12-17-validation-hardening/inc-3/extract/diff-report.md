# Code-Wire extractor report

- Marks found: 49
- Graph nodes parsed: 49
- Real calls between marked nodes: 72
- Findings: 81 (75 drift, 6 info)
- Ambiguous call resolutions (a name matched several defs): 36
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Input in graph, not a parameter in code | 11 |
| Parameter in code, not an input in graph | 53 |
| Input type mismatch | 9 |
| Default value mismatch | 1 |
| Output type mismatch | 1 |
| Info: graph names the bare container only (loose match) | 6 |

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
| `_compute_crc_badge` | `compute_snapshot_status_badge` | s19_app/folio_plugin/screen.py:150 |
| `_load_firmware_for_verify` | `IntelHexFile._load` | s19_app/hexfile.py:164 |
| `_load_firmware_for_verify` | `S19File._load` | s19_app/core.py:838 |
| `_load_firmware_for_verify` | `sanitize_diagnostic_text` | s19_app/core.py:1390, s19_app/core.py:1397, s19_app/core.py:844 |
| `dispatch` | `IntelHexFile.get_validation_findings` | s19_app/cli.py:320 |
| `dispatch` | `S19File._load` | s19_app/core.py:838 |
| `dispatch` | `S19File.get_validation_findings` | s19_app/cli.py:320 |
| `dispatch` | `S19File.set_bytes_at` | s19_app/cli.py:476 |
| `dispatch` | `S19File.set_string_at` | s19_app/cli.py:443 |
| `dispatch` | `_load_firmware_for_verify` | s19_app/cli.py:307 |
| `dispatch` | `sanitize_diagnostic_text` | s19_app/cli.py:237, s19_app/cli.py:238, s19_app/cli.py:309, s19_app/cli.py:310, s19_app/core.py:1390, s19_app/core.py:1397, s19_app/core.py:844 |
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
| `render_compact_dossier` | `_append_segment_rows` | s19_app/folio_plugin/dossier.py:1091 |
| `render_compact_dossier` | `compute_snapshot_status_badge` | s19_app/folio_plugin/dossier.py:992 |

Top-level sites (no marked node above them):

- `IntelHexFile.get_out_of_order_records`: s19_app/tui/services/load_service.py:84
- `IntelHexFile.get_overlap_addresses`: s19_app/tui/app/mac_view.py:620
- `S19File.get_memory_map`: s19_app/core.py:1698, s19_app/core.py:2109, s19_app/core.py:2145, s19_app/tui/app/deps.py:276, s19_app/tui/changes/verify.py:115, s19_app/tui/services/full_calibration_compare_service.py:369
- `S19File.get_out_of_order_records`: s19_app/tui/services/load_service.py:84
- `S19File.get_overlap_addresses`: s19_app/tui/app/mac_view.py:620
- `S19File.get_record_for_address`: s19_app/core.py:1606
- `S19File.set_bytes_at`: s19_app/core.py:1617
- `S19InspectorScreen._build_header_text`: s19_app/folio_plugin/screen.py:565
- `S19InspectorScreen._on_initial_load_complete`: s19_app/folio_plugin/screen.py:1242
- `build_mem_map_s19`: s19_app/tui/services/load_service.py:59
- `build_parser`: s19_app/cli.py:496
- `build_range_validity_hex`: s19_app/tui/services/load_service.py:115
- `build_range_validity_s19`: s19_app/tui/services/load_service.py:75
- `dispatch`: s19_app/cli.py:498
- `load_image_snapshot`: s19_app/folio_plugin/dossier.py:1196, s19_app/folio_plugin/screen.py:1216
- `render_compact_dossier`: s19_app/folio_plugin/dossier.py:1207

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

## Default value mismatch

- `s19_app/hexfile.py:42` — `segment_base`: graph no default vs code default `0`

## Output type mismatch

- `s19_app/core.py:581` — constructor node: graph `None` vs class `SRecord`

## Info: graph names the bare container only (loose match)

- `s19_app/core.py:184` — `spans`: graph `list` vs code `list[tuple[int, int, int, str, Sequence[int]]]`
- `s19_app/core.py:184` — output: graph `dict` vs code `dict[int, dict]`
- `s19_app/hexfile.py:42` — output: graph `tuple` vs code `tuple[list[tuple[int, int, int]], Optional[int], bool, bool]`
- `s19_app/folio_plugin/engine.py:577` — `warnings`: graph `Sequence` vs code `Sequence[Mapping[str, object]]`
- `s19_app/folio_plugin/dossier.py:795` — output: graph `tuple` vs code `tuple[str, str, int, int, int]`
- `s19_app/folio_plugin/screen.py:113` — output: graph `tuple` vs code `tuple[str, str, int, int]`
