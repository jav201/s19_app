# Code-Wire extractor report

- Marks found: 33
- Graph nodes parsed: 33
- Real calls between marked nodes: 45
- Findings: 30 (27 drift, 3 info)
- Ambiguous call resolutions (a name matched several defs): 69
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Input in graph, not a parameter in code | 6 |
| Parameter in code, not an input in graph | 16 |
| Input type mismatch | 3 |
| Default value mismatch | 1 |
| Output type mismatch | 1 |
| Info: graph names the bare container only (loose match) | 3 |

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
| `SRecord.__init__` | `sanitize_diagnostic_text` | s19_app/core.py:632, s19_app/core.py:639, s19_app/core.py:646, s19_app/core.py:668, s19_app/core.py:696, s19_app/core.py:704 |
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

Top-level sites (no marked node above them):

- `IntelHexFile.get_out_of_order_records`: s19_app/folio_plugin/engine.py:811, s19_app/tui/services/load_service.py:84
- `IntelHexFile.get_overlap_addresses`: s19_app/folio_plugin/engine.py:812, s19_app/tui/app/mac_view.py:620
- `S19File.get_memory_map`: s19_app/core.py:1698, s19_app/core.py:2109, s19_app/core.py:2145, s19_app/tui/app/deps.py:276, s19_app/tui/changes/verify.py:115, s19_app/tui/services/full_calibration_compare_service.py:369
- `S19File.get_out_of_order_records`: s19_app/folio_plugin/engine.py:811, s19_app/tui/services/load_service.py:84
- `S19File.get_overlap_addresses`: s19_app/folio_plugin/engine.py:812, s19_app/tui/app/mac_view.py:620
- `S19File.get_record_for_address`: s19_app/core.py:1606
- `S19File.set_bytes_at`: s19_app/core.py:1617
- `build_parser`: s19_app/cli.py:496
- `dispatch`: s19_app/cli.py:498

## Input in graph, not a parameter in code

- `s19_app/core.py:129` — graph input `max_len=256` not a parameter of `sanitize_diagnostic_text`
- `s19_app/core.py:581` — graph input `line_number=None` not a parameter of `SRecord.__init__`
- `s19_app/core.py:1619` — graph input `include_invalid=True` not a parameter of `S19File.get_memory_map`
- `s19_app/core.py:1412` — graph input `encoding='ascii'` not a parameter of `S19File.set_string_at`
- `s19_app/core.py:1315` — graph input `strict=False` not a parameter of `S19File.validate_all`
- `s19_app/hexfile.py:1236` — graph input `strict=False` not a parameter of `IntelHexFile.validate_all`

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

## Input type mismatch

- `s19_app/core.py:1446` — `byte_list`: graph `int address, list[int]` vs code `list[int]`
- `s19_app/hexfile.py:42` — `segment_base`: graph `int address, int data_len, bool use_segment, int upper_address, int` vs code `int`
- `s19_app/cli.py:377` — `parser`: graph `argparse.Namespace args, argparse.ArgumentParser` vs code `argparse.ArgumentParser`

## Default value mismatch

- `s19_app/hexfile.py:42` — `segment_base`: graph no default vs code default `0`

## Output type mismatch

- `s19_app/core.py:581` — constructor node: graph `None` vs class `SRecord`

## Info: graph names the bare container only (loose match)

- `s19_app/core.py:184` — `spans`: graph `list` vs code `list[tuple[int, int, int, str, Sequence[int]]]`
- `s19_app/core.py:184` — output: graph `dict` vs code `dict[int, dict]`
- `s19_app/hexfile.py:42` — output: graph `tuple` vs code `tuple[list[tuple[int, int, int]], Optional[int], bool, bool]`
