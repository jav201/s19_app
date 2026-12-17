# Code-Wire extractor report

- Marks found: 19
- Graph nodes parsed: 19
- Real calls between marked nodes: 30
- Findings: 1 (1 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 62
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Input type mismatch | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `_check_limits` | `_limit_greater` | s19_app/tui/a2l_definition.py:4060, s19_app/tui/a2l_definition.py:4084 |
| `_check_limits` | `_limit_less` | s19_app/tui/a2l_definition.py:4053, s19_app/tui/a2l_definition.py:4077 |
| `_check_limits` | `_limit_zero_abs_tol` | s19_app/tui/a2l_definition.py:4025 |
| `_check_post_encode_multi_limits` | `_limit_greater` | s19_app/tui/services/cdfx_import_service.py:795 |
| `_check_post_encode_multi_limits` | `_limit_less` | s19_app/tui/services/cdfx_import_service.py:787 |
| `_check_post_encode_multi_limits` | `_limit_tolerance_for` | s19_app/tui/services/cdfx_import_service.py:778 |
| `_check_post_encode_scalar_limits` | `_limit_greater` | s19_app/tui/services/cdfx_import_service.py:710 |
| `_check_post_encode_scalar_limits` | `_limit_less` | s19_app/tui/services/cdfx_import_service.py:694 |
| `_check_post_encode_scalar_limits` | `_limit_tolerance_for` | s19_app/tui/services/cdfx_import_service.py:693 |
| `_check_scalar_limits` | `_limit_greater` | s19_app/tui/services/cdfx_import_service.py:579 |
| `_check_scalar_limits` | `_limit_less` | s19_app/tui/services/cdfx_import_service.py:566 |
| `_check_scalar_limits` | `_limit_tolerance_for` | s19_app/tui/services/cdfx_import_service.py:561 |
| `_check_series_limits` | `_limit_greater` | s19_app/tui/services/cdfx_import_service.py:620 |
| `_check_series_limits` | `_limit_less` | s19_app/tui/services/cdfx_import_service.py:612 |
| `_check_series_limits` | `_limit_tolerance_for` | s19_app/tui/services/cdfx_import_service.py:605 |
| `_encode_multi_element_instance` | `_build_multi_element_edit` | s19_app/tui/services/cdfx_import_service.py:1085 |
| `_encode_multi_element_instance` | `_check_post_encode_multi_limits` | s19_app/tui/services/cdfx_import_service.py:1121 |
| `_encode_multi_element_instance` | `_check_series_limits` | s19_app/tui/services/cdfx_import_service.py:1093, s19_app/tui/services/cdfx_import_service.py:1097 |
| `_encode_multi_element_instance` | `_relax_definition_limits` | s19_app/tui/services/cdfx_import_service.py:1105 |
| `_encode_multi_element_instance` | `encode_values` | s19_app/tui/services/cdfx_import_service.py:1106 |
| `_encode_number` | `_encode_number_with_meta` | s19_app/tui/a2l_definition.py:4334 |
| `_encode_scalar_instance` | `_check_post_encode_scalar_limits` | s19_app/tui/services/cdfx_import_service.py:1070 |
| `_encode_scalar_instance` | `_check_scalar_limits` | s19_app/tui/services/cdfx_import_service.py:1053 |
| `_encode_scalar_instance` | `_relax_definition_limits` | s19_app/tui/services/cdfx_import_service.py:1054 |
| `_encode_scalar_instance` | `encode_definition` | s19_app/tui/services/cdfx_import_service.py:1040, s19_app/tui/services/cdfx_import_service.py:1055 |
| `_limit_tolerance_for` | `_limit_zero_abs_tol` | s19_app/tui/services/cdfx_import_service.py:515 |
| `_read_axis` | `_axis_extended_limits` | s19_app/tui/a2l_definition.py:2512 |
| `encode_definition` | `_check_limits` | s19_app/tui/a2l_definition.py:5090, s19_app/tui/a2l_definition.py:5179 |
| `encode_definition` | `_encode_number_with_meta` | s19_app/tui/a2l_definition.py:5094 |
| `encode_values` | `encode_definition` | s19_app/tui/a2l_definition.py:5371, s19_app/tui/a2l_definition.py:5462 |

Top-level sites (no marked node above them):

- `_encode_multi_element_instance`: s19_app/tui/services/cdfx_import_service.py:1371
- `_encode_scalar_instance`: s19_app/tui/services/cdfx_import_service.py:1367
- `_limit_greater`: s19_app/tui/services/cdfx_import_service.py:1843
- `_limit_less`: s19_app/tui/services/cdfx_import_service.py:1841
- `_read_axis`: s19_app/tui/a2l_definition.py:2702
- `encode_definition`: s19_app/tui/definition_sheet.py:452, s19_app/tui/services/change_service.py:1381, s19_app/tui/services/full_calibration_compare_service.py:1244
- `encode_values`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:285, s19_app/tui/services/full_calibration_compare_service.py:1273

## Input type mismatch

- `s19_app/tui/a2l_definition.py:5342` — `edit`: graph `Mapping[object, str]` vs code `Mapping`
