# Code-Wire extractor report

- Marks found: 8
- Graph nodes parsed: 8
- Real calls between marked nodes: 7
- Findings: 1 (1 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 61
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
| `_check_limits` | `_limit_greater` | s19_app/tui/a2l_definition.py:4023, s19_app/tui/a2l_definition.py:4047 |
| `_check_limits` | `_limit_less` | s19_app/tui/a2l_definition.py:4016, s19_app/tui/a2l_definition.py:4040 |
| `_check_limits` | `_limit_zero_abs_tol` | s19_app/tui/a2l_definition.py:3988 |
| `_encode_number` | `_encode_number_with_meta` | s19_app/tui/a2l_definition.py:4297 |
| `encode_definition` | `_check_limits` | s19_app/tui/a2l_definition.py:5053, s19_app/tui/a2l_definition.py:5142 |
| `encode_definition` | `_encode_number_with_meta` | s19_app/tui/a2l_definition.py:5057 |
| `encode_values` | `encode_definition` | s19_app/tui/a2l_definition.py:5334, s19_app/tui/a2l_definition.py:5425 |

Top-level sites (no marked node above them):

- `_limit_greater`: s19_app/tui/services/cdfx_import_service.py:1536, s19_app/tui/services/cdfx_import_service.py:533, s19_app/tui/services/cdfx_import_service.py:559
- `_limit_less`: s19_app/tui/services/cdfx_import_service.py:1534, s19_app/tui/services/cdfx_import_service.py:526, s19_app/tui/services/cdfx_import_service.py:557
- `encode_definition`: s19_app/tui/definition_sheet.py:452, s19_app/tui/services/cdfx_import_service.py:759, s19_app/tui/services/cdfx_import_service.py:774, s19_app/tui/services/change_service.py:1381, s19_app/tui/services/full_calibration_compare_service.py:1244
- `encode_values`: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py:285, s19_app/tui/services/cdfx_import_service.py:816, s19_app/tui/services/full_calibration_compare_service.py:1273

## Input type mismatch

- `s19_app/tui/a2l_definition.py:5305` — `edit`: graph `Mapping[object, str]` vs code `Mapping`
