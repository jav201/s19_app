# Code-Wire extractor report

- Marks found: 0
- Graph nodes parsed: 10
- Real calls between marked nodes: 0
- Findings: 10 (10 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 64
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 10 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|

## Graph node without mark (no code yet)

- `s19_app/render/hexview.py` — `adaptive_hex_bytes_per_row`
- `s19_app/render/hexview.py` — `render_hex_view_text`
- `s19_app/tui/app/navigation.py` — `NavigationMixin._apply_width_regime`
- `s19_app/tui/app/navigation.py` — `NavigationMixin._refresh_mac_hex_for_viewport`
- `s19_app/tui/app/navigation.py` — `NavigationMixin.action_show_screen`
- `s19_app/tui/app/navigation.py` — `NavigationMixin.on_resize`
- `s19_app/tui/app/mac_view.py` — `MacViewMixin.update_mac_hex_view`
- `s19_app/tui/app/shared.py` — `_severity_style`
- `s19_app/tui/styles.tcss` — `datatable_fixed_surface_css`
- `s19_app/tui/services/validation_service.py` — `build_mac_coverage_strip`
