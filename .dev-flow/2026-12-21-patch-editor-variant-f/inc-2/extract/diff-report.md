# Code-Wire extractor report

- Marks found: 9
- Graph nodes parsed: 9
- Real calls between marked nodes: 6
- Findings: 25 (25 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 79
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Input in graph, not a parameter in code | 1 |
| Parameter in code, not an input in graph | 16 |
| Input type mismatch | 4 |
| Parameter unannotated in code (cannot compare) | 1 |
| Default value mismatch | 3 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `StagingSheet._paint_v2_pane` | `StagingSheet._sync_action_buttons` | s19_app/tui/screens_directionb/patch_editor/sheet.py:1038 |
| `StagingSheet._paint_v2_pane` | `_matrix_scrub` | s19_app/tui/screens_directionb/patch_editor/sheet.py:1028, s19_app/tui/screens_directionb/patch_editor/sheet.py:928, s19_app/tui/screens_directionb/patch_editor/sheet.py:929 |
| `StagingSheet._paint_v2_pane` | `render_diff_matrix` | s19_app/tui/screens_directionb/patch_editor/sheet.py:967 |
| `StagingSheet.on_resize` | `StagingSheet._paint_v2_pane` | s19_app/tui/screens_directionb/patch_editor/sheet.py:845, s19_app/tui/screens_directionb/patch_editor/sheet.py:878 |
| `render_diff_matrix` | `_matrix_scrub` | s19_app/tui/patch_four_base.py:1480, s19_app/tui/patch_four_base.py:1481, s19_app/tui/patch_four_base.py:1482, s19_app/tui/patch_four_base.py:1483, s19_app/tui/patch_four_base.py:1486, s19_app/tui/patch_four_base.py:1488, s19_app/tui/patch_four_base.py:1491, s19_app/tui/patch_four_base.py:1493, s19_app/tui/patch_four_base.py:1495, s19_app/tui/patch_four_base.py:1499, s19_app/tui/patch_four_base.py:1500, s19_app/tui/patch_four_base.py:1501, s19_app/tui/patch_four_base.py:1533 |
| `v2_row_line` | `_v2_columns` | s19_app/tui/patch_four_base.py:1771 |

Top-level sites (no marked node above them):

- `StagingSheet.compose`: s19_app/tui/screens_directionb/patch_editor/panel.py:1699
- `StagingSheet.on_resize`: s19_app/tui/app/shared.py:645
- `_v2_columns`: s19_app/tui/patch_four_base.py:1708, s19_app/tui/patch_four_base.py:1717

## Input in graph, not a parameter in code

- `s19_app/tui/screens_directionb/patch_editor/sheet.py:880` — graph input `state` not a parameter of `StagingSheet._paint_v2_pane`

## Parameter in code, not an input in graph

- `s19_app/tui/patch_four_base.py:1414` — parameter `text: str` not in graph
- `s19_app/tui/patch_four_base.py:1461` — parameter `pair: FourBasePair` not in graph
- `s19_app/tui/patch_four_base.py:1461` — parameter `pane_width: int` not in graph
- `s19_app/tui/patch_four_base.py:1461` — parameter `base_error: Optional[str]` not in graph
- `s19_app/tui/patch_four_base.py:1461` — parameter `error_base: Optional[str]` not in graph
- `s19_app/tui/patch_four_base.py:1461` — parameter `hex_label: str` not in graph
- `s19_app/tui/patch_four_base.py:1722` — parameter `row: SheetRow` not in graph
- `s19_app/tui/patch_four_base.py:1722` — parameter `widths: SheetWidths` not in graph
- `s19_app/tui/patch_four_base.py:1722` — parameter `selected: bool` not in graph
- `s19_app/tui/patch_four_base.py:1722` — parameter `pending: Optional[str]` not in graph
- `s19_app/tui/patch_four_base.py:1722` — parameter `preview: Optional[Preview]` not in graph
- `s19_app/tui/patch_four_base.py:1722` — parameter `state: object` not in graph
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:880` — parameter `row: None` not in graph
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:880` — parameter `preview: None` not in graph
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:1040` — parameter `pane_w: int` not in graph
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:1040` — parameter `pair: None` not in graph

## Input type mismatch

- `s19_app/tui/patch_four_base.py:1414` — `max_cells`: graph `str text, int` vs code `int`
- `s19_app/tui/patch_four_base.py:1461` — `phys_label`: graph `FourBasePair pair, int pane_width, Optional[str] base_error, Optional[str] error_base, str hex_label, str` vs code `str`
- `s19_app/tui/patch_four_base.py:1722` — `odd`: graph `SheetRow row, SheetWidths widths, bool selected, Optional[str] pending, Optional[Preview] preview, object state, bool` vs code `bool`
- `s19_app/tui/screens_directionb/patch_editor/sheet.py:450` — `event`: graph `StagingSheet self, events.Resize` vs code `events.Resize`

## Parameter unannotated in code (cannot compare)

- `s19_app/tui/screens_directionb/patch_editor/sheet.py:1040` — `row` has no annotation (graph: `StagingSheet self, int pane_w, FourBasePair pair, SheetRow`)

## Default value mismatch

- `s19_app/tui/patch_four_base.py:1414` — `max_cells`: graph no default vs code default `128`
- `s19_app/tui/patch_four_base.py:1461` — `phys_label`: graph no default vs code default `'Phys'`
- `s19_app/tui/patch_four_base.py:1722` — `odd`: graph no default vs code default `False`
