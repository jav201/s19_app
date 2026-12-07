# Code-Wire extractor report

- Marks found: 25
- Graph nodes parsed: 37
- Real calls between marked nodes: 19
- Findings: 28 (26 drift, 2 info)
- Ambiguous call resolutions (a name matched several defs): 53
- Files that failed to parse: 1

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 12 |
| Input in graph, not a parameter in code | 4 |
| Parameter in code, not an input in graph | 3 |
| Input type mismatch | 4 |
| Default value mismatch | 1 |
| Output type mismatch | 2 |
| Info: nodes replaced by a later graph (`--layered`) | 1 |
| Info: graph names the bare container only (loose match) | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `FileRefChooserScreen._pick_candidate` | `import_external_ref` | s19_app/tui/screens.py:1775 |
| `FlowBlockEditScreen._save` | `FlowBlockEditScreen._candidate_wire` | s19_app/tui/screens.py:2094 |
| `FlowBlockEditScreen.on_button_pressed` | `FlowBlockEditScreen._save` | s19_app/tui/screens.py:2071 |
| `FlowBuilderPanel._apply_layout` | `pipeline_layout` | s19_app/tui/flow_screens.py:1657 |
| `FlowBuilderPanel._apply_layout` | `pipeline_text` | s19_app/tui/flow_screens.py:1659 |
| `FlowBuilderPanel._edit_block` | `FlowBuilderPanel._selected_block` | s19_app/tui/flow_screens.py:1881 |
| `FlowBuilderPanel._remove_block` | `FlowBuilderPanel._selected_block` | s19_app/tui/flow_screens.py:1892 |
| `FlowBuilderPanel.compose` | `pipeline_text` | s19_app/tui/flow_screens.py:1419 |
| `FlowBuilderPanel.on_button_pressed` | `FlowBuilderPanel._browse_ref` | s19_app/tui/flow_screens.py:2068 |
| `FlowBuilderPanel.on_button_pressed` | `FlowBuilderPanel._edit_block` | s19_app/tui/flow_screens.py:2135 |
| `FlowBuilderPanel.on_button_pressed` | `FlowBuilderPanel._remove_block` | s19_app/tui/flow_screens.py:2137 |
| `FlowBuilderPanel.on_button_pressed` | `FlowBuilderPanel._sync_kind_dependent_visibility` | s19_app/tui/flow_screens.py:2063 |
| `FlowBuilderPanel.on_button_pressed` | `_make_flow_block` | s19_app/tui/flow_screens.py:2092 |
| `FlowBuilderPanel.on_button_pressed` | `nul_add_refusal` | s19_app/tui/flow_screens.py:2074 |
| `FlowBuilderPanel.on_button_pressed` | `pipeline_layout` | s19_app/tui/flow_screens.py:1657 |
| `FlowBuilderPanel.on_button_pressed` | `pipeline_text` | s19_app/tui/flow_screens.py:1659 |
| `FlowExecutionPanel._apply_layout` | `FlowExecutionPanel._lane_height` | s19_app/tui/flow_screens.py:3211, s19_app/tui/flow_screens.py:3303 |
| `FlowExecutionPanel._apply_layout` | `lane_layout` | s19_app/tui/flow_screens.py:3302 |
| `lane_layout` | `pipeline_layout` | s19_app/tui/flow_screens.py:2569 |

Top-level sites (no marked node above them):

- `FileRefChooserScreen._pick_candidate`: s19_app/tui/screens.py:1748
- `FlowBuilderPanel._sync_kind_dependent_visibility`: s19_app/tui/flow_screens.py:2143
- `FlowExecutionPanel._card_widget`: s19_app/tui/flow_screens.py:3046
- `FlowExecutionPanel._lane_height`: s19_app/tui/flow_screens.py:3030, s19_app/tui/flow_screens.py:3652
- `resolve_flow_ref_source`: s19_app/tui/flow_screens.py:320
- `section_for`: s19_app/tui/window_help.py:652

## Graph node without mark (no code yet)

- `s19_app/tui/screens_directionb.py` — `patch_layout`
- `s19_app/tui/screens_directionb.py` — `check_layout`
- `s19_app/tui/screens_directionb.py` — `PatchEditorPanel._apply_layout`
- `s19_app/tui/screens_directionb.py` — `PatchEditorPanel.on_resize`
- `s19_app/tui/screens_directionb.py` — `CheckEditorPanel._apply_layout`
- `s19_app/tui/screens_directionb.py` — `PatchEditorPanel._render_before_after_card`
- `s19_app/tui/screens_directionb.py` — `BeforeAfterCard.show_entry`
- `s19_app/tui/screens_directionb.py` — `before_after_card_text`
- `s19_app/tui/flow_screens.py` — `FlowBuilderPanel._replace_block`
- `s19_app/tui/flow_screens.py` — `FlowBuilderPanel._card_rows`
- `s19_app/tui/flow_screens.py` — `_nearest_upstream_source_a2l`
- `s19_app/tui/flow_screens.py` — `_card_annotations`

## Input in graph, not a parameter in code

- `s19_app/tui/flow_screens.py:2550` — graph input `n_cards` not a parameter of `lane_layout`
- `s19_app/tui/screens.py:1680` — graph input `candidates` not a parameter of `FileRefChooserScreen.compose`
- `s19_app/tui/screens.py:1680` — graph input `project_root` not a parameter of `FileRefChooserScreen.compose`
- `s19_app/tui/flow_screens.py:332` — graph input `a2l_ref` not a parameter of `_make_flow_block`

## Parameter in code, not an input in graph

- `s19_app/tui/flow_screens.py:2550` — parameter `n_max: int` not in graph
- `s19_app/tui/flow_screens.py:231` — parameter `project_names: Optional[Sequence[str]]` not in graph
- `s19_app/tui/workspace.py:1520` — parameter `max_size_bytes: int` not in graph

## Input type mismatch

- `s19_app/tui/flow_screens.py:231` — `project_root`: graph `Path` vs code `Optional[Path]`
- `s19_app/tui/screens.py:1750` — `candidate`: graph `Candidate` vs code `FileRefCandidate`
- `s19_app/tui/workspace.py:1520` — `project_root`: graph `Path` vs code `Optional[Path]`
- `s19_app/tui/flow_screens.py:891` — `resolver`: graph `Callable[[str], Optional[str]]` vs code `Optional[Callable[[str], str]]`

## Default value mismatch

- `s19_app/tui/flow_screens.py:332` — `gating`: graph default `"advisory"` vs code default `CHECK_GATING_ADVISORY`

## Output type mismatch

- `s19_app/tui/screens.py:1680` — graph `None` vs code `ComposeResult`
- `s19_app/tui/workspace.py:1520` — graph `Optional[tuple[Path, str]]` vs code `Tuple[Path, str]`

## Info: nodes replaced by a later graph (`--layered`)

- `graphs` — 1 replaced by a later graph: `FlowBlockEditScreen.compose`

## Info: graph names the bare container only (loose match)

- `s19_app/tui/window_help.py:636` — output: graph `dict` vs code `Dict[str, object]`

## Files skipped (parse error)

- `tools/mutation_harness.py`: f-string expression part cannot include a backslash (<unknown>, line 190)
