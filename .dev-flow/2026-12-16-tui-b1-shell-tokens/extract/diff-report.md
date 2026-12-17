# Code-Wire extractor report

- Marks found: 20
- Graph nodes parsed: 21
- Real calls between marked nodes: 10
- Findings: 5 (5 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 65
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 1 |
| Parameter in code, not an input in graph | 1 |
| Default value mismatch | 3 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `CommandBar.set_entries` | `format_palette_row` | s19_app/tui/command_bar.py:288 |
| `LoadedArtifactsPanel.on_mount` | `LoadedArtifactsPanel.render_slots` | s19_app/tui/screens_directionb/loaded_artifacts.py:168 |
| `LoadedArtifactsPanel.render_slots` | `LoadedArtifactsPanel._slot_kind` | s19_app/tui/screens_directionb/loaded_artifacts.py:124, s19_app/tui/screens_directionb/loaded_artifacts.py:252 |
| `NavigationMixin._sync_top_menu` | `TopDropdown.sync_group` | s19_app/tui/app/navigation.py:341 |
| `TopDropdown.sync_group` | `format_dropdown_action_row` | s19_app/tui/top_menu.py:715 |
| `TopDropdown.sync_group` | `format_dropdown_screen_row` | s19_app/tui/top_menu.py:708 |
| `WindowHelpScreen.compose` | `format_window_help_body` | s19_app/tui/window_help.py:927 |
| `WindowHelpScreen.compose` | `format_window_keys_text` | s19_app/tui/window_help.py:940 |
| `WindowHelpScreen.on_button_pressed` | `WindowHelpScreen.action_open_all_keys` | s19_app/tui/window_help.py:999 |
| `format_window_help_body` | `format_help_markdown_text` | s19_app/tui/window_help.py:815 |

Top-level sites (no marked node above them):

- `LoadedArtifactsPanel.compose`: s19_app/tui/screens_directionb/patch_editor/panel.py:582
- `LoadedArtifactsPanel.on_mount`: tools/e13/run.py:205
- `LoadedArtifactsPanel.render_slots`: s19_app/tui/app/loaded_state.py:476
- `NavigationMixin._sync_top_menu`: s19_app/tui/app/navigation.py:382, s19_app/tui/app/navigation.py:448, s19_app/tui/app/navigation.py:519, s19_app/tui/app/navigation.py:531, s19_app/tui/app/navigation.py:544, s19_app/tui/app/navigation.py:564, s19_app/tui/app/navigation.py:579, s19_app/tui/app/navigation.py:583, s19_app/tui/app/navigation.py:585, s19_app/tui/app/navigation.py:771, s19_app/tui/app/navigation.py:884, s19_app/tui/app/navigation.py:936
- `WindowHelpScreen.compose`: s19_app/tui/screens_directionb/patch_editor/panel.py:582
- `format_dropdown_action_row`: s19_app/tui/top_menu.py:629
- `format_dropdown_screen_row`: s19_app/tui/top_menu.py:621

## Graph node without mark (no code yet)

- `s19_app/tui/app/core.py` — `_init_app_theme`

## Parameter in code, not an input in graph

- `s19_app/tui/app/navigation.py:315` — parameter `rehome_subview: bool` not in graph

## Default value mismatch

- `s19_app/tui/command_bar.py:113` — `inner_width`: graph default `58` vs code default `_PALETTE_ROW_WIDTH`
- `s19_app/tui/top_menu.py:184` — `inner_width`: graph default `38` vs code default `_DROPDOWN_ROW_WIDTH`
- `s19_app/tui/top_menu.py:239` — `inner_width`: graph default `38` vs code default `_DROPDOWN_ROW_WIDTH`
