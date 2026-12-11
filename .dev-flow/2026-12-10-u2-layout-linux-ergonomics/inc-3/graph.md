# Code-Wire delta — Batch B U2 Inc 3 Patch Editor V2 Ergonomics & Guided Empty A2L/MAC Tables (`UX-10`, `UX-15`)

Stage E2 (E3 rulings `R1`–`R5` folded). Base `feat/u2-layout-linux-ergonomics @ 56ea59ef0` (batch base `main @ a2188388c`). Source file budget: `4/4` (`s19_app/tui/app/navigation.py`, `s19_app/tui/screens_directionb/patch_editor/sheet.py`, `s19_app/tui/app/shared.py`, `s19_app/tui/app/compose_screens.py`).

**Shared interfaces & invariants preserved:**
- `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `_FOCUS_TARGETS`, `_FIND_GOTO_INPUTS`, `_FIND_GOTO_INPUT_IDS`, and `TC-B100-09` (`0` new `self.*` attrs on `S19TuiApp`) stay completely untouched.
- `R-PE-DEF.39` (`#patch_sheet_input.value == ""` on unedited scalar/enum/bench rows) and `TC-LIST-FLT-02` (multi-item `Esc` clear on `#patch_param_filter`) stay intact.
- `#a2l_tags_list.row_count == 0`, `#mac_records_list.row_count == 0`, `#a2l_view`, `#a2l_tags_summary`, `#mac_records_summary`, and `_CopyRowTable.on_click` stay verbatim.
- `s19_app/tui/app/shared.py` preserves pure CRLF; zero new raw `#RRGGBB` literals; zero new `tui_lint.py` findings.

## Nodes

navigation.patch_slash_filter_and_retire_rail_copy
req: R-U2.13, R-U2.14, R-U2.18
in: NavigationMixin._focus_local_input, _command_bar_input_focused, on_key (escape branch)
out: "/" on Patch Editor focuses #patch_param_filter; retired "Use the rail" notices; protected filter typing; Esc clears multi-item list or releases focus to #patch_sheet_body / #patch_editor_panel
func: Import parse_parameter_list from ..a2l_parameter_picker and define module-level _PATCH_FIND_INPUT_ID = "patch_param_filter". Add helper _find_target_id(self, kind: str) -> Optional[str] returning _PATCH_FIND_INPUT_ID when self._active_screen_key == "patch" and kind == "find", else resolving from self._FIND_GOTO_INPUTS. Update _focus_local_input(kind) to resolve target_id via _find_target_id(kind) and, when None, emit a single status line containing "no find" / "no go-to" guiding the operator via "Ctrl+K or the menu bar" (retiring "Use the rail" completely). In _command_bar_input_focused(), also return True when focused.id == _PATCH_FIND_INPUT_ID. In on_key("escape") under len(self.screen_stack) == 1, add an elif branch for focused.id == _PATCH_FIND_INPUT_ID: if len(parse_parameter_list(focused.value)) >= 2 return without stopping so ListFilterInput.action_clear_list() runs; otherwise stop/prevent_default and pick #patch_sheet_body iff mounted, focusable, region.area > 0, and not self._focus_needs_rehome(body), else _resolve_focus_target() guarded by focusable, region.area > 0, target.id != _PATCH_FIND_INPUT_ID, and not self._focus_needs_rehome(target), landing via target.screen.set_focus(target) + self._note_focus_landing(target) or else self.set_focus(None) (E3 R3, without collapsing #status_log_drawer). Adds 0 self.* attributes.
module: s19_app/tui/app/navigation.py
examples: (R-U2.13/1) On Patch Editor press "/" -> focused.id == "patch_param_filter"; press Esc on empty/single filter -> focused.id in ("patch_sheet_body", "patch_editor_panel"); press Esc on "A, B" -> value == ""
examples: (R-U2.14/1) On Map press "/" -> status contains "no find" and "Ctrl+K" and does NOT contain "Use the rail"

sheet.v2_phys_placeholder_sync
req: R-U2.15, R-U2.17, R-U2.18
in: StagingSheet._paint_v2_pane(self, row, preview)
out: #patch_sheet_input.placeholder immediately synced with live pair.phys_after (and bench tool prefix) while preserving #patch_sheet_input.value == "" on unedited non-text rows
func: Add `#patch_sheet_input > .input--placeholder { color: $text-muted; }` to StagingSheet.DEFAULT_CSS so unfocused, focused, and disabled read-only rows all paint placeholder text at CR >= 6.5:1 (0 TUI-RUN-VIS-01 warnings, zero raw hex literals per E3 R1). In StagingSheet._paint_v2_pane(row, preview): when row is None, clear self._input.placeholder = "" (if self._input is mounted); when row is not None, outside the `if self._v2_base_error is None:` block (E3 R1), derive phys_hint from pair (f"+Δ operand ({pair.phys_after})" if pair.bench_tool == "d", f"×% operand ({pair.phys_after})" if pair.bench_tool == "p", else pair.phys_after) and assign self._input.placeholder = phys_hint whenever self._input is mounted and placeholder differs. Never write to self._input.value in _paint_v2_pane so R-PE-DEF.39 (value == "" on unedited scalar/enum/bench rows) and Enter -> type -> Enter staging stay intact. Zero raw hex literals.
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (R-U2.15/1) Show scalar VALUE_0002 -> #patch_sheet_input.placeholder == "347190" while #patch_sheet_input.value == ""; typing "25.5" produces value == "25.5"

shared.copy_row_table_empty_hint
req: R-U2.16, R-U2.17, R-U2.18
in: _CopyRowTable.__init__(..., empty_hint=None) and _CopyRowTable.render_line(y)
out: Single clipped, markup-safe DGRAY guided hint Strip rendered below the column header when row_count == 0 and height > header_height; untouched DataTable.render_line when row_count > 0
func: Import Callable from typing, Strip from textual.strip, Segment from rich.segment, Style from rich.style, and _clip_to_cells from ..a2l_parameter_picker. Add optional empty_hint: Optional[Callable[[], str]] = None parameter to _CopyRowTable.__init__ (storing self._empty_hint_fn = empty_hint). Override render_line(self, y: int) -> Strip: when self.row_count == 0 and self._empty_hint_fn is not None, compute header_rows = self.header_height if self.show_header else 0; if self.size.height > header_rows and self.size.width > 0, pick hint_y = header_rows + 1 if self.size.height >= header_rows + 2 else header_rows; when y == hint_y and hint := self._empty_hint_fn(), render Strip([Segment(_clip_to_cells(f"  {safe_text(hint).plain}", self.size.width), Style(color=DGRAY, bgcolor=self.rich_style.bgcolor, meta={"out_of_bounds": True}))]).adjust_cell_length(self.size.width, self.rich_style) (E3 R4). Delegate all other rows and all row_count > 0 calls to super().render_line(y). Preserve pure CRLF and zero raw hex literals.
module: s19_app/tui/app/shared.py
examples: (R-U2.16/1) Empty #a2l_tags_list paints "No A2L loaded — press Ctrl+L..." below header while row_count == 0; populated table delegates to super().render_line

compose_screens.wire_a2l_and_mac_empty_hints
req: R-U2.16, R-U2.17, R-U2.18
in: ComposeScreensMixin._compose_screen_a2l (#a2l_tags_list), _compose_screen_mac (#mac_records_list)
out: Context-aware empty_hint callables wired to #a2l_tags_list and #mac_records_list with 0 new self.* attributes
func: Add helper methods _a2l_empty_hint(self) -> str (returns "No A2L loaded — press Ctrl+L to load an .a2l file (or p to open a project)." when not self.current_a2l_data, else "No matching A2L tags — edit or clear FILTER (Esc) to show all tags.") and _mac_empty_hint(self) -> str (returns "No MAC records parsed — inspect the loaded .mac file or load another (Ctrl+L)." when self.current_file is not None and (self.current_file.mac_path is not None or self.current_file.file_type == "mac"), else "No MAC loaded — press Ctrl+L to load a .mac file (or p to open a project)."). Pass empty_hint=self._a2l_empty_hint to A2LTagTable(id="a2l_tags_list", ...) and empty_hint=self._mac_empty_hint to _CopyRowTable(id="mac_records_list", ...). Adds 0 self.* attributes.
module: s19_app/tui/app/compose_screens.py
examples: (R-U2.16/1) Empty A2L shows load hint; loaded A2L filtered to 0 matches shows filter hint; empty MAC shows load hint; 0 new self.* attrs on S19TuiApp
