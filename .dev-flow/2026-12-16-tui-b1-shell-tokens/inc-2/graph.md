# TUI Design 0.8.0 Batch 1, increment 2 graph

The prototype is this graph only, written as the differences from Inc 1 (`b2b9bc1d0`), updated for E3 findings F-1 through F-10. Four source files are touched: `s19_app/tui/command_bar.py`, `s19_app/tui/app/navigation.py`, `s19_app/tui/top_menu.py`, and `s19_app/tui/styles.tcss`. Shared interfaces exported for later increments and batches: `PaletteEntry(label, action, shortcut="", group="")`, `CommandBar.set_entries`, `format_palette_row`, `format_dropdown_screen_row`, `format_dropdown_action_row`, and `TopDropdown.sync_group(..., action_hints=None)`. CSS constraint (F-2): `styles.tcss` modifies ONLY non-color properties on existing rules (`#command_bar_slot`, `#command_palette`, `#n1_dropdown .n1-drop-item`) with 0 new CSS rules and 0 new color declarations so `CANONICAL_COLOR_TABLE_SHA256` and all 10 `test_r_tb1_6` callers remain green. Standing-test contract plan (F-3): keep `tests/goldens/batch78/at-b78-03-palette-actions.json` byte-untouched and record the single named `focus_palette` live exclusion in `test_tui_commandbar.py` (`test_tc007`, `test_at_b78_03`) and `test_u1_inc3_palette_nav.py` (`test_r_u1_14`).

## Nodes

format_palette_row
req: R-TB1.9, R-TB1.12
in: PaletteEntry entry; int inner_width = 58
out: Text rendered_row
func: pure C-7/C-17 helper (zero raw hexes, zero logger/logging/forbidden AST tokens) that scrubs EVERY rendered field (`entry.label`, `entry.group`, `entry.shortcut`) via `_scrub_plain` (7-bit/8-bit CSI, BEL/ST OSC, C0/DEL/C1 controls) and builds a single-line `rich.text.Text` via `Text()` + `.append()` only (never `from_markup`), measuring and clamping cell widths with `rich.cells.cell_len` (`_fit_cells`) so wide/CJK chars or tiny `inner_width` never overflow or wrap; omits `[shortcut]` (never emits `"[]"`) when `entry.shortcut == ""`; places `label` flush-left, muted `group` and `[shortcut]` right-aligned flush to `inner_width` (58 cells inside `#command_bar_slot { width: 64; }` minus border/padding/scrollbar); used by `CommandBar._render_palette` alongside `OsClipboardInput(..., compact=True)` (1-row input) while `visible_palette_labels()` still returns plain `entry.label`
examples: (T-10) `format_palette_row(PaletteEntry("Memory Map", "show_screen('map')", shortcut="4", group="Inspect"), inner_width=58).plain` -> starts with `"Memory Map"`, includes `"Inspect"`, ends with `"[4]"` at exact `cell_len == 58` (and empty `shortcut=""` emits no `"[]"`)
examples: (T-11) `format_palette_row(PaletteEntry("[bold red]X[/]\x1b[31m", "act", shortcut="k", group="Work"), inner_width=40)` -> ANSI stripped, `"[bold red]X[/]"` preserved literally with no red Rich style and `cell_len <= 40`
module: s19_app/tui/command_bar.py

CommandBar.set_entries
req: R-TB1.9
in: CommandBar self; tuple[PaletteEntry, ...] entries
out: None
func: replaces `self._palette_entries = tuple(entries)`; when `self.is_mounted`, reads `#palette_input.value` and calls `self._render_palette(self._current_filtered_entries(val))` so active filters stay in sync; when unmounted, updates `self._visible_entries = self._palette_entries` cleanly without raising `NoMatches`
examples: (T-12) unmounted and mounted `bar.set_entries((PaletteEntry("Load", "load_file", "Ctrl+L", "File"),))` -> `bar.visible_palette_labels() == ["Load"]` and `bar.visible_palette_actions() == ["load_file"]` with zero `NoMatches`
module: s19_app/tui/command_bar.py

NavigationMixin._build_palette_entries
req: R-TB1.9, R-TB1.12
in: S19TuiApp self
out: tuple[PaletteEntry, ...] entries
func: walks `self.BINDINGS` plus `self.EXTRA_PALETTE_ENTRIES` with 0 new `self.*` attributes, skipping the self-referential `action == "focus_palette"` entry so the open Command Palette never lists itself, keeping exact existing `.label` strings (`"Page+ (PgDn)"`, `"Page- (PgUp)"`, `"Quit"` -> `"quit"`), formatting human-readable shortcut tokens (`ctrl+l` -> `Ctrl+L`, `slash` -> `/`, `question_mark` -> `?`, `equals_sign` -> `=`, `right_square_bracket` -> `]`, `plus` -> `+`, `minus` -> `-`, `comma` -> `,`, `period` -> `.`, `pagedown` -> `PgDn`, `pageup` -> `PgUp`), and tagging each entry with its concise group (`Work`, `Inspect`, `Calibrate`, `Flows`, `File`, `Navigate`, `View`)
examples: (T-13) `app._build_palette_entries()` -> `"focus_palette"` not in actions, `PaletteEntry("Memory Map", "show_screen('map')", "4", "Inspect")` present, `PaletteEntry("Flow Execution", "show_screen('flow_execution')", "]", "Flows")` present, and `EXTRA_PALETTE_ENTRIES` carry `shortcut=""`
module: s19_app/tui/app/navigation.py

NavigationMixin._sync_top_menu
req: R-TB1.8, R-TB1.11, R-TB1.12
in: S19TuiApp self
out: None
func: computes live `action_hints = {"reports_hub": f"{len(REPORT_HUB_IDS)} reports"}` from `report_hub_service.REPORT_HUB_IDS` and passes `action_hints=action_hints` into `TopDropdown.sync_group`; paired with mutual exclusion across all competing top-level overlays (`#command_palette`, `#n1_dropdown`, `#settings_menu`) in `action_focus_palette`, `_toggle_top_menu_group`, `action_open_settings_menu`, `on_top_menu_bar_help_requested`, and `on_top_menu_bar_folder_requested` (adding 0 new `self.*` attributes); `#command_bar_slot` sits on `layer: overlay; width: 64; max-width: 100%; offset: 0 1;` in `styles.tcss` (with `#command_palette { padding: 0 1; }` and 0 new CSS rules/colors) so opening `#command_palette` causes 0 reflow of `#n1_menubar` or `#workspace_body`, fits above `#key_bar` at 80x24 and 120x34, and leaves clicks outside the 64-col overlay unblocked
examples: (T-14) open `#command_palette` at 80x24 and 120x34 -> `#n1_menubar.region.y == 0`, `#workspace_body.region.y == 1`, `#palette_input.region.height == 1`, `#command_palette.region.bottom <= #key_bar.region.y`, clicks outside pass through, and opening `#n1_dropdown` or `#settings_menu` closes `#command_palette` (and vice versa)
module: s19_app/tui/app/navigation.py

format_dropdown_screen_row
req: R-TB1.10, R-TB1.11, R-TB1.12
in: NavScreen sc; bool is_current; str badge = ""; int inner_width = 38
out: Text row_text
func: pure C-7/C-17 row builder for `TopDropdown` screen items (`NAV_GROUPS` `flow_execution` updated to `shortcut="]"`); scrubs EVERY field (`sc.glyph`, `sc.label`, `sc.shortcut`, `badge`) via `_scrub_plain`, measures/clamps widths using `rich.cells.cell_len` (`_fit_cells`), uses weight hierarchy only (`bold` on `sc.label`, plain inherited fg on prefix/badge/`[shortcut]` — zero hardcoded fg colors and zero sub-AA `dim` so `:focus` achieves CR 8.47:1 on `#91abec` and unfocused achieves >= 7.98:1), starts with `"▸ "` when `is_current`, and right-aligns `f"[{clean_key}]"` flush to `inner_width` (38 cells matching `TopDropdown` width 44 minus border 2, padding 2, Button `line-pad` 2 with `.n1-drop-item { padding: 0; text-align: left; text-wrap: nowrap; text-overflow: clip; }`)
examples: (T-15) `format_dropdown_screen_row(SCREEN_BY_KEY["flow_execution"], is_current=False, inner_width=38).plain` -> starts with `"  ▸ Flow Execution"`, ends with `"[]]"` at exact `cell_len == 38`
module: s19_app/tui/top_menu.py

format_dropdown_action_row
req: R-TB1.10, R-TB1.11, R-TB1.12
in: NavAction act; Optional[str] hint_override = None; int inner_width = 38
out: Text row_text
func: pure C-7/C-17 row builder for `TopDropdown` quick-action items (`NAV_GROUP_ACTIONS` `reports_hub` default updated to `"9 reports"`); scrubs EVERY field (`act.glyph`, `act.label`, `hint_override or act.hint`) via `_scrub_plain`, measures/clamps with `rich.cells.cell_len`, uses weight hierarchy only (`bold` on `act.label`, plain inherited fg on right-aligned hint so `:focus` achieves CR 8.47:1), places `"  {glyph} {label}"` flush-left, and right-aligns hint flush to `inner_width`
examples: (T-16) `format_dropdown_action_row(reports_hub_act, hint_override="9 reports", inner_width=38).plain` -> starts with `"  ▤ Reports Hub"`, ends with `"9 reports"` at exact `cell_len == 38`
module: s19_app/tui/top_menu.py

TopDropdown.sync_group
req: R-TB1.10, R-TB1.11, R-TB1.12
in: TopDropdown self; str group_id; str active_screen; Optional[Mapping[str, str]] badges = None; Optional[Mapping[str, str]] action_hints = None
out: None
func: updates visible items in `TopDropdown` for `group_id` (and `TopDropdown.compose()` also builds initial labels via `format_dropdown_screen_row`/`format_dropdown_action_row` so `Content.__eq__` never skips span updates), calling `format_dropdown_screen_row` and `format_dropdown_action_row(..., hint_override=(action_hints or {}).get(act.action_id))` with `padding: 0; text-align: left; text-wrap: nowrap; text-overflow: clip;` on `.n1-drop-item` so all 4 menu groups paint flush-left labels and intact right-aligned `[key]`/hints in compositor strips with zero `services` imports in `top_menu.py`
examples: (T-17) `dd.sync_group("flows", "flow", action_hints={"reports_hub": "9 reports"})` -> painted compositor strips show `#n1_go_flow` ending with `"[8]"`, `#n1_go_flow_execution` ending with `"[]]"`, `#n1_act_reports_hub` ending with `"9 reports"`, and all `.n1-drop-item` buttons have `text-align: left` and CR >= 4.5:1 when focused
module: s19_app/tui/top_menu.py
