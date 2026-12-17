# TUI Design 0.8.0 Batch 1, increment 2 graph

The prototype is this graph only, written as the differences from Inc 1 (`b2b9bc1d0`). Four source files are touched: `s19_app/tui/command_bar.py`, `s19_app/tui/app/navigation.py`, `s19_app/tui/top_menu.py`, and `s19_app/tui/styles.tcss`. Shared interfaces exported for later increments and batches: `PaletteEntry(label, action, shortcut="", group="")`, `CommandBar.set_entries`, `format_palette_row`, `format_dropdown_screen_row`, `format_dropdown_action_row`, and `TopDropdown.sync_group(..., action_hints=None)`.

## Nodes

format_palette_row
req: R-TB1.9, R-TB1.12
in: PaletteEntry entry; int inner_width = 58
out: Text rendered_row
func: builds a single-line C-17 markup-safe `rich.text.Text` row (via `Text()` + `append`, never `from_markup`, scrubbing ANSI/C0/C1 controls) showing `entry.label` on the left, muted `entry.group` badge when present, and right-aligned `[entry.shortcut]` flush to `inner_width` (clamped cleanly so narrow viewports never wrap); used by `CommandBar._render_palette` alongside `OsClipboardInput(..., compact=True)` so `#palette_input` renders 1 row tall while `visible_palette_labels()` still returns plain `entry.label`
examples: (T-10) `format_palette_row(PaletteEntry("Memory Map", "show_screen('map')", shortcut="4", group="Inspect"), inner_width=52)` -> plain text starts with `"Memory Map"`, includes `"Inspect"`, ends with `"[4]"` at width 52
examples: (T-11) `format_palette_row(PaletteEntry("[bold red]X[/]\x1b[31m", "act", shortcut="k", group="Work"), inner_width=40)` -> ANSI stripped, `"[bold red]X[/]"` preserved literally with no red Rich style
module: s19_app/tui/command_bar.py

CommandBar.set_entries
req: R-TB1.9
in: CommandBar self; tuple[PaletteEntry, ...] entries
out: None
func: replaces `self._palette_entries` with `tuple(entries)` and re-renders `#palette_list` using the current filter text (if mounted) so later batches can dynamically refresh palette entries (e.g. theme switcher) while keeping `visible_palette_labels()` and `visible_palette_actions()` in sync
examples: (T-12) `bar.set_entries((PaletteEntry("Load", "load_file", "Ctrl+L", "File"),))` -> `bar.visible_palette_labels() == ["Load"]` and `bar.visible_palette_actions() == ["load_file"]`
module: s19_app/tui/command_bar.py

NavigationMixin._build_palette_entries
req: R-TB1.9, R-TB1.12
in: S19TuiApp self
out: tuple[PaletteEntry, ...] entries
func: walks `self.BINDINGS` plus `self.EXTRA_PALETTE_ENTRIES`, skipping the self-referential `action == "focus_palette"` entry so the open Command Palette never lists itself, formatting human-readable shortcut tokens (`ctrl+l` -> `Ctrl+L`, `slash` -> `/`, `question_mark` -> `?`, `equals_sign` -> `=`, `right_square_bracket` -> `]`, `plus` -> `+`, `minus` -> `-`, `comma` -> `,`, `period` -> `.`, `pagedown` -> `PgDn`, `pageup` -> `PgUp`), and tagging each entry with its concise group (`Work`, `Inspect`, `Calibrate`, `Flows`, `File`, `Navigate`, `View`)
examples: (T-13) `app._build_palette_entries()` -> `"focus_palette"` not in actions, `PaletteEntry("Memory Map", "show_screen('map')", "4", "Inspect")` present, `PaletteEntry("Flow Execution", "show_screen('flow_execution')", "]", "Flows")` present
module: s19_app/tui/app/navigation.py

NavigationMixin._sync_top_menu
req: R-TB1.8, R-TB1.11, R-TB1.12
in: S19TuiApp self
out: None
func: computes live `action_hints = {"reports_hub": f"{len(REPORT_HUB_IDS)} reports"}` from `report_hub_service.REPORT_HUB_IDS` and passes `action_hints=action_hints` into `TopDropdown.sync_group`; paired with mutual exclusion in `action_focus_palette` / `_open_top_menu_group` so opening `#command_palette` closes `#n1_dropdown` and opening `#n1_dropdown` closes `#command_palette`; `#command_bar_slot` sits on `layer: overlay` (`offset: 0 1`) in `styles.tcss` so opening `#command_palette` produces 0 rows of menubar or body reflow and fits above `#key_bar` at 80x24 and 120x34
examples: (T-14) open `#command_palette` at 80x24 and 120x34 -> `#n1_menubar.region.y == 0`, `#workspace_body.region.y == 1` (0 reflow), `#palette_input.region.height == 1`, `#command_palette.region.bottom <= #key_bar.region.y`, and open `#n1_dropdown` closes `#command_palette` (and vice versa)
module: s19_app/tui/app/navigation.py

format_dropdown_screen_row
req: R-TB1.10, R-TB1.11, R-TB1.12
in: NavScreen sc; bool is_current; str badge = ""; int inner_width = 38
out: Text row_text
func: pure C-7/C-17 row builder for `TopDropdown` screen items; scrubs `badge`, builds left side `"{mark}{sc.glyph} {sc.label}"` plus optional muted `" · {clean_badge}"` (truncated to fit if needed), and right-aligns `f"[{sc.shortcut}]"` (using `"]"` for `flow_execution`) flush to `inner_width` so every screen row aligns cleanly on the left and right edges
examples: (T-15) `format_dropdown_screen_row(SCREEN_BY_KEY["flow_execution"], is_current=False, inner_width=38).plain` -> starts with `"  ▸ Flow Execution"`, ends with `"]"` at exact width 38
module: s19_app/tui/top_menu.py

format_dropdown_action_row
req: R-TB1.10, R-TB1.11, R-TB1.12
in: NavAction act; Optional[str] hint_override = None; int inner_width = 38
out: Text row_text
func: pure C-7/C-17 row builder for `TopDropdown` quick-action items; scrubs `hint_override or act.hint`, places `"  {act.glyph} {act.label}"` flush-left, and right-aligns the muted hint flush to `inner_width` (`NAV_GROUP_ACTIONS` `reports_hub` default updated to `"9 reports"`)
examples: (T-16) `format_dropdown_action_row(reports_hub_act, hint_override="9 reports", inner_width=38).plain` -> starts with `"  ▤ Reports Hub"`, ends with `"9 reports"` at exact width 38
module: s19_app/tui/top_menu.py

TopDropdown.sync_group
req: R-TB1.10, R-TB1.11, R-TB1.12
in: TopDropdown self; str group_id; str active_screen; Optional[Mapping[str, str]] badges = None; Optional[Mapping[str, str]] action_hints = None
out: None
func: updates visible items in `TopDropdown` for `group_id`, calling `format_dropdown_screen_row` and `format_dropdown_action_row(..., hint_override=(action_hints or {}).get(act.action_id))` with `text-align: left` CSS on `.n1-drop-item` so all 4 menu groups render flush-left labels and right-aligned keys/hints with zero `services` imports in `top_menu.py`
examples: (T-17) `dd.sync_group("flows", "flow", action_hints={"reports_hub": "9 reports"})` -> `#n1_go_flow_execution` shows `"[]]"` (shortcut `"]"`), `#n1_act_reports_hub` shows `"9 reports"`, and all `.n1-drop-item` buttons have `text-align: left`
module: s19_app/tui/top_menu.py
