# Code-Wire delta — Batch U1 Inc 3 Unified Palette, N1 Reconciliation, Reports Hub Esc & Search-Esc Focus Return

Stage E2 (E3 rulings `F1`–`F12` folded). Base `feat/u1-shell-focus-nav @ 18dd2b503`. Source file budget: `4/4` (`s19_app/tui/command_bar.py`, `s19_app/tui/app/core.py`, `s19_app/tui/app/navigation.py`, `s19_app/tui/top_menu.py`).

**Shared DOM, Focus, Esc-Precedence & Law-Guard contracts preserved:**
- Single unified palette (operator-selected Design B): `#command_palette` remains a direct child of `CommandBar`, `#palette_input` remains `OsClipboardInput` (preserving `Ctrl+A`, Windows/Linux OS `Ctrl+V`, and all legacy `#palette_input` / `palette_is_open` contracts). Both `Ctrl+K` (`action_focus_palette`) and `Ctrl+P` (`action_command_palette` override on `S19TuiApp`, keeping `ENABLE_COMMAND_PALETTE = True` per F11) open the same `#command_palette` without modifying frozen `S19TuiApp.BINDINGS`, and both guard on `len(self.screen_stack) == 1`.
- 7-level `Escape` precedence ladder (highest -> lowest, all guarded on `len(self.screen_stack) == 1` per F5):
  1. Active `ModalScreen` (`len(screen_stack) > 1`)
  2. Open `#command_palette` (`CommandBar.on_key` when focused inside `CommandBar`; `NavigationMixin.on_key` FIRST branch when `#command_palette` is open while unfocused per F5 — closes palette, restores focus, calls `stop()` + `prevent_default()`)
  3. Open `#n1_dropdown` (`TopDropdown.on_key` / `NavigationMixin.on_key` closes dropdown and restores focus; `_toggle_top_menu_group` also closes `#command_palette` when opening a dropdown per F5)
  4. Focused find/go-to `Input` in `_FIND_GOTO_INPUT_IDS` (`NavigationMixin.on_key` focuses live visible target via `_resolve_focus_target()` and calls `event.stop(); event.prevent_default()`; Inc 1's temporary `S19TuiApp.on_key` in `core.py` is deleted)
  5. Widget `Escape` `BINDINGS` (`ListFilterInput`, `ABDiffPanel`, `BenchSheet`, `StagingSheet`, `SplitJoinWindow.action_close_window()` via `App._on_key -> _check_bindings`)
  6. Visible `#screen_reports_hub` (`S19TuiApp.key_escape` closes via `_close_reports_hub()` back to prior rail screen)
  7. Open `#status_log_drawer` (`S19TuiApp.key_escape` collapses drawer)
- Zero new `self.*` attributes added in `core.py` or `navigation.py` (`TC-B100-09`); `command_bar.py` respects `test_tui_commandbar.py` AST guards (F8: no `"search"`/`"decode"`/`"parse"`/`"address"` method names, no 2-arg `int()`, zero `"logger"`/`"logging"` tokens even in comments, zero `.info`/`.debug`/`.warning`/`.error`/`.exception` calls); `top_menu.py` stays C-7/C-17 pure (zero engine/service imports, zero raw hex); `R-RPT-HUB.8` preserved (`_active_screen_key` stays in `SCREEN_CONTAINER_IDS` while `#screen_reports_hub` is visible).

## Nodes

CommandBar.PaletteDismissed
req: R-U1.13
in: Message subclass on CommandBar
out: message event posted when Escape dismisses #command_palette
func: Define presentational Message CommandBar.PaletteDismissed so S19TuiApp (NavigationMixin) returns keyboard focus to a visible widget on the active screen whenever Escape closes the palette.
module: s19_app/tui/command_bar.py
examples: (R-U1.13/1) press escape inside open #command_palette -> closes palette and posts PaletteDismissed; app restores visible focus

CommandBar._current_filtered_entries
req: R-U1.13
in: CommandBar self; str filter_text
out: tuple[PaletteEntry, ...] ranked matching entries
func: Strip filter_text FIRST (needle = filter_text.strip()) and immediately return self._palette_entries when not needle (F7: never pass empty/whitespace query to textual.fuzzy.Matcher which raises ValueError). For non-empty needle, construct textual.fuzzy.Matcher(needle, case_sensitive=False) and call ONLY matcher.match(entry.label) (never Matcher.highlight which parses Rich markup, F7) via helper _score_palette_entry (F8 AST-safe name). Rank matches deterministically by (tier, -score, original_index) where tier 0 = exact casefold, 1 = prefix, 2 = substring, 3 = fuzzy score > 0 (F12). Never echo filter_text into any widget or log.
module: s19_app/tui/command_bar.py
examples: (R-U1.13/1) filter "flc" -> includes "Full Cal Set Compare"; filter "   " -> full palette; filter "zzzz_no_such_cmd_999" -> ()

CommandBar._render_palette
req: R-U1.13
in: CommandBar self; tuple[PaletteEntry, ...] entries
out: None
func: Keep synchronous to avoid async keystroke races (F2). Build new_items first: when entries is non-empty create ListItem(Label(entry.label, markup=False)) with item.data = entry.action and set new_items[0].highlighted = True; when entries is empty create one disabled non-dispatchable ListItem(Label("No matching commands", markup=False), disabled=True) with item.data = None. Call palette_list.clear() then palette_list.extend(new_items), set self._visible_entries = entries, and schedule self.call_after_refresh(self._sync_palette_highlight) to reconcile palette_list.index (0 if None and self._visible_entries is non-empty, None when empty) and keep the active row highlighted after Textual 8.2.8's async AwaitRemove completes (F2).
module: s19_app/tui/command_bar.py
examples: (R-U1.13/1) filter 3 -> 2 items -> row 0 renders with highlighted=True; filter "zzzz_no_such_cmd_999" -> compositor paints "No matching commands" inside #palette_list and Enter is a safe no-op

CommandBar.on_key
req: R-U1.13
in: CommandBar self; events.Key event
out: None
func: Guard if not self.palette_is_open: return. On "escape": call event.stop(), event.prevent_default(), self.close_palette(), and self.post_message(self.PaletteDismissed()). On "down" / "up": call event.stop() and event.prevent_default() ALWAYS (F9: prevents +2 double-stepping when #palette_list has focus); when self._visible_entries is non-empty, step palette_list.index by +1 / -1 wrapping modulo len(self._visible_entries) and sync highlighted flags; cleanly no-op when self._visible_entries is empty. Keep #palette_input focus intact while moving highlight so continued typing refines the filter.
module: s19_app/tui/command_bar.py
examples: (R-U1.13/1) open palette, type "a2l", press down twice + up once from #palette_input or #palette_list -> single-step index 0->1->2->1 without double-stepping; press escape -> closes palette without collapsing #status_log_drawer

CommandBar.on_input_submitted
req: R-U1.13
in: CommandBar self; Input.Submitted event
out: None
func: When event.input.id == "palette_input", stop propagation, compute visible = self._current_filtered_entries(event.value). When visible is non-empty, resolve idx from clamped palette_list.index if visible == self._visible_entries and palette_list.index is not None else 0 (F8) and call self._dispatch_palette_entry(visible[idx]); safe no-op when empty ("No matching commands").
module: s19_app/tui/command_bar.py
examples: (R-U1.13/1) highlight row 1 via down then press enter -> dispatches visible_entries[1]; when empty -> no action posted

S19TuiApp.EXTRA_PALETTE_ENTRIES
req: R-U1.14
in: class tuple[tuple[str, str], ...] on S19TuiApp
out: extra palette command pairs
func: Append ("Full Cal Set Compare", "open_full_cal_compare"), ("A2L Compare", "open_a2l_compare"), and ("MAC Compare", "open_mac_compare") after the 4 existing EXTRA_PALETTE_ENTRIES ("Viewer settings", "Split / Join / Export", "Import CDFX...", "Reports Hub").
module: s19_app/tui/app/core.py
examples: (R-U1.14/1) open palette and filter "Full Cal" -> selects "Full Cal Set Compare" opening diff in full_cal mode

S19TuiApp.action_command_palette
req: R-U1.12
in: S19TuiApp self
out: None
func: Preserve ENABLE_COMMAND_PALETTE = True (F11) and override App.action_command_palette (bound by Textual to ctrl+p via App.COMMAND_PALETTE_BINDING without modifying frozen S19TuiApp.BINDINGS). Guard len(self.screen_stack) == 1 (inert over all modals including LoadDialog, ConfirmQuestionScreen, SaveProjectScreen) and delegate to self.action_focus_palette() so Ctrl+P and Ctrl+K open the exact same unified #command_palette.
module: s19_app/tui/app/core.py
examples: (R-U1.12/1) press ctrl+p on default screen or inside #search_input -> bar.palette_is_open is True and CommandPalette.is_open(app) is False; press ctrl+p on LoadDialog/ConfirmQuestionScreen/SaveProjectScreen -> inert

S19TuiApp.key_escape
req: R-U1.16, R-U1.17
in: S19TuiApp self; events.Key event
out: None
func: Delete Inc 1's temporary S19TuiApp.on_key pre-hook (now handled cleanly in NavigationMixin.on_key). In key_escape, guard on len(self.screen_stack) == 1 and not getattr(self, "_n1_open_group", None). First check #screen_reports_hub: if mounted and not has_class("hidden"), stop event and call self._close_reports_hub() (restoring prior rail screen, breadcrumb, and visible focus, leaving #status_log_drawer untouched). Otherwise collapse open #status_log_drawer as in Inc 1.
module: s19_app/tui/app/core.py
examples: (R-U1.16/1) open Reports Hub + log drawer, press escape -> Reports Hub closes back to prior screen while log drawer stays open

NavigationMixin._build_palette_entries
req: R-U1.14
in: NavigationMixin self
out: tuple[PaletteEntry, ...] with pairwise-distinct visible labels
func: Keep all BINDINGS actions in exact order (preserving the 38 frozen AT-B78-03 action IDs), disambiguating page_down_context -> "Page+ (PgDn)" and page_up_context -> "Page- (PgUp)" so no two PaletteEntry items share the same visible label; append EXTRA_PALETTE_ENTRIES.
module: s19_app/tui/app/navigation.py
examples: (R-U1.14/1) _build_palette_entries() -> len(labels) == len(set(labels)) and all 38 frozen actions + live deltas present

NavigationMixin.action_open_compare_hub_modes
req: R-U1.14
in: NavigationMixin self (actions action_open_full_cal_compare, action_open_a2l_compare, action_open_mac_compare)
out: None
func: Provide shared helper _open_compare_hub_mode(mode: str) invoked by action_open_full_cal_compare, action_open_a2l_compare, and action_open_mac_compare (plus on_top_dropdown_action_selected("full_cal_compare")): calls action_show_screen("diff"), sets Compare Hub mode via _set_diff_hub_mode(mode), updates #diff_hub_header, and syncs #n1_crumb via _sync_top_menu().
module: s19_app/tui/app/navigation.py
examples: (R-U1.14/1) run action_open_a2l_compare() -> _active_screen_key == "diff", _diff_hub_mode == "a2l", #n1_crumb contains "A2L"

NavigationMixin.on_command_bar_palette_dismissed_and_focus_palette
req: R-U1.12, R-U1.13
in: NavigationMixin self; CommandBar.PaletteDismissed event
out: None
func: Guard action_focus_palette() on len(self.screen_stack) == 1 (F11: inert under all modals) and close any open #n1_dropdown before opening #command_palette. In _toggle_top_menu_group(), close any open #command_palette before opening a dropdown (F5). On CommandBar.PaletteDismissed, restore keyboard focus to a visible focusable widget via _focus_activity_rail() (which resolves #screen_reports_hub #rpt_hub_table first via _resolve_subview_focus_target() per F6).
module: s19_app/tui/app/navigation.py
examples: (R-U1.13/1) Esc closes #command_palette -> focus returns to visible widget (area > 0) without collapsing #status_log_drawer

NavigationMixin.on_top_dropdown_action_selected_and_breadcrumbs
req: R-U1.15, R-U1.16
in: NavigationMixin self; TopDropdown.ActionSelected event
out: None
func: Handle all 6 NAV_GROUP_ACTIONS in on_top_dropdown_action_selected: import_cdfx, full_cal_compare, reports_hub (action_open_reports_hub), split_join (action_open_split_join_export), operations (action_operations_view), viewer_settings (action_open_settings_menu). Define _close_reports_hub() matching reports.py:1959-1964 (F3: hides Reports Hub via action_show_screen(target) where target is _active_screen_key if in SCREEN_CONTAINER_IDS else "workspace"). In action_open_split_join_export(), guard double-open with `if self._active_screen_key in self.SCREEN_CONTAINER_IDS: self._split_join_return_screen = self._active_screen_key` (F3: prevents blank-screen wedge on re-entry; SplitJoinWindow.action_close_window() already closes via action_show_screen(return_to)) and call _sync_top_menu(rehome_subview=False). In action_open_reports_hub(), call _sync_top_menu(rehome_subview=False). Update _n1_subview() to return "Reports Hub" whenever #screen_reports_hub is visible; in _sync_top_menu(), set folder_label = None when subview == "Reports Hub" (F6); in _resolve_subview_focus_target(), check visible #screen_reports_hub FIRST and return visible #rpt_hub_table (or first visible non-Input focusable child of #report_hub_panel) (F6).
module: s19_app/tui/app/navigation.py
examples: (R-U1.15/1) click #n1_act_reports_hub, #n1_act_split_join, #n1_act_operations (with loaded image), #n1_act_viewer_settings -> each opens its live surface
examples: (R-U1.16/1) open Reports Hub from Patch -> #n1_crumb shows "Reports Hub", #n1_folder hidden, _active_screen_key == "patch"; close via Esc -> restores Patch Editor breadcrumb

NavigationMixin.on_key_search_escape
req: R-U1.17
in: NavigationMixin self; events.Key event
out: None
func: Guard _N1_ALT_GROUPS and escape in NavigationMixin.on_key on len(self.screen_stack) == 1 (F5). In the escape branch: (1) FIRST check if #command_palette is open (bar.palette_is_open) — close it, restore visible focus via _focus_activity_rail(), stop & prevent_default (F5: handles unfocused open palette); (2) next check _n1_open_group — close dropdown, restore focus, stop & prevent_default; (3) next check focused is an Input in _FIND_GOTO_INPUT_IDS — stop & prevent_default (so App._on_key -> key_escape never fires on that keystroke, preserving #status_log_drawer and #screen_reports_hub) and move focus to the active screen's live visible target via _resolve_focus_target() (calling target.screen.set_focus(target) + _note_focus_landing(target) when visible and focusable, falling back to set_focus(None) only if no visible target exists). Adds zero self.* attributes.
module: s19_app/tui/app/navigation.py
examples: (R-U1.17/1) open log drawer, focus any of 6 _FIND_GOTO_INPUT_IDS (or empty Workspace #search_input), press escape -> focus moves to visible live target (area > 0), log drawer stays open

top_menu_reconciled_actions_and_split_join_crumb
req: R-U1.15, R-U1.16, R-U1.17
in: NAV_GROUP_ACTIONS and TopMenuBar.sync in s19_app/tui/top_menu.py
out: 6 reconciled NAV_GROUP_ACTIONS (1-cell glyphs) and clean breadcrumb rendering for split_join and Reports Hub
func: Extend NAV_GROUP_ACTIONS with NavAction("operations", "work", "◈", "Operations", "Bulk ops"), NavAction("viewer_settings", "work", "≡", "Viewer settings", "Page sizes"), NavAction("split_join", "calibrate", "⊞", "Split / Join", "Export ranges"), and NavAction("reports_hub", "flows", "▤", "Reports Hub", "7 reports") — keeping NAV_GROUPS strictly 1:1 with SCREEN_CONTAINER_IDS (12 screens) and every glyph 1-cell geometric safe (cell_len == 1, no Emoji=Yes ambiguity, F12). In TopMenuBar.sync(), scrub subview FIRST (clean_sub = _scrub_plain(subview).strip() if subview else ""); set act_grp = GROUP_BY_ID["flows"] when clean_sub == "Reports Hub" and GROUP_BY_ID["calibrate"] when active_screen == "split_join" (F6); render "▤ Reports Hub" for clean_sub == "Reports Hub" and "⊞ Split / Join / Export" (compact: "⊞ Split / Join") for active_screen == "split_join" in #n1_crumb without stale prior screen label. Preserve C-7/C-17 purity (zero engine/service imports, zero raw hex).
module: s19_app/tui/top_menu.py
examples: (R-U1.15/1) all 6 NAV_GROUP_ACTIONS have cell_len(glyph) == 1 and NAV_GROUPS == SCREEN_CONTAINER_IDS
examples: (R-U1.16/1) TopMenuBar.sync("patch", None, subview="Reports Hub") -> #n1_crumb renders "▤ Reports Hub" with flows active; sync("split_join", None) -> renders "⊞ Split / Join / Export" with calibrate active
