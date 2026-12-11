# Code-Wire delta — Batch C Inc 1 A2L Switch Landing Focus & Flow CSS Isolation

Stage E2 (E3 rulings `R-E3-1`..`R-E3-8` folded). Base `main @ ba22a9f6a` (`feat/batch-c-n1-u1-focus-debt`). Source file budget: `2/4` (`s19_app/tui/app/core.py`, `s19_app/tui/app/navigation.py`).

**Shared DOM, CSS & Law-Guard contracts preserved:**
- `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `_FOCUS_TARGETS`, `ENABLE_COMMAND_PALETTE = True`, and `_SWITCH_LANDING_TARGETS["mac"] == "mac_page_prev_button"` remain untouched.
- `s19_app/tui/styles.tcss` remains byte-unchanged (`0` edits; ruling `R-E1-1`), preserving all three append-only prefix guards (`aa0c4537b`, `648d4f1d6`, `a2188388c`) and `FlowBlockEditScreen` (`#block_edit_dialog`) Report modal styling.
- Zero new `self.*` assignments on `S19TuiApp` (`TC-B100-09`), zero raw `#RRGGBB` literals, Python 3.11 AST clean, and `tui_lint.py --strict` `0E/0W`.

## Nodes

core.a2l_switch_landing_target
req: R-BC.1, R-BC.2, R-BC.3a, R-BC.5
in: S19TuiApp._SWITCH_LANDING_TARGETS
out: S19TuiApp._SWITCH_LANDING_TARGETS mapping "a2l" -> "a2l_page_prev_button" and "mac" -> "mac_page_prev_button"
func: Update the "a2l" entry in S19TuiApp._SWITCH_LANDING_TARGETS (and sync its comment at lines 900-901 per R-E3-7) from the retired hidden header button "window_help_a2l" (region.area == 0 under Variant B .db-screen-header display: none) to the always-enabled, always-visible pagination button "a2l_page_prev_button" (mirroring "mac": "mac_page_prev_button"). When _land_focus(..., on_switch=True) runs on switch to "a2l" (key 2 or unload+switch burst), landing.focusable and landing.region.area > 0 hold true, so Screen.set_focus lands on #a2l_page_prev_button rather than falling through to #a2l_tags_list (A2LTagTable); PgDn therefore reaches S19TuiApp.action_page_down_context immediately and 2 Tab presses reach #a2l_tags_list.
module: s19_app/tui/app/core.py
examples: (R-BC.1/1) Press "2" with loaded S19+A2L at 120x36 -> app.focused.id == "a2l_page_prev_button", region.area > 0, inside #screen_a2l
examples: (R-BC.2/1) Press "2" then "pagedown" on multi-page A2L (>200 tags) -> page advances 1 -> 2 and 2 Tab presses reach #a2l_tags_list
examples: (R-BC.3a/1) Unload MAC + action_show_screen("a2l") burst -> settles on #a2l_page_prev_button

navigation.land_focus_scroll_visible
req: R-BC.1, R-BC.3b, R-BC.5
in: S19TuiApp._land_focus (target after Screen.set_focus(target))
out: Landed focus target scrolled visibly into any scrollable parent container (e.g. #a2l_filter_row_secondary at 80x24) without shifting wide viewports
func: Inside S19TuiApp._land_focus (s19_app/tui/app/navigation.py, right after target.screen.set_focus(target) at line 1463, and sync the stale docstring at line 1402 per R-E3-7), call target.scroll_visible(animate=False) and schedule self.call_after_refresh(_reveal_landed) in separate try/except guards (R-E3-1, E5-F4), where _reveal_landed verifies not self._load_tree_gone(), w.is_attached, and self.default_screen.focused is w before invoking w.scroll_visible(animate=False). Because Textual's Screen.set_focus only checks Screen.can_view_entire(target) and -short overflow-x: auto activates on the post-show resize tick, scheduling _reveal_landed scrolls row2 at 80x24..100x30 so 13/13 cells of #a2l_page_prev_button intersect row2.content_region, while remaining a scroll_x == 0.0 no-op at >= 120x36. Preserves existing _focus_needs_rehome zero-area re-homing so Unload All (U) moves focus from hidden #rail_item_workspace onto visible #empty_state_panel (R-BC.3b).
module: s19_app/tui/app/navigation.py
examples: (R-BC.1/2) Press "2" at 80x24 (-short) -> app.focused.id == "a2l_page_prev_button" and prev.region.intersection(row2.content_region).area == prev.region.area == 13
examples: (R-BC.3b/1) Focus hidden #rail_item_workspace (area == 0), press "U" -> re-homes to visible #empty_state_panel (area > 0, outside #screen_split_join)
