# Code-Wire delta — Batch U1 Inc 2 Focus Architecture, Dual-Channel Cues & Ctrl+A Select-All (Post-E3)

Stage E2/E3. Base `feat/u1-shell-focus-nav @ 648d4f1d6`. Source file budget: `4/4` (`s19_app/tui/os_clipboard_input.py`, `s19_app/tui/top_menu.py`, `s19_app/tui/app/navigation.py`, `s19_app/tui/styles.tcss`). All 10 E3 rulings (`F1`–`F10`) folded below.

**Shared DOM, Focus, CSS & Law-Guard contracts preserved:**
- `OsClipboardInput` binds `ctrl+a` -> `select_all` (inherited `Input.action_select_all`), leaving `home` bound to start-of-line navigation and preserving `ctrl+c`/`ctrl+x`/`ctrl+v` OS clipboard cascades and `restrict`/paste sanitization.
- `TopMenuBar` marks all 6 buttons (`#n1_grp_*`, `#n1_help`, `#n1_folder`) `can_focus = False` post-construction, measures width via padding-invariant `self.outer_size.width` (threshold `< 100`), guards `on_resize` against pre-`sync` mount `Resize` and toggles only on threshold crossing, and scrubs OSC + 7-bit/8-bit CSI + C0/DEL/C1 (`U+0080`–`U+009F`) via hardened `_scrub_plain` before stripping `"Open "`.
- `TopDropdown.DEFAULT_CSS` and `sync_group` use vertical offset `1` (directly under 1-row `TopMenuBar` with hidden `Header`) and clamp horizontal offset to `max(0, viewport_w - 44)`.
- `NavigationMixin` uses a `call_after_refresh(..., layout_waits=3)` retry loop in `_focus_activity_rail` (so `on_mount()` never strands focus at `None` when `region.area == 0`), scopes `EmptyStatePanel` lookup to `window.query(EmptyStatePanel)`, checks `widget.has_class("hidden") or not widget.display` plus all ancestors in `_focus_needs_rehome`, handles `EmptyStatePanel` alongside `RailItem` in `_rehome_placeholder_focus_after_load`, guards `_rehome_hidden_focus_after_subview` against `_n1_open_group` / `#n1_dropdown.-open`, adds keyword-only `rehome_subview: bool = True` to `_sync_top_menu`, and resolves subview focus preferring non-`Input` controls first.
- Zero new `self.*` attributes added in `s19_app/tui/app/navigation.py` (`TC-B100-09`); all `s19_app/tui/styles.tcss` additions are appended strictly after line `5274` using Calm Dark variables only (`$accent-calm`, `$bg-base`, `$bg-panel`, `$fg-base`, `$rule`, `$odd-row`), zero raw `#RRGGBB` literals, and zero unscoped global `Button:focus` rules.

## Nodes

OsClipboardInput.BINDINGS
req: R-U1.7
in: class attribute list[Binding] on OsClipboardInput (subclass of textual.widgets.Input)
out: key binding ctrl+a -> select_all (show=False)
func: Declare Binding("ctrl+a", "select_all", "Select all", show=False) on OsClipboardInput (importing Binding from textual.binding). Overrides Input's default home,ctrl+a binding for ctrl+a only so Ctrl+A selects all text in OsClipboardInput and all subclasses (ListFilterInput, ListAwareFilterInput, AddNameInput), while Home stays bound to action_home and Ctrl+C/X/V remain unchanged.
module: s19_app/tui/os_clipboard_input.py
examples: (R-U1.7/1) focus OsClipboardInput or ListFilterInput with "firmware.s19", cursor at 4, press ctrl+a -> selected_text == "firmware.s19" and selection == Selection(0, 12); press home -> cursor at 0 with empty selection

_scrub_plain
req: R-U1.11
in: str raw
out: str scrubbed plain text
func: Strip OSC sequences (\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)), 7-bit and 8-bit CSI sequences ((?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]), and drop all C0 (< 0x20), DEL (0x7F), and C1 (0x80 <= ord(ch) <= 0x9F) control characters (C-17).
module: s19_app/tui/top_menu.py
examples: (R-U1.11/1) _scrub_plain("\x9b31mBOOM\x1b]0;title\x07\x7f") == "BOOM"

TopMenuBar.compose
req: R-U1.8.1
in: TopMenuBar self
out: ComposeResult widgets (4 group buttons, #n1_crumb Static, #n1_help Button, #n1_folder Button)
func: Construct each group Button, #n1_help Button, and #n1_folder Button with compact=True, set btn.can_focus = False post-construction on all 6 buttons so Tab skips #n1_menubar while mouse clicks, .press(), and Alt+1..4 remain operable. Include TopMenuBar.-compact rules in TopMenuBar.DEFAULT_CSS so standalone 80-col hosts also lay out compactly.
module: s19_app/tui/top_menu.py
examples: (R-U1.8.1/1) mount S19TuiApp at 136x48 -> every Button inside #n1_menubar has can_focus False and 16 Tab presses never focus #n1_menubar

TopMenuBar._is_compact_width
req: R-U1.8.2
in: TopMenuBar self; Optional[int] width_override = None
out: bool compact (< 100 cols)
func: Measure padding-invariant bar width using width_override if > 0 else self.outer_size.width if > 0 else (self.app.size.width if attached else 0); return True when 0 < width < 100, else False (prevents off-by-2 oscillation at widths 100-101).
module: s19_app/tui/top_menu.py
examples: (R-U1.8.2/1) at 80x24 and 99x24 -> True; at 100x24, 120x24, 136x48 -> False

TopMenuBar.on_resize
req: R-U1.8.2
in: TopMenuBar self; events.Resize event
out: None
func: Guard if not hasattr(self, "_last_active"): return (initial mount Resize precedes sync). Re-clamp any open #n1_dropdown horizontal offset against event.size.width. Compute want_compact = self._is_compact_width(event.size.width); only when want_compact != self.has_class("-compact"), re-invoke self.sync(...) with stored state so labels, breadcrumb, and folder chip transition cleanly with zero resize loops.
module: s19_app/tui/top_menu.py
examples: (R-U1.8.2/1) resize 136x48 -> 80x24 -> 136x48 -> group buttons, #n1_crumb, and #n1_folder toggle cleanly between wide and compact modes

TopMenuBar.sync
req: R-U1.8.2, R-U1.11
in: TopMenuBar self; str active_screen; Optional[str] open_group; Optional[Mapping[str, str]] badges; Optional[str] folder_label; Optional[str] subview
out: None
func: Compute compact = self._is_compact_width(); toggle "-compact" CSS class on self. Update group button labels via plain Text (compact: "Work", "Inspect", "Calib", "Flows"; wide: "{glyph} {label} ▾"). Build #n1_crumb via Text using hardened _scrub_plain (compact: "│ {glyph} {short}" + scrubbed subview, omitting "Alt+1..4 · ^K"; wide: full label + subview + badge + "   Alt+1..4 · ^K"). Update #n1_help (compact: "?"; wide: "? Help") and #n1_folder via hardened _scrub_plain BEFORE stripping leading "Open " in compact mode (e.g. "patches/" at 80 cols; "Open patches/" at >= 100 cols).
module: s19_app/tui/top_menu.py
examples: (R-U1.8.2/1) at 80x24 on Patch Editor with folder_label="Open patches/" -> #n1_crumb width >= 12 showing "Patch Editor", #n1_folder label == "patches/"
examples: (R-U1.11/1) hostile "\x9b31m\x1b]0;x\x07Open patches/" at 80x24 -> #n1_folder renders plain "patches/" with zero control chars

TopDropdown.sync_group
req: R-U1.8.2
in: TopDropdown self; str group_id; str active_screen; Optional[Mapping[str, str]] badges
out: None
func: Set TopDropdown.DEFAULT_CSS offset to 1 1. In sync_group, compute horizontal offset from GROUP_DROPDOWN_OFFSETS.get(group_id, 1) and clamp to max(0, viewport_w - 44) when attached viewport width > 0, with vertical offset 1 directly under TopMenuBar; keep item sync and hardened _scrub_plain badge scrubbing intact.
module: s19_app/tui/top_menu.py
examples: (R-U1.8.2/1) open Alt+4 Flows dropdown at 80x24 -> #n1_dropdown.region.x + #n1_dropdown.region.width <= 80 and #n1_dropdown.region.y == 1

NavigationMixin._focus_activity_rail
req: R-U1.9
in: NavigationMixin self; int layout_waits = 3
out: None
func: Guard against _load_tree_gone() and open #n1_dropdown (_n1_open_group). When #rail_slot is hidden (N1 active): if default_screen.focused is already a healthy visible widget (not None and not _focus_needs_rehome(focused)), return; otherwise clear stale focus and resolve active window target via _resolve_focus_target(). If target is None or target.region.area <= 0 (e.g., during on_mount before first layout), synchronously claim focus on the active window's non-hidden EmptyStatePanel (so Screen.AUTO_FOCUS never grabs hidden #palette_input on frame 0) and schedule call_after_refresh(self._focus_activity_rail, layout_waits=layout_waits - 1) while layout_waits > 0; when ready, focus target via target.screen.set_focus(target) and call _note_focus_landing(target). Only focus RailItem when #rail_slot.display is True and item.region.area > 0.
module: s19_app/tui/app/navigation.py
examples: (R-U1.9/1) mount empty app or dismiss Alt+1 dropdown with Esc -> focused widget is visible EmptyStatePanel (region.area > 0), never None, RailItem, or #n1_grp_*

NavigationMixin._fallback_focus_target
req: R-U1.9
in: NavigationMixin self; Widget target
out: Widget landing target
func: Scan active window descendants for first visible focusable non-text widget (candidate.focusable and candidate.region.area > 0 and not isinstance(candidate, (Input, TextArea)) and not _focus_needs_rehome(candidate)). If none found, scan window.query(EmptyStatePanel) (scoped strictly to window to avoid duplicate-ID collision across the 4 screens) for a visible panel (region.area > 0 and not has_class("hidden")), set panel.can_focus = True, and return it. Only fall back to RailItem when #rail_slot.display is True and the active RailItem has region.area > 0. Otherwise return target. Also update _rehome_placeholder_focus_after_load to recognize isinstance(focused, (RailItem, EmptyStatePanel)) alongside focused is self._focus_landing_fallback.
module: s19_app/tui/app/navigation.py
examples: (R-U1.9/1) switch to empty map, issues, or checks screen -> lands on visible EmptyStatePanel (area > 0), never hidden RailItem (area == 0); loading firmware re-homes onto declared target

NavigationMixin._focus_needs_rehome
req: R-U1.9
in: NavigationMixin self; Widget widget
out: bool needs_rehome
func: Return True if widget.region.area <= 0, not widget.focusable, widget.has_class("hidden"), not widget.display, or ANY ancestor of widget has class "hidden" or display is False (catches hidden subview containers like #ab_diff_panel and #cdfx_import_panel while leaving visible #palette_input and active find inputs untouched).
module: s19_app/tui/app/navigation.py
examples: (R-U1.9/1) focus #diff_report_button then hide #ab_diff_panel by switching to full_cal -> _focus_needs_rehome returns True

NavigationMixin._resolve_subview_focus_target
req: R-U1.9
in: NavigationMixin self
out: Optional[Widget] visible focusable target inside active subview or None
func: When _active_screen_key == "diff" and _diff_hub_mode != "images", locate the active Compare Hub subview panel (#full_cal_compare_panel, #a2l_compare_panel, #mac_compare_panel); when _active_screen_key == "patch" and #cdfx_import_panel is visible (not hidden), locate #cdfx_import_panel. Within that panel, return the first visible non-hidden focusable non-Input/TextArea widget (so single keys p/1..0 remain live), falling back to first visible focusable widget in the panel. Invoked first inside _resolve_focus_target() so _land_focus and subview re-homing share one path. Adds zero self.* attributes.
module: s19_app/tui/app/navigation.py
examples: (R-U1.9/1) switch Compare Hub to full_cal or Patch to cdfx_import -> lands on visible non-Input control inside active subview panel (area > 0)

NavigationMixin._rehome_hidden_focus_after_subview
req: R-U1.9
in: NavigationMixin self; int layout_waits = 2
out: None
func: Guarded against _load_tree_gone(), open #n1_dropdown (_n1_open_group or #n1_dropdown.-open), and open modals (inspects default_screen.focused only). If focused is None or _focus_needs_rehome(focused), resolve target via _resolve_focus_target(); if target is None or target.region.area <= 0 and layout_waits > 0, retry via call_after_refresh; else focus via target.screen.set_focus(target) and call _note_focus_landing(target). _sync_top_menu(self, *, rehome_subview: bool = True) schedules this via call_after_refresh when rehome_subview is True and no dropdown is open; action_show_screen and open-dropdown _toggle_top_menu_group pass rehome_subview=False so _land_focus and dropdown focus are never preempted.
module: s19_app/tui/app/navigation.py
examples: (R-U1.9/1) focus #diff_report_button on diff then call _set_diff_hub_mode("full_cal") -> focus moves to visible control inside #full_cal_compare_panel; pressing Alt+2 on full_cal keeps focus inside #n1_dropdown

u1_inc2_focus_cues_css_append
req: R-U1.8.2, R-U1.10, R-U1.11
in: stylesheet s19_app/tui/styles.tcss (appended strictly after line 5274, preserving b514b07 and Inc 1 prefixes byte-identically)
out: Calm Dark dual-channel focus CSS and compact 80-col menubar/MAC pagination CSS using variables only (zero raw hex literals)
func: Append (1) TopMenuBar.-compact rules; (2) #mac_page_controls horizontal 1-row layout with compact borderless height-1 Buttons; (3) scoped button focus (#mac_page_controls Button:focus, #validation_issues_filters Button:focus -> background: $accent-calm; color: $bg-base; text-style: bold underline; NO unscoped global Button:focus); (4) #empty_state_panel:focus, EmptyStatePanel:focus (background: $odd-row; color: $accent-calm; text-style: bold;); (5) outer borderless panels (#patch_editor_panel:focus, #check_editor_panel:focus, #flow_panel:focus, #fx_panel:focus, #memory_map_panel:focus -> border-left: thick $accent-calm;) and #checks_grouped:focus (border: heavy $accent-calm; background: $bg-panel;) and #validation_issues_groups:focus (background: $odd-row; background-tint: $accent-calm 10%;); (6) #patch_sheet_body:focus, #mac_records_list:focus, and all 6 focusable scroll panes (#hex_scroll, #a2l_scroll, #alt_hex_scroll, #mac_hex_scroll, #check_pane_json, .map-region-scroll) :focus -> background: $odd-row; background-tint: $accent-calm 10%; (7) .map-region-row:focus, .map-region-row.map-region-selected:focus -> background: $odd-row; text-style: bold underline; (preserves HLR-117 entropy fg hue); (8) .issue-row:focus and .issue-row:focus Static -> background: $odd-row; text-style: bold underline; (9) framed pane :focus-within (#ws_left/center/right tall $accent-calm; #issues_list_stack/#patch_sheet_win/#patch_inspector/#check_left_column/#check_right_column heavy $accent-calm).
module: s19_app/tui/styles.tcss
examples: (R-U1.10/1) run tui_audit.check_focus_and_tab(..., max_tabs=20, max_delta_samples=20) at 136x48 across all 12 screens + subview_full_cal -> 0 TUI-RUN-FOC-01 and 0 TUI-RUN-FOC-02 errors
examples: (R-U1.11/1) check styles.tcss diff after 648d4f1d6 -> append-only with 0 raw #RRGGBB literals
