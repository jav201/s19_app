# Inc 2 Requirements — Focus Architecture, Dual-Channel Cues & `Ctrl+A` Select-All

- **Batch:** `2026-12-09-u1-shell-focus-nav`
- **Increment:** `inc-2`
- **User Story:** `US-U1-2`
- **US-U1-2:** As a keyboard-first engineer, I want every screen transition to land visible dual-channel focus directly on the primary interactive widget (never an invisible outer container, hidden `0×0` button, or hidden N1 Left Rail), `TopMenuBar` buttons excluded from the Tab ring, 80-col menubar breadcrumb and folder chip preserved, and `Ctrl+A` selecting all text in inputs. *(Note: returning live focus on `Esc` from Search requires removing Inc 1's `S19TuiApp.on_key` pre-hook in `s19_app/tui/app/core.py` and is explicitly scheduled into Inc 3 alongside `core.py`'s `CommandPalette` `Esc` and `Reports Hub` `Esc` work so Inc 2 remains strictly within the 4-source-file budget.)*
- **Target Source Files (`4/4`):**
  - `s19_app/tui/os_clipboard_input.py`
  - `s19_app/tui/top_menu.py`
  - `s19_app/tui/app/navigation.py`
  - `s19_app/tui/styles.tcss` *(overrides appended strictly after Inc 1's end line `5274`, preserving the `b514b07` guarded prefix byte-identically)*
- **Shared Interfaces & Contracts Preserved:**
  - `S19TuiApp._FOCUS_TARGETS`, `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `TC-B100-09` session snapshot census (zero new `self.*` attributes on `S19TuiApp`), `top_menu.py` C-7 purity (zero engine/service imports, zero raw hex literals), `deps` seam law, and `styles.tcss` hue census (Calm Dark tokens only, zero new raw `#RRGGBB` literals).
  - Existing `TopMenuBar.sync(...)` wide-viewport (`>= 100` cols) rendering of full labels, `Alt+1..4 · ^K`, and `Open <folder>/` remains intact (`test_top_menu.py`, `test_nav_n1_cutover.py`).

## EARS Requirements

### R-U1.7 — `OsClipboardInput` `Ctrl+A` select-all binding
- **Story:** `US-U1-2`
- **Pass threshold:** `3/3`
- **Negative control (`M7`):** Omit `Binding("ctrl+a", "select_all", ...)` on `OsClipboardInput` so `ctrl+a` falls back to Textual's `home` cursor move leaving `selected_text == ""`.
- **Statement:** While any `OsClipboardInput` (including subclasses such as `ListFilterInput`, `ListAwareFilterInput`, and `AddNameInput`) holds keyboard focus, when the operator presses `ctrl+a`, the system shall select the entire input value (`selected_text == value` and `selection == Selection(0, len(value))`) while keeping `home` bound to start-of-line cursor navigation and preserving `ctrl+c`/`ctrl+x`/`ctrl+v` clipboard behavior.

### R-U1.8.1 — Exclude `TopMenuBar` buttons from the keyboard Tab ring
- **Story:** `US-U1-2`
- **Pass threshold:** `3/3`
- **Negative control (`M8a`):** Leave `can_focus = True` on any `TopMenuBar` button (`#n1_grp_*`, `#n1_help`, or `#n1_folder`) so Tab traversal stops in `#n1_menubar`.
- **Statement:** The system shall set `can_focus = False` on every button composed by `TopMenuBar` (`#n1_grp_work`, `#n1_grp_inspect`, `#n1_grp_calibrate`, `#n1_grp_flows`, `#n1_help`, and `#n1_folder`) so keyboard `Tab` traversal across screens skips `#n1_menubar` while mouse clicks, `.press()`, and `Alt+1..4` hotkeys remain operable.

### R-U1.8.2 — Responsive `80`-col `TopMenuBar` breadcrumb & non-truncating folder chip
- **Story:** `US-U1-2`
- **Pass threshold:** `3/3`
- **Negative control (`M8b`):** Keep wide group labels / `Alt+1..4 · ^K` suffix at width `< 100` so `#n1_crumb` shrinks below `12` columns or `#n1_folder` truncates to `"Open"`.
- **Statement:** While `TopMenuBar` renders at viewport width `< 100` columns (including `80×24`), the system shall display compact group labels (`Work`, `Inspect`, `Calib`, `Flows`), omit the `Alt+1..4 · ^K` suffix from `#n1_crumb`, render the active screen's glyph and short name (`sc.short`) in `#n1_crumb` with painted width `>= 12` columns, display the folder basename without `"Open "` prefix on `#n1_folder` so it never truncates to `"Open"`, and clamp `TopDropdown` horizontal offset within the viewport width, while preserving full wide labels and `Open <folder>/` at width `>= 100` columns.

### R-U1.9 — Zero hidden `RailItem` or hidden `0×0` subview focus leaks on startup, switch, dismiss, or subview change
- **Story:** `US-U1-2`
- **Pass threshold:** `3/3`
- **Negative control (`M9a` / `M9b`):** (`M9a`) Allow `_focus_activity_rail` or `_fallback_focus_target` to focus a hidden `#rail_slot` `RailItem` (`region.area == 0`); (`M9b`) skip subview focus re-homing in `_sync_top_menu` when switching Compare Hub to `full_cal` so focus remains stranded on a hidden `0×0` widget (`#diff_report_button` or `#diff_compare_button`).
- **Statement:** When the application mounts, switches screens, dismisses `#n1_dropdown`, or switches Compare Hub / Patch subviews (`full_cal`, `a2l`, `mac`, `images`, `cdfx_import`), the system shall land or re-home keyboard focus onto a visible focusable widget (`region.area > 0`) inside the active screen or subview — using a focusable visible `EmptyStatePanel` when an empty screen has no other visible control — and never onto a hidden `#rail_slot` `RailItem`, an unfocusable `#n1_grp_*` button, or a hidden `0×0` subview control.

### R-U1.10 — Dual-channel `:focus` & `:focus-within` cues eliminating `TUI-RUN-FOC-02` and clipped MAC pagination bar
- **Story:** `US-U1-2`
- **Pass threshold:** `3/3`
- **Negative control (`M10a` / `M10b`):** (`M10a`) Remove the Inc 2 `:focus` rules on outer panels / `RegionRow` / `IssueRow` / `EmptyStatePanel` / `#patch_sheet_body` so focused vs. unfocused compositor strips become byte-identical (`TUI-RUN-FOC-02`); (`M10b`) remove `#mac_page_controls` compact horizontal single-row layout so `#mac_page_next_button` and `#mac_legend_button` clip invisible at `136×48`.
- **Statement:** While any focus landing target, `EmptyStatePanel`, `RegionRow`, `IssueRow`, `_SheetBody#patch_sheet_body`, `#memory_map_panel`, `#mac_records_list`, scrollable code/hex/map pane (`#hex_scroll`, `#a2l_scroll`, `#mac_scroll`, `#alt_hex_scroll`, `#mac_hex_scroll`, `.map-region-scroll`), or `#mac_page_controls` button holds focus on a loaded or empty Direction B screen at `136×48`, the system shall render a compositor-visible dual-channel focus delta (non-identical strips focused vs. unfocused using border weight/hue or surface contrast + bold/underline, preserving `RegionRow` entropy foreground hue and pairwise-distinct tab-chip states, with `#mac_page_controls` laid out horizontally at height `1` row so all three buttons paint visibly).

### R-U1.11 — CSS append-only, Calm Dark hue census, C-7/C-17 purity, and zero new `S19TuiApp` instance attributes
- **Story:** `US-U1-2`
- **Pass threshold:** `3/3`
- **Negative control (`M11a` / `M11b`):** (`M11a`) Insert a raw `#RRGGBB` literal in the appended Inc 2 CSS block or modify the base CSS prefix; (`M11b`) add a new `self.*` instance attribute in `s19_app/tui/app/navigation.py` or pass unscrubbed C0/CSI control chars into compact `TopMenuBar` breadcrumb/folder output.
- **Statement:** The system shall append all Inc 2 CSS rules strictly after the Inc 1 end of `s19_app/tui/styles.tcss` using only Calm Dark variables (zero new raw `#RRGGBB` literals, byte-preserving the `b514b07` guarded prefix), keep `s19_app/tui/top_menu.py` free of engine/service imports and raw hex literals with C-17 scrubbing (stripping 7-bit/8-bit CSI, OSC, C0, DEL, and C1 `U+0080`–`U+009F`) on compact `80`-col labels, and introduce zero new `self.*` instance attributes in `s19_app/tui/app/navigation.py` (`TC-B100-09`).
