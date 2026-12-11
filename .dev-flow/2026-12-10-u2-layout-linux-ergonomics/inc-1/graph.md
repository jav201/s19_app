# Code-Wire delta — Batch B U2 Inc 1 Layout Clipping, CDFX/Full-Cal Ergonomics, Contrast & Zero-Shift Map Focus

Stage E2 (E3 rulings `R1`–`R6` folded). Base `main @ a2188388c` (`feat/u2-layout-linux-ergonomics`). Source file budget: `4/4` (`s19_app/tui/app/compose_screens.py`, `s19_app/tui/screens_directionb/cdfx_import.py`, `s19_app/tui/screens_directionb/full_cal_compare.py`, `s19_app/tui/styles.tcss`).

**Shared DOM, CSS & Law-Guard contracts preserved:**
- All existing widget IDs on A2L Explorer, CDFX Import, and Full Cal Set Compare stay intact with unchanged event contracts.
- `s19_app/tui/styles.tcss` lines `1..5379` stay byte-identical; all new rules are appended strictly after line `5379` using Calm Dark tokens only (zero new raw `#RRGGBB` literals).
- Zero new `self.*` assignments in `compose_screens.py` (`TC-B100-09`), C-7 purity on `cdfx_import.py` and `full_cal_compare.py`, frozen `BINDINGS`/`SCREEN_CONTAINER_IDS`/`WINDOW_KEYS`/`_FOCUS_TARGETS` untouched.

## Nodes

compose_screens.a2l_two_row_filter_bar
req: R-U2.1, R-U2.6
in: _compose_a2l_filter_row
out: #a2l_tags_filters holding two compact 1-row Horizontal sub-rows (#a2l_filter_row_primary and #a2l_filter_row_secondary) with all 11 original widget IDs
func: Split the 11 children of #a2l_tags_filters into two Horizontal containers (#a2l_filter_row_primary: #a2l_filter_mode_tag, #a2l_tags_filter_input, #a2l_paste_list_button, #a2l_filter_field; #a2l_filter_row_secondary: #a2l_filter_all, #a2l_filter_invalid, #a2l_filter_inmem, #a2l_tag_find_input, #a2l_tag_find_next, #a2l_page_prev_button, #a2l_page_next_button), passing compact=True on Button and OsClipboardInput only (NOT ListAwareFilterInput per E3 R1a; CSS collapses #a2l_tags_filter_input to 1-row borderless). Adds 0 self.* assignments.
module: s19_app/tui/app/compose_screens.py
examples: (R-U2.1/1) A2L Explorer at 80x24 and 136x48 paints all 11 controls wholly inside viewport width with height <= 2 and 0 TUI-RUN-GEO-02 findings

cdfx_import.two_row_actions_and_path_focus
req: R-U2.2, R-U2.6
in: CdfxImportPanel.compose (#cdfx_imp_action_row), CdfxImportPanel.remove_class, CdfxImportPanel._focus_path_on_open
out: #cdfx_imp_action_row split into two 1-row Horizontal sub-rows (#cdfx_imp_action_row_primary, #cdfx_imp_action_row_secondary) and direct #cdfx_imp_path focus on open when no plan is loaded
func: Import Vertical and replace the single overflowing Horizontal(id="cdfx_imp_action_row") with a Vertical(id="cdfx_imp_action_row") holding #cdfx_imp_action_row_primary (Stage Patch, Export JSON..., Create Check, Watchlist) and #cdfx_imp_action_row_secondary (Export Report, Copy Row, Open Patch ->, Copy Funnel -> Flow, #cdfx_imp_report_dest); set #cdfx_imp_action_row { height: auto; } and apply existing height: 1 rule to #cdfx_imp_action_row_primary and #cdfx_imp_action_row_secondary (E3 R2a, 0 new raw hex). Override remove_class(self, *class_names: str, update: bool = True) snapshotting was_hidden = self.has_class("hidden") before super() (E3 R2b); when transitioning hidden -> visible while mounted with self._plan is None, schedule call_after_refresh(self._focus_path_on_open) guarded on visible, no open #n1_dropdown, app.screen is app.default_screen, and 1 bounded layout retry (E3 R2c), focusing #cdfx_imp_path via app.default_screen.set_focus(inp).
module: s19_app/tui/screens_directionb/cdfx_import.py
examples: (R-U2.2/1) Open Import CDFX at 80x24 -> 0 GEO-02 errors, #cdfx_imp_report_dest.region.width >= 12, and app.focused.id == "cdfx_imp_path"

full_cal_compare.scrollable_and_tail_cursor
req: R-U2.3, R-U2.6
in: FullCalComparePanel.prefill_set_a
out: prefilled Set A path inputs scroll cursor to filename tail (cursor_position == len(value))
func: Inside FullCalComparePanel.prefill_set_a(), after assigning inp.value = _clean(val), schedule a post-layout horizontal tail scroll via inp.call_after_refresh(_scroll_tail) setting w.cursor_position = len(w.value) and calling w.scroll_to(x=w.max_scroll_x, animate=False) (E3 R3a, defeating Textual _initial_value scroll suppression) so long firmware/A2L/MAC paths scroll horizontally to show the filename tail in the painted compositor strip. Paired with overflow-y: auto and narrow responsive rules in styles.tcss (E3 R3b) with zero raw hex literals.
module: s19_app/tui/screens_directionb/full_cal_compare.py
examples: (R-U2.3/1) prefill_set_a("/very/long/path/to/firmware.s19", ...) -> #fcc_img_a.scroll_offset.x > 0, filename tail painted in compositor strip, and 0 GEO-02 findings at 80x24

styles.u2_inc1_layout_contrast_and_map_focus
req: R-U2.1, R-U2.3, R-U2.4, R-U2.5, R-U2.6
in: s19_app/tui/styles.tcss (appended strictly after line 5379)
out: compact A2L 2-row filter styling, Full Cal overflow-y: auto + narrow deck/search/MAC sizing, disabled pagination chip & dim KeyBar CR >= 3.0:1 styling, and zero-shift #memory_map_panel:focus outline-left cue
func: Append Calm-Dark-token-only CSS rules after line 5379: (1) #a2l_tags_filters vertical layout + 1-row .a2l-filter-subrow with compact zero-border Button/Input widths and overflow-x: auto; scrollbar-size-horizontal: 0 in #a2l_panes.-short (E3 R1b); (2) #full_cal_compare_panel overflow-y: auto + width-narrow .fcc-mac-input { width: 1fr; min-width: 10; }, compact .fcc-chip, .fcc-search { min-width: 10; }, and vertically stacked .fcc-deck (E3 R3b); (3) scoped :disabled rule on all 8 pagination chips (with #patch_editor_panel specificity (2,1,0) per E3 R4a) plus #key_bar KeyRow > .key-bar--dim (E3 R4b) achieving CR >= 3.0:1 (0 TUI-RUN-VIS-01 warnings); (4) #memory_map_panel:focus override replacing border-left: thick with border-left: none, outline-left: thick $accent-calm, background: $odd-row, background-tint: $accent-calm 12% so focused vs. unfocused strips differ with 0 horizontal coordinate shift.
module: s19_app/tui/styles.tcss
examples: (R-U2.4/1) Check Editor disabled Prev/Next paints CR >= 3.0:1 with 0 TUI-RUN-VIS-01 warnings
examples: (R-U2.5/1) Focusing #memory_map_panel keeps BandBar.region.x identical (delta_x == 0) while test_map_click_chain.py passes 100%
