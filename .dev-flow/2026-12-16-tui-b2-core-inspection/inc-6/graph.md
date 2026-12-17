# TUI Design 0.8.0 Batch 2, increment 6 graph

The prototype is this graph only, written as the differences from increment 5 (`d20151f13`). Four source files are touched (`<= 4` budget): `s19_app/tui/app/a2l_view.py`, `s19_app/tui/a2l_label_list.py`, `s19_app/tui/a2l_describe.py`, and `s19_app/tui/styles.tcss`. Standing-test contracts preserved (0 regressions): (1) `tests/test_u2_inc1_layout_contrast_map.py::test_r_u2_1_a2l_compact_two_row_filter_bar_zero_clip` requires `#a2l_tags_filters` `subrow_count == 2`, `bar_h <= 2` at both `136x48` and `80x24`, `subrows_allow_hscroll == True` at `80x24`, and `a2l_tags_filter_input >= 20` / `a2l_tag_find_input >= 10` at `136x48` — so `#a2l_filter_row_secondary` remains a 1-row `Horizontal` while Batch 2 CSS trims redundant button/input padding (`padding: 0; margin-right: 0;` — since `Button.DEFAULT_CSS` already supplies `line-pad: 1`) and `-short` `#a2l_tags_pane { padding: 0; }`, fitting all 7 secondary-row controls (`5+9+11+6+11+11+11 = 64 <= 64` cols) unclipped at `120x34` with `scroll_x == 0` while reclaiming 18 cols at `80x24`; (2) `tests/test_b101_help_legend_docs.py` pins exact A2L button labels (`"All"`, `"Invalid"`, `"In-Memory"`, `"Find next"`, `"Page Prev"`, `"Page Next"`) and `tests/test_batch_c_focus_and_css.py::test_r_bc_1_*` checks `#a2l_page_prev_button` focus + visibility at `120x36` and `80x24` — all preserved verbatim; (3) `tests/test_b103_a2l_list_view.py:421,434,439,454-466` asserts line 0 verbatim in idle text mode (`test_r_a2l_list_019_2`) and `mode ...` in LIST mode (`020_1`), filtered text mode (`020_2`), and non-`all` modes (`021_1..3`) — so folding `#a2l_list_chips` to 1 quiet row strictly when `not text and self.a2l_tags_filter_mode == "all"` keeps 100% of `test_b103_a2l_list_*` green; (4) `tests/test_b101_inc11_acceptance.py:490` and `tests/test_b103_a2l_refresh.py:990` keep `CurveDescriptionScreen` and `#a2l_curve_desc_body` IDs untouched. Architectural invariants: 0 edits to frozen engines, 0 edits to `compose_screens.py` / `core.py` / `navigation.py`, 0 new `S19TuiApp` `self.*` attrs, `S19TuiApp.BINDINGS == 42`, all 794 baseline `styles.tcss` rules untouched (`test_r_tb1_6`), `0` raw hexes, C-7 presentational purity & C-17 markup safety preserved.

## Nodes

A2lViewMixin._a2l_text_chips
req: R-TB2.20
in: S19TuiApp self
out: Text chips
func: builds the existing line 0 (`" TEXT   "` + active filter or `"no text filter"` + `"  ·  showing N of M   paste several names, or alt+p, to filter by a LIST"`), and appends `"\n"` + `self._a2l_mode_line()` ONLY when `bool(text)` or `self.a2l_tags_filter_mode != "all"`, folding idle unfiltered All-mode text state to a single quiet 1-row ribbon while preserving full 2-row status whenever any text filter or non-All mode is active
examples: (T-1) with empty filter and mode `"all"`, `_a2l_text_chips().plain.splitlines()` has length 1 matching `test_r_a2l_list_019_2`; with filter `"VALUE"` or mode `"invalid"`, it has length 2 including `mode ...`
module: s19_app/tui/app/a2l_view.py

A2LExplorerBody.on_resize
req: R-TB2.20
in: A2LExplorerBody self; events.Resize event
out: None
func: toggles `-wide`, `-short`, `-tight`, `-tiny` from `self.size` and schedules `self.app.call_after_refresh(refresh)` when `getattr(self.app, "_refresh_alt_hex_for_viewport", None)` is callable and `getattr(self.app, "current_file", None)` is loaded so regime flips across `-wide` / stacked / `-short` always synchronize `#alt_hex_view` 8/16-byte stride
examples: (T-2) resizing A2L Explorer `120x34 -> 250x40 -> 120x34` transitions `#alt_hex_view` cleanly `49 -> 81 -> 49` cells
module: s19_app/tui/a2l_label_list.py

LabelListPasteModal.compose
req: R-TB2.21
in: LabelListPasteModal self
out: ComposeResult yielding `#a2l_list_dialog` holding title, classed `.a2l-list-columns` (`.a2l-list-left` with `.a2l-list-add-row` + `#a2l_list_add` `compact=True` + suggest + `#a2l_list_text`; `.a2l-list-right` with counts/ribbon/preview/more), missing/similar/note, compact `#a2l_list_buttons` (`#a2l_list_apply` + `#a2l_list_cancel` `compact=True`), and 1-row `#a2l_list_keybar`
func: attaches semantic layout classes (`a2l-list-columns`, `a2l-list-left`, `a2l-list-right`, `a2l-list-add-row`) to the modal's column containers, passes `compact=True` on `#a2l_list_add`, `#a2l_list_apply`, and `#a2l_list_cancel`, and appends `Static("Alt+F Apply  ·  Esc Cancel  ·  Tab Next", id="a2l_list_keybar", classes="modal-keybar", markup=False)` while preserving every existing widget ID and button label
examples: (T-3) `#a2l_list_dialog` mounts `.a2l-list-left`, `.a2l-list-right`, compact 1-row action buttons, and `#a2l_list_keybar` with zero duplicate IDs
module: s19_app/tui/a2l_label_list.py

LabelListPasteModal.on_mount
req: R-TB2.21
in: LabelListPasteModal self
out: None
func: calls `self._apply_modal_width_regime(self.app.size.width)` alongside `_set_columns()`, text seeding, `ta.focus()`, and `_preview()` so the modal opens in the right stacked or side-by-side regime on frame 0
examples: (T-4) opening `LabelListPasteModal` at `80x24` immediately carries `"-stacked"` on `#a2l_list_dialog`; at `120x34` it does not
module: s19_app/tui/a2l_label_list.py

LabelListPasteModal.on_resize
req: R-TB2.21
in: LabelListPasteModal self; events.Resize event
out: None
func: calls `self._apply_modal_width_regime(event.size.width)` so live terminal resizes across the 100-column threshold switch smoothly between side-by-side and stacked layouts
examples: (T-5) resizing an open `LabelListPasteModal` `120x34 -> 80x24 -> 120x34` toggles `"-stacked"` off -> on -> off cleanly
module: s19_app/tui/a2l_label_list.py

LabelListPasteModal._apply_modal_width_regime
req: R-TB2.21
in: LabelListPasteModal self; int width
out: None
func: toggles `"-stacked"` on `#a2l_list_dialog` when `width < 100` (guarded against unmounted state)
examples: (T-6) `_apply_modal_width_regime(99)` sets `"-stacked"` True; `_apply_modal_width_regime(100)` sets it False
module: s19_app/tui/a2l_label_list.py

CurveDescriptionScreen.compose
req: R-TB2.22
in: CurveDescriptionScreen self
out: ComposeResult yielding `#a2l_curve_desc_dialog` holding title (`markup=False`), `VerticalScroll(Static(..., id="a2l_curve_desc_body", markup=False), id="a2l_curve_desc_scroll")`, compact `#a2l_curve_desc_buttons` (`Button("Close", id="a2l_curve_desc_close", compact=True, classes="modal-confirm")`), and 1-row `#a2l_curve_desc_keybar`
func: wraps `#a2l_curve_desc_body` inside `#a2l_curve_desc_scroll` (`VerticalScroll`), passes `markup=False` on the parameter title `Label` (C-17 hardening for hostile A2L tag names), uses `compact=True` on `#a2l_curve_desc_close`, and yields `Static("Esc Close  ·  ↑↓ / PgUp PgDn Scroll", id="a2l_curve_desc_keybar", classes="modal-keybar", markup=False)` alongside `up`/`down`/`pageup`/`pagedown` `BINDINGS`
examples: (T-7) a 40-point curve modal at `80x24` stays inside 24 rows with `#a2l_curve_desc_scroll.max_scroll_y > 0`, 1-row `#a2l_curve_desc_close`, and 1-row `#a2l_curve_desc_keybar`
module: s19_app/tui/a2l_describe.py

CurveDescriptionScreen.action_scroll_up
req: R-TB2.22
in: CurveDescriptionScreen self
out: None
func: scrolls `#a2l_curve_desc_scroll` up by 1 line (`scroll_up(animate=False)`) so keyboard Up scrolls immediately even while `#a2l_curve_desc_close` holds initial focus
examples: (T-8) pressing `down` then `up` moves `#a2l_curve_desc_scroll.scroll_y` cleanly
module: s19_app/tui/a2l_describe.py

CurveDescriptionScreen.action_scroll_down
req: R-TB2.22
in: CurveDescriptionScreen self
out: None
func: scrolls `#a2l_curve_desc_scroll` down by 1 line (`scroll_down(animate=False)`) so keyboard Down scrolls immediately from initial modal focus
examples: (T-9) pressing `down` on a 40-point curve modal increments `#a2l_curve_desc_scroll.scroll_y > 0`
module: s19_app/tui/a2l_describe.py

CurveDescriptionScreen.action_scroll_page_up
req: R-TB2.22
in: CurveDescriptionScreen self
out: None
func: scrolls `#a2l_curve_desc_scroll` up by one viewport page (`scroll_page_up(animate=False)`)
examples: (T-10) pressing `pagedown` then `pageup` returns `#a2l_curve_desc_scroll.scroll_y` toward 0
module: s19_app/tui/a2l_describe.py

CurveDescriptionScreen.action_scroll_page_down
req: R-TB2.22
in: CurveDescriptionScreen self
out: None
func: scrolls `#a2l_curve_desc_scroll` down by one viewport page (`scroll_page_down(animate=False)`)
examples: (T-11) pressing `pagedown` on a 40-point curve modal advances `#a2l_curve_desc_scroll.scroll_y` by more than 1 line
module: s19_app/tui/a2l_describe.py

a2l_filter_and_modals_css
req: R-TB2.19, R-TB2.21, R-TB2.22
in: Stylesheet rules appended strictly below the Batch 2 Inc-5 rules in `s19_app/tui/styles.tcss` (valid `CALM_DARK_THEME` `$` tokens only, 0 raw hexes, 0 edits to the 794 baseline rules)
out: Compact A2L filter controls (`padding: 0; margin-right: 0;` + `-on` & `:focus` styling + `-short` `#a2l_tags_pane { padding: 0; }`), responsive `#a2l_list_dialog` + `.-stacked` + compact buttons + `.modal-keybar`, and bounded scrollable `#a2l_curve_desc_dialog` + `#a2l_curve_desc_scroll` + `:focus` rules
func: appends Batch 2 Inc-6 CSS rules compacting `#a2l_tags_filters` without exceeding `height <= 2` or dropping `overflow-x: auto` at `80x24`, sizing `#a2l_list_dialog` (`width: 94%; max-width: 140; height: 92%;`) with non-colliding `.a2l-list-left` (`2fr`) / `.a2l-list-right` (`3fr`) and `< 100`-col `.-stacked` vertical flow, styling `#a2l_curve_desc_dialog` (`width: 90%; max-width: 112; height: 88%;`) and `#a2l_curve_desc_scroll` (`height: 1fr; overflow-y: auto;`), and styling shared `.modal-keybar` + compact modal button `:focus` cues
examples: (T-12) all 7 secondary-row A2L controls fit unclipped at `120x34` with `bar_h == 2`, both modals stay strictly inside `80x24` and `120x34` bounds with 0 collisions and visible `:focus` cues, and `test_r_tb1_6` + `tui_lint --strict` pass with 0 errors/0 warnings
module: s19_app/tui/styles.tcss
