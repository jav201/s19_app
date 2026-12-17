# TUI Design 0.8.0 Batch 2, increment 6 graph

The prototype is this graph only, written as the differences from increment 5 (`d20151f13`), updated for E3 findings F-1 through F-5. Four source files are touched (`<= 4` budget): `s19_app/tui/app/a2l_view.py`, `s19_app/tui/a2l_label_list.py`, `s19_app/tui/a2l_describe.py`, and `s19_app/tui/styles.tcss`. Standing-test contracts preserved (0 regressions): (1) `tests/test_u2_inc1_layout_contrast_map.py::test_r_u2_1_a2l_compact_two_row_filter_bar_zero_clip` requires `#a2l_tags_filters` `subrow_count == 2`, `bar_h <= 2` at both `136x48` and `80x24`, `subrows_allow_hscroll == True` at `80x24`, and `a2l_tags_filter_input >= 20` / `a2l_tag_find_input >= 10` at `136x48` — so `#a2l_filter_row_secondary` remains a 1-row `Horizontal` while Batch 2 CSS trims redundant button/input padding (`padding: 0; margin-right: 0;` — since `Button.DEFAULT_CSS` already supplies `line-pad: 1`) and `-short` `#a2l_tags_pane { padding: 0; }` (giving 66 interior cols at `120x34` per F-5: `5+9+11+8+11+11+11 = 66 <= 66`, `scroll_x == 0`, `bar_h == 2`, reclaiming 18 cols at `80x24`); (2) `tests/test_b101_help_legend_docs.py` pins exact A2L button labels (`"All"`, `"Invalid"`, `"In-Memory"`, `"Find next"`, `"Page Prev"`, `"Page Next"`) and `tests/test_batch_c_focus_and_css.py::test_r_bc_1_*` checks `#a2l_page_prev_button` focus + visibility at `120x36` and `80x24` — all preserved verbatim; (3) `tests/test_b103_a2l_list_view.py:421,434,439,454-466` asserts line 0 verbatim in idle text mode (`test_r_a2l_list_019_2`) and `mode ...` in LIST mode (`020_1`), filtered text mode (`020_2`), and non-`all` modes (`021_1..3`) — so folding `#a2l_list_chips` to 1 quiet row strictly when `not text and self.a2l_tags_filter_mode == "all"` keeps 100% of `test_b103_a2l_list_*` green; (4) `tests/test_b101_inc11_acceptance.py:490` and `tests/test_b103_a2l_refresh.py:990` keep `CurveDescriptionScreen` and `#a2l_curve_desc_body` IDs untouched. Architectural invariants: 0 edits to frozen engines, 0 edits to `compose_screens.py` / `core.py` / `navigation.py`, 0 new `S19TuiApp` `self.*` attrs, `S19TuiApp.BINDINGS == 42`, all 794 baseline `styles.tcss` rules untouched (`test_r_tb1_6`), `0` raw hexes, C-7 presentational purity & C-17 markup/control-char safety preserved.

## Nodes

A2lViewMixin._a2l_text_chips
req: R-TB2.20
in: S19TuiApp self
out: Text chips
func: builds the existing line 0 (`" TEXT   "` + active filter or `"no text filter"` + `"  ·  showing N of M   paste several names, or alt+p, to filter by a LIST"`), and appends `"\n"` + `self._a2l_mode_line()` strictly when `bool(text)` or `self.a2l_tags_filter_mode != "all"`, folding idle unfiltered All-mode text state to a single quiet 1-row ribbon while preserving full 2-row status whenever any text filter or non-All mode is active
examples: (T-1) with empty filter and mode `"all"`, `_a2l_text_chips().plain.splitlines()` has length 1 matching `test_r_a2l_list_019_2`; with filter `"VALUE"` or mode `"invalid"`, it has length 2 including `mode ...`
module: s19_app/tui/app/a2l_view.py

A2LExplorerBody.on_resize
req: R-TB2.20
in: A2LExplorerBody self; events.Resize event
out: None
func: toggles `-wide`, `-short`, `-tight`, `-tiny` from `self.size` and schedules `self.app.call_after_refresh(refresh)` when `getattr(self.app, "_refresh_alt_hex_for_viewport", None)` is callable and `getattr(self.app, "current_file", None)` is loaded so regime flips across `-wide` / stacked / `-short` always synchronize `#alt_hex_view` 8/16-byte stride with zero recursion (short-circuiting on matching stride)
examples: (T-2) resizing A2L Explorer `120x34 -> 250x40 -> 120x34` transitions `#alt_hex_view` cleanly `49 -> 81 -> 49` cells with exactly 1 refresh per regime flip
module: s19_app/tui/a2l_label_list.py

LabelListPasteModal.compose
req: R-TB2.21
in: LabelListPasteModal self
out: ComposeResult yielding `#a2l_list_dialog` holding title, classed `.a2l-list-columns` (`.a2l-list-left` with `.a2l-list-add-row` + `#a2l_list_add` `compact=True` + suggest + `#a2l_list_text`; `.a2l-list-right` with counts/ribbon/preview/more), missing/similar/note, compact `#a2l_list_buttons` (`#a2l_list_apply` + `#a2l_list_cancel` `compact=True`), and 1-row `#a2l_list_keybar`
func: attaches semantic layout classes (`a2l-list-columns`, `a2l-list-left`, `a2l-list-right`, `a2l-list-add-row`) to the modal's column containers, passes `compact=True` on `#a2l_list_add`, `#a2l_list_apply`, and `#a2l_list_cancel`, and appends `Static("Alt+F Apply  ·  Esc Cancel  ·  Tab Next", id="a2l_list_keybar", classes="modal-keybar", markup=False)` while preserving every existing widget ID and button label
examples: (T-3) `#a2l_list_dialog` mounts `.a2l-list-left`, `.a2l-list-right`, compact 1-row action buttons on row `y-1`, and `#a2l_list_keybar` on row `y` with zero overlap (F-1) and zero duplicate IDs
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
out: ComposeResult yielding `#a2l_curve_desc_dialog` holding sanitized title (`display_text(title)`, `markup=False` per F-4), `VerticalScroll(Static(..., id="a2l_curve_desc_body", markup=False), id="a2l_curve_desc_scroll")`, compact `#a2l_curve_desc_buttons` (`Button("Close", id="a2l_curve_desc_close", compact=True, classes="modal-confirm")`), and 1-row `#a2l_curve_desc_keybar`
func: sanitizes `title` via `display_text(title)` and sanitizes `#a2l_curve_desc_body` line-by-line via `"\n".join(display_text(line) for line in render_curve_description(self.description).splitlines())` (imported from `.a2l_label_list`, F-4 & F-6, C-17 safe against ANSI/C0/C1/bidi/Rich-markup injection across both title and body without adding `safe_text` to census), wraps `#a2l_curve_desc_body` inside `#a2l_curve_desc_scroll` (`VerticalScroll`), uses `compact=True` on `#a2l_curve_desc_close`, yields `Static("Esc Close  ·  ↑↓ / PgUp PgDn Scroll", id="a2l_curve_desc_keybar", classes="modal-keybar", markup=False)`, and declares non-priority (`priority=False`, `show=False`, F-5) `BINDINGS` for `up`/`down`/`pageup`/`pagedown`
examples: (T-7) a 40-point curve modal with a hostile 200-char control-char tag name at `80x24` stays inside 24 rows, clips and sanitizes its title inside dialog width, has `#a2l_curve_desc_scroll.max_scroll_y > 0`, and places `#a2l_curve_desc_buttons` on row `y-1` above `#a2l_curve_desc_keybar` on row `y` with zero overlap
module: s19_app/tui/a2l_describe.py

CurveDescriptionScreen.action_scroll_up
req: R-TB2.22
in: CurveDescriptionScreen self
out: None
func: defensively queries `#a2l_curve_desc_scroll` (`try/except Exception`, F-5) and calls `scroll_up(animate=False)` so keyboard Up scrolls by 1 line immediately even while `#a2l_curve_desc_close` holds initial focus
examples: (T-8) pressing `down` then `up` moves `#a2l_curve_desc_scroll.scroll_y` cleanly without double-scrolling
module: s19_app/tui/a2l_describe.py

CurveDescriptionScreen.action_scroll_down
req: R-TB2.22
in: CurveDescriptionScreen self
out: None
func: defensively queries `#a2l_curve_desc_scroll` (`try/except Exception`, F-5) and calls `scroll_down(animate=False)` so keyboard Down scrolls by 1 line immediately from initial modal focus
examples: (T-9) pressing `down` on a 40-point curve modal increments `#a2l_curve_desc_scroll.scroll_y > 0`
module: s19_app/tui/a2l_describe.py

CurveDescriptionScreen.action_scroll_page_up
req: R-TB2.22
in: CurveDescriptionScreen self
out: None
func: defensively queries `#a2l_curve_desc_scroll` (`try/except Exception`, F-5) and calls `scroll_page_up(animate=False)`
examples: (T-10) pressing `pagedown` then `pageup` returns `#a2l_curve_desc_scroll.scroll_y` toward 0
module: s19_app/tui/a2l_describe.py

CurveDescriptionScreen.action_scroll_page_down
req: R-TB2.22
in: CurveDescriptionScreen self
out: None
func: defensively queries `#a2l_curve_desc_scroll` (`try/except Exception`, F-5) and calls `scroll_page_down(animate=False)`
examples: (T-11) pressing `pagedown` on a 40-point curve modal advances `#a2l_curve_desc_scroll.scroll_y` by more than 1 line
module: s19_app/tui/a2l_describe.py

a2l_filter_and_modals_css
req: R-TB2.19, R-TB2.21, R-TB2.22
in: Stylesheet rules appended strictly below the Batch 2 Inc-5 rules in `s19_app/tui/styles.tcss` (valid `CALM_DARK_THEME` `$` tokens only, 0 raw hexes, 0 edits to the 794 baseline rules)
out: Compact A2L filter controls (`padding: 0; margin-right: 0;` + `.-on` & `.-on:focus` specificity `(1,2,1)` + `-short` `#a2l_tags_pane { padding: 0; }`), non-overlapping bottom-docked modal footer rules (F-1: buttons `dock: bottom; margin-bottom: 1;` above `.modal-keybar` `dock: bottom; height: 1;`), explicit `:focus` cues for `.modal-confirm` confirm buttons, cancel button, and `#a2l_curve_desc_scroll` (F-2), full `#a2l_list_dialog` input/column/similar/stacked rules (F-3), and horizontally clipped `#a2l_curve_desc_dialog .modal-title` (F-4)
func: appends Batch 2 Inc-6 CSS rules: `#a2l_tags_filters Button { padding: 0; margin-right: 0; background: $btn-surface; color: $fg-base; }`, `#a2l_tags_filters Button.-on { background: $rule; color: $accent-calm; text-style: bold; }`, `#a2l_tags_filters Button:focus, #a2l_tags_filters Button.-on:focus { background: $accent-calm; color: $bg-base; text-style: bold underline; }`, `#a2l_tags_filters Input { padding: 0; margin-right: 0; }`, `#a2l_panes.-short #a2l_tags_pane { padding: 0; }`, `.modal-keybar { dock: bottom; height: 1; width: 100%; color: $text-muted; background: $odd-row; padding: 0 1; text-wrap: nowrap; text-overflow: ellipsis; overflow-x: hidden; }`, `#a2l_list_buttons, #a2l_curve_desc_buttons { dock: bottom; height: 1; padding-top: 0; margin-bottom: 1; }`, `#a2l_list_dialog { width: 94%; max-width: 140; height: 92%; max-height: 94%; padding: 0 1; }`, `#a2l_list_dialog .modal-title { margin-bottom: 0; }`, `#a2l_list_dialog .a2l-list-columns { width: 100%; height: 1fr; layout: horizontal; }`, `#a2l_list_dialog .a2l-list-left { width: 2fr; height: 100%; margin-right: 1; overflow-y: auto; }`, `#a2l_list_dialog .a2l-list-right { width: 3fr; height: 100%; overflow-y: auto; }`, `#a2l_list_dialog .a2l-list-add-row { height: 1; width: 100%; }`, `#a2l_list_dialog #a2l_list_add { width: 1fr; height: 1; min-height: 1; border: none; padding: 0 1; background: $odd-row; color: $fg-base; }`, `#a2l_list_dialog #a2l_list_add:focus { border: none; background: $rule; color: $fg-base; }`, `#a2l_list_dialog #a2l_list_text, #a2l_list_dialog #a2l_list_preview { height: 1fr; min-height: 4; }`, `#a2l_list_dialog #a2l_list_counts, #a2l_list_dialog #a2l_list_ribbon, #a2l_list_dialog #a2l_list_missing, #a2l_list_dialog #a2l_list_note { height: auto; text-wrap: nowrap; text-overflow: ellipsis; overflow-x: hidden; }`, `#a2l_list_dialog #a2l_list_similar { max-height: 4; overflow-y: auto; }`, `#a2l_list_dialog.-stacked { width: 98%; height: 96%; padding: 0 1; overflow-y: auto; }`, `#a2l_list_dialog.-stacked .a2l-list-columns { layout: vertical; height: auto; }`, `#a2l_list_dialog.-stacked .a2l-list-left { width: 100%; height: auto; margin-right: 0; }`, `#a2l_list_dialog.-stacked .a2l-list-right { width: 100%; height: auto; margin-top: 1; }`, `#a2l_list_dialog.-stacked #a2l_list_text { height: 5; min-height: 4; }`, `#a2l_list_dialog.-stacked #a2l_list_preview { height: 6; min-height: 4; }`, `#a2l_list_apply, #a2l_list_cancel, #a2l_curve_desc_close { height: 1; min-width: 0; padding: 0 1; }`, `#a2l_list_cancel { background: $btn-surface; color: $fg-base; }`, `#a2l_list_cancel:focus { background: $accent-calm; color: $bg-base; text-style: bold underline; }`, `#a2l_list_apply:focus, #a2l_curve_desc_close:focus { background: $fg-base; color: $bg-base; text-style: bold underline; }`, `#a2l_curve_desc_dialog { width: 90%; max-width: 112; height: 88%; max-height: 92%; padding: 1 2; }`, `#a2l_curve_desc_dialog .modal-title { width: 100%; margin-bottom: 0; text-wrap: nowrap; text-overflow: ellipsis; overflow-x: hidden; }`, `#a2l_curve_desc_scroll { height: 1fr; width: 100%; overflow-y: auto; border-left: thick $rule; background: $bg-base; padding: 0 1; }`, `#a2l_curve_desc_scroll:focus { border-left: thick $accent-calm; background: $odd-row; }`, `#a2l_curve_desc_body { width: auto; height: auto; color: $fg-base; }`
examples: (T-12) all 7 secondary-row A2L controls fit unclipped at `120x34` with `bar_h == 2`, both modals pass live `tui_audit` with 0 `FOC-02`/`GEO-01`/`GEO-02`/`NAV-01` errors at `80x24` and `120x34`, buttons sit cleanly above keybar with zero overlap, and `test_r_tb1_6` + `tui_lint --strict` pass with 0 errors/0 warnings
module: s19_app/tui/styles.tcss
