# TUI Design 0.8.0 Batch 3, increment 3 graph

The prototype is this graph only, written as the differences from increment 2 (`10c4e7a23`), updated for E3 findings F-1 through F-8. Four source files are touched (`<= 4` budget): `s19_app/tui/screens_directionb/a2l_compare.py`, `s19_app/tui/screens_directionb/mac_compare.py`, `s19_app/tui/screens_directionb/full_cal_compare.py`, and `s19_app/tui/styles.tcss`. Standing-test contracts and live-measured Textual 8.2.8 invariants preserved verbatim: (1) `S19TuiApp.on_key` intercepts `right_square_bracket` on `#screen_diff` when not in `images` mode (F-1), so both `A2lComparePanel` and `FullCalComparePanel` implement `on_key` checking `not self.has_class("hidden")`, `len(self.app.screen_stack) == 1`, and `not focused.check_consume_key(event.key, event.character)` to dispatch `action_prev_bank()` / `action_next_bank()` cleanly before `App.on_key` while also declaring canonical `left_square_bracket` / `right_square_bracket` `BINDINGS` (plus `FullCalComparePanel.action_copy_highlighted_row` for `ctrl+c`); (2) because N1 TopMenuBar hides `#rail_slot`, actual panel widths equal full terminal widths (`80, 104, 120, 200`), so `-compact-split` activates strictly at `width < 110` (F-2, stacking both `80x24` and `104x30` while keeping `a2l-cmp-narrow` & `mac-cmp-narrow` strictly `< 85` for `test_tui_a2l_compare.py:322` & `test_tui_mac_compare.py:202`); `A2lComparePanel` keeps `sym_clip = 24` (`>= 23` preserving `test_r_a2l_cmp_17`'s 23-char hostile symbol!) with `#a2l_cmp_picker_pane { width: 4fr; min-width: 60; }` (`max_scroll_x == 0` at `120x34` & `200x44`), and `MacComparePanel` uses `tag_clip = 20` in `110 <= panel_w < 140` and `24` otherwise; (3) `build_ecu_bank_minimap` checks Flash (`< 0x10000000` or `0x80000000..0xAFFFFFFF`) before bounded RAM (`0x70000000..0x7FFFFFFF`, `0x20000000..0x3FFFFFFF`, `0xD0000000..0xDFFFFFFF`), disambiguates duplicate bank labels (`FLASH1`/`FLASH2`) only when `> 1` bank shares a class, and emits strictly 1 line `<= width` cells (F-3); (4) `A2lComparePanel._build_mirror_side` unifies present & absent sides into one lockstep path with inline Line-0 absence status, symmetric `shown_blocks`, and `text-wrap: nowrap; text-overflow: ellipsis;` on `.a2l-cmp-mirror-body` (F-4); (5) `#fcc_bank_minimap` measures live width via `minimap.content_region.width or coverage_bar.content_region.width or (panel_width - 4)` without touching `#fcc_deck` height (F-5); (6) `MacComparePanel._render_hero` bounds dynamic `label_cap` & `bar_w` to `<= avail_w` across all 4 sizes with pairwise-distinct 6-class greyscale glyphs `█▀▓▒░·` (F-6); (7) focused selected chips use `background: $fg-base; color: $bg-base; text-style: bold underline;`, stacked panes drop `margin-right: 1` cleanly, and `#a2l_cmp_search`/`#mac_cmp_search` carry `min-width: 14; max-width: 48;` (F-7). Architectural invariants: 0 edits to frozen core engines, `core.py`/`navigation.py`/`compose_screens.py`, 0 new `S19TuiApp` `self.*` attrs, `S19TuiApp.BINDINGS == 42`, pure LF on `styles.tcss`, all 794 baseline `styles.tcss` rules untouched (`test_r_tb1_6`), `0` raw hexes across all 138 files of `s19_app/tui/`, zero `#RRGGBB` in comments/docstrings of `full_cal_compare.py` (F-8), C-7 & C-17 preserved.

## Nodes

EcuBankCluster
req: R-TB3.8
in: str label; int lo; int hi; int count; int diff_count; int breaking_count
out: frozen dataclass EcuBankCluster
func: lightweight immutable descriptor returned alongside the rendered bank minimap so callers (`A2lComparePanel`, `FullCalComparePanel`) know the detected bank boundaries, labels (`FLASH`, `FLASH1`/`FLASH2`, `RAM`, `BANK N`), and per-bank counts for `[` / `]` bank navigation without importing any service or parser module (C-7 pure)
examples: (T-1) clustering Flash entries at `0x00800000..0x00800400` and a RAM entry at `0x7FFF0030` yields two `EcuBankCluster` descriptors labeled `"FLASH"` and `"RAM"` with exact `lo`/`hi`/`count`; Aurix `0x80040000` classifies as `"FLASH"` (F-3)
module: s19_app/tui/screens_directionb/a2l_compare.py

build_ecu_bank_minimap
req: R-TB3.8
in: Sequence[Tuple[Optional[int], Optional[int], str]] entries; int width; int active_bank; bool compact
out: Tuple[Text, Tuple[EcuBankCluster, ...]]
func: C-7-pure strictly 1-line bank-clustered ECU address minimap renderer (F-3): collects valid non-bool integer addresses deduplicated per entry, splits contiguous clusters wherever adjacent gap exceeds `_ECU_BANK_GAP_THRESHOLD` (`0x10000` = 64 KiB), classifies Flash (`base < 0x10000000 or 0x80000000 <= base <= 0xAFFFFFFF`) before bounded RAM (`0x70000000 <= base < 0x80000000 or 0x20000000 <= base <= 0x3FFFFFFF or 0xD0000000 <= base <= 0xDFFFFFFF`, else `BANK N`), suffixes duplicate class names (`FLASH1`/`FLASH2`) only when `> 1` bank shares that class, windows displayed banks around clamped `active_bank` when `> 3` banks exist, allocates proportional bins (`>= 4` for multi-symbol banks when width allows so a RAM outlier never crushes Flash to 1 bin), paints coalesced 1-cell glyphs (`█` breaking/removed, `▓` shift/val, `▒` limits/def, `▄` added/low-density, `·` empty), highlights `active_bank` with `*`, and progressively compresses chrome (`range -> base-addr -> label-only -> window-trim`) to guarantee `cell_len(out.plain) <= width`
examples: (T-2) calling `build_ecu_bank_minimap` with 12 Flash addresses (`0x00800000..0x00800400`) + 1 RAM outlier (`0x7FFF0030`) at `width=76` and `width=116` yields 1 line with `cell_len <= width`, `2` banks (`FLASH`, `RAM`), `>= 4` Flash bins, and `*` marking `active_bank`
module: s19_app/tui/screens_directionb/a2l_compare.py

A2lComparePanel.compose
req: R-TB3.10
in: A2lComparePanel self
out: ComposeResult
func: initializes `self._active_bank = 0`, `self._banks = ()`, `self._panel_width = 0`, declares canonical `left_square_bracket` (`prev_bank`) and `right_square_bracket` (`next_bank`) `BINDINGS` alongside `ctrl+c` (F-1), and wraps `pane_a` and `pane_b` inside `Horizontal(pane_a, pane_b, id="a2l_cmp_mirrors")` inside `#a2l_cmp_split` so `-compact-split` stacks `#a2l_cmp_picker_pane` above `#a2l_cmp_mirrors` while keeping all widget IDs, `0` stock `Input` calls, and `>= 4` `OsClipboardInput` calls intact
examples: (T-3) mounted `#a2l_compare_panel` contains `#a2l_cmp_picker_pane` and `#a2l_cmp_mirrors` holding `#a2l_cmp_pane_a` and `#a2l_cmp_pane_b`, with `>= 4` `OsClipboardInput` widgets and `0` stock `Input` calls
module: s19_app/tui/screens_directionb/a2l_compare.py

A2lComparePanel.on_key
req: R-TB3.8
in: A2lComparePanel self; events.Key event
out: None
func: handles `left_square_bracket` and `right_square_bracket` during widget bubble BEFORE `S19TuiApp.on_key` intercepts `]` on `#screen_diff` (F-1): returns immediately when hidden, when a modal is pushed (`len(self.app.screen_stack) > 1`), or when `focused.check_consume_key(event.key, event.character)` is True (preserving literal `[`/`]` typing inside inputs), otherwise stops/prevents default and calls `action_prev_bank()` or `action_next_bank()` once
examples: (T-4) pressing `[` and `]` while `#a2l_cmp_table` has focus cycles `_active_bank` cleanly, while pressing `]` inside `#a2l_cmp_search` inserts `"]"` without changing bank
module: s19_app/tui/screens_directionb/a2l_compare.py

A2lComparePanel._apply_width_class
req: R-TB3.10
in: A2lComparePanel self; int width
out: None
func: records `self._panel_width = width`, preserves `a2l-cmp-narrow` strictly at `width < _A2L_COMPARE_NARROW_COLS` (`85`, preserving `test_tui_a2l_compare.py:322`), and toggles additive `"-compact-split"` when `width < 110` (F-2, stacking picker above mirrors at both `80x24` and `104x30`)
examples: (T-5) at `80x24` both `a2l-cmp-narrow` and `-compact-split` are active; at `104x30` `a2l-cmp-narrow` is False and `-compact-split` is True; at `120x34` and `200x44` both are False
module: s19_app/tui/screens_directionb/a2l_compare.py

A2lComparePanel._render_address_map
req: R-TB3.8
in: A2lComparePanel self; Any result
out: Text
func: measures `avail_w = map_widget.content_region.width or max(20, (self._panel_width or self.size.width or 92) - 2)` (F-5), converts `result.rows` into `(row.addr_a, row.addr_b, severity_token)` entries, delegates line 1 to strictly 1-line `build_ecu_bank_minimap(..., width=avail_w, active_bank=self._active_bank, compact=narrow)` (F-3), stores `self._banks` (clamping `self._active_bank` and resetting to `0` on fresh `render_comparison`), preserves the empty-address fallback verbatim, and appends a single width-bounded Line 2 (active bank hex span + `[/] bank` hint + risk badges `✗ ◆ ▲ +`, `cell_len <= avail_w`) only when `not narrow`
examples: (T-6) on an A2L compare with Flash + RAM symbols, `#a2l_cmp_map` emits 1 line at `80x24` and 2 lines at `104x30`/`120x34`/`200x44`, with every line `<= content_region.width` and distinct `FLASH`/`RAM` clusters
module: s19_app/tui/screens_directionb/a2l_compare.py

A2lComparePanel.action_prev_bank
req: R-TB3.8
in: A2lComparePanel self
out: None
func: decrements `self._active_bank` modulo `len(self._banks)` when `len(self._banks) > 1`, repaints `#a2l_cmp_map`, and moves `#a2l_cmp_table` cursor to the first visible symbol whose address falls inside the selected bank (if any)
examples: (T-7) invoking `action_prev_bank()` with 2 banks wraps `_active_bank` from `0` to `1` and updates `#a2l_cmp_map`
module: s19_app/tui/screens_directionb/a2l_compare.py

A2lComparePanel.action_next_bank
req: R-TB3.8
in: A2lComparePanel self
out: None
func: increments `self._active_bank` modulo `len(self._banks)` when `len(self._banks) > 1`, repaints `#a2l_cmp_map`, and moves `#a2l_cmp_table` cursor to the first visible symbol whose address falls inside the selected bank (if any)
examples: (T-8) invoking `action_next_bank()` with 2 banks advances `_active_bank` from `0` to `1` and updates `#a2l_cmp_map`
module: s19_app/tui/screens_directionb/a2l_compare.py

A2lComparePanel._populate_table
req: R-TB3.10
in: A2lComparePanel self
out: None
func: clips symbol names at `24` chars (`>= 23`, preserving `test_r_a2l_cmp_17`'s 23-char hostile symbol verbatim, F-2) so alongside `#a2l_cmp_picker_pane { min-width: 60; }` at `120x34` and full-width `-compact-split` stacking at `80x24` & `104x30`, all 4 columns (`Risk`, `Kind`, `Symbol`, `Delta`) fit within `#a2l_cmp_table` with `max_scroll_x == 0` across all 4 sizes
examples: (T-9) across `80x24`, `104x30`, `120x34`, and `200x44`, `#a2l_cmp_table` has `max_scroll_x == 0` keeping `Delta` visible while preserving full 23-char hostile symbol names
module: s19_app/tui/screens_directionb/a2l_compare.py

A2lComparePanel._build_mirror_side
req: R-TB3.10
in: A2lComparePanel self; Any row; str side
out: Text
func: unifies present and absent sides into ONE lockstep rendering path (F-4): builds symmetric `norm_a`/`norm_b` (including `changed_fields` fallback), renders line 0 as `badge + safe_text(row.name)` with inline `"  (absent in A)"` / `"  (removed in B)"` when that side lacks attributes (no extra shifting banner line), renders identical `display_fields` in identical order (`"-"` when absent), renders `" Note     "` consistently whenever `row.note` is present, and renders identical `shown_blocks` on BOTH sides using `safe_text(blk.summary_a or "-")` / `safe_text(blk.summary_b or "-")` (C-17)
examples: (T-10) for changed, added (absent A), removed (absent B), and unmatched-`block_diffs` rows, `_build_mirror_side(row, side="a").plain.splitlines()` and `side="b"` have identical line counts and identical field labels at every line index
module: s19_app/tui/screens_directionb/a2l_compare.py

MacComparePanel._apply_width_class
req: R-TB3.9
in: MacComparePanel self; int width
out: None
func: records `self._panel_width = width`, preserves `mac-cmp-narrow` strictly at `width < _MAC_COMPARE_NARROW_COLS` (`85`, preserving `test_tui_mac_compare.py:202`), and toggles additive `"-compact-split"` when `width < 110` (F-2, stacking MAC A above MAC B vertically at `80x24` and `104x30`)
examples: (T-11) at `80x24` both `mac-cmp-narrow` and `-compact-split` are active; at `104x30` only `-compact-split` is active; at `120x34` and `200x44` neither is active
module: s19_app/tui/screens_directionb/mac_compare.py

MacComparePanel.on_resize
req: R-TB3.9
in: MacComparePanel self; events.Resize event
out: None
func: updates `_apply_width_class(event.size.width)`, repaints `#mac_cmp_hero` via `_render_hero(self._result)`, and repopulates `_populate_tables()` when the Tag clip tier changes (`110..139` vs outside) while a comparison is loaded (F-2)
examples: (T-12) resizing `#mac_compare_panel` from `120x34` to `80x24` switches `#mac_cmp_hero` to 1-line compact mode fitting `<= content_region.width`
module: s19_app/tui/screens_directionb/mac_compare.py

MacComparePanel._render_hero
req: R-TB3.9
in: MacComparePanel self; Any result
out: Text
func: maps all 6 MAC status classes to pairwise-distinct 1-cell greyscale glyphs (`Err: █`, `Rem: ▀`, `Move: ▓`, `Alias: ▒`, `Add: ░`, `Same: ·`, F-6), measures `avail_w = hero.content_region.width or max(20, (self._panel_width or self.size.width or 92) - 2)` (F-5), computes dynamic Line-1 `label_cap` and dynamic `bar_w` with progressive zero-count pruning so EVERY emitted line satisfies `cell_len(line) <= avail_w`, emitting 1 compact line when `avail_w < 85` (fitting `height: 1` with zero Line-2 clipping) and 2 unclipped lines when wide (`104x30`, `120x34`, `200x44`)
examples: (T-13) rendered MAC hero uses distinct glyphs across all 6 classes, emits 1 line `<= content_region.width` at `80x24`, and emits 2 lines each `<= content_region.width` at `104x30`, `120x34`, and `200x44`
module: s19_app/tui/screens_directionb/mac_compare.py

MacComparePanel._populate_tables
req: R-TB3.9
in: MacComparePanel self
out: None
func: adapts Tag clip width (`20` when side-by-side at `110 <= panel_w < 140`, `24` in stacked `-compact-split` `< 110` or desktop `>= 140`, F-2) so `Line`, `Tag`, `Address B`, and `Offset` fit inside `#mac_cmp_table_b` with `max_scroll_x == 0` across all 4 sizes while preserving lockstep cursor sync
examples: (T-14) across `80x24`, `104x30`, `120x34`, and `200x44`, `#mac_cmp_table_b` keeps `Address B` and `Offset` readable with `max_scroll_x == 0`
module: s19_app/tui/screens_directionb/mac_compare.py

FullCalComparePanel.compose
req: R-TB3.8, R-TB3.11
in: FullCalComparePanel self
out: ComposeResult
func: adds canonical `BINDINGS` (`left_square_bracket` -> `prev_bank`, `right_square_bracket` -> `next_bank`, `ctrl+c` -> `copy_highlighted_row`, F-1), initializes `self._active_bank = 0` and `self._banks = ()`, and mounts 1-row `Static("", id="fcc_bank_minimap", classes="fcc-minimap", markup=False)` (`display = False` until populated) directly below `#fcc_coverage_bar` without modifying `#fcc_deck` height (F-5)
examples: (T-15) mounted `#full_cal_compare_panel` exposes `#fcc_bank_minimap` and `left_square_bracket`/`right_square_bracket`/`ctrl+c` `BINDINGS`, keeping `#fcc_export_json_btn` inside `#fcc_port_card` across all 4 sizes and inside viewport at `120x34` & `200x44`
module: s19_app/tui/screens_directionb/full_cal_compare.py

FullCalComparePanel.on_key
req: R-TB3.8
in: FullCalComparePanel self; events.Key event
out: None
func: handles `left_square_bracket` and `right_square_bracket` during widget bubble BEFORE `S19TuiApp.on_key` intercepts `]` on `#screen_diff` (F-1), respecting hidden state, modal stack (`len(self.app.screen_stack) > 1`), and `focused.check_consume_key(event.key, event.character)` so inputs still accept literal `[`/`]`
examples: (T-16) pressing `[` and `]` while `#fcc_table` has focus cycles `_active_bank` cleanly, while pressing `]` inside `#fcc_search` inserts `"]"` without changing bank
module: s19_app/tui/screens_directionb/full_cal_compare.py

FullCalComparePanel.on_resize
req: R-TB3.8
in: FullCalComparePanel self; events.Resize event
out: None
func: updates `_panel_width`, toggles `"-narrow"`, and repaints both `_render_coverage_ribbon(self._result)` and `_render_bank_minimap(self._result)` when a comparison is active
examples: (T-17) resizing `#full_cal_compare_panel` from `120x34` to `80x24` repaints `#fcc_bank_minimap` within `<= content_region.width`
module: s19_app/tui/screens_directionb/full_cal_compare.py

FullCalComparePanel._render_bank_minimap
req: R-TB3.8
in: FullCalComparePanel self; Any result
out: None
func: extracts addresses from `result.rows` (`addr_a`/`addr_b`), `result.mac_only_rows` (`addr_a`/`addr_b`), `result.mac_drifts` (`mac_addr_a`/`mac_addr_b`), and `result.unattributed_spans` (`start`/`end`) (F-3), measures `avail_w = minimap.content_region.width or coverage_bar.content_region.width or max(20, (self._panel_width or self.size.width or 120) - 4)` (F-5), invokes `build_ecu_bank_minimap(..., width=avail_w, active_bank=self._active_bank, compact=True)`, toggles `minimap.display = bool(clusters)`, stores `self._banks = clusters` (resetting `_active_bank = 0` on fresh `render_comparison`), and updates `#fcc_bank_minimap`
examples: (T-18) after `render_comparison` with Flash + RAM symbols, `#fcc_bank_minimap` becomes visible and renders both `FLASH` and `RAM` banks within `content_region.width`
module: s19_app/tui/screens_directionb/full_cal_compare.py

FullCalComparePanel.action_prev_bank
req: R-TB3.8
in: FullCalComparePanel self
out: None
func: cycles `self._active_bank` backward modulo `len(self._banks)` when `len(self._banks) > 1`, repaints `#fcc_bank_minimap`, and moves `#fcc_table` cursor to the first visible item whose address falls inside the selected bank
examples: (T-19) pressing `[` on Full Cal Compare cycles `_active_bank` and updates `#fcc_bank_minimap` active marker
module: s19_app/tui/screens_directionb/full_cal_compare.py

FullCalComparePanel.action_next_bank
req: R-TB3.8
in: FullCalComparePanel self
out: None
func: cycles `self._active_bank` forward modulo `len(self._banks)` when `len(self._banks) > 1`, repaints `#fcc_bank_minimap`, and moves `#fcc_table` cursor to the first visible item whose address falls inside the selected bank
examples: (T-20) pressing `]` on Full Cal Compare cycles `_active_bank` and updates `#fcc_bank_minimap` active marker
module: s19_app/tui/screens_directionb/full_cal_compare.py

FullCalComparePanel.action_copy_highlighted_row
req: R-TB3.8
in: FullCalComparePanel self
out: None
func: formats the currently highlighted Full Cal matrix row as TSV and posts `self.CopyRequested(tsv)` (extracted from `on_button_pressed` `#fcc_copy_btn` so both `ctrl+c` and `#fcc_copy_btn` share one clean action, F-1)
examples: (T-21) pressing `ctrl+c` or `#fcc_copy_btn` posts `CopyRequested` with the highlighted row's tab-separated summary
module: s19_app/tui/screens_directionb/full_cal_compare.py

b3_u3_minimap_and_a2l_mac_css
req: R-TB3.8, R-TB3.9, R-TB3.10, R-TB3.11
in: appended Batch 3 Inc 3 CSS rules in `s19_app/tui/styles.tcss`
out: tokenized rules using `CALM_DARK_THEME` `$` variables exclusively
func: adds `#a2l_cmp_picker_pane { width: 4fr; min-width: 60; }` and `#a2l_cmp_mirrors { layout: horizontal; width: 6fr; height: 1fr; }` (F-2), `#a2l_compare_panel.-compact-split #a2l_cmp_split { layout: vertical; }`, `#a2l_compare_panel.-compact-split #a2l_cmp_picker_pane { width: 100%; min-width: 0; height: 1fr; margin-right: 0; }` and `#a2l_compare_panel.-compact-split #a2l_cmp_mirrors { width: 100%; height: 1fr; }` (F-7), `.a2l-cmp-mirror-body { text-wrap: nowrap; text-overflow: ellipsis; }` (F-4), `#mac_compare_panel.-compact-split #mac_cmp_split { layout: vertical; }` and `#mac_compare_panel.-compact-split .mac-cmp-pane { width: 100%; height: 1fr; margin-right: 0; }` (F-7), wide desktop input caps (`#a2l_cmp_path_a`/`_b` `max-width: 56`, `#a2l_cmp_report_dest` `max-width: 48`, `#mac_cmp_path_a`/`_b` `max-width: 72`, `#mac_cmp_report_dest` `max-width: 48`, `#a2l_cmp_search` & `#mac_cmp_search` `min-width: 14; max-width: 48;`, F-7), `overflow-x: auto; scrollbar-size-horizontal: 0;` on `#a2l_cmp_filter_row` & `#mac_cmp_filter_row`, distinct `:focus` styling (`background: $fg-base; color: $bg-base; text-style: bold underline;`) on `#a2l_compare_panel .a2l-cmp-filter-chip.-selected:focus` & `#mac_compare_panel .mac-cmp-filter-chip.-selected:focus`, zero-shift `outline-left: thick $accent-calm` on `.a2l-cmp-mirror-scroll:focus`, and 1-row `#full_cal_compare_panel #fcc_bank_minimap` (with zero changes to `#fcc_deck`, F-5)
examples: (T-22) `tui_lint.py --strict s19_app/tui` reports `0` errors and `0` warnings across all 138 files and `test_r_tb1_6` stays green
module: s19_app/tui/styles.tcss
