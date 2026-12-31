# TUI Design 0.8.0 Batch 4, increment 1 graph

The prototype is this graph only, written against Batch 3 HEAD (`4687dbae4`) and updated for E3 findings F-1 through F-7. Four source files are touched (`<= 4` budget): `s19_app/tui/insight_style.py`, `s19_app/tui/flow_screens.py`, `s19_app/tui/segment_split_view.py`, and `s19_app/tui/styles.tcss`. Standing-test contracts preserved and explicitly reconciled: (1) `calm_dark_tokens()` in `insight_style.py` remains untouched at its exact 18 keys (`tests/test_tui_b1_shell_tokens.py`); (2) `tests/test_tui_patch_json.py::test_tc079_5c_hue_census_is_complete` and `test_tc079_5_magenta_hue_distance` are reconciled (F-5) by cleaning `segment_split_view.py:16-17` docstring to constant names (0 raw hexes), replacing retired `#46557a` with `#6b7fa8` (`SJE_CTX`, HLS sat 26.0%, HSV sat 36.3%, CR 4.53:1) in `_CLAIMED_HUES`, and adding `#8b94a8` (`SJE_FILL`, HSV sat 17.3%, HLS sat 14.3%, CR 5.98:1) to `_EXCLUDED_LITERALS` while keeping `#6b7280` (still referenced in `styles.tcss:884` & `report_style.py:104`); (3) `tests/test_segment_split_window.py` `test_visor_class_glyph_and_hex_mapping_exact` and `test_visor_four_class_hexes_render_in_the_frame` are reconciled (test file — uncapped) to the AA-lifted `SJE_FILL` (`#8b94a8`) and `SJE_CTX` (`#6b7fa8`); (4) `tests/test_b101_inplace_views.py:1478-1483` (`test_r_seg_prev_22_1_preview_refresh_keeps_the_focus`, F-1) is reconciled to focus `#sje_export` directly (or assert `#sje_mode` after 1 `tab`, preserving the `R-SEG-PREV.22` non-table focus discriminator); (5) `test_tc710_chassis_dom_order_and_preview_pane` exact 8-child `expected_left` / `expected_right` DOM order is preserved by subclassing `_ChipRow(Static)` (`can_focus = True`) for `#sje_tabs`, `#sje_mode`, `#sje_gap`, `#sje_fmt`, and `#sje_dest`, enforcing the `SR2-1` / `R-SEG-OPEN.7` hidden-window guard in `_ChipRow.on_key` and `_ChipRow.on_click` (F-2); (6) `test_two_regime_reflow_at_the_measured_thresholds` at `(160, 48)` -> `pane == 58, band == 54` is preserved by placing `XWIDE_WIDTH_MIN = 170` on a separate `"-xwide"` class so `160x48` stays `58/54` while `200x44` scales proportionally (`width: 45%; max-width: 92;`); (7) `test_tc709_wrap_audit_zero_overflows_both_geometries` and `test_gantt_empty_file_row` (`width=54`) pass with 0 overflowing lines across `80x24`, `104x30`, `120x36`, and `200x44` (F-3, F-4, F-6); (8) all new CSS appends strictly after line 7325 of `s19_app/tui/styles.tcss` (pure LF, `$` tokens only, 0 raw hexes, 0 `"light"` substrings including no `"highlight"` word in CSS/comments, repo-wide `tui_lint --strict` `0E/0W` across 138 files); (9) `tests/test_id_registry.py::EXPECTED_SCANNED_TEST_FILES` is updated `444 -> 445` once for `tests/test_tui_b4_verify_flows.py`.

## Nodes

PATCH_TEAL
req: R-TB4.1
in: none
out: str
func: module constant `"#56e0d6"` centralizing the PATCH family teal accent for Flow Builder and Patch Editor consumers
examples: (T-1) `PATCH_TEAL == "#56e0d6"` and `_KIND_LOOK[BLOCK_PATCH][2] == PATCH_TEAL`
module: s19_app/tui/insight_style.py

SJE_FILL
req: R-TB4.1
in: none
out: str
func: module constant `"#8b94a8"` providing WCAG AA contrast (`5.98:1` on `$bg-panel`, `6.32:1` on `$bg-base`) for the SJE visor pad/fill glyph `░`
examples: (T-2) `SJE_FILL == "#8b94a8"` and WCAG contrast against `#0f1525` is `>= 5.9`
module: s19_app/tui/insight_style.py

SJE_CTX
req: R-TB4.1
in: none
out: str
func: module constant `"#6b7fa8"` providing WCAG AA contrast (`4.53:1` on `$bg-panel`, `4.79:1` on `$bg-base`, HLS saturation `0.260`) for the SJE visor source-context and unlit-track glyph `·`
examples: (T-3) `SJE_CTX == "#6b7fa8"` and WCAG contrast against `#0f1525` is `>= 4.5`
module: s19_app/tui/insight_style.py

_KIND_LOOK
req: R-TB4.1
in: none
out: Mapping[str, Tuple[str, str, str, str]]
func: imports `PATCH_TEAL` from `.insight_style` instead of defining a duplicated `_PATCH_TEAL = "#56e0d6"` literal, leaving zero raw `#RRGGBB` literals in `flow_screens.py`
examples: (T-4) regex scan for `#[0-9a-fA-F]{6}` in `flow_screens.py` returns `[]`
module: s19_app/tui/flow_screens.py

BAND_STYLES
req: R-TB4.1
in: none
out: Dict[str, Style]
func: builds all SJE visor and table `Rich.Style` constants exclusively from `insight_style` constants (`HILITE`, `SJE_FILL`, `YELLOW`, `SJE_CTX`, `DGRAY`, `VALUE`, `DEPTH_BORDER`, `DEPTH_ODD_ROW`, `GREEN`, `RED`, `MAC_WARN`) and updates module docstring lines 16-17 to constant names (F-5), leaving zero raw `#RRGGBB` literals anywhere in `segment_split_view.py`
examples: (T-5) regex scan for `#[0-9a-fA-F]{6}` in `segment_split_view.py` returns `[]` and `BAND_STYLES["fill"] == Style(color=SJE_FILL)` and `BAND_STYLES["ctx"] == Style(color=SJE_CTX)`
module: s19_app/tui/segment_split_view.py

OutFile
req: R-TB4.2
in: str label; List[Block] blocks; int packed; int pad; int conflicts; bool empty; Optional[int] span_lo; Optional[int] span_hi
out: OutFile
func: backward-compatible dataclass storing each planned output file plus optional `[span_lo, span_hi)` address bounds (default `None`) for shared-axis Gantt projection
examples: (T-6) positional 6-arg `OutFile("a.s19", [], 0, 0, 0, True)` succeeds with `span_lo is None` and `span_hi is None`
module: s19_app/tui/segment_split_view.py

build_plan
req: R-TB4.2
in: List[SegRow] rows; set sel; List[Tuple[int, int]] src; Dict[int, int] mem_map; str mode; str gap; str stem; str ext; Optional[int] pad_byte
out: Plan
func: populates `span_lo=r.base` and `span_hi=r.base + r.size` on every split `OutFile` (and `span_lo=lo, span_hi=hi` on joined `OutFile`) so downstream Gantt rendering shares exact union coordinates `[plan.band_lo, plan.band_hi)`
examples: (T-7) split plan over 34B, 16B, 32B segments records exact `span_lo` and `span_hi` on all 3 `OutFile` records
module: s19_app/tui/segment_split_view.py

ruler_text
req: R-TB4.2
in: int lo; int hi; int width
out: Text
func: guards `drew_mid = (mpos > len(left) + 1) and (rpos > mpos + len(mid) + 1)` (F-6, protecting >32-bit addresses) and tracks `last_end = (mpos + len(mid)) if drew_mid else len(left)` so narrow widths (`22..33`, including `26` at `80x24`) draw both start and end `0xXXXXXXXX` addresses while wider widths keep start, midpoint, and end
examples: (T-8) `ruler_text(0x80010000, 0x80010140, 26).plain` starts with `"0x80010000"`, ends with `"0x8001013F"`, and has length `26`; width `54` retains midpoint `"0x800100A0"`
module: s19_app/tui/segment_split_view.py

gantt_text
req: R-TB4.2
in: Plan plan; int width
out: Text
func: sizes `label_w = 24 if width >= 56 else (22 if width >= 48 else max(4, min(16, width // 2 - 2)))` so `width=54` preserves verbatim `"∅ empty — 0 B of source in span"` (`22 + 1 + 31 == 54`, F-3) while `< 48` renders compact `"∅ empty (0 B)"` clamped to remaining width; computes uniform `size_w = max((len(fmtB(f.packed + f.pad)) for f in plan.files if not f.empty and f.blocks), default=5)` and `band_w` (shrinking `label_w` first if `< 4`) guaranteeing every row `<= width`; projects non-empty split files onto `[plan.band_lo, plan.band_hi)` only when `plan.address_preserving and f.span_lo is not None and f.span_hi is not None and plan.band_lo <= f.span_lo < f.span_hi <= plan.band_hi` (else falls back to `f.blocks`), prepending/appending `Block("ctx", delta)` strictly when `delta > 0`, collapsing interior blocks to `Block("data", f.span_hi - f.span_lo)` when `len(projected) > band_w`, and clamping `plan.nothing_selected` via `_fit(..., width)`
examples: (T-9) 34B/16B/32B split files across `0x80010000..0x80010140` at widths `36`, `54`, and `86` draw strictly increasing start offsets (`0 < idx1 < idx2`), proportional data bar counts (`w34 > w16` and `w32 > w16` at width `54`/`86`), `·` track cells, verbatim empty-file text at width `54`, and every line length `<= width`
module: s19_app/tui/segment_split_view.py

_ChipRow
req: R-TB4.3
in: str action_name; Tuple[Tuple[str, str], ...] click_zones; Optional[Tuple[str, str]] tail_zone
out: _ChipRow
func: `Static` subclass with `can_focus = True` that resolves its ancestor `SplitJoinWindow` and returns immediately without calling any action or stopping/preventing events whenever `win is None or win.has_class("hidden")` (F-2, `SR2-1`/`R-SEG-OPEN.7`); when visible, handles `Enter`/`Space` with `event.stop()` + `event.prevent_default()` and handles `on_click` against `self.render().plain` at `x = event.x - self.gutter.left` matching exact token `click_zones` (`"[a]ll"` -> `action_select_all`, `"[n]one"` -> `action_select_none`) or `tail_zone` (`"[p]"` to end-of-line -> `action_cycle_pad` on `#sje_gap`, F-4) before falling back to `action_name`
examples: (T-10) focusing `#sje_mode` (`_ChipRow`) and pressing `Enter`/`Space` or clicking toggles `window._mode` without toggling a table row; clicking `"[a]ll"`/`"[n]one"` on `#sje_tabs` or `"[p] PAD"` on `#sje_gap` invokes the exact secondary action; activating while `SplitJoinWindow` has `.hidden` is a no-op
module: s19_app/tui/segment_split_view.py

_chips_tabs
req: R-TB4.3
in: bool compact; str tab; Dict[str, int] counts
out: Text
func: renders `"[t] a2l(n) ranges(n) manual(n) [a]ll [n]one"` (`<= 45` cols fitting 49-col `#sje_tabs` at `80x24` unclipped with full styles intact, F-4) when `compact=True`, and `"SEGMENTS [t]  a2l(n) ranges(n) manual(n)   [a]ll [n]one"` when `compact=False`
examples: (T-11) `"[t]"`, `"[a]ll"`, and `"[n]one"` appear unclipped in `_chips_tabs(True, "ranges", counts).plain` with `len <= 49` even for 2-digit tab counts
module: s19_app/tui/segment_split_view.py

_chips_mode
req: R-TB4.3
in: bool compact; str mode
out: Text
func: renders `[m]` inline shortcut tag beside `MODE` and `split` / `join`
examples: (T-12) `"[m]"` appears in `_chips_mode(True, "split").plain`
module: s19_app/tui/segment_split_view.py

_chips_gap
req: R-TB4.3
in: bool compact; str mode; str gap; str pad
out: Text
func: renders `[g]` inline shortcut tag beside gap mode and `[p]` beside `PAD ‹0xXX›` when `gap == "fill"`
examples: (T-13) `"[g]"` and `"[p]"` appear in `_chips_gap(False, "split", "fill", "0x00").plain`
module: s19_app/tui/segment_split_view.py

_chips_fmt
req: R-TB4.3
in: bool compact; str fmt
out: Text
func: renders `[f]` inline shortcut tag beside `FORMAT` and `S19` / `HEX` / `BIN`
examples: (T-14) `"[f]"` appears in `_chips_fmt(True, "s19").plain`
module: s19_app/tui/segment_split_view.py

_chips_dest
req: R-TB4.3
in: bool compact; str dst
out: Text
func: renders `[d]` inline shortcut tag beside `DEST` and `project` / `common`
examples: (T-15) `"[d]"` appears in `_chips_dest(True, "project").plain`
module: s19_app/tui/segment_split_view.py

SplitJoinWindow.compose
req: R-TB4.3
in: SplitJoinWindow self
out: ComposeResult
func: composes `#sje_tabs`, `#sje_mode`, `#sje_gap`, `#sje_fmt`, `#sje_dest` as `_ChipRow` widgets preserving exact 8-child `expected_left` / `expected_right` chassis DOM order
examples: (T-16) `left_ids == ["sje_tabs", "sje_table", "sje_manual", "sje_mode", "sje_gap", "sje_fmt", "sje_dest", "sje_naming"]` and all 5 setting rows have `can_focus is True`
module: s19_app/tui/segment_split_view.py

SplitJoinWindow._apply_regime
req: R-TB4.4
in: SplitJoinWindow self
out: None
func: preserves `narrow` (`width < 100`) and `wide` (`width >= 118`) verbatim and toggles `"-xwide"` at `width >= XWIDE_WIDTH_MIN` (`170`) so `160x48` keeps `pane == 58, band == 54` while `200x44` scales `#sje_right` proportionally
examples: (T-17) `160x48` has `wide=True, -xwide=False, pane=58`; `200x44` has `wide=True, -xwide=True, 76 <= pane <= 92`
module: s19_app/tui/segment_split_view.py

SplitJoinWindow._sync
req: R-TB4.3, R-TB4.4
in: SplitJoinWindow self
out: None
func: called from `refresh_window()` (after `self._apply_regime()`) and `on_resize()` (scheduling `self.call_after_refresh(self._sync)` when regime changes, F-6); uses `compact = left_w < 60` so 2-digit tab counts stay unclipped inside `<= 58` cols; renders a C-17-safe `Text.append()` compact single-line summary into `#sje_summary` when `narrow` is active (clamped to `summary.content_size.width or 26`), and updates all interactive chip rows, stats, ruler, and Gantt without line overflow
examples: (T-18) at `80x24` (both initial launch and dynamic `120x34 -> 80x24` resize), `#sje_summary` has `display is True`, `region.height == 1`, non-empty summary text `<= 26` cols, `#sje_export.region.bottom <= 24`, and `TC-709` wrap audit reports `0` defects
module: s19_app/tui/segment_split_view.py

b4_sje_and_select_caret_css
req: R-TB4.1, R-TB4.3, R-TB4.4
in: none
out: tcss
func: appends Batch 4 Increment 1 stylesheet rules strictly after line 7325 of `styles.tcss` using `$` theme tokens only (0 raw hexes, 0 `"light"` substrings): `SelectCurrent .arrow { color: $text-muted; }`, `#sje_stats { padding: 1 1 0 1; }`, `#screen_split_join.narrow #sje_stats { padding: 0 1; }`, `#screen_split_join.narrow #sje_summary { display: block; margin-top: 0; max-height: 1; }`, `#screen_split_join.-xwide #sje_right { width: 45%; max-width: 92; }`, and `.sje-chips:focus` / `.sje-chips:hover` Calm Dark focus/hover accent without layout shift
examples: (T-19) live `SelectCurrent .arrow` resolves to `#969aad` (`CR >= 6.2` on `$odd-row`), `#sje_stats` has `padding.left == 1` across all 4 sizes, `.sje-chips:focus` changes background from unfocused, and `tui_lint --strict` exits `0` with `0E/0W`
module: s19_app/tui/styles.tcss
