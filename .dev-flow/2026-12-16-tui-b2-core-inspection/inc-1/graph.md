# TUI Design 0.8.0 Batch 2, increment 1 graph

The prototype is this graph only, written as the differences from Batch 1 (`e4622a682`), updated for E3 findings F-1 through F-8. Four source files are touched: `s19_app/render/hexview.py`, `s19_app/tui/app/navigation.py`, `s19_app/tui/app/mac_view.py`, and `s19_app/tui/styles.tcss`. Shared interfaces exported for later Batch 2 increments: `adaptive_hex_bytes_per_row(interior_width: int) -> int`, `render_hex_view_text(..., *, focus_row_marker_address=None, bytes_per_row: int = HEX_WIDTH)`, and `#workspace_body.width-compact` (`width < 104`). CSS constraint: all 794 baseline rules in `styles.tcss` remain 100% untouched (zero baseline rule drift); new Batch 2 layout rules append strictly below `/* === Batch 2: Core Inspection Surfaces === */` using zero raw hex literals (`test_r_tb1_2` stays green). Standing-test contract plan (F-2, F-3, F-4): (1) update `tests/test_tui_b1_shell_tokens.py::test_r_tb1_6` with `BASELINE_RULE_COUNT = 794` slicing `_extract_color_table(..., max_rules=BASELINE_RULE_COUNT)` and `cur_sheet.rules[:len(base_sheet.rules)]` so all 794 baseline rules remain 100% parity-locked across all 11 callers while Batch 2+ rules append cleanly below; (2) add `"s19_app.tui.app.mac_view"` to `MEASURED_CONSUMERS` in `tests/test_render_hexview.py:50-62` (preserving our 4-source-file budget); (3) make the MAC arms in `tests/test_b101_hex_jump.py` (6 tests) and `tests/test_b101_inplace_views.py` (2 tests) stride-aware for non-wrapping 8-byte MAC rows when `#mac_hex_scroll` interior `< 82` cols (preserving exact target row `0x960`, `> ` focus marker, `scroll_x == 0`, and byte verification per view). Frozen core engines untouched; 0 new `S19TuiApp` attributes or bindings.

## Nodes

adaptive_hex_bytes_per_row
req: R-TB2.2
in: int interior_width
out: int stride
func: pure helper returning `HEX_WIDTH` (`16`) when `interior_width <= 0` (unmounted/unmeasured fallback) or `interior_width >= HEX_16_MIN_INTERIOR_COLS` (`82`, matching 81-cell 16-byte line + 1-cell margin), and returning `HEX_WIDTH_COMPACT` (`8`, 49-cell line) when `0 < interior_width < 82`
examples: (T-1) `adaptive_hex_bytes_per_row(74) == 8`, `adaptive_hex_bytes_per_row(81) == 8`, `adaptive_hex_bytes_per_row(82) == 16`, `adaptive_hex_bytes_per_row(0) == 16`
module: s19_app/render/hexview.py

render_hex_view_text
req: R-TB2.1
in: Dict[int, int] mem_map; Optional[int] focus_address; Optional[List[int]] row_bases; Optional[Tuple[int, int]] highlight; Optional[set[int]] mac_highlight_addresses = None; Optional[int] max_rows = None; Optional[int] start_row_index = None; Optional[set[int]] row_bases_set = None; Optional[int] focus_row_marker_address = None; int bytes_per_row = HEX_WIDTH
out: Text rendered
func: accepts `bytes_per_row` keyword-only after `*` alongside `focus_row_marker_address` (F-6); preserves exact existing 16-byte fast path when `bytes_per_row != HEX_WIDTH_COMPACT`; when `bytes_per_row == 8` and `len(row_bytes) > HEX_WIDTH_COMPACT` (guarding `test_tc_023` monkeypatching `HEX_WIDTH = 8`), splits each collected 16-byte `(row_addr, row_bytes)` into up to two 8-byte half-rows `(row_addr, row_bytes[:8])` and `(row_addr + 8, row_bytes[8:])`, emitting a half-row whenever it holds a present byte, `focus_row_marker_address`, or any `mac_highlight_addresses` (or emitting the first half if both are empty), checking `half_addr <= focus_row_marker_address < half_addr + len(half_bytes)` so `"> "` lands on the exact 8-byte half containing `focus_row_marker_address`, preserving cross-boundary search/MAC highlight priority, `_hex_byte_style` byte classing, and `32 <= value <= 126` ASCII sanitization, and producing exact 49-cell lines without rebuilding `row_bases`
examples: (T-2) `render_hex_view_text({0x1000 + i: 0x41 + i for i in range(16)}, 0x1008, [0x1000], (0x1007, 2), {0x100A}, focus_row_marker_address=0x1008, bytes_per_row=8)` -> emits two 49-cell lines (`0x00001000` prefixed `"  "` and `0x00001008` prefixed `"> "`) with cross-boundary search highlight on `0x1007..0x1008` and MAC highlight on `0x100A`
module: s19_app/render/hexview.py

NavigationMixin._apply_width_regime
req: R-TB2.3
in: S19TuiApp self; int width
out: None
func: keeps existing `narrow = width < 120` toggle for `width-narrow` on `#workspace_shell` and `#workspace_body`, and adds `compact = width < 104` toggle for `width-compact` on `#workspace_body` (calling `self.update_styles(shell)` whenever either class changes); paired with appended Batch 2 rules `#workspace_body.width-compact #mac_panes { layout: vertical; }`, `#workspace_body.width-compact #mac_records_pane { width: 100%; height: 1fr; padding: 0 1; }`, `#workspace_body.width-compact #mac_hex_pane { width: 100%; min-width: 0; height: 1fr; padding: 0 1; }` in `styles.tcss` (F-7 reclaims +4 interior rows at `80x24`) so `80x24` stacks cleanly while `119/120/121/250` stay horizontal with `min-width: 82` untouched
examples: (T-3) at `(80, 24)` `#workspace_body.has_class("width-compact")` is `True`, `#mac_records_pane.region.width >= 76`, `#mac_hex_pane.region.y > #mac_records_pane.region.y`, and `#mac_coverage_strip.region.width > 0`; at `(119, 30)`, `(120, 30)`, and `(250, 40)` `width-compact` is `False` and `test_tui_mac_layout.py` passes unchanged
module: s19_app/tui/app/navigation.py

NavigationMixin._refresh_mac_hex_for_viewport
req: R-TB2.4
in: S19TuiApp self
out: None
func: safe post-refresh helper (F-1, F-5; 0 new `self.*` attrs) returning early if `self._load_tree_gone()`, `self.current_file is None`, or `getattr(self, "_active_screen_key", None) != "mac"`; computes live target stride from `#mac_hex_scroll.content_region.width`, inspects the first rendered hex data line (`0x...`) in `#mac_hex_view.content` (`49` cells -> `8`, `81` cells -> `16`) and returns early as a zero-cost no-op when stride already matches (never disturbing scroll on round-trip switches or non-threshold resizes); otherwise preserves the active visible window via `bisect_left(self._hex_view_rows(), self._mac_first_visible_address)` when `_mac_first_visible_address is not None` and calls `self.update_mac_hex_view(start_row=start)` (or `self.update_mac_hex_view()` when None)
examples: (T-4) load an S19+MAC file while on `"workspace"` at `(120, 34)` or `(80, 24)`, then call `action_show_screen("mac")` -> `#mac_hex_view` updates cleanly to 49-cell 8-byte lines; switching MAC -> Patch -> MAC leaves scroll and `_mac_first_visible_address` untouched
module: s19_app/tui/app/navigation.py

NavigationMixin.action_show_screen
req: R-TB2.4
in: S19TuiApp self; str screen_key
out: None
func: adds an `elif screen_key == "mac":` branch scheduling `self.call_after_refresh(self._refresh_mac_hex_for_viewport)` when `self.current_file is not None` (F-1) so files loaded while `#screen_mac` was hidden re-render at the true measured MAC viewport stride after layout settles
examples: (T-5) loading on Workspace then switching to `"mac"` at `(80, 24)` or `(120, 34)` renders non-wrapping 49-cell 8-byte rows automatically without needing a manual resize
module: s19_app/tui/app/navigation.py

NavigationMixin.on_resize
req: R-TB2.3, R-TB2.4
in: S19TuiApp self; events.Resize event
out: None
func: calls `_apply_width_regime(event.size.width)`, `_apply_diff_regime(event.size.width, event.size.height)`, schedules `update_project_labels`, and when `getattr(self, "_active_screen_key", None) == "mac"` and `self.current_file is not None` schedules `self.call_after_refresh(self._refresh_mac_hex_for_viewport)` (F-5) so resizing across the 82-col hex interior threshold refreshes 8/16-byte MAC hex lines in place without losing the visible window
examples: (T-6) resizing active MAC View from `(120, 34)` to `(250, 40)` or `(80, 24)` refreshes `#mac_hex_view` line stride cleanly while preserving `_mac_first_visible_address`
module: s19_app/tui/app/navigation.py

MacViewMixin.update_mac_hex_view
req: R-TB2.4
in: S19TuiApp self; Optional[int] focus_address = None; bool near_top = False; bool reset_scroll = False; Optional[int] start_row = None
out: None
func: measures `#mac_hex_scroll` interior width (`max(0, scroll.content_region.width - 2)` when mounted and `content_region.width > 0` accounting for vertical scrollbar gutter; else `0`), selects `stride = adaptive_hex_bytes_per_row(avail_w)` (importing `adaptive_hex_bytes_per_row` from `...render.hexview`, adding `"s19_app.tui.app.mac_view"` to `test_render_hexview.py::MEASURED_CONSUMERS` per F-2), and forwards `bytes_per_row=stride` to `deps.render_hex_view_text(...)` so MAC hex lines render 8 bytes (49 cells, zero wrapping) at `80x24` and `120x34` and 16 bytes (81 cells) at wide viewports (`250x40`)
examples: (T-7) with a loaded S19+MAC image on MAC View, rendered `#mac_hex_view` data lines are 49 cells (<= scroll interior width, 0 wrap) at `80x24` and `120x34`, and 81 cells (16 bytes) at `250x40`
module: s19_app/tui/app/mac_view.py
