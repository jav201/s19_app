# TUI Design 0.8.0 Batch 2, increment 4 graph

The prototype is this graph only, written as the differences from increment 3 (`cb24eb6fb`), updated for E3 findings F-1 through F-10. Four source files are touched (`<= 4` budget): `s19_app/tui/app/compose_screens.py`, `s19_app/tui/app/workspace_view.py`, `s19_app/tui/app/hex_view.py`, and `s19_app/tui/styles.tcss`. Shared interfaces exported for Batch 2: `format_byte_decoder_ribbon(mem_map, address, symbol=None) -> Text` and `WorkspaceViewMixin._record_nav_origin(origin_screen: Optional[str]) -> None`. Standing-test contract updates (4 existing layout/stride tests, F-3 & F-6): (1) `tests/test_tui_mac_layout.py:140` (`test_mac_hex_scroll_fills_pane_height`) computes `remaining` from `hex_pane.content_region.height - (dims["title_h"] + dims["controls_h"])` (instead of outer `region.height` which included 4 rows of border+padding); (2) `tests/test_tui_workspace_layout.py:125-134,169-172` asserts adaptive `>= 49` at `80x30`/`120x30` (where 8-byte rows fit without wrap) and `>= 81` at wide desktops; (3) `tests/test_b101_hex_jump.py` (`_stride_expected`, `scroll_away`, line 585 `len(hex_rows)`) generalizes Inc-1 MAC stride awareness to `MAIN`/`ALT` when `app._hex_target_stride(scroll_id) == 8`; (4) `tests/test_b101_inplace_views.py` (`_want_960_window`, `scroll_away`, line 1278) generalizes Inc-1 stride awareness and `max_scroll_x > 0` scroll check to `MAIN`/`ALT`. Architectural invariants: (1) **0 new `S19TuiApp` `self.*` attributes** (`AddressDecoderBar` owns `_origin_screen`, `_current_address`, and `_origin_file_id` on the widget itself, keeping `test_u1_inc1_shell_chrome.py` / `TC-B100-09` green); (2) **0 edits to `core.py` or `navigation.py`** (`AddressDecoderBar.on_resize` drives Workspace hex stride refresh, `_AdaptiveHexScroll.on_resize` drives A2L `#alt_hex_scroll` resize/unhide refresh per F-5, and `AddressDecoderBar.BackRequested` routes to `WorkspaceViewMixin.on_address_decoder_bar_back_requested`); (3) `"s19_app.tui.app.hex_view"` is already in `tests/test_render_hexview.py::MEASURED_CONSUMERS`; (4) `#hex_title`, `#alt_hex_title`, and `#mac_hex_title` stay in the DOM (`display: none;` in Batch 2 CSS tail); (5) all 794 baseline rules in `styles.tcss` stay 100% untouched (`test_r_tb1_6`), `0` raw hexes (`test_r_tb1_2`), frozen engines untouched, `S19TuiApp.BINDINGS == 42`, C-7 presentational purity & C-17 markup safety preserved.

## Nodes

ComposeScreensMixin._compose_screen_workspace
req: R-TB2.11, R-TB2.14
in: S19TuiApp self
out: Container screen_workspace
func: passes `compact=True` to `#ws_load_project_button` and all four `#hex_controls` children (`#search_input`, `#search_button`, `#goto_input`, `#goto_button`), and mounts `AddressDecoderBar(id="ws_decoder_bar")` inside `#ws_center` between `#hex_controls` and `#hex_scroll` (keeping `#hex_title` in DOM while Batch 2 CSS hides it)
examples: (T-1) `#hex_controls.region.height == 1`, `#ws_load_project_button.region.height == 1`, `#ws_decoder_bar.region.height == 1`, `#goto_button.region.right <= #ws_center.content_region.right` at `80x24`, and `#hex_title.display is False`
module: s19_app/tui/app/compose_screens.py

ComposeScreensMixin._compose_a2l_hex_pane
req: R-TB2.11, R-TB2.13
in: S19TuiApp self
out: Container a2l_hex_pane
func: passes `compact=True` to all four `#alt_hex_controls` children (`#alt_search_input`, `#alt_search_button`, `#alt_goto_input`, `#alt_goto_button`), mounts `_AdaptiveHexScroll(Static("", id="alt_hex_view", markup=False), id="alt_hex_scroll")` (F-5 so `on_resize` refreshes `#alt_hex_view` on both live resize and `display: none -> block` unhide while remaining a `ScrollableContainer` subclass), and keeps `#alt_hex_title` in DOM (hidden by Batch 2 CSS)
examples: (T-2) `#alt_hex_controls.region.height == 1`, `#alt_goto_button.region.right <= #a2l_hexbox.content_region.right` at `80x24`, and `#alt_hex_scroll` is a `ScrollableContainer` that triggers adaptive stride refresh on unhide/resize
module: s19_app/tui/app/compose_screens.py

ComposeScreensMixin._compose_screen_mac
req: R-TB2.11
in: S19TuiApp self
out: Container screen_mac
func: passes `compact=True` and concise labels `"Prev"` / `"Next"` / `"Legend"` (F-2: `6 + 6 + 8 = 20 <= 20` inside `#mac_records_pane` at `104x24` and `<= 34` at `120x34`, preserving `"Legend"` for `test_tui_legend.py` and leaving A2L's `"Page Prev"`/`"Page Next"` untouched) on `#mac_page_controls`, and `compact=True` on all four `#mac_hex_controls` children (`#mac_search_input`, `#mac_search_button`, `#mac_goto_input`, `#mac_goto_button`), keeping `#mac_hex_title` in DOM (`test_tui_mac_layout.py:80`)
examples: (T-3) `#mac_page_controls.region.height == 1`, `#mac_hex_controls.region.height == 1`, and `#mac_legend_button` fits cleanly unclipped at `80x24`, `104x24`, and `120x34`
module: s19_app/tui/app/compose_screens.py

build_workspace_stats_text
req: R-TB2.12
in: CoverageStats stats; int error_count; int warning_count
out: Text stats_block
func: preserves exact plain substrings (`Coverage: <pct>%` or `Coverage: —`, `Ranges: <n>`, `Errors: <n>`, `Warnings: <n>`, no `"entropy"`) for `test_tui_directionb.py:8560`, appends a `floor=True` 8-cell `microbar(stats.coverage_pct / 100.0, 8, style=GREEN, floor=True)` beside `Coverage: <pct>%  `, and styles counts via Calm Dark tokens (`VALUE` for Ranges, `RED` if `error_count` else `GREEN` for Errors, `YELLOW` if `warning_count` else `VALUE` for Warnings) using `Text.append` / `append_text` (C-17 safe)
examples: (T-4) `build_workspace_stats_text(CoverageStats(100, 1, 1.0, 1, 0, 0, 0, 0), 2, 1).plain` contains `"Coverage: 1.00%  █░░░░░░░"`, `"Errors: 2"` in `RED`, and `"Warnings: 1"` in `YELLOW`
module: s19_app/tui/app/workspace_view.py

format_byte_decoder_ribbon
req: R-TB2.14
in: Mapping[int, int] mem_map; Optional[int] address; Optional[str] = None symbol
out: Text ribbon
func: pure C-17-safe formatter building a 1-line Rich `Text` via `append`/`safe_text`: returns muted `"No address focused"` when `address` is `None`, `bool`, or `< 0` (F-8); extracts contiguous bytes `[address + i]` requiring each to be a valid non-bool `int` in `0..255` (so sparse gaps emit `—` for `u16LE`/`u32LE`/`f32`, never zero-fill); formats `0x{address:08X}` (`CYAN`), `u8`, `u16LE`, `u32LE`, IEEE-754 `f32` (`"NaN"` for `math.isnan`, `"+Inf"`/`"-Inf"` for `math.isinf`, else `f"{fval:.4g}"`), printable `ASCII` (`'c'` for `32 <= b0 <= 126`, `'.'` for non-printable present byte, `—` when unmapped), and appends `" · "` + `safe_text(symbol)` only when `safe_text(symbol).plain.strip()` is non-empty
examples: (T-5) `format_byte_decoder_ribbon({0: 0x00, 1: 0x00, 2: 0x80, 3: 0x3F}, 0, "CAL[red]X")` emits `0x00000000`, `u8: 0x00 (0)`, `u16LE: 0x0000`, `u32LE: 0x3F800000`, `f32: 1`, `'.'`, and literal `CAL[red]X`; sparse `{0: 0x41, 2: 0x43}` emits `u16LE: —` and `u32LE: —`; `0x7FC00000` emits `f32: NaN`
module: s19_app/tui/app/workspace_view.py

resolve_symbol_at_address
req: R-TB2.14
in: Optional[Sequence[Mapping[str, object]]] a2l_tags; Optional[Sequence[Mapping[str, object]]] mac_records; int address
out: Optional[str] symbol
func: read-only C-7-pure lookup over already-loaded A2L tags (`addr <= address < addr + extent` where `extent = size if isinstance(size, int) and not isinstance(size, bool) and size > 0 else 1`) and MAC records (requiring `bool(rec.get("parse_ok"))` and exact `rec.get("address") == address` per F-8), rejecting `bool` for `address`/`byte_size` and skipping non-dict or blank/whitespace names; returns first match (A2L first, then MAC) or `None`
examples: (T-6) `resolve_symbol_at_address([{"name": "CAL_A", "address": 0x10, "byte_size": 4}], [{"name": "BAD", "address": 0x10, "parse_ok": False}], 0x12) == "CAL_A"`; broken MAC record with `parse_ok=False` returns `None`
module: s19_app/tui/app/workspace_view.py

AddressDecoderBar
req: R-TB2.13, R-TB2.14
in: Optional[str] id = "ws_decoder_bar"
out: Horizontal widget holding Back button + decoder Static
func: 1-row `Horizontal` widget owning `_origin_screen: Optional[str]`, `_current_address: Optional[int]`, and `_origin_file_id: Optional[int]` (0 new `S19TuiApp` attributes); composes `Button("← Back", id="ws_decoder_back_button", compact=True, classes="hidden")` and `Static("", id="ws_decoder_text", markup=False)`; `set_origin(screen_key, file_id=None)` ignores `"workspace"` self-loops (F-8), updates label (`"← Map"`, `"← A2L"`, `"← MAC"`, `"← Issues"`, etc.) with `btn.refresh(layout=True)`, and toggles `.hidden`; `update_decode(mem_map, address, symbol=None, file_id=None)` clears stale origin when `file_id` changes (F-8), updates `_current_address`, and repaints `#ws_decoder_text` via `format_byte_decoder_ribbon`; `on_button_pressed` stops `#ws_decoder_back_button` and posts `BackRequested(origin_screen)`; `on_resize` triggers `self.app.call_after_refresh(self.app._refresh_workspace_hex_for_viewport)`
examples: (T-7) `bar.set_origin("map", file_id=1)` shows `"← Map"`, `bar.set_origin("workspace")` stays hidden, and reloading with `file_id=2` auto-clears stale `"← Map"`
module: s19_app/tui/app/workspace_view.py

WorkspaceViewMixin.update_sections
req: R-TB2.12
in: S19TuiApp self; Optional[list[int]] precomputed_out_of_range = None
out: None
func: fixes line 286 to paint `content.append("✓ ", style=GREEN)` when `is_valid` is truthy and `content.append("✗ ", style=RED)` when `is_valid` is falsy (honoring `R-TUI-066.3`), and calls `self._ensure_workspace_focus()` after populating ranges
examples: (T-8) range with `is_valid=False` renders `"✗ "` in `RED` (`#fd8383`) beside its address; valid range keeps `"✓ "` in `GREEN` (`#54efae`)
module: s19_app/tui/app/workspace_view.py

WorkspaceViewMixin._ensure_workspace_focus
req: R-TB2.12
in: S19TuiApp self
out: None
func: defensive focus landing (F-4) checking `not self._load_tree_gone()`, `len(getattr(self, "screen_stack", ())) == 1`, `getattr(self, "_active_screen_key", None) == "workspace"`, `self.current_file is not None`, and `self.focused is None`; prefers `#files_list` first (matching `_FOCUS_TARGETS["workspace"]` / `test_b100_focus.py` / `test_u1_inc2_focus_chrome.py:582`), falling back to `#sections_list` then `#hex_scroll`, focusing the first candidate with `target.can_focus and all(a.display for a in target.ancestors_with_self)` via synchronous `self.screen.set_focus(target)` wrapped in `try/except Exception`
examples: (T-9) after loading an S19 on Workspace with `focus=None`, `app.focused` lands on `#files_list` (non-None, non-Input, visible); hidden `#workspace_panes.hidden` is never focused
module: s19_app/tui/app/workspace_view.py

WorkspaceViewMixin._record_nav_origin
req: R-TB2.14
in: S19TuiApp self; Optional[str] origin_screen
out: None
func: safely queries `AddressDecoderBar` (`#ws_decoder_bar`) and calls `bar.set_origin(origin_screen, file_id=id(self.current_file) if self.current_file is not None else None)` (guarded no-op when unmounted or mocked)
examples: (T-10) `_record_nav_origin("map")` enables the `"← Map"` Back CTA bound to the current file; `_record_nav_origin(None)` hides it
module: s19_app/tui/app/workspace_view.py

WorkspaceViewMixin._update_address_decoder
req: R-TB2.14
in: S19TuiApp self; Optional[int] address
out: None
func: safely queries `#ws_decoder_bar`; when `self.current_file is None` or `not isinstance(address, int) or isinstance(address, bool)`, calls `bar.update_decode({}, None, None, file_id=None)`; otherwise resolves the matching symbol via `resolve_symbol_at_address(a2l_tags, self.current_file.mac_records, address)` (reading `self._a2l_enriched_tags` or `(self.current_a2l_data or {}).get("tags")`) and calls `bar.update_decode(self.current_file.mem_map, address, symbol, file_id=id(self.current_file))`
examples: (T-11) focusing `0x00000010` with A2L tag `CAL_A` at `0x10` updates `#ws_decoder_text` with decoded bytes and `CAL_A`
module: s19_app/tui/app/workspace_view.py

WorkspaceViewMixin.on_memory_map_panel_open_in_hex_requested
req: R-TB2.14
in: S19TuiApp self; MemoryMapPanel.OpenInHexRequested message
out: None
func: calls `self._record_nav_origin("map")` before `self.action_show_screen("workspace")` and `self.update_hex_view(focus_address=message.focus_address)` so jumping from Memory Map lights up the `[ ← Map ]` Back breadcrumb on Workspace and preserves `message.focus_address` across post-unhide resize (F-7)
examples: (T-12) emitting `MemoryMapPanel.OpenInHexRequested(0x0010)` switches to Workspace with `#ws_decoder_back_button` visible (`"← Map"`) and `#ws_decoder_text` staying decoded at `0x00000010` after layout settles
module: s19_app/tui/app/workspace_view.py

WorkspaceViewMixin.on_address_decoder_bar_back_requested
req: R-TB2.14
in: S19TuiApp self; AddressDecoderBar.BackRequested event
out: None
func: validates `event.origin_screen in self.SCREEN_CONTAINER_IDS and event.origin_screen != "workspace"` (F-8), clears the recorded origin via `self._record_nav_origin(None)`, and navigates back via `self.action_show_screen(event.origin_screen)`
examples: (T-13) pressing `[ ← Map ]` returns `app._active_screen_key` to `"map"` and hides `#ws_decoder_back_button`; invalid origin keys are ignored safely
module: s19_app/tui/app/workspace_view.py

_AdaptiveHexScroll
req: R-TB2.13
in: ScrollableContainer subclass mounted as `#alt_hex_scroll`
out: ScrollableContainer triggering A2L hex refresh on resize/unhide
func: thin `ScrollableContainer` subclass (F-5) whose `on_resize` schedules `self.app.call_after_refresh(self.app._refresh_alt_hex_for_viewport)` whenever mounted and `self.app.current_file is not None`, ensuring `#alt_hex_view` adapts stride cleanly on both live resize AND `display: none -> block` unhide (including after Patch Apply) without editing `navigation.py`
examples: (T-14) switching from Workspace or Patch to A2L at `120x34` fires `_AdaptiveHexScroll.on_resize` and refreshes `#alt_hex_view` to 49-cell 8-byte lines
module: s19_app/tui/app/hex_view.py

HexViewMixin._hex_target_stride
req: R-TB2.13
in: S19TuiApp self; str scroll_id
out: int stride
func: queries `scroll_id` (`#hex_scroll` or `#alt_hex_scroll`), computes `avail = max(1, cw - 2) if cw > 0 else 0` from `content_region.width`, and returns `adaptive_hex_bytes_per_row(avail)` (importing `adaptive_hex_bytes_per_row` from `...render.hexview`, already in `MEASURED_CONSUMERS`)
examples: (T-15) returns `8` at `120x34` (`#hex_scroll` / `#alt_hex_scroll` interior < 82) and `16` at `250x40` (`>= 82`) or unmounted (`cw == 0`)
module: s19_app/tui/app/hex_view.py

HexViewMixin._refresh_workspace_hex_for_viewport
req: R-TB2.13
in: S19TuiApp self; int _retries = 5
out: None
func: mirrors Inc-1's debounce-safe `_refresh_mac_hex_for_viewport` guard for `"workspace"`: checks `scr_w != app_w` and reschedules bounded `set_timer(0.02, ...)` while Textual's resize debounce settles, inspects rendered line width in `#hex_view.content` to no-op cleanly when stride already matches, and calls `self.update_hex_view()` only when stride changed (preserving `_hex_window_start`, `_goto_focus_address`, and `#ws_decoder_bar._current_address` per F-7)
examples: (T-16) live terminal resize `120x34 -> 250x40 -> 120x34` on Workspace transitions `#hex_view` cleanly `49 -> 81 -> 49` cells without losing `_hex_window_start` or `#ws_decoder_bar` address
module: s19_app/tui/app/hex_view.py

HexViewMixin._refresh_alt_hex_for_viewport
req: R-TB2.13
in: S19TuiApp self; int _retries = 5
out: None
func: mirrors Inc-1's debounce-safe `_refresh_mac_hex_for_viewport` guard for `"a2l"` (F-5): returns early when tree gone, no file, or `_active_screen_key != "a2l"`; retries via bounded `set_timer(0.02, ...)` while `scr_w != app_w`; no-ops when `#alt_hex_view` stride already matches `_hex_target_stride("#alt_hex_scroll")`; otherwise preserves `_alt_first_visible_address` via `bisect_left(self._hex_view_rows(), first_addr)` and calls `self.update_alt_hex_view(start_row=start, reset_scroll=False)` (or `self.update_alt_hex_view(reset_scroll=False)`) so `_alt_goto_focus_address` and scroll stay intact
examples: (T-17) loading on Workspace then switching to A2L at `120x34` or resizing `120x34 -> 250x40 -> 120x34` refreshes `#alt_hex_view` cleanly `49 -> 81 -> 49` while preserving `_alt_first_visible_address`
module: s19_app/tui/app/hex_view.py

HexViewMixin.update_hex_view
req: R-TB2.13, R-TB2.14
in: S19TuiApp self; Optional[int] focus_address = None
out: None
func: clears decoder & origin when `not self.current_file`; otherwise computes `stride = self._hex_target_stride("#hex_scroll")`, forwards `bytes_per_row=stride` into `deps.render_hex_view_text(...)`, and updates `#ws_decoder_bar` via `self._update_address_decoder(decoder_addr)` choosing: `focus_address` if `isinstance(focus_address, int)`, else `_goto_focus_address` if `isinstance(..., int)`, else existing `#ws_decoder_bar._current_address` if bound to `id(self.current_file)` and present in the current window (F-7), else `rows[self._hex_window_start]` if `rows` non-empty
examples: (T-18) `update_hex_view(0x0010)` at `120x34` renders 49-cell 8-byte lines and decodes `0x00000010` in `#ws_decoder_bar`, surviving subsequent `update_hex_view()` viewport refreshes
module: s19_app/tui/app/hex_view.py

HexViewMixin.update_alt_hex_view
req: R-TB2.13
in: S19TuiApp self; Optional[int] focus_address = None; bool near_top = False; bool reset_scroll = False; Optional[int] start_row = None
out: None
func: computes `stride = self._hex_target_stride("#alt_hex_scroll")` and forwards `bytes_per_row=stride` into `deps.render_hex_view_text(...)` so A2L Explorer hex renders wrap-free 49-cell 8-byte lines below 82 interior cols and 81-cell 16-byte lines on wide desktops
examples: (T-19) A2L hex pane at `120x34` renders 49-cell 8-byte rows with zero wrapping and 81-cell 16-byte rows at `250x40`
module: s19_app/tui/app/hex_view.py

workspace_compact_and_decoder_css
req: R-TB2.11, R-TB2.12, R-TB2.14
in: Workspace, A2L hex, and MAC toolbar/decoder/focus widgets in `s19_app/tui/styles.tcss` (Batch 2 tail only, zero baseline edits, zero raw hexes)
out: Calm Dark token CSS rules
func: appends rules under the Batch 2 tail using strictly valid `CALM_DARK_THEME` `$` tokens (F-1, F-2, F-9, F-10): (1) `#hex_controls, #alt_hex_controls, #mac_hex_controls { height: 1; padding-bottom: 0; }`, `#hex_controls Button, #alt_hex_controls Button, #mac_hex_controls Button { min-width: 0; padding: 0; margin-left: 1; }`, `#hex_controls Input, #alt_hex_controls Input, #mac_hex_controls Input { min-width: 6; background: $odd-row; color: $fg-base; }`, `#hex_controls Input:focus, #alt_hex_controls Input:focus, #mac_hex_controls Input:focus { background: $rule; color: $fg-base; }`, `#mac_page_controls Button { padding: 0; margin-right: 0; }`, `#workspace_body.width-narrow #mac_records_pane { padding: 0; }`, and `#hex_title, #alt_hex_title, #mac_hex_title { display: none; }`; (2) `#ws_decoder_bar { layout: horizontal; width: 100%; height: 1; background: $odd-row; padding: 0 1; }`, `#ws_decoder_back_button { min-width: 0; padding: 0 1; margin-right: 1; background: $btn-surface; color: $accent-calm; }`, `#ws_decoder_back_button:focus { background: $accent-calm; color: $bg-base; text-style: bold underline; }`, `#ws_decoder_text { width: 1fr; height: 1; overflow: hidden; text-wrap: nowrap; text-overflow: ellipsis; }`; (3) zero-shift focus cue `#a2l_scroll { border-left: thick $rule; }` and `#a2l_scroll:focus { border-left: thick $accent-calm; background: $odd-row; }` (F-9), plus `#workspace_body.width-narrow #ws_right #ws_stats { padding-bottom: 0; }` (F-10)
examples: (T-20) zero clipped toolbar buttons across `80x24`/`104x24`/`120x34`, `#ws_decoder_bar.region.height == 1`, compact inputs show `$odd-row` background distinct from `.db-pane`, and `#a2l_scroll:focus` causes zero horizontal shift
module: s19_app/tui/styles.tcss
