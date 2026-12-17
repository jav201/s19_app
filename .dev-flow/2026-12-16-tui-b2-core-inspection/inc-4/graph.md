# TUI Design 0.8.0 Batch 2, increment 4 graph

The prototype is this graph only, written as the differences from increment 3 (`cb24eb6fb`). Four source files are touched (`<= 4` budget): `s19_app/tui/app/compose_screens.py`, `s19_app/tui/app/workspace_view.py`, `s19_app/tui/app/hex_view.py`, and `s19_app/tui/styles.tcss`. Shared interfaces exported for Batch 2: `format_byte_decoder_ribbon(mem_map, address, symbol=None) -> Text` and `WorkspaceViewMixin._record_nav_origin(origin_screen: Optional[str]) -> None`. Standing-test contract updates (2 existing stride tests): `tests/test_b101_hex_jump.py` (`_stride_expected` + `scroll_away`) and `tests/test_b101_inplace_views.py` (`_want_960_window` + `scroll_away`) generalize the Inc-1 MAC stride awareness to `MAIN` and `ALT` when their scroll container interior is `< 82` cols (allowing `need_x` only when `sc.max_scroll_x > 0`, since non-wrapping 49-cell 8-byte lines eliminate horizontal overflow at `120x56`). Architectural invariants: (1) **0 new `S19TuiApp` `self.*` attributes** (`AddressDecoderBar` owns `_origin_screen` and `_current_address` on the widget itself, keeping `test_u1_inc1_shell_chrome.py` / `TC-B100-09` green); (2) **0 edits to `core.py` or `navigation.py`** (`AddressDecoderBar.on_resize` drives Workspace hex stride refresh on resize, and `AddressDecoderBar.BackRequested` routes to `WorkspaceViewMixin.on_address_decoder_bar_back_requested`); (3) `"s19_app.tui.app.hex_view"` is already in `tests/test_render_hexview.py::MEASURED_CONSUMERS`; (4) `#hex_title`, `#alt_hex_title`, and `#mac_hex_title` stay in the DOM (`display: none;` in Batch 2 CSS tail) so `test_tui_mac_layout.py:80` and any DOM query stay green; (5) all 794 baseline rules in `styles.tcss` stay 100% untouched (`test_r_tb1_6`), `0` raw hexes (`test_r_tb1_2`), frozen engines untouched, `S19TuiApp.BINDINGS == 42`, C-7 presentational purity & C-17 markup safety preserved.

## Nodes

ComposeScreensMixin._compose_screen_workspace
req: R-TB2.11, R-TB2.14
in: S19TuiApp self
out: Container screen_workspace
func: passes `compact=True` to `#ws_load_project_button` and all four `#hex_controls` children (`#search_input`, `#search_button`, `#goto_input`, `#goto_button`), and mounts `AddressDecoderBar(id="ws_decoder_bar")` inside `#ws_center` between `#hex_controls` and `#hex_scroll` (keeping `#hex_title` in DOM for backward query compatibility while Batch 2 CSS hides it)
examples: (T-1) `#hex_controls.region.height == 1`, `#ws_load_project_button.region.height == 1`, `#ws_decoder_bar.region.height == 1`, and `#hex_title.display is False`
module: s19_app/tui/app/compose_screens.py

ComposeScreensMixin._compose_a2l_hex_pane
req: R-TB2.11
in: S19TuiApp self
out: Container a2l_hex_pane
func: passes `compact=True` to all four `#alt_hex_controls` children (`#alt_search_input`, `#alt_search_button`, `#alt_goto_input`, `#alt_goto_button`) while keeping `#alt_hex_title` in DOM (hidden by Batch 2 CSS)
examples: (T-2) `#alt_hex_controls.region.height == 1` and `#alt_hex_title.display is False`
module: s19_app/tui/app/compose_screens.py

ComposeScreensMixin._compose_screen_mac
req: R-TB2.11
in: S19TuiApp self
out: Container screen_mac
func: passes `compact=True` to all three `#mac_page_controls` buttons (`#mac_page_prev_button`, `#mac_page_next_button`, `#mac_legend_button` — resolving Inc-1 F-14's `104x24` squeeze) and all four `#mac_hex_controls` children (`#mac_search_input`, `#mac_search_button`, `#mac_goto_input`, `#mac_goto_button`), keeping `#mac_hex_title` in DOM (`test_tui_mac_layout.py:80`)
examples: (T-3) `#mac_page_controls.region.height == 1`, `#mac_hex_controls.region.height == 1`, `#mac_legend_button` fits cleanly at `104x24`, and `test_tui_mac_layout.py` stays green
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
func: pure C-17-safe formatter building a 1-line Rich `Text` via `append`/`safe_text`: returns muted `"No address focused"` when `address is None`; otherwise formats `0x{address:08X}` (`CYAN`), `u8` (`0xXX (N)` or `—`), `u16LE` (`0xXXXX` or `—`), `u32LE` (`0xXXXXXXXX` or `—`), IEEE-754 `f32` (`struct.unpack("<f", ...)` formatted `:.4g`, handling NaN/Inf safely, or `—`), printable `ASCII` (`'c'` for `32 <= b0 <= 126`, `'.'` for non-printable present byte, `—` when unmapped), plus `" · "` + `safe_text(symbol)` when a matching symbol is provided
examples: (T-5) `format_byte_decoder_ribbon({0: 0x00, 1: 0x00, 2: 0x80, 3: 0x3F}, 0, "CAL[red]X")` emits `"0x00000000"` + `u8: 0x00 (0)` + `u16LE: 0x0000` + `u32LE: 0x3F800000` + `f32: 1` + `'.'` + literal `CAL[red]X` with zero markup parsing
module: s19_app/tui/app/workspace_view.py

resolve_symbol_at_address
req: R-TB2.14
in: Optional[Sequence[Mapping[str, object]]] a2l_tags; Optional[Sequence[Mapping[str, object]]] mac_records; int address
out: Optional[str] symbol
func: read-only C-7-pure lookup over already-loaded A2L tags (`addr <= address < addr + max(1, byte_size)`) and MAC records (`rec.get("address") == address`), skipping non-dict or non-int entries defensively and returning the first matching symbol name (A2L first, then MAC) or `None`
examples: (T-6) `resolve_symbol_at_address([{"name": "CAL_A", "address": 0x10, "byte_size": 4}], [], 0x12) == "CAL_A"`
module: s19_app/tui/app/workspace_view.py

AddressDecoderBar
req: R-TB2.13, R-TB2.14
in: Optional[str] id = "ws_decoder_bar"
out: Horizontal widget holding Back button + decoder Static
func: 1-row `Horizontal` widget owning `_origin_screen: Optional[str]` and `_current_address: Optional[int]` (0 new `S19TuiApp` attributes); composes `Button("← Back", id="ws_decoder_back_button", compact=True, classes="hidden")` and `Static("", id="ws_decoder_text", markup=False)`; `set_origin(screen_key)` updates label (`"← Map"`, `"← A2L"`, `"← MAC"`, `"← Issues"`, etc.) with `btn.refresh(layout=True)` and toggles `.hidden`; `update_decode(mem_map, address, symbol=None)` repaints `#ws_decoder_text` via `format_byte_decoder_ribbon`; `on_button_pressed` stops `#ws_decoder_back_button` and posts `BackRequested(origin_screen)`; `on_resize` triggers `self.app.call_after_refresh(self.app._refresh_workspace_hex_for_viewport)` so Workspace hex adapts automatically on live terminal resizes without editing `navigation.py`
examples: (T-7) `bar.set_origin("map")` shows `#ws_decoder_back_button` labeled `"← Map"`, and pressing it posts `AddressDecoderBar.BackRequested("map")`
module: s19_app/tui/app/workspace_view.py

WorkspaceViewMixin.update_sections
req: R-TB2.12
in: S19TuiApp self; Optional[list[int]] precomputed_out_of_range = None
out: None
func: fixes line 286 to paint `content.append("✓ ", style=GREEN)` when `is_valid` is truthy and `content.append("✗ ", style=RED)` when `is_valid` is falsy (honoring `R-TUI-066.3`), and calls `self._ensure_workspace_focus()` after populating ranges so populated Workspace never stalls on `focus=None`
examples: (T-8) range with `is_valid=False` renders `"✗ "` in `RED` (`#fd8383`) beside its address; valid range keeps `"✓ "` in `GREEN` (`#54efae`)
module: s19_app/tui/app/workspace_view.py

WorkspaceViewMixin._ensure_workspace_focus
req: R-TB2.12
in: S19TuiApp self
out: None
func: when `self.screen_stack` has length `1` (no modal active), `getattr(self, "_active_screen_key", None) == "workspace"`, `self.current_file is not None`, and `self.focused is None`, synchronously focuses `#sections_list` (if mounted and `display` is True) else `#hex_scroll` via `self.screen.set_focus(...)` — never stealing focus from an already-focused widget, visible Find input, or modal (`test_b100_focus.py` safe)
examples: (T-9) after loading an S19 on Workspace with `focus=None`, `app.focused` lands deterministically on `#sections_list` (or `#hex_scroll`), never `None` and never an `Input`
module: s19_app/tui/app/workspace_view.py

WorkspaceViewMixin._record_nav_origin
req: R-TB2.14
in: S19TuiApp self; Optional[str] origin_screen
out: None
func: safely queries `AddressDecoderBar` (`#ws_decoder_bar`) and calls `bar.set_origin(origin_screen)` (guarded no-op when unmounted or mocked in unit tests)
examples: (T-10) `_record_nav_origin("map")` enables the `"← Map"` Back CTA; `_record_nav_origin(None)` hides it
module: s19_app/tui/app/workspace_view.py

WorkspaceViewMixin._update_address_decoder
req: R-TB2.14
in: S19TuiApp self; Optional[int] address
out: None
func: safely queries `#ws_decoder_bar`; when `self.current_file is None` or `not isinstance(address, int)`, calls `bar.update_decode({}, None, None)`; otherwise resolves the matching symbol via `resolve_symbol_at_address(a2l_tags, self.current_file.mac_records, address)` (reading `self._a2l_enriched_tags` or `(self.current_a2l_data or {}).get("tags")`) and calls `bar.update_decode(self.current_file.mem_map, address, symbol)`
examples: (T-11) focusing `0x00000010` with A2L tag `CAL_A` at `0x10` updates `#ws_decoder_text` with decoded bytes and `CAL_A`
module: s19_app/tui/app/workspace_view.py

WorkspaceViewMixin.on_memory_map_panel_open_in_hex_requested
req: R-TB2.14
in: S19TuiApp self; MemoryMapPanel.OpenInHexRequested message
out: None
func: calls `self._record_nav_origin("map")` before `self.action_show_screen("workspace")` and `self.update_hex_view(focus_address=message.focus_address)` so jumping from Memory Map lights up the `[ ← Map ]` Back breadcrumb on Workspace
examples: (T-12) emitting `MemoryMapPanel.OpenInHexRequested(0x1000)` switches to Workspace with `#ws_decoder_back_button` visible (`"← Map"`) and `#ws_decoder_text` decoded at `0x00001000`
module: s19_app/tui/app/workspace_view.py

WorkspaceViewMixin.on_address_decoder_bar_back_requested
req: R-TB2.14
in: S19TuiApp self; AddressDecoderBar.BackRequested event
out: None
func: clears the recorded origin via `self._record_nav_origin(None)` and navigates back via `self.action_show_screen(event.origin_screen)`
examples: (T-13) pressing `[ ← Map ]` returns `app._active_screen_key` to `"map"` and hides `#ws_decoder_back_button`
module: s19_app/tui/app/workspace_view.py

HexViewMixin._hex_target_stride
req: R-TB2.13
in: S19TuiApp self; str scroll_id
out: int stride
func: queries `scroll_id` (`#hex_scroll` or `#alt_hex_scroll`), computes `avail = max(1, cw - 2) if cw > 0 else 0` from `content_region.width`, and returns `adaptive_hex_bytes_per_row(avail)` (importing `adaptive_hex_bytes_per_row` from `...render.hexview`, already in `MEASURED_CONSUMERS`)
examples: (T-14) returns `8` at `120x34` (`#hex_scroll` interior < 82) and `16` at `250x40` (`>= 82`) or unmounted (`cw == 0`)
module: s19_app/tui/app/hex_view.py

HexViewMixin._refresh_workspace_hex_for_viewport
req: R-TB2.13
in: S19TuiApp self; int _retries = 5
out: None
func: mirrors Inc-1's debounce-safe `_refresh_mac_hex_for_viewport` guard for `"workspace"`: checks `scr_w != app_w` and reschedules bounded `set_timer(0.02, ...)` while Textual's resize debounce settles, inspects rendered line width in `#hex_view.content` to no-op cleanly when stride already matches, and calls `self.update_hex_view()` only when stride changed (preserving `_hex_window_start` and `_goto_focus_address`)
examples: (T-15) live terminal resize `120x34 -> 250x40 -> 120x34` on Workspace transitions `#hex_view` cleanly `49 -> 81 -> 49` cells without losing `_hex_window_start`
module: s19_app/tui/app/hex_view.py

HexViewMixin.update_hex_view
req: R-TB2.13, R-TB2.14
in: S19TuiApp self; Optional[int] focus_address = None
out: None
func: clears decoder & origin when `not self.current_file`; otherwise computes `stride = self._hex_target_stride("#hex_scroll")`, forwards `bytes_per_row=stride` into `deps.render_hex_view_text(...)`, and updates `#ws_decoder_bar` via `self._update_address_decoder(decoder_addr)` where `decoder_addr` is `focus_address` (if int) else `_goto_focus_address` (if int) else `rows[self._hex_window_start]` (if non-empty)
examples: (T-16) `update_hex_view(0x0010)` at `120x34` renders 49-cell 8-byte lines and decodes `0x00000010` in `#ws_decoder_bar`
module: s19_app/tui/app/hex_view.py

HexViewMixin.update_alt_hex_view
req: R-TB2.13
in: S19TuiApp self; Optional[int] focus_address = None; bool near_top = False; bool reset_scroll = False; Optional[int] start_row = None
out: None
func: computes `stride = self._hex_target_stride("#alt_hex_scroll")` and forwards `bytes_per_row=stride` into `deps.render_hex_view_text(...)` so A2L Explorer hex renders wrap-free 49-cell 8-byte lines below 82 interior cols and 81-cell 16-byte lines on wide desktops
examples: (T-17) A2L hex pane at `120x34` renders 49-cell 8-byte rows with zero wrapping
module: s19_app/tui/app/hex_view.py

workspace_compact_and_decoder_css
req: R-TB2.11, R-TB2.12, R-TB2.14
in: Workspace, A2L hex, and MAC toolbar/decoder/focus widgets in `s19_app/tui/styles.tcss` (Batch 2 tail only, zero baseline edits, zero raw hexes)
out: Calm Dark token CSS rules
func: appends rules under the Batch 2 tail using strictly valid `CALM_DARK_THEME` `$` tokens: (1) `#hex_controls, #alt_hex_controls, #mac_hex_controls { height: 1; padding-bottom: 0; }`, compact button margins/min-width (`min-width: 0; padding: 0 1; margin-left: 1;`), input `min-width: 8;`, and `#hex_title, #alt_hex_title, #mac_hex_title { display: none; }`; (2) `#ws_decoder_bar { layout: horizontal; width: 100%; height: 1; background: $odd-row; padding: 0 1; }`, `#ws_decoder_back_button { min-width: 0; padding: 0 1; margin-right: 1; background: $btn-surface; color: $accent-calm; }`, `#ws_decoder_back_button:focus { background: $accent-calm; color: $bg-base; text-style: bold underline; }`, `#ws_decoder_text { width: 1fr; height: 1; overflow: hidden; text-wrap: nowrap; text-overflow: ellipsis; }`; (3) `#a2l_scroll:focus { border-left: thick $accent-calm; background: $odd-row; }` so narrow empty Workspace `#a2l_scroll` passes `FOC-02` cleanly
examples: (T-18) all three hex control bars measure `height == 1`, `#ws_decoder_bar.region.height == 1`, and `#a2l_scroll:focus` shows a thick `$accent-calm` left border
module: s19_app/tui/styles.tcss
