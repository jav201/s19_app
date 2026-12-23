# TUI Design 0.8.0 Batch 4, increment 3 graph

The prototype is this graph only, written against commit `193d0ef4f` and revised after dual-family E3 design & security review (`gemini-4-neon` `3972c49b` + `claude-sonnet-5-5`, folding all BLOCKER/MAJOR/MINOR findings F-1..F-12 before implementation). Exactly four source files are touched (`<= 4` budget): `s19_app/render/hexview.py`, `s19_app/tui/checks_view.py`, `s19_app/tui/app/issues_checks.py`, and `s19_app/tui/styles.tcss`. Zero frozen core engines are modified, `adaptive_hex_bytes_per_row` (Batch 2 contract) stays untouched, `S19TuiApp.BINDINGS == 42` stays intact, and `0` new `S19TuiApp` `self.*` attributes are added (widget-owned selection and resize-signature state live on `GroupedChecksPanel`).

Measured live Checks View geometry & height budget across `80x24`, `104x30`, `120x34`, `200x44`:
- `80x24` (`#workspace_body.width-compact`, `cols = 80x19`): `#checks_hex_pane` hidden by default so `#checks_grouped` fills `78` interior cols; pressing `i` toggles `.checks-peek-open` on `#checks_columns`, switching `#checks_columns` to vertical layout with `#checks_hex_pane` `min-width: 0; width: 100%; height: 9;` (`78` interior cols -> `8B` = `49` cols, `7` interior rows -> `context_rows = 1`, `>` marker centered & visible inside `7` rows, `0` wraps) and `#checks_grouped` `height: 1fr` (`10` rows).
- `104x30` (`#workspace_body.width-narrow`, not compact, `cols = 104x25`): horizontal split with `#checks_hex_pane` `min-width: 37` (`35` interior cols >= `33` cols for `4B` rows, `23` interior rows -> `context_rows = 2`, `>` marker centered & visible inside `23` rows, `0` wraps) and `#checks_grouped` `65` interior cols.
- `120x34` (desktop `120..159`, `cols = 120x29`): horizontal split with `#checks_hex_pane` `min-width: 53` (`51` interior cols >= `49` cols for `8B` rows, `27` interior rows -> `context_rows = 6`, `>` marker centered & visible, `0` wraps) and `#checks_grouped` `65` interior cols.
- `200x44` (`.checks-wide` on `#checks_columns` at `cols >= 160`, `cols = 200x39`): horizontal split with `#checks_hex_pane` `width: 85` (`83` interior cols >= `82` for `16B` = `81` cols, `37` interior rows -> `context_rows = 6`, `>` marker centered & visible, `0` wraps) and `#checks_grouped` `113` interior cols.

Post-layout settling, CSS ownership & wrap safety net (F-2, F-3, F-4):
- All three Checks layout classes (`.checks-pane-collapsed`, `.checks-peek-open`, `.checks-wide`) live exclusively on `#checks_columns`.
- `sync_layout_regime() -> bool` returns `True` iff `.checks-wide` or `.checks-peek-open` changed, clears `.checks-peek-open` whenever `#workspace_body` is not `.width-compact`, and guards every DOM query for bare `_ChecksHarness` mounts (F-9).
- `GroupedChecksPanel.on_resize` compares `(cols_w, pane_inner_w)` (not `cols_w` alone) and dispatches `PeekRefreshRequested` via `call_after_refresh` whenever classes toggled or dimensions changed; `_refresh_checks_hex_for_viewport` re-hops one `call_after_refresh` when `sync_layout_regime()` toggled a class so `200x44` ALWAYS measures the settled `83`-col interior (`16B/row`) and never stays stale at `8B/row`.
- `_update_checks_hex_pane` builds rendered Rich `Text` with `no_wrap=True, overflow="crop"` as a defense-in-depth safety net in addition to the wrap-free `4B`/`8B`/`16B` geometry.

## Nodes

adaptive_peek_bytes_per_row
req: R-TB4.10
in: Optional[int] interior_width
out: int
func: validates `type(interior_width) is int`; selects wrap-free peek hex stride (`4` for `0 < interior_width < 50`, `8` for `50 <= interior_width < 82` or non-positive/non-int headless fallback, `16` for `interior_width >= 82`) while leaving `adaptive_hex_bytes_per_row` untouched
examples: (T-1) `33 -> 4`, `49 -> 4`, `50 -> 8`, `81 -> 8`, `82 -> 16`, `0 -> 8`, `-1 -> 8`, `None -> 8`, `True -> 8`
module: s19_app/render/hexview.py

render_hex_view_text
req: R-TB4.10
in: Dict[int, int] mem_map; Optional[int] focus_address; Optional[List[int]] row_bases; Optional[Tuple[int, int]] highlight; int bytes_per_row
out: Text
func: splits 16-byte rows into `chunk_width = bytes_per_row` sub-rows whenever `bytes_per_row in (HEX_WIDTH_NARROW, HEX_WIDTH_COMPACT)` (4B -> 33 cells, 8B -> 49 cells, 16B -> 81 cells) preserving `focus_row_marker_address`, MAC highlights, and empty-slice fallback
examples: (T-2) `bytes_per_row=4` with `focus_row_marker_address=0x102` emits `"> 0x00000100  ..."` at 33 cells with 0 lines over 33 cells; `0x106` marks `"> 0x00000104  ..."`
module: s19_app/render/hexview.py

_valid_address
req: R-TB4.10, R-TB4.12
in: object value
out: Optional[int]
func: single source of truth for Checks address validation — returns `value` iff `type(value) is int and 0 <= value <= 0xFFFFFFFF`, else `None` (rejecting `bool`, negatives, >32-bit overflow ints, floats, strings, `None`)
examples: (T-3) `_valid_address(0x102) == 0x102`; `_valid_address(0) == 0`; `_valid_address(0xFFFFFFFF) == 0xFFFFFFFF`; `True`, `False`, `-1`, `2**32`, `"1"`, `1.0`, `None` all return `None`
module: s19_app/tui/checks_view.py

CheckRow.__init__
req: R-TB4.10, R-TB4.12
in: CheckDisplayRow row
out: None
func: stores `self.row = row`, validates `self.address = _valid_address(row.address)`, sets `self._sev_class = row.css_class`, and initializes horizontal row with `check-row {sev}` classes
examples: (T-4) `CheckRow` with `address=True` or `-1` sets `self.address is None`; valid `0x102` preserves `0x102`
module: s19_app/tui/checks_view.py

CheckRow.on_click
req: R-TB4.10
in: none
out: None
func: checks `was_focused = self.has_focus`, calls `self.focus()`, and posts `Selected(self.address)` directly only when `was_focused` was already True (otherwise `on_focus` fires once on focus acquisition, avoiding duplicate renders)
examples: (T-5) clicking an unfocused row posts `Selected` once via `on_focus`; clicking an already-focused row still posts `Selected` once
module: s19_app/tui/checks_view.py

CheckRow.on_focus
req: R-TB4.10
in: none
out: None
func: updates parent `GroupedChecksPanel._selected_address = _valid_address(self.address)` and posts `CheckRow.Selected(self.address)` so keyboard traversal updates `#checks_hex_pane` live without ever triggering a jump
examples: (T-6) focusing `CheckRow(address=0x102)` sets parent `_selected_address == 0x102` and posts `Selected(0x102)`
module: s19_app/tui/checks_view.py

CheckRow.on_key
req: R-TB4.10, R-TB4.12
in: Key event
out: None
func: guards visibility and no covering modal (`self.app.screen is self.screen` and all ancestors visible/unhidden); on `enter` stops event and posts `Selected(self.address)`; on `up`/`down`/`j`/`k` unconditionally calls `event.prevent_default()` and `event.stop()` even at bounds or 1-row runs and moves focus across `[c for c in self.parent.children if isinstance(c, CheckRow)]` with `scroll_visible()`; on `g` when `self.has_focus` stops event and posts `GroupedChecksPanel.JumpToAddressRequested(addr)` only if `addr = _valid_address(self.address)` is not `None` (never intercepting blurred/hidden/modal `g`)
examples: (T-7) pressing `j` moves focus to next `CheckRow`; pressing `k` on row 0 or 1-row run stops event without opening Legend; pressing `g` on focused visible row at `0x102` posts `JumpToAddressRequested(0x102)`; pressing `g` on focused unaddressed row stops event without jumping; pressing `g` while hidden or behind modal is ignored
module: s19_app/tui/checks_view.py

GroupedChecksPanel.JumpToAddressRequested
req: R-TB4.12
in: int address
out: Message
func: presentational Textual message carrying the active check row's validated 32-bit unsigned integer address for Workspace hex jump
examples: (T-8) `GroupedChecksPanel.JumpToAddressRequested(0x102).address == 0x102`
module: s19_app/tui/checks_view.py

GroupedChecksPanel.OpenScreenRequested
req: R-TB4.11
in: str screen_key
out: Message
func: presentational Textual message carrying the chosen no-run CTA screen key (`"check_editor"` or `"patch"`)
examples: (T-9) `GroupedChecksPanel.OpenScreenRequested("check_editor").screen_key == "check_editor"`
module: s19_app/tui/checks_view.py

GroupedChecksPanel.PeekRefreshRequested
req: R-TB4.10
in: Optional[int] address
out: Message
func: presentational Textual message requesting `#checks_hex_pane` re-render for `address` after viewport resize, layout settle, or compact `i`-key toggle
examples: (T-10) `GroupedChecksPanel.PeekRefreshRequested(0x102).address == 0x102`
module: s19_app/tui/checks_view.py

GroupedChecksPanel.render_groups
req: R-TB4.9, R-TB4.11
in: Sequence[CheckDisplayRow] rows; Optional[Mapping[str, int]] group_counts
out: None
func: clears children, tracks `has_first_row = False` latch so `_selected_address` records the first rendered row's `_valid_address(row.address)` (staying `None` if row 1 is unaddressed rather than falling through to row 2), and mounts `CheckGroupHeader` + `CheckRow` widgets in fail->uncheckable->pass order capped at `_CHECK_DISPLAY_MAX` using `safe_text`
examples: (T-11) 4-row asymmetric run mounts 3 headers + 4 rows with `_selected_address` equal to the first fail row's address; empty list mounts `.checks-empty-note` and sets `_selected_address = None`; unaddressed first row sets `_selected_address = None`
module: s19_app/tui/checks_view.py

GroupedChecksPanel.render_no_run
req: R-TB4.11
in: none
out: None
func: clears children and `_selected_address = None`, mounts exactly one `.checks-no-run-note` Static (`NO_RUN_TEXT`), one author-constant hint Static (`.checks-no-run-hint`), and a `.checks-no-run-actions` Horizontal with two focusable class-keyed Buttons (`Open Check Editor (=)` `.checks-cta-check-editor`, `Patch Editor (6)` `.checks-cta-patch`) without fixed widget IDs
examples: (T-12) `render_no_run()` yields `len(query(".checks-no-run-note")) == 1`, `len(query(".checks-empty-note")) == 0`, and 2 focusable CTA buttons
module: s19_app/tui/checks_view.py

GroupedChecksPanel.on_key
req: R-TB4.10
in: Key event
out: None
func: guards visibility and no covering modal; when `CheckRow` children exist, `down`/`j` focuses first `CheckRow` and `up`/`k` focuses last/first `CheckRow` with `event.prevent_default()` and `event.stop()` (leaving `k` unhandled when 0 rows exist so Legend still works on no-run); on `i` when `#workspace_body` is `.width-compact` and `#checks_columns` is not `.checks-pane-collapsed`, toggles `.checks-peek-open` on `#checks_columns`, calls `event.stop()`, and dispatches `PeekRefreshRequested(self._selected_address)` via `self.call_after_refresh`
examples: (T-13) pressing `j` or `k` right after `9` on a populated run focuses a `CheckRow` without opening Legend; pressing `i` at `80x24` with a populated run toggles `.checks-peek-open` and schedules `PeekRefreshRequested`; pressing `i` on no-run, desktop width, or under a modal is a no-op
module: s19_app/tui/checks_view.py

GroupedChecksPanel.on_button_pressed
req: R-TB4.11
in: Button.Pressed event
out: None
func: routes `.checks-cta-check-editor` to `OpenScreenRequested("check_editor")` and `.checks-cta-patch` to `OpenScreenRequested("patch")`, stopping the button event
examples: (T-14) pressing `.checks-cta-check-editor` stops event and posts `OpenScreenRequested("check_editor")`
module: s19_app/tui/checks_view.py

GroupedChecksPanel.on_resize
req: R-TB4.10
in: Resize event
out: None
func: calls `changed = sync_layout_regime()`; reads `(cols_w, pane_inner_w)` safely (no-op on standalone `_ChecksHarness` mounts); when `changed` or `(cols_w, pane_inner_w)` differs from `_last_layout_sig` and mounted `CheckRow`s exist, updates `_last_layout_sig` and schedules `self.call_after_refresh(self.post_message, self.PeekRefreshRequested(self._selected_address))`
examples: (T-15) resizing `104x30 -> 200x44` or settling `.checks-wide` (`pane_inner_w` `64 -> 83`) triggers `PeekRefreshRequested` so `200x44` renders `16B/row`
module: s19_app/tui/checks_view.py

GroupedChecksPanel.sync_layout_regime
req: R-TB4.10
in: none
out: bool
func: safely queries `#checks_columns` and `#workspace_body` (returning `False` on `NoMatches`/headless); toggles `.checks-wide` (`cols_w >= 160`) on `#checks_columns`, clears `.checks-peek-open` whenever `#workspace_body` is not `.width-compact`, updates `#checks_grouped.border_subtitle` (`"i: peek · g: hex"` when compact with rows, else `"grouped"`), and returns `True` iff `.checks-wide` or `.checks-peek-open` changed
examples: (T-16) at `200x44` sets `.checks-wide` and returns `True` on change; resizing `80x24 -> 104x30` clears `.checks-peek-open`; standalone `_ChecksHarness` mount returns `False` without raising
module: s19_app/tui/checks_view.py

IssuesChecksMixin.update_checks_view
req: R-TB4.9, R-TB4.11
in: none
out: None
func: reads `checks_view_is_current()`, `checks_view_display_rows()`, and `checks_view_aggregates()` from `_change_service`; when not current or zero rows, mounts `render_no_run()` / `render_groups([])`, adds `.checks-pane-collapsed` and removes `.checks-peek-open` on `#checks_columns`, clears `#checks_hex_pane` text and `border_subtitle`; on non-empty run removes `.checks-pane-collapsed` and `.checks-peek-open`, mounts grouped rows, calls `panel.sync_layout_regime()`, renders initial peek for `panel._selected_address`, and schedules `self.call_after_refresh(self._refresh_checks_hex_for_viewport)`; always updates `#checks_aggregate_strip` (guarded for headless fakes)
examples: (T-17) after Check Editor Validate, `update_checks_view()` mounts rows and updates `#checks_aggregate_strip`; with no run or Patch undo, mounts `.checks-no-run-note` + CTAs, adds `.checks-pane-collapsed`, clears `.checks-peek-open`, and clears `#checks_hex_pane`
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin.on_check_row_selected
req: R-TB4.10
in: CheckRow.Selected event
out: None
func: validates `addr = _valid_address(event.address)` and calls `_update_checks_hex_pane(addr)` (keeping panel `_selected_address` single-written by panel/row focus)
examples: (T-18) `CheckRow.Selected(0x102)` refreshes `#checks_hex_pane` around `0x102`; `Selected(True)` or `Selected(-5)` renders `"(check has no address)"`
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin._update_checks_hex_pane
req: R-TB4.10
in: Optional[int] address
out: None
func: validates `addr = _valid_address(address)`; on `None` or no `current_file`, clears `pane.border_subtitle = ""` and updates `"(check has no address)"`; otherwise measures `inner_w = pane.content_size.width` (fallback `max(0, pane.size.width - 2)`), selects `stride = adaptive_peek_bytes_per_row(inner_w)`, computes height-bounded `context_rows` from `pane.content_size.height` (`rows_per_16 = max(1, 16 // stride)`, `max(0, min(6, ((inner_h - 1) // 2) // rows_per_16))` when `inner_h > 0` else `max(1, 6 // rows_per_16)`), builds `row_bases`, sets `pane.border_subtitle = f"{stride}B/row"`, renders `deps.render_hex_view_text(..., focus_row_marker_address=addr, bytes_per_row=stride)` with `no_wrap=True, overflow="crop"`, and updates `pane`
examples: (T-19) `0x102` renders `4B` at `104x30`, `8B` at `120x34` and `80x24` stacked, `16B` at `200x44`, all with `"> "` inside visible `inner_h` lines and 0 wrapped lines; `None` renders `"(check has no address)"` with empty subtitle
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin._refresh_checks_hex_for_viewport
req: R-TB4.10
in: int _hops
out: None
func: post-refresh callback verifying Checks run is current with non-empty rows; calls `changed = panel.sync_layout_regime()`; if `changed` and `_hops > 0`, schedules one more `call_after_refresh(self._refresh_checks_hex_for_viewport, _hops - 1)` so CSS class width settles before measuring; then calls `_update_checks_hex_pane(panel._selected_address)`
examples: (T-20) entering Checks at `200x44` toggles `.checks-wide`, re-hops one refresh, measures `inner_w == 83`, and renders `16B/row`
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin.on_grouped_checks_panel_jump_to_address_requested
req: R-TB4.12
in: GroupedChecksPanel.JumpToAddressRequested event
out: None
func: stops event; enforces app-side defense-in-depth modal (`len(self.screen_stack) > 1`) and hidden (`#screen_checks.has_class("hidden")`) guards; refuses when `self.current_file is None` (setting status) or `_valid_address(event.address) is None`; records `_record_nav_origin("checks")`, calls `action_show_screen("workspace")`, and calls `update_hex_view(focus_address=addr)`
examples: (T-21) `JumpToAddressRequested(0x102)` with image loaded switches to Workspace focused on `0x102` with `Back: Checks` breadcrumb; `True`, `-1`, `2**32`, hidden screen, or active modal is ignored
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin.on_grouped_checks_panel_open_screen_requested
req: R-TB4.11
in: GroupedChecksPanel.OpenScreenRequested event
out: None
func: stops event; guards modal (`len(self.screen_stack) > 1`) and hidden (`#screen_checks.has_class("hidden")`); calls `action_show_screen(event.screen_key)` only when `event.screen_key in ("check_editor", "patch")`
examples: (T-22) `"check_editor"` opens Check Editor; `"patch"` opens Patch Editor; `"workspace"` or hidden/modal dispatch is ignored
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin.on_grouped_checks_panel_peek_refresh_requested
req: R-TB4.10
in: GroupedChecksPanel.PeekRefreshRequested event
out: None
func: stops event; verifies `checks_view_is_current()` and non-empty `checks_view_display_rows()` and `#checks_columns` not `.checks-pane-collapsed`, then calls `_update_checks_hex_pane(event.address)`
examples: (T-23) `PeekRefreshRequested(0x102)` updates `#checks_hex_pane` at current interior width on populated run; no-op on 0-row or collapsed run
module: s19_app/tui/app/issues_checks.py

b4_checks_view_responsive_css
req: R-TB4.10, R-TB4.11
in: styles.tcss append-only rules
out: CSS rules
func: hides `#checks_hex_pane` under `#checks_columns.checks-pane-collapsed` and by default under `#workspace_body.width-compact #checks_columns`; under `#workspace_body.width-compact #checks_columns.checks-peek-open` stacks vertically with `#checks_hex_pane { display: block; min-width: 0; width: 100%; height: 9; }`; overrides `#workspace_body.width-compact #checks_columns.checks-peek-open.checks-pane-collapsed #checks_hex_pane { display: none; }` (`(3, 3, 0)`); sets `#checks_hex_pane` `min-width: 53; border-subtitle-color: $text-muted;`, `#workspace_body.width-narrow #checks_hex_pane { min-width: 37; }`, and `#checks_columns.checks-wide #checks_hex_pane { width: 85; }`; upgrades `.check-row:focus` (`background: $odd-row; text-style: bold underline;`) and styles `.checks-no-run-hint`, `.checks-no-run-actions { height: auto; width: 100%; }`, `.checks-cta-btn` using Calm Dark tokens only
examples: (T-24) zero raw hex literals in Batch 4 CSS; `tui_lint --strict` reports 0 errors 0 warnings
module: s19_app/tui/styles.tcss
