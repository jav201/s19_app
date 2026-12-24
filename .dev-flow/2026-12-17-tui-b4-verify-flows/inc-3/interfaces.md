# Shared Interfaces — Batch 4, Increment 3 (US-TB4-3)

## 1. `s19_app/render/hexview.py`
- `HEX_WIDTH_NARROW: int = 4` — 4-byte hex+ASCII row width (`33` cells: `"> 0xXXXXXXXX  AA BB CC DD  |....|"`).
- `HEX_8_MIN_INTERIOR_COLS: int = 50` — minimum interior column width for wrap-free 8-byte hex rows (`49` cells + 1-col margin).
- `adaptive_peek_bytes_per_row(interior_width: Optional[int]) -> int`:
  - `type(interior_width) is not int or interior_width <= 0` -> `HEX_WIDTH_COMPACT` (`8`, safe headless fallback — intentionally narrower than `adaptive_hex_bytes_per_row(<=0) == 16` because peek panes sit beside a 2fr list)
  - `0 < interior_width < HEX_8_MIN_INTERIOR_COLS` (`< 50`) -> `HEX_WIDTH_NARROW` (`4`)
  - `HEX_8_MIN_INTERIOR_COLS <= interior_width < HEX_16_MIN_INTERIOR_COLS` (`50..81`) -> `HEX_WIDTH_COMPACT` (`8`)
  - `interior_width >= HEX_16_MIN_INTERIOR_COLS` (`>= 82`) -> `HEX_WIDTH` (`16`)
- `adaptive_hex_bytes_per_row(interior_width: int) -> int` stays **100% unchanged** (`8` / `16` contract pinned by Batch 2).
- `render_hex_view_text(..., bytes_per_row: int = HEX_WIDTH)` splits 16-byte rows into `chunk_width = bytes_per_row` sub-rows whenever `bytes_per_row in (HEX_WIDTH_NARROW, HEX_WIDTH_COMPACT)` (retaining empty-slice fallback and `focus_row_marker_address` matching).

## 2. `s19_app/tui/checks_view.py`
- `_valid_address(value: object) -> Optional[int]` — single SR2-1 validator: returns `value` iff `type(value) is int and 0 <= value <= 0xFFFFFFFF`, else `None`.
- `GroupedChecksPanel.JumpToAddressRequested(Message)`:
  - `self.address: int` (validated 32-bit unsigned int emitted only on focused, visible `CheckRow` with no covering modal).
- `GroupedChecksPanel.OpenScreenRequested(Message)`:
  - `self.screen_key: str` (`"check_editor"` or `"patch"`, emitted on no-run CTA button press).
- `GroupedChecksPanel.PeekRefreshRequested(Message)`:
  - `self.address: Optional[int]` (emitted via `call_after_refresh` on resize, layout class toggle, or compact `i` toggle).
- `GroupedChecksPanel.sync_layout_regime() -> bool` — toggles `.checks-wide` (`>= 160`) and clears `.checks-peek-open` outside `.width-compact` on `#checks_columns`, returning whether classes changed; guarded for standalone `_ChecksHarness` mounts.
- `GroupedChecksPanel._selected_address: Optional[int]` and `_last_layout_sig: tuple[int, int]` — widget-owned state (keeps `0` new `S19TuiApp` `self.*` attrs!).
- Presentational purity (C-7): `checks_view.py` imports ZERO engine/service modules, performs ZERO file I/O, and routes all file-derived strings through `safe_text` (C-17).

## 3. `s19_app/tui/app/issues_checks.py` (Consumer of Inc-2 `ChangeService.checks_view_*`)
- `update_checks_view()` consumes `self._change_service.checks_view_is_current()`, `checks_view_display_rows()`, and `checks_view_aggregates()`.
- `_update_checks_hex_pane(address)` sizes `context_rows` to `pane.content_size.height` and `stride` (`rows_per_16 = max(1, 16 // stride)`) so the `"> "` focus marker always sits inside the visible interior lines, and applies `no_wrap=True, overflow="crop"` on the rendered `Text`.
- `_refresh_checks_hex_for_viewport(_hops: int = 1)` re-hops once via `call_after_refresh` when `sync_layout_regime()` toggles `.checks-wide` so `200x44` settles to `83` interior cols (`16B/row`).
- `on_grouped_checks_panel_jump_to_address_requested` enforces modal/hidden/`_valid_address` guards, records `_record_nav_origin("checks")`, switches to `"workspace"`, and calls `update_hex_view(focus_address=addr)`.
- `on_grouped_checks_panel_open_screen_requested` enforces modal/hidden guards and closed allowlist `("check_editor", "patch")` before `action_show_screen(event.screen_key)`.
- `0` new attributes on `S19TuiApp` (`IssuesChecksMixin`).
