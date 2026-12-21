# Shared Interfaces — Variant F Increment 2

## `s19_app/tui/screens_directionb/patch_editor/layout.py`

### `LayoutMixin.compose(self) -> ComposeResult`
- Wraps `#patch_sheet_win` and `#patch_inspector` inside `Container(id="patch_workspace_split")` so default `Patch script` vertical stacking (`layout: vertical; height: 1fr;`) preserves top-to-bottom `REGION_IDS` (`patch_identity_ribbon`, `patch_filter_row`, `patch_sheet_win`, `patch_inspector`, `patch_doc_file_row`, `patch_doc_controls`, `patch_legend`) and `height == 6` on `#patch_inspector` at `h >= 30`.
- Inside `#patch_inspector`, yields `Static("", id="patch_drawer_breadcrumb", markup=False)` directly before `#patch_tabs` (`display: none` by default; `display: block` when `-drawer-open` or `-overlay-open`).
- Preserves ALL existing widget IDs and direct parent contracts:
  - `#patch_history_strip`, `#patch_history_controls`, `#patch_execute_row`, `#patch_paste_controls` remain direct children of `#patch_win_json` (in exact order `#patch_history_strip` before `#patch_history_controls`).
  - `#patch_scope_line` remains a direct child of `#patch_execute_row`.
  - `#patch_inspector.border_title` remains `"LANDS IN"` across all four tabs.

## `s19_app/tui/screens_directionb/patch_editor/panel.py`

### `PatchEditorPanel.compose(self) -> ComposeResult`
- Preserves `LayoutMixin.compose()`'s `#patch_workspace_split` wrapper and injects `#patch_top_bar` / `#patch_lifecycle_stepper`, `#patch_funnel_pane` inside `#patch_sheet_switcher`, and `#patch_ledger_jump_button` / `#patch_ledger_delete_button` / `#patch_whole_bytes_button` / `#patch_funnel_button` inside `#patch_tabs` without breaking `#patch_workspace_split` nesting.
  - Note: Because `super().compose()` yields `Container(id="patch_workspace_split")` (yielding `#patch_sheet_win` and `#patch_inspector` via nested `with` context blocks), `PatchEditorPanel.compose()` must inspect nested composition or compose cleanly via helper methods so `#patch_funnel_pane` lands inside `#patch_sheet_switcher` and the four action buttons land inside `#patch_tabs` while `#patch_sheet_win` and `#patch_inspector` sit inside `#patch_workspace_split`!
  - Cleanest seam (zero monkey-patching): `LayoutMixin` defines overridable hooks `_compose_extra_sheet_panes(self) -> ComposeResult` (empty by default, overridden in `PatchEditorPanel` to yield `FunnelPane(id="patch_funnel_pane")`) and `_compose_extra_tab_buttons(self) -> ComposeResult` (empty by default, overridden in `PatchEditorPanel` to yield Jump, Unstage, Whole Bytes, Funnel). Then `PatchEditorPanel.compose()` simply wraps `patch_identity_ribbon` in `#patch_top_bar` and yields `#patch_workspace_split` intact!

### `PatchEditorPanel._is_workbench_drawer_or_overlay_open(self) -> bool`
- Returns `True` when mounted and `#patch_tab_switcher.current != "patch_win_script"`.

### `PatchEditorPanel._sync_workbench_layout(self) -> None`
- Single deterministic responsive layout controller called from `_show_tab`, `_sync_responsive_chrome`, `on_mount`, and `refresh_entries` (when mounted).
- Reads live viewport width `w` and height `h` from `self.app.size` when attached (falling back to `self.content_region.width` / `self.content_region.height`).
- Computes active pane from `#patch_tab_switcher.current`:
  - `is_non_script = current in ("patch_pane_inspector", "patch_win_json", "patch_win_checks")`.
  - `drawer_open = is_non_script and w >= 120`.
  - `drawer_wide = drawer_open and w >= 160`.
  - `overlay_open = is_non_script and 0 < w < 120`.
  - `compact_tray = (not is_non_script) and 0 < h < 30`.
- Applies CSS state classes (NEVER sets inline width on `#v2_right_pane` or `#v2_left_col`, honoring `inc-1`'s `1fr` + `display: none` handoff contract):
  - `#patch_workspace_split`: `-drawer-open` (`drawer_open`), `-drawer-wide` (`drawer_wide`).
  - `#patch_editor_panel` (`self`): `-overlay-open` (`overlay_open`), `-compact-tray` (`compact_tray`).
- Syncs `#patch_drawer_breadcrumb` literal `Text` (`markup=False`):
  - Active view name: `INSPECTOR` / `LIVE JSON` / `CHECKS`.
  - Optional active A2L row context: reads selected row from `self._sheet._row()`, scrubs `row.name` via `_matrix_scrub(raw_name, max_cells=40)` and formats `0xADDR` (when int).
  - Drawer (`w >= 120`): `"← Close Drawer (Esc)  │  <sym> · <VIEW>"` (or `"← Close Drawer (Esc)  │  <VIEW>"`).
  - Overlay (`w < 120`): `"← Back to Staging Sheet (Esc)  │  <VIEW>"` (shortened cleanly at `w < 92` to `"← Sheet (Esc) │ <VIEW>"`).
- Syncs narrow-drawer tab & JSON button labels (`drawer_compact = drawer_open and w < 150`):
  - Inside `-drawer-open`, CSS hides `#patch_ledger_jump_button` and `#patch_ledger_delete_button` (disabled on non-script tabs anyway).
  - When `drawer_compact` is True: `#patch_tabs` uses compact labels (`Script`, `Insp`, `JSON`, `Chk`, `Bytes`, `Funnel`), and JSON controls use compact labels (`Validate` on `#patch_json_validate_refresh_button`, `Parse` on `#patch_paste_parse_button`); restores full shipped labels (`Patch script`, `Inspector`, `JSON`, `Checks`, `Validate & Refresh`, `Parse pasted`) when not in compact drawer mode (keeping `Whole Bytes` / `Funnel` delegated to `_sync_whole_bytes_button` / `_sync_funnel_button`).
- Refreshes `#patch_doc_tally` (compact 1-line when `0 < h < 30`, standard multi-line when `h >= 30`) and schedules `self.call_after_refresh(self._apply_layout)` + `self.call_after_refresh(self._render_before_after_card)` whenever drawer/overlay state changed so `BeforeAfterCard` immediately adapts to `#patch_inspector`'s new width.

### `Escape` & Click Return Seam (`check_action`, `action_close_raw_target_if_open`, `on_click`)
- `check_action`: enables `close_raw_target_if_open` when `self._is_panel_active() and (self._funnel_studio_open or self._raw_target_active() or self._is_workbench_drawer_or_overlay_open())`.
- `action_close_raw_target_if_open`: preserves exact priority:
  1. Close `FunnelPane` if `_funnel_studio_open`.
  2. Close `RawTargetPane` if `_raw_target_active()`.
  3. Otherwise, if `_is_workbench_drawer_or_overlay_open()`, call `self._show_tab("patch_tab_script")` and schedule `self.call_after_refresh(self._focus_sheet_body_or_panel)`.
- `on_click`: if click target is `#patch_drawer_breadcrumb` and `_is_workbench_drawer_or_overlay_open()`, calls `self._show_tab("patch_tab_script")` and rehomes focus onto `#patch_sheet_body` (or panel).

## `s19_app/tui/screens_directionb/patch_editor/entries.py`

### `EntriesMixin._live_strip_bytes(self) -> int`
- Reads live `#patch_inspector.content_region.width` when mounted and `> 0`, derives the largest `k in STRIP_ROW_BYTES` with `3 * k + 8 <= insp_w - 3` (matching `patch_layout`'s exact formula), falling back to `self._widths().strip_bytes` before first measure.

### `EntriesMixin._render_before_after_card(self, index: Optional[int] = None) -> None`
- Uses `per_row = self._live_strip_bytes()` so switching into a 120-column right drawer (`~54` cols -> `8` bytes/row) or back to a wide pane (`16` bytes/row) paints non-wrapping hex rows on the very first render.

### `EntriesMixin._refresh_doc_tally(self) -> None`
- Updates `#patch_doc_tally`: when attached and `0 < app.size.height < 30`, renders a compact 1-line summary (`DOCUMENT  N entries · I inside · F faults` with `no_wrap=True, overflow="ellipsis"`) so `#patch_pane_inspector` has `max_scroll_y == 0` at `80x24`; otherwise renders the full 4-line `self._tally_text()`.

## `s19_app/tui/styles.tcss` (append-only after line 6339, Calm Dark `$tokens` only)
- Keeps existing `#patch_editor_panel #patch_inspector.-expanded { height: 13; }` at line 5524 untouched (`R-BD.8` append-only law).
- Appends higher-specificity Variant F `inc-2` rules for:
  - `#patch_editor_panel #patch_workspace_split` (`height: 1fr; width: 100%; layout: vertical;`)
  - `#patch_editor_panel #patch_workspace_split.-drawer-open` (`layout: horizontal;`, `#patch_sheet_win { width: 52%; height: 1fr; min-height: 10; }`, `#patch_inspector` / `#patch_inspector.-expanded { width: 48%; height: 1fr; max-height: 100%; margin-left: 1; border: round $accent-calm; }`, `StagingSheet > #v2_right_pane { display: none; }`)
  - `#patch_editor_panel #patch_workspace_split.-drawer-wide` (`#patch_sheet_win { width: 56%; }`, `#patch_inspector` / `#patch_inspector.-expanded { width: 44%; }`)
  - `#patch_editor_panel.-overlay-open` (`#patch_sheet_win { display: none; }`, `#patch_inspector` / `#patch_inspector.-expanded { height: 1fr; max-height: 100%; border: round $accent-calm; }`)
  - `#patch_editor_panel.-compact-tray` (`#patch_inspector { height: 3; min-height: 3; max-height: 3; }`, `#patch_tab_switcher { display: none; }`)
  - `#patch_drawer_breadcrumb` (`display: none; height: 1; background: $odd-row; padding: 0 1; color: $accent-calm; text-style: bold; text-wrap: nowrap;`; `display: block;` when `-drawer-open` or `-overlay-open`)
  - `#patch_workspace_split.-drawer-open #patch_ledger_jump_button`, `#patch_ledger_delete_button { display: none; }` and compact tab padding when `-drawer-compact`
  - Compact Inspector spacing (`#patch_editor_panel #patch_doc_entry_inputs { height: 3; margin-top: 0; }`, `.pe-row { margin-bottom: 0; }`, `#patch_doc_entry_buttons`, `#patch_param_use_row`, `#patch_doc_tally { margin-top: 0; }`)
  - Full-height `#patch_json_view` inside `-drawer-open` / `-overlay-open` (`height: 1fr; min-height: 4;`) + compact 1-row horizontal `#patch_execute_row` (`layout: horizontal; height: 1;`, `#patch_editor_panel #patch_execute_row > .patch-field-label { display: none; }`) keeping `#patch_json_stamp`, `#patch_json_verdict`, `#patch_history_strip`, and `#patch_scope_line` displayed.
