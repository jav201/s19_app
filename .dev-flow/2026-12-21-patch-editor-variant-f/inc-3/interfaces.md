# Shared Interfaces — Variant F Increment 3

## `s19_app/tui/app/compose_screens.py`

### `ComposeScreensMixin._compose_screen_patch(self) -> WindowSection`
- Keeps an empty `Horizontal(id="patch_cdfx_bar", classes="a2l-cmp-action-row hidden")` placeholder inside `#screen_patch` so `s19_app/tui/app/patch.py:2849` (`self.query_one("#patch_cdfx_bar")`) stays 100% compatible without modifying `patch.py` (preserving the 4-source-file budget), while CSS (`#screen_patch #patch_cdfx_bar { display: none; }`) guarantees `#patch_cdfx_bar` consumes 0 vertical rows even after `patch.py:2857` removes `.hidden`.
- Removes `Button("Import CDFX", id="patch_import_cdfx_button", compact=True)` from `#patch_cdfx_bar` so there is strictly one `#patch_import_cdfx_button` in the DOM.

## `s19_app/tui/screens_directionb/patch_editor/entries.py`

### `EntriesMixin._compose_file_row(self) -> ComposeResult`
- Yields `Button("Import CDFX", id="patch_import_cdfx_button", compact=True, classes="patch-chip")` inside `#patch_doc_file_line2` directly beside `Button("Refresh", id="patch_doc_refresh_button", classes="patch-chip")`.
- Preserves `#patch_doc_controls` exact 3-button membership (`Validate`, `Apply loaded changes`, `Save` pinned by `tests/test_tui_patch_editor_v2.py:2622`) and satisfies `tests/test_tui_patch_chips.py:134` (`patch_doc_file_line2` is in `_NO_GROUP_CONTAINERS`).

## `s19_app/tui/screens_directionb/patch_editor/panel.py`

### `PatchEditorPanel.on_button_pressed(self, event: Button.Pressed) -> None`
- Checks `if (event.button.id or "") == "patch_import_cdfx_button": return` BEFORE `event.prevent_default()` so `Button.Pressed` bubbles cleanly up to `S19TuiApp.on_button_pressed` (`s19_app/tui/app/core.py:1264`) without stopping or swallowing the press.

### `PatchEditorPanel._refresh_pipeline_hints(self) -> None`
- Single deterministic renderer for `#patch_pipeline_hints` (called from `_sync_responsive_chrome()` and `_refresh_dirty_indicator()`, safe unmounted via `_panel_mounted()`).
- Reads `vp_w = self._viewport_size()[0]` (or `self.content_region.width`) and integer `n = len(getattr(self, "_entry_rows", ()))` plus `dirty = bool(getattr(self, "_dirty", False))`.
- Zero file-derived strings ever reach `#patch_pipeline_hints` (R-PF3-008): builds literal `Text(no_wrap=True, overflow="ellipsis")` exclusively from integer `n` and author-fixed strings:
  - When `dirty`: sets `-f-dirty` class on `#patch_pipeline_hints` (`style=f"bold {YELLOW}"`). If `w == 0 or w >= 116`: `"◆ {n} unsaved · Alt+J Save · Alt+V Val · Alt+A Apply · Alt+W Write · Alt+R Raw"` (or compact `"◆ {n} unsaved · Alt+J Save · Alt+V/A/W · Alt+R Raw"` when `96 <= w < 116`, and `"◆ {n} unsaved · Alt+J Save"` when `w < 96`) so zero ellipsis ever appears across `80x24..200x44`.
  - When clean (`not dirty`): clears `-f-dirty` class (`style=DGRAY`). Preserves all 5 shortcut tokens (`"Alt+V Val · Alt+A Apply · Alt+W Write · Alt+J Save · Alt+R Raw"` when `w == 0 or w >= 106` else `"Alt+V/A/W/J · Alt+R Raw"`), keeping `test_patch_v2_workbench.py:1199` and `:1625` 100% green.

### `PatchEditorPanel._sync_workbench_layout(self) -> None` & `_sync_responsive_chrome(self) -> None`
- Sets `-compact-chrome` on `self` when `0 < vp_h < 34` (hiding `#patch_legend` via CSS at `80x24` and `104x30`, keeping `#patch_legend` displayed at `120x34`, `118x54`, `200x44`, `220x60` so `test_b103_inc8_p_layout.py` passes unmodified!).
- Calls `self._refresh_pipeline_hints()`.

### `PatchEditorPanel._sync_funnel_button(self) -> None`
- In compact/narrow mode (`compact = self._narrow_filter or self._drawer_compact`) when closed (`not active`):
  - `bound_count > 0` -> `f"${{VAR}}({bound_count})"`
  - `bound_count == 0` -> `"${VAR}"`
- Active (`active == True`): keeps `"Sheet"` (compact) / `"Back to Sheet"` (wide) so `test_patch_ux_inc4.py:591, 614` pass unmodified; closed wide keeps `"Funnel"` / `"Funnel (N)"`.
- Reconciles `tests/test_patch_ux_inc4.py:570` (`"Fun"` -> `"${VAR}"`) and `:1652` (`"Fun(1)"` -> `"${VAR}(1)"`) in E4.

### `FunnelPane._sync_layout_chrome(self) -> None`
- Reads `w = self.content_region.width or self.size.width`.
- Toggles `-narrow-stack` on `self` when `0 < w < 96` (stacking `#patch_funnel_body` vertically below 96 columns, keeping horizontal layout at 96 columns and wider).
- Sets `#patch_funnel_pill_back` text to `"← Sheet"` when `0 < w < 96` else `"← Back to Sheet (Esc)"`.

## `s19_app/tui/styles.tcss` (append-only after line 6492, Calm Dark `$tokens` only, zero raw hex, zero word `light`)
- `#screen_patch #patch_cdfx_bar { display: none; }`
- `#patch_editor_panel.-compact-chrome #patch_legend { display: none; }`
- `#patch_editor_panel #patch_pipeline_hints.-f-dirty { color: $warn; text-style: bold; }`
- Ultrawide input width caps:
  - `#patch_editor_panel #patch_entry_address_input, #patch_editor_panel #patch_raw_addr_input { max-width: 18; }`
  - `#patch_editor_panel #patch_entry_value_input, #patch_editor_panel #patch_entry_bytes_input, #patch_editor_panel #patch_param_filter, #patch_editor_panel #patch_raw_value_input { max-width: 72; }`
- `#patch_editor_panel FunnelPane #patch_funnel_pill_back { min-width: 9; padding: 0 1; }`
- `#patch_editor_panel FunnelPane.-narrow-stack #patch_funnel_body { layout: vertical; }`, `#patch_editor_panel FunnelPane.-narrow-stack #patch_funnel_left { width: 100%; height: 4; border-right: none; border-bottom: solid $rule; }`, `#patch_editor_panel FunnelPane.-narrow-stack #patch_funnel_right { width: 100%; height: 1fr; }`
