# Shared Interfaces — Variant F Increment 3 (Post-E3 Reconciled)

## `s19_app/tui/app/compose_screens.py`

### `ComposeScreensMixin._compose_screen_patch(self) -> WindowSection`
- Builds an empty `cdfx_bar = Horizontal(id="patch_cdfx_bar", classes="a2l-cmp-action-row hidden")` and sets inline `cdfx_bar.display = False` before returning `WindowSection(...)`.
- Inline `display = False` outranks `.hidden`, so `patch.py:2857` (`cdfx_bar.remove_class("hidden")`) keeps `#patch_cdfx_bar` at 0 vertical rows with ZERO unscoped CSS rule (`test_tc_b97_04` stays 100% green) and zero edits to `patch.py`.
- Removes the duplicate `Button("Import CDFX", id="patch_import_cdfx_button")` from `#patch_cdfx_bar`.

## `s19_app/tui/screens_directionb/patch_editor/entries.py`

### `EntriesMixin._compose_file_row(self) -> ComposeResult`
- Yields `Button("Import CDFX", id="patch_import_cdfx_button", compact=True, classes="patch-chip")` inside `#patch_doc_file_line2` directly beside `Button("Refresh", id="patch_doc_refresh_button", classes="patch-chip")`.
- Preserves `#patch_doc_controls` exact 3-button membership (`Validate`, `Apply loaded changes`, `Save`, `test_tui_patch_editor_v2.py:2622`) and satisfies `test_tui_patch_chips.py:134` (`patch_doc_file_line2` in `_NO_GROUP_CONTAINERS`).
- Reconciles `tests/test_b103_inc8b_at.py::BASE_TAB_ORDER` in E4 (moving `patch_import_cdfx_button` right after `patch_doc_refresh_button`).

## `s19_app/tui/screens_directionb/patch_editor/panel.py`

### `PatchEditorPanel.on_button_pressed(self, event: Button.Pressed) -> None`
- Early-returns before `event.prevent_default()` when `(event.button.id or "") == "patch_import_cdfx_button"` so `Button.Pressed` bubbles directly to `S19TuiApp.on_button_pressed` (`core.py:1264`).

### `PatchEditorPanel._refresh_pipeline_hints(self) -> None`
- Single deterministic renderer for `#patch_pipeline_hints` called from `_sync_responsive_chrome()`, `_refresh_dirty_indicator()`, and `refresh_entries()` (guarded by `self._panel_mounted()`).
- Reads ONLY integer `n = int(len(getattr(self, "_entry_rows", ())))` and `dirty = bool(getattr(self, "_dirty", False))` — ZERO file-derived strings ever touch this path (`R-PF3-008`).
- Computes available cells `avail = hints.content_region.width`; if `avail <= 0`, falls back to `max(0, self.content_region.width - 37)` (selecting longest candidate only when `self.content_region.width == 0` pre-layout).
- Selects the first candidate from longest to shortest where `cell_len(cand) + (1 if dirty else 0) <= avail` (1-cell safety margin for East-Asian-ambiguous `◆`), else falls back to shortest:
  - Dirty (`-f-dirty`, bold `YELLOW`):
    - `head = f"◆ {n} unsaved" if n > 0 else "◆ unsaved"`
    - Candidates:
      1. `f"{head} · Alt+J Save · Alt+V Val · Alt+A Apply · Alt+W Write · Alt+R Raw"`
      2. `f"{head} · Alt+J Save · Alt+V/A/W · Alt+R Raw"`
      3. `f"{head} · Alt+J Save"`
      4. `f"◆ {n} · Alt+J" if n > 0 else "◆ unsaved"`
  - Clean (no `-f-dirty`, `DGRAY`):
    - Candidates:
      1. `"Alt+V Val · Alt+A Apply · Alt+W Write · Alt+J Save · Alt+R Raw"`
      2. `"Alt+V/A/W/J · Alt+R Raw"`
- Paints literal `Text(chosen, style=..., no_wrap=True, overflow="ellipsis")` via `hints.update(...)`.

### `PatchEditorPanel._sync_workbench_layout(self) -> None` & `_sync_responsive_chrome(self) -> None`
- `_sync_responsive_chrome` uses `self._panel_mounted()` and delegates `#patch_pipeline_hints` exclusively to `self._refresh_pipeline_hints()`.
- `_sync_workbench_layout` toggles:
  - `-compact-chrome` on `self` when `0 < vp_h < 34` (hiding `#patch_legend` at `80x24` and `104x30`, keeping it visible at `120x34`, `118x54`, `200x44`, `220x60`).
  - `-funnel-compact-dock` on `self` when `self._funnel_studio_open and 0 < vp_h < 34 and not overlay_open` (collapsing `#patch_inspector` to a 1-row borderless `#patch_tabs` bar while Funnel Studio is open at `80x24` so vertically stacked `FunnelPane` gets 15 inner rows >= 14 required and `max_scroll_y == 0`!).

### `PatchEditorPanel._sync_funnel_button(self) -> None`
- Sets literal `Text(label)` on `#patch_funnel_button.label` (never raw markup string, avoiding `$VAR` template substitution in Textual 8):
  - Compact/narrow closed: `f"${{VAR}}({bound_count})"` if `bound_count > 0` else `"${VAR}"`.
  - Wide closed: `f"Funnel ({bound_count})"` if `bound_count > 0` else `"Funnel"`.
  - Active: `"Sheet"` if compact else `"Back to Sheet"`.
- Reconciles `tests/test_patch_ux_inc4.py:570` (`"Fun"` -> `"${VAR}"`) and `:1652` (`"Fun(1)"` -> `"${VAR}(1)"`) in E4.

### `FunnelPane._sync_layout_chrome`, `_compute_col_widths`, `on_resize`
- Single threshold `narrow_stack = 0 < w < 96`:
  - Updates `self.set_class(narrow_stack, "-narrow-stack")`.
  - Sets `#patch_funnel_pill_back` in the existing `labels` dict to `"← Sheet" if narrow_stack else "← Back to Sheet (Esc)"`.
  - When `-narrow-stack` flips in `on_resize`, defers `self._repaint_table_rows` and `self.apply_contract_preview` via `self.call_after_refresh` so columns measure settled `#patch_funnel_left.content_region.width`.
  - `_compute_col_widths` caps stale synchronous widths using `pane_w` (when `-narrow-stack`) vs `int(pane_w * 0.40)` (when side-by-side) so `max_scroll_x == 0` across `80x24 <-> 120x34` live resizes.

## `s19_app/tui/styles.tcss` (append-only after line 6492, strictly scoped under `#patch_editor_panel`, zero 6-hex literals, zero word `light` anywhere including comments)
- `#patch_editor_panel.-compact-chrome #patch_legend { display: none; }`
- `#patch_editor_panel.-funnel-compact-dock #patch_inspector { height: 1; min-height: 1; max-height: 1; border: none; padding: 0 1; }`
- `#patch_editor_panel.-funnel-compact-dock #patch_tab_switcher { display: none; }`
- `#patch_editor_panel #patch_import_cdfx_button { margin-right: 0; }`
- `#patch_editor_panel #patch_pipeline_hints.-f-dirty { color: $warn; text-style: bold; }`
- Ultrawide input width caps:
  - `#patch_editor_panel #patch_entry_address_input, #patch_editor_panel #patch_raw_addr_input { max-width: 18; }`
  - `#patch_editor_panel #patch_entry_value_input, #patch_editor_panel #patch_entry_bytes_input, #patch_editor_panel #patch_param_filter, #patch_editor_panel #patch_raw_value_input { max-width: 72; }`
- `#patch_editor_panel FunnelPane #patch_funnel_pill_back { min-width: 9; padding: 0 1; }`
- `#patch_editor_panel FunnelPane.-narrow-stack #patch_funnel_body { layout: vertical; }`
- `#patch_editor_panel FunnelPane.-narrow-stack #patch_funnel_left { width: 100%; height: 4; border-right: none; border-bottom: solid $rule; }`
- `#patch_editor_panel FunnelPane.-narrow-stack #patch_funnel_empty { padding: 0; }`
- `#patch_editor_panel FunnelPane.-narrow-stack #patch_funnel_right { width: 100%; height: 1fr; }`
