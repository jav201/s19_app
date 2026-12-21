# Shared Interfaces — Variant F Increment 2 (Post-E3 Reconciled)

## `s19_app/tui/screens_directionb/patch_editor/layout.py`

### `_InspectorPane(Vertical)`
- Lightweight `Vertical` subclass used for `#patch_inspector` inside `LayoutMixin.compose()`.
- `on_resize(self, event: events.Resize) -> None`: walks ancestors to find the owning `PatchEditorPanel` (duck-typed via `hasattr(anc, "_on_inspector_resized")`, zero circular imports) and invokes `anc._on_inspector_resized()` so `BeforeAfterCard`, breadcrumb width budget, and (when on `patch_win_script`) `_apply_layout()` always repaint on the exact settled `#patch_inspector.content_region.width`.

### `LayoutMixin.compose(self) -> ComposeResult`
- Wraps `#patch_sheet_win` and `_InspectorPane(id="patch_inspector")` inside `Container(id="patch_workspace_split")` without adding extra compose hooks (`PatchEditorPanel.compose` already iterates `super().compose()` lazily inside the `with` stack, placing `#patch_funnel_pane` in `#patch_sheet_switcher` and Jump/Unstage/Whole Bytes/Funnel in `#patch_tabs`).
- Inside `#patch_inspector`, yields `Static("", id="patch_drawer_breadcrumb", markup=False)` directly before `#patch_tabs` (`display: none` by default; `display: block` when `-drawer-open` or `-overlay-open`).
- Preserves ALL existing widget IDs, `#patch_inspector.border_title == "LANDS IN"`, `#patch_inspector` 6-row default `Patch script` height across `80x24`..`220x60` (no `-compact-tray` hiding the ledger), and direct DOM parent contracts (`#patch_history_strip` before `#patch_history_controls`, `#patch_execute_row`, `#patch_paste_controls` under `#patch_win_json`; `#patch_scope_line` under `#patch_execute_row`).

### `LayoutMixin._apply_layout(self) -> None`
- Preserves full-width ledger columns when `#patch_workspace_split` has `-drawer-open` (never overwrites ledger widths with the narrow drawer's `inspector.content_region.width` while `#patch_win_script` is hidden), while always updating `BeforeAfterCard` and recalculating ledger widths upon returning to `patch_win_script`.

## `s19_app/tui/screens_directionb/patch_editor/panel.py`

### `_scrub_breadcrumb_symbol(raw: object, max_cells: int = 40) -> str`
- Presentation-pure helper using `_matrix_scrub` (from `...patch_four_base`, which strips 7-bit/8-bit ANSI CSI/OSC/DCS/ESC, C0/C1/DEL, Unicode `Cc`/`Cf`/`Zl`/`Zp`) plus stripping invisible fillers (`\u3164`, `\u2800`, `\u115f`, `\u1160`) and Unicode combining marks (`unicodedata.category(ch) == "Mn"`), then bounding to `max_cells` terminal cells via `cell_len`.

### `PatchEditorPanel` Class-Level Defaults (unit-test `__new__` safety)
- `_drawer_compact: bool = False`
- `_last_workbench_mode: Tuple[bool, bool, bool] = (False, False, False)`

### `PatchEditorPanel._viewport_size(self) -> Tuple[int, int]`
- C-7 pure viewport reader (zero `self.app` access, safe unmounted / `__new__`): reads `(self.screen.size.width, self.screen.size.height)` inside `try/except Exception`, falling back to `(self.size.width, self.size.height)` or `(0, 0)`. Single source of truth for drawer (`w >= 120`), drawer-wide (`w >= 160`), drawer-compact (`120 <= w < 150`), and compact 1-line tally (`0 < h < 30`).

### `PatchEditorPanel._is_workbench_drawer_or_overlay_open(self) -> bool`
- Pure pre-mount-safe check returning `True` when `getattr(self, "_is_mounted", False)` and `#patch_tab_switcher.current != "patch_win_script"`.

### `PatchEditorPanel._refresh_drawer_breadcrumb(self) -> None`
- Renders literal `Text` (`markup=False`) into `#patch_drawer_breadcrumb` with `<VIEW>` placed BEFORE `<sym>` so `(Esc)` and `<VIEW>` never clip in a 120-col drawer:
  - Drawer (`w >= 120`): prefix `"← Close (Esc) │ "` + view (`INSPECTOR` / `LIVE JSON` / `CHECKS`).
  - Overlay (`w < 120`): prefix `"← Sheet (Esc) │ "` when `w < 92`, else `"← Back to Sheet (Esc) │ "` + view.
  - Optional active A2L row context from `self._sheet._row()` (when non-`None`): scrubs `row.name` to `budget = min(40, max(0, avail - cell_len(prefix) - cell_len(view) - 3))`; if non-empty and `budget >= 8`, appends `" · " + sym` (plus `f" (0x{addr:X})"` when `isinstance(addr, int) and not isinstance(addr, bool) and addr >= 0` and room remains).

### `PatchEditorPanel._sync_workbench_layout(self) -> None`
- Single deterministic controller called from `_show_tab`, `_sync_responsive_chrome`, `on_mount`, and `refresh_entries` (when mounted).
- Computes from `_viewport_size()` and `#patch_tab_switcher.current`:
  - `is_non_script = current in ("patch_pane_inspector", "patch_win_json", "patch_win_checks")`
  - `drawer_open = is_non_script and w >= 120`
  - `drawer_wide = drawer_open and w >= 160`
  - `drawer_compact = drawer_open and w < 150`
  - `overlay_open = is_non_script and 0 < w < 120`
- Sets classes (`-drawer-open`, `-drawer-wide`, `-drawer-compact` on `#patch_workspace_split`; `-overlay-open` on `self`; NEVER inline styles on `#v2_right_pane` or `#patch_workspace_split`).
- Updates `self._drawer_compact = drawer_compact` and syncs:
  - `#patch_tab_script`..`#patch_tab_checks` labels (`Script`, `Insp`, `JSON`, `Chk` when `drawer_compact`, else full `Patch script`, `Inspector`, `JSON`, `Checks`).
  - `_sync_whole_bytes_button()` and `_sync_funnel_button()` (both gated on `compact = self._narrow_filter or self._drawer_compact`).
  - `_sync_json_control_labels()` (override calling `super()._sync_json_control_labels()`, then setting `Validate`/`Parse` when `_drawer_compact` else `Validate & Refresh`/`Parse pasted`).
- Calls `_refresh_drawer_breadcrumb()`, `_refresh_doc_tally()`, and on mode change schedules `self.call_after_refresh(self._render_before_after_card)` (and `self.call_after_refresh(self._apply_layout)` when returning to `patch_win_script`).
- Row budget in `-overlay-open` at `80x24` (24 rows): Header(1) + Footer(1) + CDFX(1 in inc-2) + TopBar(1) + Filter(1) + FileRow(1) + Controls(1) + Legend(1 in inc-2) = 8 rows -> `#patch_inspector` = 16 rows -> inner 14 rows -> Breadcrumb(1) + Tabs(1) = 2 rows -> `#patch_pane_inspector` = 12 rows >= Card(4) + Inputs(3) + Buttons(1) + UseRow(1) + 1-line Tally(1) = 10 rows -> `max_scroll_y == 0`.

### `Escape`, Overlay Mode Switches & Click Seam
- `_show_tab(self, chip_id: str, *, rehome_to_sheet: bool = False) -> None`: ignores unknown `chip_id` as no-op; keeps `border_title = "LANDS IN"` and `-expanded`; rehomes focus out of hidden `#patch_sheet_win` when entering `-overlay-open` (unless `rehome_to_sheet=True`, which performs a single rehome to `_focus_sheet_body_or_panel`).
- `action_toggle_funnel_studio` / `action_toggle_raw_target`: when opening while `self.has_class("-overlay-open")`, calls `self._show_tab("patch_tab_script")` first so `#patch_sheet_win` is visible.
- `check_action`: enables `close_raw_target_if_open` when `self._is_panel_active() and (self._funnel_studio_open or self._raw_target_active() or self._is_workbench_drawer_or_overlay_open())`.
- `action_close_raw_target_if_open`:
  1. If `self.has_class("-overlay-open")` and `self._is_workbench_drawer_or_overlay_open()`: closes overlay (`self._show_tab("patch_tab_script", rehome_to_sheet=True)`).
  2. Else if `self._funnel_studio_open`: closes FunnelPane.
  3. Else if `self._raw_target_active()` and (`self._has_a2l_loaded()` or not `self._is_workbench_drawer_or_overlay_open()`): closes RawTargetPane.
  4. Else if `self._is_workbench_drawer_or_overlay_open()`: closes drawer (`self._show_tab("patch_tab_script", rehome_to_sheet=True)`).
- `_focus_sheet_body_or_panel`: guards `self._raw_target_active() or self._funnel_studio_open` so returning from drawer while FunnelPane is active never steals focus.
- `@on(events.Click, "#patch_drawer_breadcrumb") def _on_breadcrumb_clicked(self, event: events.Click) -> None`: stops event and closes open drawer/overlay via `self._show_tab("patch_tab_script", rehome_to_sheet=True)`.

## `s19_app/tui/screens_directionb/patch_editor/entries.py`

### `EntriesMixin._live_strip_bytes(self) -> int`
- Derives bytes per row by delegating to `patch_layout(max(40, insp_w), insp_w).strip_bytes` (zero duplicated formula), using live `#patch_inspector.content_region.width` bounded by drawer proportion (`44%`/`48%`) if `-drawer-open` is active before layout settles, falling back to `self._widths().strip_bytes` before first measure.

### `EntriesMixin._refresh_doc_tally(self) -> None`
- Updates `#patch_doc_tally`: uses `_viewport_size()` height; when `0 < h < 30`, renders compact 1-line summary (`DOCUMENT  N entries · I inside · F faults` with `no_wrap=True, overflow="ellipsis"`); when `h >= 30`, renders full `self._tally_text()`.

## `s19_app/tui/styles.tcss` (append-only after line 6339, all scoped under `#patch_editor_panel`, zero raw hex, zero word `light`)
- Keeps `#patch_editor_panel #patch_inspector.-expanded { height: 13; }` at line 5524 untouched (`R-BD.8`).
- Appends full-specificity rules:
  - `#patch_editor_panel #patch_workspace_split` (`height: 1fr; width: 100%; layout: vertical; min-height: 18;`)
  - `#patch_editor_panel #patch_workspace_split.-drawer-open` (`layout: horizontal; min-height: 10;`) with `#patch_sheet_win { width: 52fr; height: 1fr; min-height: 10; }`, `#patch_inspector` / `#patch_inspector.-expanded { width: 48fr; height: 1fr; max-height: 100%; margin-left: 1; border: round $accent-calm; }`, `:focus-within { border: heavy $accent-calm; }`, and `#patch_editor_panel #patch_workspace_split.-drawer-open StagingSheet > #v2_right_pane { display: none; }`
  - `#patch_editor_panel #patch_workspace_split.-drawer-open.-drawer-wide` with `#patch_sheet_win { width: 56fr; }` and `#patch_inspector` / `#patch_inspector.-expanded { width: 44fr; }`
  - `#patch_editor_panel #patch_workspace_split.-drawer-open #patch_ledger_jump_button`, `#patch_ledger_delete_button { display: none; }` and `-drawer-compact` `.tab-chip` / `.patch-chip` zero-clip spacing
  - `#patch_editor_panel.-overlay-open #patch_workspace_split { min-height: 0; }`, `#patch_sheet_win { display: none; }`, `#patch_inspector` / `#patch_inspector.-expanded { height: 1fr; max-height: 100%; border: round $accent-calm; }`, `:focus-within { border: heavy $accent-calm; }`
  - `#patch_editor_panel #patch_drawer_breadcrumb` (`display: none; height: 1; width: 100%; background: $odd-row; padding: 0 1; color: $accent-calm; text-style: bold; text-wrap: nowrap; text-overflow: ellipsis; overflow-x: hidden;`; `display: block` under `-drawer-open` / `-overlay-open`)
  - `#patch_editor_panel #patch_doc_entry_inputs { height: 3; margin-top: 0; }`, `#patch_editor_panel #patch_doc_entry_inputs .pe-row { margin-bottom: 0; }`, `#patch_doc_entry_buttons`, `#patch_param_use_row`, `#patch_doc_tally { margin-top: 0; }`
  - `#patch_json_view { height: 1fr; min-height: 3; }` under `-drawer-open` / `-overlay-open`; `#patch_editor_panel #patch_execute_row { layout: horizontal; height: auto; max-height: 2; }`, `#patch_editor_panel #patch_execute_row > .patch-field-label { display: none; }`, `#patch_editor_panel #patch_execute_buttons { width: auto; }`, `#patch_editor_panel #patch_scope_line { width: 1fr; height: 1; text-wrap: nowrap; text-overflow: ellipsis; overflow-x: hidden; }`
