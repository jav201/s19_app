# Patch Editor Variant F — Increment 3 Code-Wire Graph

## Nodes

ComposeScreensMixin._compose_screen_patch
req: R-PF3-001
in: ComposeScreensMixin self
out: WindowSection screen
func: composes `#screen_patch` keeping an empty `#patch_cdfx_bar` placeholder with inline `display = False` for `patch.py` compatibility without any unscoped CSS rule while removing the duplicate `#patch_import_cdfx_button`
examples: (T-1) mounted `#screen_patch` -> `#patch_cdfx_bar` has `display == False` (height `0`) even after removing `.hidden`, contains zero buttons, and `test_tc_b97_04` passes
module: s19_app/tui/app/compose_screens.py

EntriesMixin._compose_file_row
req: R-PF3-001
in: EntriesMixin self
out: ComposeResult widgets
func: yields the live `#patch_import_cdfx_button` inside `#patch_doc_file_line2` beside `#patch_doc_refresh_button` while leaving `#patch_doc_controls` holding Validate, Apply loaded changes, and Save untouched
examples: (T-2) mounted PatchEditorPanel -> `#patch_import_cdfx_button` parent is `patch_doc_file_line2`, clicking it opens `#cdfx_import_panel`, and `#patch_doc_controls` retains exactly its 3 buttons
module: s19_app/tui/screens_directionb/patch_editor/entries.py

FunnelPane._compute_col_widths
req: R-PF3-006
in: FunnelPane self
out: tuple[int, int, int] widths
func: derives Funnel DataTable column widths bounded against settled or expected `#patch_funnel_left` width (full width in `-narrow-stack`, 40 percent when side-by-side) so live resize keeps `max_scroll_x == 0`
examples: (T-3a) live resize `80x24 -> 120x34` keeps `#patch_funnel_entries_table.max_scroll_x == 0`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

FunnelPane._sync_layout_chrome
req: R-PF3-006
in: FunnelPane self
out: bool stack_changed
func: toggles `-narrow-stack` when FunnelPane width is below 96 columns, sets `#patch_funnel_pill_back` to `← Sheet` (<96c) or `← Back to Sheet (Esc)` (>=96c) in one writer, and returns whether `-narrow-stack` toggled
examples: (T-3b) `80x24` FunnelPane -> `-narrow-stack` True, `#patch_funnel_left` above `#patch_funnel_right`, `#patch_funnel_pill_back` shows `← Sheet`; `120x34` -> `-narrow-stack` False, side-by-side, `← Back to Sheet (Esc)`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

FunnelPane.on_resize
req: R-PF3-006
in: FunnelPane self, events.Resize event
out: None
func: syncs layout chrome and defers `_repaint_table_rows` and preview repaint via `call_after_refresh` whenever `-narrow-stack` changes so table columns read settled geometry
examples: (T-3c) resizing FunnelPane between `80x24` and `120x34` repaints columns cleanly without stale width lag
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.on_button_pressed
req: R-PF3-001
in: PatchEditorPanel self, Button.Pressed event
out: None
func: returns immediately before `event.prevent_default()` when `event.button.id == "patch_import_cdfx_button"` so the press bubbles cleanly to `S19TuiApp.on_button_pressed`
examples: (T-4) clicking `#patch_import_cdfx_button` hides `#patch_editor_panel` and reveals `#cdfx_import_panel`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._refresh_pipeline_hints
req: R-PF3-003, R-PF3-008
in: PatchEditorPanel self
out: None
func: measures `#patch_pipeline_hints.content_region.width` and selects the longest fitting candidate built strictly from integer entry counts and author-fixed literals (never file-derived strings), painting `-f-dirty` bold `◆ N unsaved` (or `◆ unsaved` when `n == 0`) with 1-cell margin when dirty and 5-shortcut hints when clean
examples: (T-5) clean `120x34` -> `-f-dirty` False, contains `Alt+V/A/W/J/R` without ellipsis; dirty with 3 entries and hostile path `"\x1b[31m[red]PWN[/red].json"` -> `-f-dirty` True, exact allow-list text with `◆ 3 unsaved`, zero path/ANSI/markup leakage
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_responsive_chrome
req: R-PF3-002, R-PF3-003, R-PF3-005
in: PatchEditorPanel self
out: None
func: guards via `_panel_mounted()`, refreshes narrow chrome, delegates `#patch_pipeline_hints` to `_refresh_pipeline_hints()`, and invokes `_sync_workbench_layout()` for `-compact-chrome` legend visibility
examples: (T-6) `80x24` and `104x30` -> `-compact-chrome` True and `#patch_legend` hidden; `120x34` and `200x44` -> `-compact-chrome` False and `#patch_legend` visible
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._refresh_dirty_indicator
req: R-PF3-003, R-PF3-008
in: PatchEditorPanel self
out: None
func: updates ledger dirty marker, inspector subtitle, and immediately refreshes the Polaris dirty deck in `#patch_pipeline_hints`
examples: (T-7) staging an edit sets `_dirty = True` and switches `#patch_pipeline_hints` to `-f-dirty` bold `◆` immediately; saving clears `-f-dirty`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.refresh_entries
req: R-PF3-003
in: PatchEditorPanel self, Sequence rows, object mem_map, object document, bool sheet
out: None
func: refreshes ledger rows, sheet document, stepper, breadcrumb, and calls `_refresh_pipeline_hints()` so the Polaris unsaved entry count never lags behind document mutations
examples: (T-8a) adding entry 1 then entry 2 updates `#patch_pipeline_hints` from `◆ 1 unsaved` to `◆ 2 unsaved` immediately
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_funnel_button
req: R-PF3-005
in: PatchEditorPanel self
out: None
func: renders literal `Text` `${VAR}` or `${VAR}(N)` in narrow or compact-drawer closed state, `Funnel` or `Funnel (N)` when wide, and `Sheet`/`Back to Sheet` when active with zero right-edge clipping
examples: (T-8b) `80x24` 0 bound -> literal `${VAR}`, 2 bound -> `${VAR}(2)`; `120x34` drawer 2 bound -> `${VAR}(2)` fits inside `#patch_inspector.content_region`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_workbench_layout
req: R-PF3-002, R-PF3-004, R-PF3-006, R-PF3-007
in: PatchEditorPanel self
out: None
func: toggles `-compact-chrome` (height < 34) and `-funnel-compact-dock` (Funnel open and height < 34 without overlay) alongside drawer/overlay state classes so `#patch_json_view` gains >= 5 lines at `80x24`, stacked Funnel fits with `max_scroll_y == 0`, and ultrawide inputs stay capped at `max-width: 18` / `72`
examples: (T-9) `80x24` JSON overlay -> `#patch_json_view.region.height >= 5`; `80x24` Funnel -> `-funnel-compact-dock` True, `max_scroll_y == 0`; `200x44` and `220x44` -> address inputs `width <= 18` and text/filter inputs `width <= 72`
module: s19_app/tui/screens_directionb/patch_editor/panel.py
