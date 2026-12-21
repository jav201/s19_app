# Patch Editor Variant F — Increment 3 Code-Wire Graph

## Nodes

ComposeScreensMixin._compose_screen_patch
req: R-PF3-001
in: ComposeScreensMixin self
out: WindowSection screen
func: composes `#screen_patch` keeping an empty hidden `#patch_cdfx_bar` placeholder for `patch.py` lookup safety while removing the duplicate `#patch_import_cdfx_button`
examples: (T-1) mounted `#screen_patch` -> `#patch_cdfx_bar` has height `0` (`display: none`) and contains zero buttons
module: s19_app/tui/app/compose_screens.py

EntriesMixin._compose_file_row
req: R-PF3-001
in: EntriesMixin self
out: ComposeResult widgets
func: yields the live `#patch_import_cdfx_button` inside `#patch_doc_file_line2` beside `#patch_doc_refresh_button` while leaving `#patch_doc_controls` holding Validate, Apply loaded changes, and Save untouched
examples: (T-2) mounted PatchEditorPanel -> `#patch_import_cdfx_button` parent is `patch_doc_file_line2`, clicking it opens `#cdfx_import_panel`, and `#patch_doc_controls` retains exactly its 3 buttons
module: s19_app/tui/screens_directionb/patch_editor/entries.py

FunnelPane._sync_layout_chrome
req: R-PF3-006
in: FunnelPane self
out: None
func: toggles `-narrow-stack` when FunnelPane width is below 96 columns to stack `#patch_funnel_body` vertically and updates `#patch_funnel_pill_back` to `← Sheet` (<96c) or `← Back to Sheet (Esc)` (>=96c)
examples: (T-3) `80x24` FunnelPane -> `-narrow-stack` True, `#patch_funnel_left` sits above `#patch_funnel_right`, `#patch_funnel_pill_back` shows `← Sheet`; `120x34` -> `-narrow-stack` False, side-by-side, `← Back to Sheet (Esc)`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.on_button_pressed
req: R-PF3-001
in: PatchEditorPanel self, Button.Pressed event
out: None
func: returns immediately without calling prevent_default or stop when `event.button.id == "patch_import_cdfx_button"` so the press bubbles cleanly to `S19TuiApp.on_button_pressed`
examples: (T-4) clicking `#patch_import_cdfx_button` hides `#patch_editor_panel` and reveals `#cdfx_import_panel`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._refresh_pipeline_hints
req: R-PF3-003, R-PF3-008
in: PatchEditorPanel self
out: None
func: paints `#patch_pipeline_hints` using only integer entry counts and author-fixed literals (never file-derived strings) as bold Polaris `◆ N unsaved` with `-f-dirty` when dirty and full 5-shortcut hints when clean
examples: (T-5) clean `120x34` -> `-f-dirty` False, contains `Alt+V/A/W/J/R` without ellipsis; dirty with 3 entries and hostile path `"\x1b[31m[red]PWN[/red].json"` -> `-f-dirty` True, contains `◆ 3 unsaved`, zero path/ANSI/markup leakage
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_responsive_chrome
req: R-PF3-002, R-PF3-003, R-PF3-005
in: PatchEditorPanel self
out: None
func: refreshes narrow chrome, delegates `#patch_pipeline_hints` to `_refresh_pipeline_hints()`, and invokes `_sync_workbench_layout()` for `-compact-chrome` legend visibility
examples: (T-6) `80x24` and `104x30` -> `-compact-chrome` True and `#patch_legend` hidden; `120x34` and `200x44` -> `-compact-chrome` False and `#patch_legend` visible
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._refresh_dirty_indicator
req: R-PF3-003, R-PF3-008
in: PatchEditorPanel self
out: None
func: updates ledger dirty marker, inspector subtitle, and immediately refreshes the Polaris dirty deck in `#patch_pipeline_hints`
examples: (T-7) staging an edit sets `_dirty = True` and switches `#patch_pipeline_hints` to `-f-dirty` bold `◆` immediately; saving clears `-f-dirty`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_funnel_button
req: R-PF3-005
in: PatchEditorPanel self
out: None
func: renders `${VAR}` or `${VAR}(N)` in narrow or compact-drawer closed state, `Funnel` or `Funnel (N)` when wide, and `Sheet`/`Back to Sheet` when active with zero right-edge clipping
examples: (T-8) `80x24` 0 bound -> `${VAR}`, 2 bound -> `${VAR}(2)`; `120x34` drawer 2 bound -> `${VAR}(2)` fits inside `#patch_inspector.content_region`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_workbench_layout
req: R-PF3-002, R-PF3-004, R-PF3-007
in: PatchEditorPanel self
out: None
func: toggles `-compact-chrome` on `#patch_editor_panel` when screen height is below 34 rows alongside drawer/overlay state classes and relies on appended `styles.tcss` input width caps (`max-width: 18` / `72`) so `#patch_json_view` gains >= 5 lines at `80x24` and inputs stay capped at `200x44`
examples: (T-9) `80x24` JSON overlay with `#patch_cdfx_bar` and `#patch_legend` hidden -> `#patch_json_view.region.height >= 5`; `200x44` -> address inputs `width <= 18` and text/filter inputs `width <= 72`
module: s19_app/tui/screens_directionb/patch_editor/panel.py
