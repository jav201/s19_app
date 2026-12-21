# Requirements, Patch Editor Variant F, increment 3

## User stories

**US-PF3.** As a calibration engineer, I want compact top and bottom chrome (folding `Import CDFX` into the file row and auto-hiding the legend below 34 rows), an unmistakable Polaris unsaved dirty deck in `#patch_pipeline_hints`, data-matched ultrawide input width caps, clean `${VAR}` narrow Funnel labels, a responsive vertical Funnel Studio stack below 96 columns, and an automated four-breakpoint regression gate across all five views, so that every viewport from `80x24` to `200x44` stays scannable, dense, and zero-clip.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PF3-001 | The system shall remove the duplicate button from `#patch_cdfx_bar`, hide `#patch_cdfx_bar` (`display: none`) across all states so it consumes zero rows and preserves `#patch_cdfx_bar` DOM lookup compatibility, and mount the live `#patch_import_cdfx_button` inside `#patch_doc_file_line2` beside `#patch_doc_refresh_button` bubbling directly to the app CDFX import handler without altering `#patch_doc_controls` Validate/Apply/Save button membership. [US-PF3] | 4/4 CDFX placement, zero-row bar, bubbling, and doc-controls checks | a mutant that leaves `#patch_cdfx_bar` displayed or stops `#patch_import_cdfx_button` bubbling |
| R-PF3-002 | When the screen height is below 34 rows, the system shall add `-compact-chrome` to `#patch_editor_panel` to hide `#patch_legend` (`display: none`) and reclaim one vertical row, and keep `#patch_legend` displayed at screen height 34 rows and taller. [US-PF3] | 4/4 breakpoints legend visibility verified (`80x24`, `104x30`, `120x34`, `200x44`) | a mutant that keeps `#patch_legend` displayed at height 24 or hides it at height 34 |
| R-PF3-003 | When the Patch Editor document is marked dirty (`_dirty` is True), the system shall add `-f-dirty` to `#patch_pipeline_hints` and render a bold Polaris unsaved indicator (`U+25C6 N unsaved`) with save shortcut (`Alt+J Save`) fitting inside `#patch_doc_controls` without ellipsis clipping, and on a clean document render the five pipeline key hints (`Alt+V`, `Alt+A`, `Alt+W`, `Alt+J`, `Alt+R`) without `-f-dirty`. [US-PF3] | 4/4 dirty and clean Polaris hint states across narrow and wide sizes | a mutant that omits `-f-dirty` when dirty or clips `#patch_pipeline_hints` with an ellipsis |
| R-PF3-004 | The system shall cap ultrawide input widths in `#patch_editor_panel` to `max-width: 18` on `#patch_entry_address_input` and `#patch_raw_addr_input`, and `max-width: 72` on `#patch_entry_value_input`, `#patch_entry_bytes_input`, `#patch_param_filter`, and `#patch_raw_value_input`, so inputs never stretch across 200-column viewports. [US-PF3] | 6/6 inputs capped at `200x44` | a mutant that removes the `18` or `72` `max-width` caps at `200x44` |
| R-PF3-005 | When `#patch_funnel_button` renders in narrow or compact drawer closed state, the system shall display `${VAR}` for zero bound entries and `${VAR}` with a parenthesized bound count for nonzero bound entries (superseding the cryptic `Fun` and counted `Fun` labels) with zero right-edge clipping at `80x24` and `120x34`. [US-PF3] | 4/4 bound and unbound compact labels verified with zero clip | a mutant that retains the `Fun` prefix or clips `#patch_funnel_button` at `120x34` |
| R-PF3-006 | When `FunnelPane` width is below 96 columns, the system shall add `-narrow-stack` to `FunnelPane` to stack `#patch_funnel_body` vertically (`#patch_funnel_left` full width height 4 over `#patch_funnel_right` full width `1fr`), protect `#patch_funnel_pill_back` with `min-width: 9` and concise `U+2190 Sheet` or `U+2190 Back to Sheet (Esc)` labels, and keep `#patch_funnel_body` horizontal at 96 columns and wider. [US-PF3] | 4/4 Funnel stack and back-pill checks across `80x24`, `104x30`, `120x34`, and `200x44` | a mutant that omits `-narrow-stack` below 96 columns or drops `#patch_funnel_pill_back` protection |
| R-PF3-007 | The system shall satisfy the four-breakpoint Variant F acceptance gate across `80x24`, `104x30`, `120x34`, and `200x44` covering Staging Sheet, Inspector, Live JSON, Whole-Bytes Type-Over, and Funnel Studio with zero truncated original values in `#v2_diff_matrix`, zero clipped action or tab buttons, zero Inspector vertical scroll for a single-row scalar entry, and at least 5 Live JSON lines at `80x24` (`>= 12` at `120x34`, `>= 22` at `200x44`). [US-PF3] | 4/4 breakpoints and 5/5 views verified | a mutant that drops `#patch_json_view` below 5 lines at `80x24` or clips buttons at any breakpoint |
| R-PF3-008 | If the loaded change file path or document identity contains ANSI escape sequences, control characters, Unicode bidi overrides, or Rich markup tokens on a dirty document, then the system shall construct `#patch_pipeline_hints` exclusively from integer entry counts and author-fixed literals rendered as literal `Text` (`markup=False`) so zero file-derived bytes or markup reach the Polaris dirty deck. [US-PF3] | 4/4 hostile file path payloads excluded from `#patch_pipeline_hints` | a mutant that interpolates the change file path into `#patch_pipeline_hints` or enables markup parsing |

## Slice

| Function | File | Requirements |
|---|---|---|
| ComposeScreensMixin._compose_screen_patch | s19_app/tui/app/compose_screens.py | R-PF3-001 |
| EntriesMixin._compose_file_row | s19_app/tui/screens_directionb/patch_editor/entries.py | R-PF3-001 |
| FunnelPane._sync_layout_chrome | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF3-006 |
| PatchEditorPanel.on_button_pressed | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF3-001 |
| PatchEditorPanel._refresh_pipeline_hints | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF3-003, R-PF3-008 |
| PatchEditorPanel._sync_responsive_chrome | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF3-002, R-PF3-003, R-PF3-005 |
| PatchEditorPanel._refresh_dirty_indicator | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF3-003, R-PF3-008 |
| PatchEditorPanel._sync_funnel_button | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF3-005 |
| PatchEditorPanel._sync_workbench_layout | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF3-002, R-PF3-007 |
| Variant F inc-3 Compact Chrome, Polaris, Caps, and Funnel rules | s19_app/tui/styles.tcss | R-PF3-001, R-PF3-002, R-PF3-003, R-PF3-004, R-PF3-006, R-PF3-007 |
