# Requirements, TUI Design 0.8.0 Batch 3, increment 4

## User stories

**US-TB3-4.** As a calibration engineer importing CDFX deltas and exporting Patch JSON, I want a clear primary CTA, status filters, numeric limits bounds, async import, and an unclipped compact Export Patch JSON modal with visible scroll focus cues and keyboard hints, so that CDFX workflows work cleanly on split and desktop terminals alike.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB3.12 | When CDFX Import displays its controls, instance list, and scalar visual preview, the system shall highlight primary CTAs, provide a More overflow toggle for secondary actions, provide status filter pills intersecting with category, search, and export filters, and render numeric lower and upper limits bounds on the scalar limits ruler from the active A2L. [US-TB3-4] | 6/6 primary CTA, More overflow toggle, status filter pills, and numeric limits ruler checks pass | a mutant that omits status filter intersection or omits numeric bounds on the CDFX scalar limits ruler |
| R-TB3.13 | When CDFX Import loads a file or renders across 80x24, 104x30, 120x34, and 200x44 terminals, the system shall stack the instance table above detail panes below 110 panel columns preserving the narrow class below 85 columns, cap desktop input widths, and run CDFX parsing and A2L reconciliation off the Textual event loop with stale-request dropping and bounded exception reporting. [US-TB3-4] | 6/6 vertical compact split, desktop input cap, off-thread execution, stale-request drop, and bounded error checks pass | a mutant that runs CDFX parsing synchronously on the event-loop thread or omits the compact vertical split below 110 columns |
| R-TB3.14 | When the CDFX Export Patch JSON modal renders across 80x24, 104x30, 120x34, and 200x44 terminals, the system shall stack its candidate and preview columns vertically below 110 columns so Funnel variable and filename inputs retain at least 12 columns without clipping any pane or footer control, support direct single-key toggles suppressed during input focus, and display a markup-safe modal keybar. [US-TB3-4] | 6/6 compact vertical modal stack, uncrushed variable and filename input width, direct key toggles, and markup-safe modal keybar checks pass | a mutant that keeps the modal 2-column horizontal at 80x24 crushing the Funnel variable input below 12 columns or omits the modal keybar |
| R-TB3.15 | When the CDFX Import panel and Export Patch JSON modal receive keyboard focus across scroll containers and accented controls, the system shall provide distinct visual focus deltas on both modal scroll panes, detail scroll panes, and accented buttons and chips, enable horizontal overflow scrolling on narrow strips, and introduce zero raw hex color literals. [US-TB3-4] | 6/6 modal scroll focus delta, accented control focus delta, narrow overflow scroll, and zero-hex lint checks pass | a mutant that omits focus styling on the modal Funnel or JSON scroll containers leaving zero focus delta |

## Slice

| Function | File | Requirements |
|---|---|---|
| `CdfxImportPanel.compose` | `s19_app/tui/screens_directionb/cdfx_import.py` | R-TB3.12 |
| `CdfxImportPanel._apply_width_class` | `s19_app/tui/screens_directionb/cdfx_import.py` | R-TB3.12, R-TB3.13 |
| `CdfxImportPanel.invalidate_load` | `s19_app/tui/screens_directionb/cdfx_import.py` | R-TB3.13 |
| `CdfxImportPanel.set_exported_patch` | `s19_app/tui/screens_directionb/cdfx_import.py` | R-TB3.12 |
| `CdfxImportPanel.render_plan` | `s19_app/tui/screens_directionb/cdfx_import.py` | R-TB3.12 |
| `CdfxImportPanel._filtered_items` | `s19_app/tui/screens_directionb/cdfx_import.py` | R-TB3.12 |
| `CdfxImportPanel._build_preview_text` | `s19_app/tui/screens_directionb/cdfx_import.py` | R-TB3.12 |
| `CdfxImportPanel.action_toggle_more_actions` | `s19_app/tui/screens_directionb/cdfx_import.py` | R-TB3.12 |
| `CdfxImportPanel.action_export_json` | `s19_app/tui/screens_directionb/cdfx_import.py` | R-TB3.12 |
| `CdfxImportPanel.on_button_pressed` | `s19_app/tui/screens_directionb/cdfx_import.py` | R-TB3.12 |
| `CdfxExportPatchScreen.compose` | `s19_app/tui/screens_directionb/cdfx_export_modal.py` | R-TB3.14 |
| `CdfxExportPatchScreen.on_mount` | `s19_app/tui/screens_directionb/cdfx_export_modal.py` | R-TB3.14 |
| `CdfxExportPatchScreen.on_resize` | `s19_app/tui/screens_directionb/cdfx_export_modal.py` | R-TB3.14 |
| `CdfxExportPatchScreen._apply_width_class` | `s19_app/tui/screens_directionb/cdfx_export_modal.py` | R-TB3.14 |
| `CdfxExportPatchScreen.action_toggle_changed` | `s19_app/tui/screens_directionb/cdfx_export_modal.py` | R-TB3.14 |
| `CdfxExportPatchScreen.action_toggle_strict` | `s19_app/tui/screens_directionb/cdfx_export_modal.py` | R-TB3.14 |
| `CdfxExportPatchScreen.action_toggle_addressing` | `s19_app/tui/screens_directionb/cdfx_export_modal.py` | R-TB3.14 |
| `CdfxExportPatchScreen.action_copy_funnel` | `s19_app/tui/screens_directionb/cdfx_export_modal.py` | R-TB3.14 |
| `CdfxExportPatchScreen.action_write_patch` | `s19_app/tui/screens_directionb/cdfx_export_modal.py` | R-TB3.14 |
| `PatchMixin._extract_a2l_limits_map` | `s19_app/tui/app/patch.py` | R-TB3.12 |
| `PatchMixin.on_cdfx_import_panel_load_requested` | `s19_app/tui/app/patch.py` | R-TB3.12, R-TB3.13 |
| `b3_cdfx_import_and_modal_css` | `s19_app/tui/styles.tcss` | R-TB3.12, R-TB3.13, R-TB3.14, R-TB3.15 |
