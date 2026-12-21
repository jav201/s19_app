# Requirements, Patch Editor Variant F, increment 2

## User stories

**US-PF2.** As a calibration engineer, I want Inspector, Live JSON, and Checks tabs to open in a full-height right workbench drawer on wide terminals (118 columns and wider) or a full-height focus overlay on compact terminals (below 118 columns) with zero-scroll Inspector forms, adaptive hex strip sizing, Escape return to Staging Sheet, and intact default Patch script geometry, so that I never fight a cramped bottom peephole under a long scroll.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PF2-001 | The system shall wrap `#patch_sheet_win` and `#patch_inspector` inside a responsive `#patch_workspace_split` container with vertical `min-height: 18`, preserving default `Patch script` tab vertical stacking, 6-row `#patch_inspector` height, and visible `#patch_doc_entries_table` across `80x24` to `220x60`, superseding `R-BD.5b` fixed 13-row cap on non-script tabs (Before: `#patch_inspector.-expanded` fixed 13 rows; After: full-height drawer at 118 columns and wider or full-height overlay below 118 columns). [US-PF2] | 4/4 default-tab stack, height, and ledger invariants | a mutant that omits `#patch_workspace_split`, clips `#patch_inspector` under `#patch_export_dock`, or alters default `Patch script` height |
| R-PF2-002 | When a non-script tab (`patch_tab_inspector`, `patch_tab_json`, or `patch_tab_checks`) is active, Funnel Studio is closed, and screen width is at least 118 columns, the system shall add `-drawer-open` to `#patch_workspace_split` (plus `-drawer-wide` at 160 columns and wider, and `-drawer-compact` below 176 columns), arrange `#patch_sheet_win` and `#patch_inspector` side-by-side at full height using fractional `56fr`/`44fr` (`58fr`/`42fr` in `-drawer-wide`) with `margin-left: 1` and zero right-edge overflow, hide `#v2_right_pane` so `#v2_left_col` expands across `#patch_sheet_win`, and preserve `#patch_inspector` border title `LANDS IN`. [US-PF2] | 6/6 drawer geometry and zero-overflow checks at `120x34` and `200x44` | a mutant that uses `52%`/`48%` with `margin-left: 1` overflowing by 1 cell, leaves `#v2_right_pane` displayed, or overwrites border title `LANDS IN` |
| R-PF2-003 | When a non-script tab (`patch_tab_inspector`, `patch_tab_json`, or `patch_tab_checks`) is active and screen width is below 118 columns, the system shall add `-overlay-open` to `#patch_editor_panel`, hide `#patch_sheet_win`, keep `#patch_filter_row` displayed, rehome focus out of hidden `#patch_sheet_win`, expand `#patch_inspector` to full vertical workspace height (`height: 1fr`), and return to `patch_tab_script` before opening Funnel or Whole Bytes panes from overlay mode. [US-PF2] | 6/6 overlay geometry, focus-rehome, and mode-switch checks at `80x24` and `104x30` | a mutant that leaves `#patch_sheet_win` displayed in overlay mode, hides `#patch_filter_row`, or opens Funnel inside a hidden sheet |
| R-PF2-004 | When the `Patch script` tab is active at `80x24` through `200x44`, the system shall keep `#patch_inspector` at 6 rows with `#patch_tab_switcher` and `#patch_doc_entries_table` visible and `#patch_sheet_win` at least 12 rows tall without hiding the Patch script ledger. [US-PF2] | 3/3 default script-tab ledger and sheet-height checks at `80x24` and `118x54` | a mutant that collapses `#patch_inspector` to 3 rows or hides `#patch_tab_switcher` at `80x24` |
| R-PF2-005 | When a non-script tab is active in drawer or overlay mode, the system shall display `#patch_drawer_breadcrumb` above `#patch_tabs` placing the `(Esc)` return cue and active view name before any symbol context, return to `patch_tab_script` with a single focus rehome on `Escape` (closing overlay first in overlay mode, preserving Funnel and A2L RawTarget priority in drawer mode, and never destroying S19-only auto-RawTarget) or click on `#patch_drawer_breadcrumb`, and keep all displayed `#patch_tabs` controls unclipped inside a 120-column right drawer via `-drawer-compact`. [US-PF2] | 6/6 breadcrumb, Escape priority, click-return, and narrow-drawer tab checks | a mutant that drops `<VIEW>` in a 120-col drawer, destroys S19-only RawTarget on Escape, or clips `#patch_tabs` at `120x34` |
| R-PF2-006 | When the Inspector tab is active across `80x24`, `104x30`, `120x34`, and `200x44` viewports, the system shall repaint `#patch_before_after_card` via `_InspectorPane.on_resize` using live `#patch_inspector` content width (`patch_layout` `strip_bytes`: 8 bytes per row in a 120-column drawer and 16 bytes per row in wider panes), preserve full-width ledger columns without drawer-width corruption, compact `#patch_doc_entry_inputs` to 3 rows with zero row margin and `#patch_doc_tally` to 1 line below 30 rows, and achieve zero hidden vertical scroll (`max_scroll_y == 0`) on `#patch_pane_inspector` for a single-row scalar entry. [US-PF2] | 4/4 breakpoints zero Inspector scroll and zero hex wrap | a mutant that uses stale full-width `strip_bytes` in drawer mode, leaves `.pe-row` margin 1, or corrupts ledger width from narrow drawer width |
| R-PF2-007 | When the JSON tab is active with Paste Import collapsed, the system shall keep `#patch_json_verdict` displayed at height 1 and keep `#patch_json_stamp`, `#patch_history_strip`, `#patch_history_controls`, `#patch_execute_row`, and `#patch_scope_line` displayed in their existing DOM parents, compact `#patch_execute_row` horizontally with `width: auto` buttons and `1fr` ellipsis scope line, enforce compact `Validate` and `Parse` labels in `-drawer-compact` below 176 columns so zero JSON buttons clip, and give `#patch_json_view` (`min-height: 4`) at least 4 rows at `80x24`, 12 rows at `120x34`, and 22 rows at `200x44`. [US-PF2] | 4/4 breakpoints JSON height, DOM parent, scope visibility, and zero-clip checks | a mutant that hides `#patch_json_verdict`, clips `#patch_scope_line` to zero width, or reverts `Validate`/`Parse` labels inside `-drawer-compact` |
| R-PF2-008 | If the selected A2L symbol name rendered in `#patch_drawer_breadcrumb` contains ANSI CSI/OSC/DCS/ESC escape sequences, control characters, Unicode bidi overrides or isolates, invisible filler or combining characters, or text wider than the dynamic breadcrumb symbol budget (capped at 40 terminal cells), then the system shall strip hostile sequences via `_matrix_scrub` and breadcrumb filler/combining filtering, guard integer addresses against `bool` and negatives, and render literal `Text` (`markup=False`) without raising an exception. [US-PF2] | 5/5 hostile symbol and address payloads sanitized and bounded <= 40 | a mutant that passes raw unsanitized symbol strings into `#patch_drawer_breadcrumb`, accepts `bool` as address, or enables markup parsing |

## Slice

| Function | File | Requirements |
|---|---|---|
| _InspectorPane.on_resize | s19_app/tui/screens_directionb/patch_editor/layout.py | R-PF2-006 |
| LayoutMixin.compose | s19_app/tui/screens_directionb/patch_editor/layout.py | R-PF2-001, R-PF2-004, R-PF2-005 |
| LayoutMixin._apply_layout | s19_app/tui/screens_directionb/patch_editor/layout.py | R-PF2-006 |
| _scrub_breadcrumb_symbol | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-008 |
| PatchEditorPanel._viewport_size | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-002, R-PF2-003, R-PF2-006 |
| PatchEditorPanel._panel_mounted | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-002 |
| PatchEditorPanel._focus_active_tab_chip | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-003 |
| PatchEditorPanel._on_staging_sheet_selection_changed | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-005 |
| PatchEditorPanel._is_workbench_drawer_or_overlay_open | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-002, R-PF2-003, R-PF2-005 |
| PatchEditorPanel._refresh_drawer_breadcrumb | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-005, R-PF2-008 |
| PatchEditorPanel._sync_workbench_layout | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-001, R-PF2-002, R-PF2-003, R-PF2-004, R-PF2-005, R-PF2-006, R-PF2-007, R-PF2-008 |
| PatchEditorPanel._on_inspector_resized | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-005, R-PF2-006 |
| PatchEditorPanel._sync_json_control_labels | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-007 |
| PatchEditorPanel._sync_whole_bytes_button | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-005 |
| PatchEditorPanel._sync_funnel_button | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-005 |
| PatchEditorPanel._apply_narrow_filter_styles | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-005 |
| PatchEditorPanel._sync_responsive_chrome | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-002, R-PF2-003, R-PF2-005, R-PF2-006, R-PF2-007 |
| PatchEditorPanel._show_tab | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-001, R-PF2-002, R-PF2-003, R-PF2-005, R-PF2-006 |
| PatchEditorPanel.action_toggle_funnel_studio | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-003 |
| PatchEditorPanel.action_toggle_raw_target | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-003 |
| PatchEditorPanel.check_action | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-005 |
| PatchEditorPanel.action_close_raw_target_if_open | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-005 |
| PatchEditorPanel._focus_sheet_body_or_panel | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-005 |
| PatchEditorPanel._on_breadcrumb_clicked | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-005 |
| EntriesMixin._live_strip_bytes | s19_app/tui/screens_directionb/patch_editor/entries.py | R-PF2-006 |
| EntriesMixin._render_before_after_card | s19_app/tui/screens_directionb/patch_editor/entries.py | R-PF2-006 |
| EntriesMixin._refresh_doc_tally | s19_app/tui/screens_directionb/patch_editor/entries.py | R-PF2-006 |
| EntriesMixin.refresh_entries | s19_app/tui/screens_directionb/patch_editor/entries.py | R-PF2-006 |
| Variant F Workbench Drawer and Overlay rules | s19_app/tui/styles.tcss | R-PF2-001, R-PF2-002, R-PF2-003, R-PF2-004, R-PF2-005, R-PF2-006, R-PF2-007 |
