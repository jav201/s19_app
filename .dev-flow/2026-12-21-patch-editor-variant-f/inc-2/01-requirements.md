# Requirements, Patch Editor Variant F, increment 2

## User stories

**US-PF2.** As a calibration engineer, I want Inspector, Live JSON, and Checks tabs to open in a full-height right workbench drawer on wide terminals (120 columns and wider) or a full-height focus overlay on compact terminals (below 120 columns) with zero-scroll Inspector forms, adaptive hex strip sizing, Escape return to Staging Sheet, and intact default Patch script geometry, so that I never fight a cramped bottom peephole under a long scroll.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PF2-001 | The system shall wrap `#patch_sheet_win` and `#patch_inspector` inside a responsive `#patch_workspace_split` container and preserve default `Patch script` tab vertical stacking with `#patch_inspector` height 6 at viewport height 30 rows and taller, superseding `R-BD.5b` fixed 13-row height cap on non-script tabs. [US-PF2] | 2/2 default-tab stack and height invariants | a mutant that omits `#patch_workspace_split` or alters default `Patch script` height at `118x54` |
| R-PF2-002 | When a non-script tab (`patch_tab_inspector`, `patch_tab_json`, or `patch_tab_checks`) is active and viewport width is at least 120 columns, the system shall add `-drawer-open` to `#patch_workspace_split` (plus `-drawer-wide` at 160 columns and wider), arrange `#patch_sheet_win` and `#patch_inspector` side-by-side at full height (52/48 percent at 120 to 159 columns and 56/44 percent at 160 columns and wider), hide `#v2_right_pane` so `#v2_left_col` expands across `#patch_sheet_win`, and preserve `#patch_inspector` border title `LANDS IN`. [US-PF2] | 6/6 drawer geometry checks at `120x34` and `200x44` | a mutant that omits `-drawer-open`, leaves `#v2_right_pane` displayed in drawer mode, or overwrites `#patch_inspector` border title |
| R-PF2-003 | When a non-script tab (`patch_tab_inspector`, `patch_tab_json`, or `patch_tab_checks`) is active and viewport width is below 120 columns, the system shall add `-overlay-open` to `#patch_editor_panel`, hide `#patch_sheet_win`, keep `#patch_filter_row` displayed, and expand `#patch_inspector` to full vertical workspace height (`height: 1fr`). [US-PF2] | 6/6 overlay geometry checks at `80x24` and `104x30` | a mutant that keeps `#patch_sheet_win` displayed in overlay mode, hides `#patch_filter_row`, or retains fixed 13-row height |
| R-PF2-004 | When the `Patch script` tab is active and viewport height is below 30 rows, the system shall add `-compact-tray` to `#patch_editor_panel`, size `#patch_inspector` to 3 rows, hide `#patch_tab_switcher`, keep `#patch_tabs` visible and clickable, and keep `#patch_sheet_win` at least 12 rows tall. [US-PF2] | 3/3 compact-tray invariants at `80x24` | a mutant that omits `-compact-tray` at height 24 or hides `#patch_tabs` |
| R-PF2-005 | When a non-script tab is active in drawer or overlay mode, the system shall display `#patch_drawer_breadcrumb` above `#patch_tabs` showing the `(Esc)` return cue and active view, return to `patch_tab_script` and rehome focus on `Escape` (preserving Funnel and Whole-Bytes Escape priority) or click on `#patch_drawer_breadcrumb`, and keep all displayed `#patch_tabs` buttons unclipped inside a 120-column right drawer. [US-PF2] | 4/4 breadcrumb, Escape priority, and narrow-drawer tab checks | a mutant that intercepts Funnel or RawTarget Escape, fails to return to `patch_tab_script` on Escape, or clips `#patch_tabs` at `120x34` |
| R-PF2-006 | When the Inspector tab is active across `80x24`, `104x30`, `120x34`, and `200x44` viewports, the system shall derive `#patch_before_after_card` bytes per row from live `#patch_inspector` content width (8 bytes per row in a 120-column drawer and 16 bytes per row in wider panes), compact `#patch_doc_entry_inputs` to 3 rows and `#patch_doc_tally` to 1 line below 30 rows, and achieve zero hidden vertical scroll (`max_scroll_y == 0`) on `#patch_pane_inspector` for a single-row scalar entry. [US-PF2] | 4/4 breakpoints zero Inspector scroll and zero hex wrap | a mutant that uses stale full-width `strip_bytes` in drawer mode or omits 3-row input compaction at `80x24` |
| R-PF2-007 | When the JSON tab is active, the system shall keep `#patch_json_verdict` displayed at height 1 and keep `#patch_json_stamp`, `#patch_history_strip`, `#patch_history_controls`, `#patch_execute_row`, and `#patch_scope_line` displayed in their existing DOM parents, compact `#patch_execute_row` onto 1 horizontal row, shorten `#patch_json_validate_refresh_button` (`Validate`) and `#patch_paste_parse_button` (`Parse`) inside narrow drawers below 150 columns so zero JSON buttons clip, and give `#patch_json_view` at least 4 rows at `80x24`, 12 rows at `120x34`, and 22 rows at `200x44`. [US-PF2] | 4/4 breakpoints JSON height, DOM parent, and zero-clip checks | a mutant that hides `#patch_json_verdict`, reparents `#patch_history_strip`, or leaves wide button labels clipping at `120x34` |
| R-PF2-008 | If the selected A2L symbol name rendered in `#patch_drawer_breadcrumb` contains ANSI escape sequences, control characters, Unicode bidi overrides, zero-width or line-separator characters, or text wider than 40 terminal cells, then the system shall strip hostile sequences via `_matrix_scrub` and bound the symbol to at most 40 cells using literal `Text` (`markup=False`) without raising an exception. [US-PF2] | 4/4 hostile symbol payloads sanitized and bounded <= 40 | a mutant that passes raw unsanitized symbol strings into `#patch_drawer_breadcrumb` or enables markup parsing |

## Slice

| Function | File | Requirements |
|---|---|---|
| LayoutMixin.compose | s19_app/tui/screens_directionb/patch_editor/layout.py | R-PF2-001, R-PF2-005 |
| PatchEditorPanel.compose | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-001, R-PF2-005 |
| PatchEditorPanel._is_workbench_drawer_or_overlay_open | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-002, R-PF2-003, R-PF2-005 |
| PatchEditorPanel._sync_workbench_layout | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-001, R-PF2-002, R-PF2-003, R-PF2-004, R-PF2-005, R-PF2-006, R-PF2-007, R-PF2-008 |
| PatchEditorPanel._show_tab | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-001, R-PF2-002, R-PF2-003, R-PF2-005, R-PF2-006 |
| PatchEditorPanel._sync_responsive_chrome | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-002, R-PF2-003, R-PF2-004, R-PF2-006, R-PF2-007 |
| PatchEditorPanel.check_action | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-005 |
| PatchEditorPanel.action_close_raw_target_if_open | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-005 |
| PatchEditorPanel.on_click | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PF2-005 |
| EntriesMixin._live_strip_bytes | s19_app/tui/screens_directionb/patch_editor/entries.py | R-PF2-006 |
| EntriesMixin._render_before_after_card | s19_app/tui/screens_directionb/patch_editor/entries.py | R-PF2-006 |
| EntriesMixin._refresh_doc_tally | s19_app/tui/screens_directionb/patch_editor/entries.py | R-PF2-006 |
| EntriesMixin.refresh_entries | s19_app/tui/screens_directionb/patch_editor/entries.py | R-PF2-006 |
| Variant F Workbench Drawer and Overlay rules | s19_app/tui/styles.tcss | R-PF2-001, R-PF2-002, R-PF2-003, R-PF2-004, R-PF2-005, R-PF2-006, R-PF2-007 |
