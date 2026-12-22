# Patch Editor Variant F — Increment 2 Code-Wire Graph

## Nodes

_InspectorPane.on_resize
req: R-PF2-006
in: _InspectorPane self, events.Resize event
out: None
func: notifies the ancestor PatchEditorPanel via `_on_inspector_resized()` whenever `#patch_inspector` settles at a new width so BeforeAfterCard and breadcrumb repaint deterministically
examples: (T-1) `#patch_inspector` resizing from 116 cols to 54 cols on drawer open invokes `_on_inspector_resized()` and repaints BeforeAfterCard at 8 bytes/row
module: s19_app/tui/screens_directionb/patch_editor/layout.py

LayoutMixin.compose
req: R-PF2-001, R-PF2-004, R-PF2-005
in: LayoutMixin self
out: ComposeResult widgets
func: composes Patch Editor with `#patch_sheet_win` and `_InspectorPane(id="patch_inspector")` wrapped inside `#patch_workspace_split`, mounts `#patch_drawer_breadcrumb` above `#patch_tabs` inside `#patch_inspector`, and keeps all JSON/Inspector widget DOM parent contracts and 6-row default `Patch script` ledger intact
examples: (T-2) mounted panel -> `#patch_sheet_win` and `#patch_inspector` are direct children of `#patch_workspace_split`, `#patch_drawer_breadcrumb` precedes `#patch_tabs`, `#patch_history_strip` remains direct child of `#patch_win_json`, `#patch_inspector` height is `6` on default `Patch script` at `80x24` and `118x54`
module: s19_app/tui/screens_directionb/patch_editor/layout.py

LayoutMixin._apply_layout
req: R-PF2-006
in: LayoutMixin self
out: None
func: recomputes ledger and strip widths from settled container widths without overwriting ledger column widths from narrow drawer width while `#patch_win_script` is hidden
examples: (T-3) opening and closing Inspector drawer at `120x34` preserves full-width `#patch_doc_entries_table` columns on return to `Patch script`
module: s19_app/tui/screens_directionb/patch_editor/layout.py

_scrub_breadcrumb_symbol
req: R-PF2-008
in: object raw, int max_cells
out: str cleaned
func: strips ANSI CSI/OSC/DCS/ESC, C0/C1/DEL, Unicode Cc/Cf/Zl/Zp via `_matrix_scrub`, removes invisible filler and Unicode Mn combining marks, and bounds by `cell_len` to at most `max_cells`
examples: (T-4) `"\x1b[31m\x1b]0;t\x07SYM\u202e\u200b\u3164\u0301" + "A" * 60` with max_cells `40` -> `"SYM" + "A" * 37` with `cell_len == 40` and zero escape/bidi/filler/Mn chars
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._viewport_size
req: R-PF2-002, R-PF2-003, R-PF2-006
in: PatchEditorPanel self
out: tuple[int, int] size
func: reads screen width and height cleanly without `self.app` access and falls back safely to `self.size` or `(0, 0)` pre-mount
examples: (T-5) unmounted `PatchEditorPanel.__new__(PatchEditorPanel)` returns `(0, 0)`; mounted at `120x34` returns `(120, 34)`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._panel_mounted
req: R-PF2-002
in: PatchEditorPanel self
out: bool mounted
func: checks public `self.is_mounted` while safely returning False on unmounted `PatchEditorPanel.__new__` instances
examples: (T-5b) `PatchEditorPanel.__new__(PatchEditorPanel)._panel_mounted()` returns False
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._focus_active_tab_chip
req: R-PF2-003
in: PatchEditorPanel self
out: None
func: focuses the active `#patch_tabs` chip whenever `-overlay-open` hides a previously focused `#patch_sheet_win` during live resize
examples: (T-5c) resizing from `120x34` drawer to `104x30` overlay with focus on `#patch_sheet_body` focuses active tab chip so `Escape` stays live
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._on_staging_sheet_selection_changed
req: R-PF2-005
in: PatchEditorPanel self, StagingSheet.SelectionChanged event
out: None
func: syncs picker cursor via super and refreshes `#patch_drawer_breadcrumb` live when the operator navigates rows in StagingSheet
examples: (T-5d) pressing Down in `#patch_sheet_body` while Inspector drawer is open updates `#patch_drawer_breadcrumb` from `CAL_RPM_LIM` to `CAL_TORQ_OFF`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._is_workbench_drawer_or_overlay_open
req: R-PF2-002, R-PF2-003, R-PF2-005
in: PatchEditorPanel self
out: bool open_state
func: returns True when mounted and `#patch_tab_switcher.current` is a non-script tab (`patch_pane_inspector`, `patch_win_json`, or `patch_win_checks`)
examples: (T-6) default `patch_win_script` -> False; after clicking `#patch_tab_json` -> True
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._refresh_drawer_breadcrumb
req: R-PF2-005, R-PF2-008
in: PatchEditorPanel self
out: None
func: renders literal `Text` (`markup=False`) into `#patch_drawer_breadcrumb` placing `(Esc)` and `<VIEW>` ahead of scrubbed active symbol and non-bool non-negative hex address within dynamic available width
examples: (T-7) `120x34` Inspector drawer with long or hostile symbol -> `INSPECTOR` and `(Esc)` stay visible, symbol bounded `<= 40` cells, bool address omitted
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_workbench_layout
req: R-PF2-001, R-PF2-002, R-PF2-003, R-PF2-004, R-PF2-005, R-PF2-006, R-PF2-007, R-PF2-008
in: PatchEditorPanel self
out: None
func: toggles `-drawer-open`, `-drawer-wide`, `-drawer-compact` on `#patch_workspace_split` and `-overlay-open` on `#patch_editor_panel`, compacts narrow-drawer tab and JSON button labels, refreshes breadcrumb and tally, and triggers repaint on mode transition
examples: (T-8) `120x34` Inspector -> `-drawer-open` and `-drawer-compact` True, `#v2_right_pane` hidden, `inspector.region.right <= split.region.right`; `200x44` JSON -> `-drawer-wide` True, `#patch_json_view` height >= 22; `80x24` Inspector -> `-overlay-open` True, `#patch_sheet_win` hidden, `#patch_filter_row` visible
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._on_inspector_resized
req: R-PF2-005, R-PF2-006
in: PatchEditorPanel self
out: None
func: repaints BeforeAfterCard, refreshes breadcrumb width budget, and runs `_apply_layout()` when on `patch_win_script` after `#patch_inspector` resizes
examples: (T-9) switching from `Patch script` to `Inspector` at `120x34` triggers `_on_inspector_resized` and paints BeforeAfterCard at 8 bytes/row
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_json_control_labels
req: R-PF2-007
in: PatchEditorPanel self
out: None
func: delegates Paste toggle label to DocumentMixin and enforces `Validate`/`Parse` in `-drawer-compact` versus `Validate & Refresh`/`Parse pasted` otherwise
examples: (T-10) `120x34` JSON drawer -> buttons show `Validate` and `Parse` with zero clip; `200x44` JSON drawer -> `Validate & Refresh` and `Parse pasted`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_whole_bytes_button
req: R-PF2-005
in: PatchEditorPanel self
out: None
func: switches `#patch_whole_bytes_button` to compact `Bytes`/`Sheet` when `_narrow_filter` or `_drawer_compact` is True
examples: (T-11) `120x34` drawer -> label is `Bytes`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_funnel_button
req: R-PF2-005
in: PatchEditorPanel self
out: None
func: switches `#patch_funnel_button` to compact `Fun`/`Fun(N)`/`Sheet` when `_narrow_filter` or `_drawer_compact` is True
examples: (T-12) `120x34` drawer -> compact Funnel label fits inside 54-col `#patch_tabs` without clipping
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._apply_narrow_filter_styles
req: R-PF2-005
in: PatchEditorPanel self, bool narrow
out: None
func: clears inline `#patch_funnel_button` margin to `None` when not narrow so `-drawer-compact` CSS controls tab spacing
examples: (T-13) `narrow=False` leaves `#patch_funnel_button.styles.margin` unset so CSS rules take effect
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_responsive_chrome
req: R-PF2-002, R-PF2-003, R-PF2-005, R-PF2-006, R-PF2-007
in: PatchEditorPanel self
out: None
func: updates responsive narrow/compact classes, chip labels, and invokes `_sync_workbench_layout()` on mount and resize
examples: (T-14) resizing from `120x34` to `104x30` while JSON tab is open transitions cleanly from `-drawer-open` to `-overlay-open`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._show_tab
req: R-PF2-001, R-PF2-002, R-PF2-003, R-PF2-005, R-PF2-006
in: PatchEditorPanel self, str chip_id, bool rehome_to_sheet
out: None
func: switches `#patch_tab_switcher` for valid tab IDs (safe no-op on unknown IDs), preserves `#patch_inspector.border_title == "LANDS IN"`, toggles `-expanded`, runs `_sync_workbench_layout()`, and performs a single clean focus rehome out of hidden `#patch_sheet_win` or back to sheet
examples: (T-15) `80x24` focus on `#patch_sheet_body`, switching to `patch_tab_inspector` moves focus into `#patch_inspector` so Escape stays live; unknown chip_id is a no-op
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_toggle_funnel_studio
req: R-PF2-003
in: PatchEditorPanel self, bool from_button
out: None
func: closes overlay back to `patch_tab_script` before opening FunnelPane when `-overlay-open` is active so Funnel never opens in a hidden sheet
examples: (T-16) `80x24` Inspector overlay -> clicking `#patch_funnel_button` exits overlay and displays visible `#patch_funnel_pane`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_toggle_raw_target
req: R-PF2-003
in: PatchEditorPanel self, bool from_button
out: None
func: closes overlay back to `patch_tab_script` before opening Whole-Bytes/RawTarget when `-overlay-open` is active so RawTarget never opens in a hidden sheet
examples: (T-17) `80x24` Inspector overlay -> pressing `Alt+R` exits overlay and displays visible `#patch_raw_target_pane`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.check_action
req: R-PF2-005
in: PatchEditorPanel self, str action, tuple parameters
out: Optional[bool] allowed
func: enables Escape action `close_raw_target_if_open` whenever panel is active and FunnelPane, RawTargetPane, or workbench drawer/overlay is open
examples: (T-18) `patch_tab_script` with Funnel/RawTarget closed -> False; `patch_tab_inspector` open -> True
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_close_raw_target_if_open
req: R-PF2-005
in: PatchEditorPanel self
out: None
func: closes overlay first in `-overlay-open`, else closes FunnelPane, else closes RawTargetPane only when A2L is loaded or drawer is closed, else closes workbench drawer back to `patch_tab_script`
examples: (T-19) S19-only mode with JSON drawer open -> Escape closes JSON drawer while keeping auto-RawTarget intact; overlay open with Funnel flag -> Escape closes visible overlay first
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._focus_sheet_body_or_panel
req: R-PF2-005
in: PatchEditorPanel self
out: None
func: focuses `#patch_sheet_body` or panel when neither RawTargetPane nor FunnelPane is active
examples: (T-20) closing drawer while FunnelPane is open does not steal focus from FunnelPane
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._on_breadcrumb_clicked
req: R-PF2-005
in: PatchEditorPanel self, events.Click event
out: None
func: handles `@on(events.Click, "#patch_drawer_breadcrumb")` to stop the event and close an open drawer or overlay back to `patch_tab_script`
examples: (T-21) clicking `#patch_drawer_breadcrumb` while Inspector drawer is open switches to `patch_tab_script`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

EntriesMixin._live_strip_bytes
req: R-PF2-006
in: EntriesMixin self
out: int per_row
func: delegates to `patch_layout` using live `#patch_inspector.content_region.width` bounded by drawer proportion before layout settles
examples: (T-22) inspector content width `54` -> `8` bytes/row; width `76` -> `16` bytes/row
module: s19_app/tui/screens_directionb/patch_editor/entries.py

EntriesMixin._render_before_after_card
req: R-PF2-006
in: EntriesMixin self, Optional[int] index
out: None
func: renders `#patch_before_after_card` using `_live_strip_bytes()` so hex rows never wrap in a 120-column drawer
examples: (T-23) `120x34` Inspector drawer with staged entry renders 8 bytes/row with zero line wrap
module: s19_app/tui/screens_directionb/patch_editor/entries.py

EntriesMixin._refresh_doc_tally
req: R-PF2-006
in: EntriesMixin self
out: None
func: renders compact 1-line tally when `_viewport_size()` height < 30 rows and full `_tally_text()` when height >= 30 rows
examples: (T-24) `80x24` Inspector with 5 entries -> `#patch_doc_tally` height `1`, `#patch_pane_inspector.max_scroll_y == 0`
module: s19_app/tui/screens_directionb/patch_editor/entries.py

EntriesMixin.refresh_entries
req: R-PF2-006
in: EntriesMixin self, Sequence rows, object mem_map, object document
out: None
func: repopulates ledger rows, calls `_refresh_doc_tally()`, and repaints `#patch_before_after_card`
examples: (T-25) refreshing 5 entries at `80x24` keeps `#patch_doc_tally` single-line without wrapping
module: s19_app/tui/screens_directionb/patch_editor/entries.py
