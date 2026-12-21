# Patch Editor Variant F — Increment 2 Code-Wire Graph

## Nodes

LayoutMixin.compose
req: R-PF2-001, R-PF2-005
in: LayoutMixin self
out: ComposeResult widgets
func: composes Patch Editor with `#patch_sheet_win` and `#patch_inspector` wrapped inside `#patch_workspace_split`, mounts `#patch_drawer_breadcrumb` above `#patch_tabs` inside `#patch_inspector`, delegates extra sheet panes and tab buttons to subclass hooks, and keeps all JSON/Inspector widget parent contracts intact
examples: (T-1) mounted panel -> `#patch_sheet_win` and `#patch_inspector` are direct children of `#patch_workspace_split`, `#patch_drawer_breadcrumb` precedes `#patch_tabs`, `#patch_history_strip` remains direct child of `#patch_win_json`
module: s19_app/tui/screens_directionb/patch_editor/layout.py

PatchEditorPanel.compose
req: R-PF2-001, R-PF2-005
in: PatchEditorPanel self
out: ComposeResult widgets
func: wraps `#patch_identity_ribbon` with `#patch_lifecycle_stepper` inside `#patch_top_bar` while preserving `#patch_workspace_split`, and supplies FunnelPane and Jump/Unstage/Whole Bytes/Funnel controls via layout hooks
examples: (T-2) mounted PatchEditorPanel at `118x54` on default `Patch script` tab -> `#patch_workspace_split` holds `#patch_sheet_win` and `#patch_inspector` (height `6`), `#patch_funnel_pane` sits inside `#patch_sheet_switcher`, and `#patch_tabs` holds all four tab chips plus action chips
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._is_workbench_drawer_or_overlay_open
req: R-PF2-002, R-PF2-003, R-PF2-005
in: PatchEditorPanel self
out: bool open_state
func: returns True when mounted and `#patch_tab_switcher.current` is a non-script tab (`patch_pane_inspector`, `patch_win_json`, or `patch_win_checks`)
examples: (T-3) default `patch_win_script` -> False; after clicking `#patch_tab_json` -> True
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_workbench_layout
req: R-PF2-001, R-PF2-002, R-PF2-003, R-PF2-004, R-PF2-005, R-PF2-006, R-PF2-007, R-PF2-008
in: PatchEditorPanel self
out: None
func: synchronizes `-drawer-open`, `-drawer-wide`, `-drawer-compact` on `#patch_workspace_split` and `-overlay-open`, `-compact-tray` on `#patch_editor_panel`, paints scrubbed literal `#patch_drawer_breadcrumb` (`_matrix_scrub`, <= 40 cells), compacts narrow-drawer tab and JSON button labels below 150 columns, refreshes `#patch_doc_tally`, and schedules layout and card repaint on mode transition
examples: (T-4) `120x34` Inspector tab -> `-drawer-open` True, `-drawer-wide` False, `-overlay-open` False, `#v2_right_pane` display False, `#patch_inspector` border_title `"LANDS IN"`, `#patch_drawer_breadcrumb` visible; (T-5) `200x44` JSON tab -> `-drawer-open` and `-drawer-wide` True, `#patch_json_view` height >= 22; (T-6) `80x24` Inspector tab -> `-overlay-open` True, `#patch_sheet_win` hidden, `#patch_filter_row` visible; (T-7) `80x24` Script tab -> `-compact-tray` True, `#patch_inspector` height `3`, `#patch_tab_switcher` hidden; (T-8) hostile symbol `"\x1b[31mSYM\u202e" + "X" * 60` -> breadcrumb text contains zero ESC/CSI/bidi residues and symbol <= 40 cells
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._show_tab
req: R-PF2-001, R-PF2-002, R-PF2-003, R-PF2-005, R-PF2-006
in: PatchEditorPanel self, str chip_id
out: None
func: switches `#patch_tab_switcher` for valid tab IDs (safe no-op on unknown IDs), preserves `#patch_inspector.border_title == "LANDS IN"`, toggles `-expanded`, and invokes `_sync_workbench_layout`
examples: (T-9) unknown `chip_id="patch_tab_unknown"` -> state unchanged; `chip_id="patch_tab_json"` at `120x34` -> `-expanded` and `-drawer-open` True, border_title `"LANDS IN"`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_responsive_chrome
req: R-PF2-002, R-PF2-003, R-PF2-004, R-PF2-006, R-PF2-007
in: PatchEditorPanel self
out: None
func: updates responsive narrow/compact classes, chip labels, and delegates drawer/overlay/compact-tray transitions to `_sync_workbench_layout` on mount and resize
examples: (T-10) resizing from `120x34` to `104x30` while JSON tab is open transitions cleanly from `-drawer-open` to `-overlay-open`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.check_action
req: R-PF2-005
in: PatchEditorPanel self, str action, tuple parameters
out: Optional[bool] allowed
func: enables Escape action `close_raw_target_if_open` whenever panel is active and FunnelPane, RawTargetPane, or non-script workbench drawer/overlay is open, and propagates Escape otherwise
examples: (T-11) `patch_tab_script` with Funnel/RawTarget closed -> False; `patch_tab_inspector` open -> True
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_close_raw_target_if_open
req: R-PF2-005
in: PatchEditorPanel self
out: None
func: handles Escape with strict priority closing FunnelPane first, then RawTargetPane, then returning an open workbench drawer or overlay to `patch_tab_script` and focusing `#patch_sheet_body`
examples: (T-12) FunnelPane open with JSON tab -> Escape closes FunnelPane first; JSON drawer open with Funnel/RawTarget closed -> Escape switches to `patch_tab_script` and closes drawer
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.on_click
req: R-PF2-005
in: PatchEditorPanel self, events.Click event
out: None
func: closes an open workbench drawer or overlay back to `patch_tab_script` and rehomes focus when the operator clicks `#patch_drawer_breadcrumb`
examples: (T-13) clicking `#patch_drawer_breadcrumb` while Inspector drawer is open switches to `patch_tab_script` and removes `-drawer-open`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

EntriesMixin._live_strip_bytes
req: R-PF2-006
in: EntriesMixin self
out: int per_row
func: computes BeforeAfterCard bytes per row from live `#patch_inspector.content_region.width` using `STRIP_ROW_BYTES` (`3*k + 8 <= insp_w - 3`) falling back to `self._widths().strip_bytes` before measure
examples: (T-14) inspector content width `54` -> `8` bytes/row; width `76` -> `16` bytes/row
module: s19_app/tui/screens_directionb/patch_editor/entries.py

EntriesMixin._render_before_after_card
req: R-PF2-006
in: EntriesMixin self, Optional[int] index
out: None
func: renders `#patch_before_after_card` for the selected entry using `_live_strip_bytes()` so hex rows never wrap inside a narrow right drawer or wide overlay
examples: (T-15) `120x34` Inspector drawer with 2-byte staged entry -> card renders at 8 bytes/row with zero line wrapping
module: s19_app/tui/screens_directionb/patch_editor/entries.py

EntriesMixin._refresh_doc_tally
req: R-PF2-006
in: EntriesMixin self
out: None
func: updates `#patch_doc_tally` with a 1-line summary when attached app viewport height < 30 rows and full `_tally_text()` when height >= 30 rows
examples: (T-16) `80x24` Inspector with 5 entries -> `#patch_doc_tally` height `1`, `#patch_pane_inspector.max_scroll_y == 0`; `120x34` -> multi-line tally
module: s19_app/tui/screens_directionb/patch_editor/entries.py

EntriesMixin.refresh_entries
req: R-PF2-006
in: EntriesMixin self, Sequence rows, object mem_map, object document
out: None
func: repopulates ledger rows, calls `_refresh_doc_tally()` for responsive tally sizing, and repaints `#patch_before_after_card`
examples: (T-17) refreshing 5 entries at `80x24` keeps `#patch_doc_tally` single-line without wrapping
module: s19_app/tui/screens_directionb/patch_editor/entries.py
