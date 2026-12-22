# TUI Design 0.8.0 Batch 3, increment 4 graph

The prototype is this graph only, written as the differences from increment 3 (`6f595f275`), updated for E3 findings F-1 through F-11. Four source files are touched (`<= 4` budget): `s19_app/tui/screens_directionb/cdfx_import.py`, `s19_app/tui/screens_directionb/cdfx_export_modal.py`, `s19_app/tui/app/patch.py`, and `s19_app/tui/styles.tcss`. Standing-test contracts and live-measured Textual 8.2.8 invariants preserved verbatim: (1) `test_r_u2_2` (`tests/test_u2_inc1_layout_contrast_map.py:222-313`) opens unloaded `CdfxImportPanel` at `(80, 24)` asserting `#cdfx_imp_action_row.height >= 2` and `#cdfx_imp_report_dest.width >= 12` before & after `set_exported_patch(...)` (F-1) — therefore `#cdfx_imp_action_row_secondary` starts visible when unloaded (`self._plan is None`), auto-collapses below `110` cols once a plan loads (unless overridden via `_more_open_override` or expanded by `set_exported_patch`), and toggles freely via `#cdfx_imp_more_button` or `m`; (2) `test_r_tb3_2` (same test file `tests/test_tui_b3_compare_reports.py`, F-2) is reconciled to probe `#cdfx_imp_close_button` for generic `.cdfx-imp-btn` and expect `("#0a0e1b", "#e9e9e9")` on `#cdfx_imp_cat_all.-selected:focus`; (3) `S19TuiApp` binds `ctrl+s` with `priority=True` (`core.py:229`, F-3), so `CdfxExportPatchScreen` binds `w` (`write_patch`, input-guarded) instead of `ctrl+s` alongside `c`/`s`/`a`/`y`/`space`/`escape`; (4) `CdfxExportPatchScreen` `-compact` (`< 110` cols) uses empirically verified full-fit CSS (`width: 98%; height: 100%; max-height: 100%; padding: 0;`, zeroed inter-row margins, `#cdfx_exp_left { height: 2fr; }`, `#cdfx_exp_right { height: 1fr; }`, `#cdfx_exp_table { min-height: 3; }`, `#cdfx_exp_funnel_scroll { height: 2; }`, `#cdfx_exp_dest_lbl { max-width: 10; }`, compact buttons, `#cdfx_exp_json_scroll { padding: 0 0 0 1; }`, F-4, F-10) ensuring zero clipping across all 4 sizes; (5) `PatchMixin.on_cdfx_import_panel_load_requested` imports `asyncio` and `math` (never `safe_text`, preserving `test_import_census.py`, F-9), runs relative path resolution + `parse_cdfx_file` + `reconcile_cdfx_with_a2l` off-thread via `await asyncio.to_thread(...)` on a snapshotted `mem_map` copy, checks `panel.is_mounted and panel._load_seq == seq and self.current_a2l_data is a2l_data`, and exposes `panel.invalidate_load()` (called on close, F-5); (6) `CdfxImportPanel` keeps `0` stock `Input()` imports/calls (checking `OsClipboardInput` / `check_consume_key`, F-7), adds `action_export_json` (`ctrl+e`) + status-aware `ExportJsonRequested` guard (F-6), resets `_limits_by_symbol` cleanly in `render_plan` and parses A2L string limits safely with proportional & out-of-bounds marker placement (F-8); (7) every appended `CdfxImportPanel` rule is prefixed `#cdfx_import_panel` (F-11) strictly after line 6961 of `styles.tcss` (pure LF, `$` tokens only, zero `#RRGGBB` anywhere in `cdfx_export_modal.py`, `cdfx_import.py`, or `styles.tcss`).

## Nodes

CdfxImportPanel.compose
req: R-TB3.12
in: CdfxImportPanel self
out: ComposeResult
func: declares `ctrl+c` (`copy_highlighted_row`), `ctrl+e` (`export_json`), and `m` (`toggle_more_actions`) `BINDINGS` (zero stock `Input` import, F-7), initializes `self._status_filter = "all"`, `self._more_open_override: Optional[bool] = None`, `self._limits_by_symbol: Dict[str, Tuple[Optional[float], Optional[float]]] = {}`, `self._load_seq = 0`, `self._panel_width = 0`, marks `#cdfx_imp_load_button` and `#cdfx_imp_apply_patch` with `-primary`, adds `Button("⋯ More", id="cdfx_imp_more_button", classes="cdfx-imp-action-btn", compact=True)` to `#cdfx_imp_action_row_primary`, and mounts `#cdfx_imp_status_row` holding status pills (`#cdfx_imp_st_all`, `#cdfx_imp_st_ready`, `#cdfx_imp_st_warning`, `#cdfx_imp_st_blocked`)
examples: (T-1) mounted `#cdfx_import_panel` exposes `-primary` on `#cdfx_imp_load_button` and `#cdfx_imp_apply_patch`, `#cdfx_imp_more_button`, and all 4 `#cdfx_imp_st_*` pills while keeping 0 stock `Input()` calls
module: s19_app/tui/screens_directionb/cdfx_import.py

CdfxImportPanel._apply_width_class
req: R-TB3.12, R-TB3.13
in: CdfxImportPanel self; int width
out: None
func: records `self._panel_width = width`, preserves `cdfx-imp-narrow` strictly at `width < _CDFX_IMPORT_NARROW_COLS` (`85`, preserving `test_tui_cdfx_import.py:769`), toggles additive `"-compact-split"` when `width < 110` (stacking `#cdfx_imp_list_pane` above `#cdfx_imp_detail_pane`), and calls `_sync_secondary_action_row()` so unloaded panels stay expanded (`test_r_u2_2`, F-1) while loaded panels auto-collapse secondary actions below `110` cols unless overridden
examples: (T-2) unloaded at `80x24`, `#cdfx_imp_action_row_secondary` stays visible (`test_r_u2_2`); once a plan loads at `80x24` or `104x30`, `-compact-split` is True and secondary row auto-collapses until `[ ⋯ More ]` is toggled; at `120x34` & `200x44`, secondary row stays visible
module: s19_app/tui/screens_directionb/cdfx_import.py

CdfxImportPanel.invalidate_load
req: R-TB3.13
in: CdfxImportPanel self
out: None
func: bumps monotonic `self._load_seq += 1` so any in-flight off-thread CDFX parse/reconcile discards stale results on return (F-5)
examples: (T-3) calling `panel.invalidate_load()` increments `panel._load_seq` by 1 and prevents an in-flight load from overwriting the panel
module: s19_app/tui/screens_directionb/cdfx_import.py

CdfxImportPanel.set_exported_patch
req: R-TB3.12
in: CdfxImportPanel self; str written_path; str funnel_snippet
out: None
func: records exported path/snippet, reveals handoff buttons, and when `written_path` or `funnel_snippet` is non-empty sets `_more_open_override = True` and syncs secondary row visible so post-export handoff chips are never hidden (F-1)
examples: (T-4) calling `set_exported_patch("demo.json", "VAR=01")` at `80x24` ensures `#cdfx_imp_action_row_secondary` and handoff buttons are visible
module: s19_app/tui/screens_directionb/cdfx_import.py

CdfxImportPanel.render_plan
req: R-TB3.12
in: CdfxImportPanel self; Any plan; Optional[Mapping[str, Tuple[Optional[float], Optional[float]]]] limits_by_symbol
out: None
func: stores `plan`, resets `self._limits_by_symbol = dict(limits_by_symbol) if limits_by_symbol is not None else {}` (clearing stale bounds from prior loads, F-8), updates status pill labels with exact live counts derived from `plan.items` (`refresh(layout=True)`), calls `_sync_secondary_action_row()`, and repopulates table and detail panes
examples: (T-5) calling `render_plan(plan, limits_by_symbol={"TRQ_MAX_LIM": (0.0, 500.0)})` updates `#cdfx_imp_st_*` live counts and passes `[0..500]` to `_build_preview_text`
module: s19_app/tui/screens_directionb/cdfx_import.py

CdfxImportPanel._filtered_items
req: R-TB3.12
in: CdfxImportPanel self
out: List[Any]
func: filters `self._plan.items` by active category chip (`_category_filter`), active status pill (`_status_filter`: `"all"` or exact `item.status`), and live `ListFilterInput` search query in intersection order
examples: (T-6) selecting `#cdfx_imp_st_warning` narrows rows to warning items only; selecting `#cdfx_imp_st_blocked` isolates blocked items; selecting `#cdfx_imp_st_all` restores all category-matched items
module: s19_app/tui/screens_directionb/cdfx_import.py

CdfxImportPanel._build_preview_text
req: R-TB3.12
in: CdfxImportPanel self; Any item
out: Text
func: resolves `(lo, hi)` from `self._limits_by_symbol.get(short_name)` (fallback `getattr(item, "lower_limit", None)` / `upper_limit`), skips numeric ruler positioning for `ASCII` / non-numeric values (F-8), formats finite bounds compactly (`[lo..hi]` via `:g`), and when finite `val` and `(lo, hi)` with `lo < hi` exist places `▲` left of `├` when `val < lo`, right of `┤` when `val > hi`, or proportionally at `0..12` on the 13-cell bar, keeping all untrusted strings escaped via `safe_text`
examples: (T-7) scalar `TRQ_MAX_LIM = 385.0` with `(0.0, 500.0)` renders `Limits [0..500]` + proportional ruler; `FUEL_CUT_RPM = 7200` with `(4000.0, 7000.0)` renders `[4000..7000]` with `▲` past the right rail (`├────────────┤▲`)
module: s19_app/tui/screens_directionb/cdfx_import.py

CdfxImportPanel.action_toggle_more_actions
req: R-TB3.12
in: CdfxImportPanel self
out: None
func: keyboard-guarded `m` action checking `isinstance(focused, OsClipboardInput) or focused.check_consume_key("m", "m")` (zero stock `Input` import, F-7) delegating to unconditional `_toggle_more_actions()` (which button presses call directly even when `#cdfx_imp_path` has focus)
examples: (T-8) pressing `#cdfx_imp_more_button` while `#cdfx_imp_path` has focus toggles secondary row visibility, while typing `m` inside `#cdfx_imp_path` inserts `"m"` without toggling
module: s19_app/tui/screens_directionb/cdfx_import.py

CdfxImportPanel.action_export_json
req: R-TB3.12
in: CdfxImportPanel self
out: None
func: `ctrl+e` action delegating to shared `_emit_export_json()` (F-6), which checks `is_filtered = (category != "all" or status != "all" or bool(search))`, refuses cleanly via `set_status` if `is_filtered and not self._visible_rows`, and otherwise posts `ExportJsonRequested(selected_names)`
examples: (T-9) filtering to `Blocked` or zero-match search and clicking `Export JSON…` / pressing `ctrl+e` respects active status filter instead of silently exporting all items
module: s19_app/tui/screens_directionb/cdfx_import.py

CdfxImportPanel.on_button_pressed
req: R-TB3.12
in: CdfxImportPanel self; Button.Pressed event
out: None
func: dispatches `#cdfx_imp_more_button` to unconditional `_toggle_more_actions()` (F-7), `#cdfx_imp_export_json_button` to `_emit_export_json()` (F-6), `#cdfx_imp_st_<key>` pills to status filter state + `_populate_table()`, alongside all existing category and target handlers
examples: (T-10) clicking `#cdfx_imp_st_ready` selects `#cdfx_imp_st_ready` and filters `#cdfx_imp_table` to ready rows
module: s19_app/tui/screens_directionb/cdfx_import.py

CdfxExportPatchScreen.compose
req: R-TB3.14
in: CdfxExportPatchScreen self
out: ComposeResult
func: registers direct bindings (`c` -> `toggle_changed`, `s` -> `toggle_strict`, `a` -> `toggle_addressing`, `y` -> `copy_funnel`, `w` -> `write_patch`, replacing unreachable `ctrl+s`, F-3) alongside `escape` and `space`, keeps all existing widget IDs intact, and appends 1-row `Static("Space Funnel ${VAR} · c Changed · s Strict · a Addr · y Copy · w Write · Esc Cancel", id="cdfx_exp_keybar", classes="modal-keybar", markup=False)` inside `#cdfx_exp_dialog` (zero `#RRGGBB` literals anywhere in file, F-9)
examples: (T-11) mounted `CdfxExportPatchScreen` contains `#cdfx_exp_keybar` with `markup=False` and all 7 bindings declared
module: s19_app/tui/screens_directionb/cdfx_export_modal.py

CdfxExportPatchScreen.on_mount
req: R-TB3.14
in: CdfxExportPatchScreen self
out: None
func: installs table columns, refreshes plan, applies initial `_apply_width_class(self.size.width or self.app.size.width)` (F-11), and focuses `#cdfx_exp_table`
examples: (T-12) mounting `CdfxExportPatchScreen` at `80x24` or `104x30` activates `-compact` immediately on `#cdfx_exp_dialog`
module: s19_app/tui/screens_directionb/cdfx_export_modal.py

CdfxExportPatchScreen.on_resize
req: R-TB3.14
in: CdfxExportPatchScreen self; events.Resize event
out: None
func: calls `self._apply_width_class(event.size.width)` so live terminal resize switches cleanly between `< 110`-col vertical stack and `>= 110`-col 2-column layout
examples: (T-13) resizing `CdfxExportPatchScreen` from `120x34` to `80x24` activates `-compact` and switches `#cdfx_exp_cols` to vertical layout
module: s19_app/tui/screens_directionb/cdfx_export_modal.py

CdfxExportPatchScreen._apply_width_class
req: R-TB3.14
in: CdfxExportPatchScreen self; int width
out: None
func: when `width > 0`, toggles `"-compact"` on `#cdfx_exp_dialog` for `width < 110` so `80x24` and `104x30` stack `#cdfx_exp_left` above `#cdfx_exp_right` giving `#cdfx_exp_var_input` and `#cdfx_exp_file_input` `>= 12` cols with zero clipping (F-4)
examples: (T-14) at `80x24` and `104x30`, `#cdfx_exp_dialog.has_class("-compact")` is True, `#cdfx_exp_var_input.region.width >= 12`, `#cdfx_exp_file_input.region.width >= 12`, and all rows stay contained inside their parent panes
module: s19_app/tui/screens_directionb/cdfx_export_modal.py

CdfxExportPatchScreen.action_toggle_changed
req: R-TB3.14
in: CdfxExportPatchScreen self
out: None
func: when `not isinstance(self.focused, Input)`, delegates to unconditional `_toggle_changed()` (shared with `#cdfx_exp_opt_changed` button press, F-7)
examples: (T-15) pressing `c` on `#cdfx_exp_table` flips `_changed_only`; typing `c` in `#cdfx_exp_var_input` does not toggle
module: s19_app/tui/screens_directionb/cdfx_export_modal.py

CdfxExportPatchScreen.action_toggle_strict
req: R-TB3.14
in: CdfxExportPatchScreen self
out: None
func: when `not isinstance(self.focused, Input)`, delegates to unconditional `_toggle_strict()` (shared with `#cdfx_exp_opt_strict` button press)
examples: (T-16) pressing `s` on `#cdfx_exp_table` flips `_strict_a2l` and updates A2L gate bar
module: s19_app/tui/screens_directionb/cdfx_export_modal.py

CdfxExportPatchScreen.action_toggle_addressing
req: R-TB3.14
in: CdfxExportPatchScreen self
out: None
func: when `not isinstance(self.focused, Input)`, delegates to unconditional `_toggle_addressing()` (shared with `#cdfx_exp_opt_addr` button press)
examples: (T-17) pressing `a` on `#cdfx_exp_table` switches `_addressing` between `"symbol"` and `"address"`
module: s19_app/tui/screens_directionb/cdfx_export_modal.py

CdfxExportPatchScreen.action_copy_funnel
req: R-TB3.14
in: CdfxExportPatchScreen self
out: None
func: when `not isinstance(self.focused, Input)`, delegates to unconditional `_copy_funnel_snippet()` (shared with `#cdfx_exp_copy_funnel` button press)
examples: (T-18) pressing `y` on `#cdfx_exp_table` after binding a Funnel var invokes `copy_fn` and sets status `"ok"`
module: s19_app/tui/screens_directionb/cdfx_export_modal.py

CdfxExportPatchScreen.action_write_patch
req: R-TB3.14
in: CdfxExportPatchScreen self
out: None
func: when `not isinstance(self.focused, Input)` and `#cdfx_exp_write_btn` is enabled, triggers `self._perform_write()` (`w` direct shortcut, F-3)
examples: (T-19) pressing `w` on `#cdfx_exp_table` when write is enabled invokes `_perform_write()` and dismisses with written result, while typing `w` inside `#cdfx_exp_var_input` does not submit
module: s19_app/tui/screens_directionb/cdfx_export_modal.py

PatchMixin._extract_a2l_limits_map
req: R-TB3.12
in: S19TuiApp self; Any a2l_data
out: Dict[str, Tuple[Optional[float], Optional[float]]]
func: safely parses string/numeric `lower_limit` and `upper_limit` from `a2l_data.get("tags", ())` (rejecting `None`, `bool`, and non-finite `NaN`/`inf` via `math.isfinite`, F-8) and maps symbol name -> `(lo, hi)` whenever at least one bound is finite
examples: (T-20) extracting limits from `ecu_modal.a2l` maps `"TRQ_MAX_LIM"` to `(0.0, 500.0)` and safely ignores `None`/`"NaN"`/`bool`
module: s19_app/tui/app/patch.py

PatchMixin.on_cdfx_import_panel_load_requested
req: R-TB3.12, R-TB3.13
in: S19TuiApp self; CdfxImportPanel.LoadRequested event
out: None
func: `async def` handler (importing `asyncio`/`math`, never `safe_text`, F-9) that validates path and loaded A2L on UI thread, snapshots `raw_path`, `base_dir`, `a2l_data`, `mem_map` copy (`dict(loaded.mem_map)` if present), and `limits_map`, bumps `panel._load_seq += 1` (`seq`), sets `"Loading CDFX..."` status, offloads relative path resolution + `parse_cdfx_file` + `reconcile_cdfx_with_a2l` via `await asyncio.to_thread(...)` inside `try/except Exception` (reporting bounded `f"CDFX load failed: {type(exc).__name__}"`, F-9), checks `panel.is_mounted and panel._load_seq == seq and self.current_a2l_data is a2l_data` after `await` (F-5), preserves prior valid plan on refusal/error, and calls `panel.render_plan(plan, limits_by_symbol=limits_map)` on success; `_set_patch_cdfx_mode(False)` also calls `panel.invalidate_load()`
examples: (T-21) monkeypatching `parse_cdfx_file` proves off-thread execution (`tid != loop_tid`), calling `panel.invalidate_load()` mid-flight drops stale results, and raised exceptions with secret host paths emit only bounded `type(exc).__name__`
module: s19_app/tui/app/patch.py

b3_cdfx_import_and_modal_css
req: R-TB3.12, R-TB3.13, R-TB3.14, R-TB3.15
in: appended Batch 3 Inc 4 CSS rules in `s19_app/tui/styles.tcss`
out: tokenized rules using `CALM_DARK_THEME` `$` variables exclusively
func: prefixes all `CdfxImportPanel` rules with `#cdfx_import_panel` (F-11): `-primary` button accents & high-contrast `$fg-base`/`$bg-base` `:focus`, `#cdfx_imp_status_row` / `.cdfx-imp-status-chip` + `-selected` + `-selected:focus`, `overflow-x: auto; scrollbar-size-horizontal: 0;` on filter/status/action rows, `-compact-split` vertical stack (`width: 100%; height: 1fr; margin-right: 0;`), desktop input caps (`72`/`48`/`48`, search `min-width: 14`), zero-shift `outline-left: thick $accent-calm` on `.cdfx-imp-detail-scroll:focus`; adds empirically verified `#cdfx_exp_dialog.-compact` full-fit rules (`width: 98%; height: 100%; max-height: 100%; padding: 0;`, zeroed inter-row margins, vertical `#cdfx_exp_cols`, `#cdfx_exp_left { height: 2fr; }`, `#cdfx_exp_right { height: 1fr; }`, `#cdfx_exp_table { min-height: 3; }`, `#cdfx_exp_funnel_scroll { height: 2; }`, `#cdfx_exp_dest_lbl { max-width: 10; }`, compact buttons, F-4), `#cdfx_exp_var_input` & `#cdfx_exp_file_input` `min-width: 12`, `#cdfx_exp_json_scroll { padding: 0 0 0 1; }` (F-10), explicit `:focus` cues (`background: $rule; outline-left: thick $accent-calm;`) on `#cdfx_exp_funnel_scroll:focus` and `#cdfx_exp_json_scroll:focus`, `$fg-base`/`$bg-base` `:focus` on `#cdfx_exp_opts Button.cdfx-exp-chip.-on:focus` & `#cdfx_exp_footer Button.cdfx-exp-foot-btn.-primary:focus`, and compact 1-row `#cdfx_exp_keybar.modal-keybar`
examples: (T-22) `tui_lint.py --strict s19_app/tui` reports `0` errors and `0` warnings across all 138 files and `test_r_tb1_6` stays green
module: s19_app/tui/styles.tcss
