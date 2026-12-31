# TUI Design 0.8.0 Batch 4, increment 2 graph

The prototype is this graph only, written against commit `9873457d6` and updated to resolve both conductor-family E3 findings (F-1..F-7) and cross-family Claude E3 findings (C-1..C-7). Exactly four source files are touched (`<= 4` budget): `s19_app/tui/services/change_service.py`, `s19_app/tui/screens_directionb/check_editor.py`, `s19_app/tui/app/checks_diff.py`, and `s19_app/tui/styles.tcss`. `s19_app/tui/a2l_parameter_picker.py` has 0 lines touched, isolating Patch Editor `patch_param_controls` and `R-PE-DEF.113/1` by construction.

Zero-leakage architecture (C-1, C-2, C-3, C-4): `ChangeService` stores external Check Editor verification outcomes in a completely separate `_external_check_*` slot (`_external_check_result`, `_external_check_source`, `_external_check_generation`, `_active_checks_view_source`), NEVER touching `last_check_result`, `_last_check_stamp`, `_last_check_message`, `check_run_is_current()`, `_check_glyphs()`, `check_rows()`, `check_status_line()`, or `check_aggregates()`. Therefore Patch Editor entry glyphs, Patch Checks tab rows/status/strip (`patch.py:319-323, 686-692`), AND Reports Hub (`reports.py:1888-1896`) are 100% isolated by construction with zero cross-contamination. `publish_external_check_result()` validates `source` and raises `ValueError` on blank or `"patch"` source tokens (C-3). Patch `undo()` / `redo()` clears only Patch's `last_check_result` and resets `_active_checks_view_source = ""` ONLY when `_active_checks_view_source == "patch"`, never wiping a published Check Editor run (C-4). Dedicated `checks_view_is_current()`, `checks_view_display_rows()`, and `checks_view_aggregates()` serve the shared Checks View contract (consumed by `issues_checks.py::update_checks_view` in `inc-3` while keeping `inc-2 <= 4` and `inc-3 <= 3` source files, and transparently delegating to Patch / legacy direct-injection runs whenever `_active_checks_view_source in ("", "patch")`).

Measured `80x24` height and width budget (C-6, verified via live Pilot probe on `#check_editor_panel`): terminal `24` rows minus `#n1_menubar` (1 row, `y=0`), `#workspace_status_bar` (1 row, `y=21`), and `#key_bar` (2 rows, `y=22..23`) leaves exact `panel.height = 20` rows (`y=1..20`); `#rail_slot` is `display: none` (`styles.tcss:4746`), so `panel.outer_size.width == terminal_cols` and `panel.content_region.width == terminal_cols - 1` (1-col `border-left`). Inside the 20-row panel: bottom 4 single-row bars (`#check_spec_file_row` 1 + `#check_spec_load_row` 1 + `#check_dock` 1 + `#check_legend` 1 = 4 rows) leave `16` rows for `#check_columns` (`min-height: 16`), split vertically into `#check_left_column` (`height: 1fr; min-height: 9;` -> 9 rows: 2 border + 1 filter + 3-4 table + 1 full_name + 0-1 status + 1 controls) and `#check_right_column` (`height: 1fr; min-height: 7;` -> 7 rows: 2 border + 1 tabs + 4 pane). Total `9 + 7 + 4 = 20 == 20` rows: `#check_dock` stays inside `panel.region` at `scroll_y == 0` with `max_scroll_y == 0`.

Standing-test contracts verified (C-5): (1) `>= 118` contracts (`CE_IDS_9C7BEAF` 35 IDs, `test_tc_b97_08..12/43..46/61`, `test_tc_b97_34..37`, `test_b101_shown_widgets.py`, `test_b103_inc8b_bw.py`) remain untouched because rescue classes activate strictly below 110 cols (`self.outer_size.width`); (2) narrow-size standing tests (`test_b97_width.py::test_tc_b97_59` at `80x24`/`100x40`, `test_b97_width.py::test_at_b97_24` at `80x24`, `test_b102_patch_picker.py` at `80x24`, `test_ci_green_inc3_g1g3_paint.py` at `80x24`/`120x34`) will all be executed inside `inc-2`'s E4 suite; (3) `test_tui_check_editor.py:142` (`"strike"` in ghost), `test_tui_commandbar.py:2245` (blurred `g` notice), `test_tui_patch_chips.py` (rooted selectors, 0 `.patch-chip` rules), `test_import_census.py` (no `safe_text` in `checks_diff.py`), `test_checks_engine.py` (no Textual in `change_service.py`), frozen engines, `S19TuiApp.BINDINGS == 42`, `0` new `S19TuiApp` `self.*` attrs, and C-7 purity all remain intact.

## Nodes

ChangeService._format_check_message
req: R-TB4.7
in: object result
out: Tuple[str, bool]
func: single shared helper deriving `(message, ok)` from `result.aggregates` and `result.run_blocked_reason` (`"Checks: not run — {reason} ({p} passed, {f} failed, {u} uncheckable)"` with `ok=False` when blocked, else `"Checks: {p} passed, {f} failed, {u} uncheckable"` with `ok=(failed == 0)`) used by both `run_checks` and `publish_external_check_result`
examples: (T-1) normal `(2, 1, 1)` returns `("Checks: 2 passed, 1 failed, 1 uncheckable", False)`; blocked returns `("Checks: not run — ...", False)`
module: s19_app/tui/services/change_service.py

ChangeService._display_rows_for_result
req: R-TB4.7
in: Optional[object] result
out: list[CheckDisplayRow]
func: single shared helper mapping any `CheckRunResult`-shaped object's `entries` into grouped `CheckDisplayRow` records (`result`, `address`, `text`, `css_class`, `linkage_symbol`), reused by both `check_display_rows()` and `checks_view_display_rows()`
examples: (T-2) `None` returns `[]`; a 4-entry asymmetric result maps fail/uncheckable/pass rows identically to `check_display_rows()`
module: s19_app/tui/services/change_service.py

ChangeService.run_checks
req: R-TB4.7
in: Optional[Dict[int, int]] mem_map; Optional[Sequence[Tuple[int, int]]] ranges; Optional[Sequence[dict]] mac_records; Optional[Sequence[dict]] a2l_tags
out: ChangeActionResult
func: executes `self.check_runner`, stores `last_check_result = result`, `_last_check_stamp = (self._document_signature(), self.image_generation)`, sets `_active_checks_view_source = "patch"`, formats `(message, ok)` via `_format_check_message(result)`, and stores `_last_check_message = message`
examples: (T-3) `run_checks(...)` sets `_active_checks_view_source == "patch"`, keeps `check_run_is_current() == True`, and feeds both Patch Editor and `checks_view_*`
module: s19_app/tui/services/change_service.py

ChangeService.publish_external_check_result
req: R-TB4.7
in: object result; str source
out: str
func: validates `isinstance(source, str)` and `source_key = source.strip().lower()`, raising `ValueError` when `not source_key or source_key == "patch"` (C-3); computes formatted status message from `_format_check_message(result)` first (exception-safe), then stores `result` into isolated `_external_check_result`, `_external_check_source = source_key`, `_external_check_generation = self.image_generation`, and sets `_active_checks_view_source = source_key` without mutating `last_check_result`, `_last_check_stamp`, or `_last_check_message`; returns `message`
examples: (T-4) `publish_external_check_result(res, source="check_editor")` makes `checks_view_is_current() == True` while leaving `check_run_is_current()`, `check_rows()`, `check_aggregates()`, and `last_check_result` untouched; `source=""`, `None`, or `"patch"`/`"PATCH"` raises `ValueError`
module: s19_app/tui/services/change_service.py

ChangeService.checks_view_is_current
req: R-TB4.7
in: none
out: bool
func: dedicated Checks View liveness check; when `_active_checks_view_source not in ("", "patch")`, returns `_external_check_result is not None and _external_check_generation == self.image_generation`; otherwise delegates to `self.check_run_is_current()` (serving Patch Editor runs and legacy direct-injection tests seamlessly)
examples: (T-5) after `publish_external_check_result(...)`, returns `True` until `end_check_run()` or `set_image_generation(gen + 1)`, while `check_run_is_current()` stays `False`
module: s19_app/tui/services/change_service.py

ChangeService.checks_view_display_rows
req: R-TB4.7
in: none
out: list[CheckDisplayRow]
func: returns `_display_rows_for_result(self._external_check_result)` when `_active_checks_view_source not in ("", "patch")` and `checks_view_is_current()`, `[]` when external run is stale, or `self.check_display_rows()` on the Patch / legacy branch
examples: (T-6) after `publish_external_check_result(res)` returns all Check Editor rows while `service.check_rows() == []`
module: s19_app/tui/services/change_service.py

ChangeService.checks_view_aggregates
req: R-TB4.7
in: none
out: dict[str, int]
func: returns canonical `CHECK_AGGREGATE_KEYS` counts from `_external_check_result.aggregates` when `_active_checks_view_source not in ("", "patch")` and `checks_view_is_current()`, all-zero when stale, or `self.check_aggregates()` on the Patch / legacy branch
examples: (T-7) after `publish_external_check_result(res)` returns Check Editor counts while `service.check_aggregates()` stays `{passed: 0, failed: 0, uncheckable: 0}` (or Patch's own prior counts)
module: s19_app/tui/services/change_service.py

ChangeService.check_display_rows
req: R-TB4.7
in: none
out: list[CheckDisplayRow]
func: delegates to `_display_rows_for_result(self.last_check_result)` preserving exact Patch / legacy direct-injection behavior
examples: (T-8) setting `last_check_result = res` directly returns identical `CheckDisplayRow` records
module: s19_app/tui/services/change_service.py

ChangeService.end_check_run
req: R-TB4.7
in: none
out: None
func: clears both Patch (`last_check_result = None`, `_last_check_message = ""`) and external (`_external_check_result = None`, `_external_check_source = ""`, `_external_check_generation = None`, `_active_checks_view_source = ""`) check state on in-place image byte writes
examples: (T-9) `end_check_run()` makes both `check_run_is_current()` and `checks_view_is_current()` return `False`
module: s19_app/tui/services/change_service.py

ChangeService.undo
req: R-TB4.7
in: none
out: ChangeDocument
func: restores undo snapshot and clears Patch `last_check_result = None`; resets `_active_checks_view_source = ""` ONLY when `_active_checks_view_source == "patch"`, never wiping a published Check Editor external run (C-4)
examples: (T-10) after `publish_external_check_result(...)`, Patch `undo()` keeps `checks_view_is_current() == True`; after Patch `run_checks(...)`, Patch `undo()` resets `checks_view_is_current() == False`
module: s19_app/tui/services/change_service.py

ChangeService.redo
req: R-TB4.7
in: none
out: ChangeDocument
func: restores redo snapshot and clears Patch `last_check_result = None`; resets `_active_checks_view_source = ""` ONLY when `_active_checks_view_source == "patch"`, never wiping a published Check Editor external run (C-4)
examples: (T-11) after `publish_external_check_result(...)`, Patch `redo()` keeps `checks_view_is_current() == True`; after Patch `run_checks(...)`, Patch `redo()` resets `checks_view_is_current() == False`
module: s19_app/tui/services/change_service.py

CheckEditorPanel.JumpToAddressRequested
req: R-TB4.8
in: int address
out: Message
func: presentational Textual Message (C-7) carrying integer `address` posted on Upgrade U4 `g` jump to inspect the active Check Editor row in Workspace hex
examples: (T-12) `CheckEditorPanel.JumpToAddressRequested(0x00013A00).address == 0x00013A00`
module: s19_app/tui/screens_directionb/check_editor.py

CheckEditorPanel.action_jump_to_hex
req: R-TB4.8
in: none
out: None
func: widget binding handler for `"g"` (`BINDINGS = [Binding("g", "jump_to_hex", "Inspect in Hex", show=False)]`); enforces `SR2-1` guard (`if not self.is_mounted or self.app.screen is not self.screen or any(anc.has_class("hidden") or anc.display is False for anc in self.ancestors_with_self): raise SkipAction()`), skips `(Input, TextArea, Select)` (`raise SkipAction()`), resolves integer address deterministically (`focused is mem_table` -> `#check_mem_table` cursor row only; `focused is param_table` -> `self._picker.highlighted_parameter` property dict `address` only; other non-text focused Check Editor child -> `highlighted_parameter` falling back to `#check_mem_table` cursor row only when every ancestor of `#check_mem_table` is visible), validates `isinstance(addr, int) and not isinstance(addr, bool) and addr >= 0`, posts `JumpToAddressRequested(addr)`, or updates `#check_status` non-destructively when unaddressed
examples: (T-13) pressing `g` on `#check_param_table`, `#check_mem_table` (over concurrent parameter highlight), or `#check_param_include_button` posts the exact expected address; hidden screen, active modal, and `Input` raise `SkipAction`
module: s19_app/tui/screens_directionb/check_editor.py

CheckEditorPanel._sync_responsive_regime
req: R-TB4.5, R-TB4.6
in: none
out: bool
func: measures outer `panel_w = self.outer_size.width` (returning `False` if `<= 0` so border/scrollbar widths never cause off-by-1 shifts or resize oscillation); computes `stacked = panel_w < 92`, `narrow = panel_w < 108`, `hide_hint = panel_w < 110`; toggles `-stacked`, `-narrow`, `-hide-apply-hint` on `self`; toggles Check Editor's canonical picker buttons (`#check_param_page_prev_button` `"<"`/`"Prev"`, `#check_param_page_next_button` `">"`/`"Next"`, `#check_param_include_button` `"Include"`/`"Include parameter"`) only when `str(btn.label) != target` calling `btn.refresh(layout=True)`; updates `#check_apply_ghost` via explicit `self._ghost_text` tracking to `Text("APPLY — n/a" if stacked else self._APPLY_GHOST_TEXT, style="strike")` (no `dim`, WCAG AA `6.52:1` on `$bg-panel` / `6.89:1` on `$bg-base`) only when text differs; returns `True` iff any regime class or label changed
examples: (T-14) at `80x24` (`panel_w=80`), `-stacked -narrow -hide-apply-hint` active, labels `"<"`/`">"`/`"Include"`, ghost `"APPLY — n/a"` (`strike`, no `dim`); at `104x30` (`panel_w=104`), `-narrow -hide-apply-hint` active (`-stacked` off); at `109` hint hidden, at `110` hint visible; at `118x54`/`120x34`/`200x44` all rescue classes off and full labels preserved
module: s19_app/tui/screens_directionb/check_editor.py

CheckEditorPanel._apply_layout
req: R-TB4.5, R-TB4.6
in: none
out: None
func: calls `if self._sync_responsive_regime(): self._layout = None; self.call_after_refresh(self._apply_layout); return` before reading column content widths so Textual re-measures stacked/unstacked geometry cleanly without painting stale widths or oscillating
examples: (T-15) resizing `120x34 -> 80x24 -> 120x34` converges cleanly with updated column widths, picker labels, and zero overflow
module: s19_app/tui/screens_directionb/check_editor.py

CheckEditorPanel.compose
req: R-TB4.6
in: none
out: ComposeResult
func: composes `#check_apply_ghost` with `Text(self._APPLY_GHOST_TEXT, style="strike")` (dropping `"dim"` for WCAG AA `6.52:1`/`6.89:1` contrast while preserving struck NO-APPLY doctrine and all 35 `CE_IDS_9C7BEAF` IDs)
examples: (T-16) freshly mounted `#check_apply_ghost` render spans contain `"strike"`, never `"dim"`, and resolved luminance contrast against `$bg-panel` is `>= 4.5`
module: s19_app/tui/screens_directionb/check_editor.py

ChecksDiffMixin.on_check_editor_panel_action_requested
req: R-TB4.7
in: CheckEditorPanel.ActionRequested event
out: None
func: calls `self._change_service.publish_external_check_result(result, source="check_editor")` and `self.update_checks_view()` right after `run_check_document(...)` for both `validate_doc` and `report_doc`, preserving `write_doc`, existing status lines, Check Editor result rows, and report-writing behavior without importing `safe_text`
examples: (T-17) pressing `#check_validate_button` or `#check_report_button` publishes into `_change_service`'s external slot (`checks_view_is_current() == True`) without altering Patch Editor or Reports Hub state
module: s19_app/tui/app/checks_diff.py

ChecksDiffMixin.on_check_editor_panel_jump_to_address_requested
req: R-TB4.8
in: CheckEditorPanel.JumpToAddressRequested event
out: None
func: stops the message; if `self.current_file is None`, emits one author-constant status notice refusing the jump without leaving Check Editor; if `event.address` is a valid non-negative `int` (not `bool`), calls `self._record_nav_origin("check_editor")`, `self.action_show_screen("workspace")`, and `self.update_hex_view(focus_address=event.address)`
examples: (T-18) with an image loaded, `JumpToAddressRequested(0x13A00)` opens Workspace focused on `0x13A00` with `← Check` Back breadcrumb; with `current_file is None` or `address=True`/`-1`, stays on Check Editor
module: s19_app/tui/app/checks_diff.py

b4_check_editor_responsive_css
req: R-TB4.5, R-TB4.6
in: none
out: CSS rules
func: appended `#check_editor_panel`-rooted CSS rules (zero `.patch-chip` selectors, zero raw hexes, zero `"light"` substrings, pure LF) capping `#check_param_filter` and `#check_spec_path_input` at `max-width: 72` and `#check_file_name_input`, `#check_mem_address_input`, `#check_mem_label_input` at `max-width: 48`; hiding `#check_apply_hint` under `-hide-apply-hint`; hiding `.ce-hint` and setting `#check_param_controls Button { min-width: 3; }` under `-narrow`; and under `-stacked` setting `#check_columns { layout: vertical; height: 1fr; min-height: 16; }`, `#check_left_column { width: 100%; height: 1fr; min-height: 9; }`, `#check_right_column { width: 100%; min-width: 0; height: 1fr; min-height: 7; }`, `#check_spec_file_select { width: 24; margin-right: 1; }`, and tightened `#check_dock` padding/margins
examples: (T-19) at `80x24`, `104x30`, `120x34`, and `200x44`, zero Check Editor buttons overflow their column or viewport, stacked columns span full width fitting `20` rows at `scroll_y=0`, desktop inputs obey `72`/`48` caps, and `tui_lint --strict` reports `0E/0W`
module: s19_app/tui/styles.tcss
