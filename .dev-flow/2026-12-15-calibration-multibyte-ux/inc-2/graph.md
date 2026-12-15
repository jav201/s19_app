# Calibration multibyte UX, increment 2 graph

The prototype is this graph only, written as the differences from `inc-1` (`625953470`). Four source files are touched: `s19_app/tui/app/navigation.py`, `s19_app/tui/screens_directionb/patch_editor/panel.py`, `s19_app/tui/screens_directionb/patch_editor/actions.py`, and `s19_app/tui/styles.tcss` (appended strictly at EOF using only existing Calm Dark `$tokens` and zero raw hex literals: `#patch_top_bar`, `#patch_lifecycle_stepper`, `-compact-height` bottom dock on `#patch_doc_controls`, and `-compact-height.-export-open` bottom dock on `#patch_export_dock` with `#patch_doc_controls` undocked so zero overlap occurs at 80x24). Shared interfaces exported for `inc-3`: `PatchEditorPanel.primary_focus_target`, `PatchEditorPanel.refresh_lifecycle_stepper`, and `PatchEditorPanel.action_toggle_raw_target`. Lifecycle mutation sites (`request_action`, `note_staged`, `set_image_mem_map`, `refresh_entries`) also reset stale `_written_to_disk`/`_applied_in_ram` and call `refresh_lifecycle_stepper()`; `on_resize`/`on_show`/`on_mount` schedule `_sync_responsive_chrome()`.

## Nodes

NavigationMixin._resolve_primary_target
req: R-PE-V2.23, R-PE-V2.26
in: Widget target
out: Widget resolved
func: duck-typed helper that checks `getattr(target, "primary_focus_target", None)`; when callable, invokes it and returns the preferred widget if it is non-None, `focusable`, `region.area > 0`, and `not self._focus_needs_rehome(preferred)`; otherwise returns `target` unchanged; keeps `navigation.py` decoupled from Patch Editor imports
examples: (T-1) `target = #patch_editor_panel` with A2L rows loaded -> `#patch_sheet_body`
examples: (T-2) `target = #patch_editor_panel` with no A2L rows and no raw mode -> `#patch_editor_panel`
module: s19_app/tui/app/navigation.py

NavigationMixin._resolve_focus_target
req: R-PE-V2.23, R-PE-V2.26
in: None
out: Widget | None target
func: existing target resolver updated to pass the declared `_FOCUS_TARGETS` widget through `_resolve_primary_target(target)` before the fallback check, preserving subview resolution, `_FOCUS_TARGETS` immutability, and `_fallback_focus_target` behavior
examples: (T-3) active screen `"patch"` with A2L rows -> `#patch_sheet_body`
examples: (T-4) active screen `"patch"` with CDFX subview open -> subview control (subview still wins)
module: s19_app/tui/app/navigation.py

NavigationMixin._note_focus_landing
req: R-PE-V2.23
in: Widget target
out: None
func: records `_focus_landing_fallback = None` when `target.id == declared` OR when the declared widget exposes callable `primary_focus_target` and `declared` is in `target.ancestors_with_self`; prevents post-load placeholder rehome from yanking focus back off `#patch_sheet_body` or `#patch_raw_addr_input` onto `#patch_editor_panel`
examples: (T-5) landed on `#patch_sheet_body` inside `#patch_editor_panel` -> `_focus_landing_fallback is None`
examples: (T-6) landed on `#rail_item_patch` outside `#patch_editor_panel` -> `_focus_landing_fallback is rail_item`
module: s19_app/tui/app/navigation.py

NavigationMixin._rehome_placeholder_focus_after_load
req: R-PE-V2.23
in: str | None switch; int layout_waits
out: None
func: existing post-load rehome updated to resolve `target = self._resolve_primary_target(target)` so finishing an A2L/S19 load while focus sits on a placeholder lands directly on the Patch Editor's primary target instead of the outer panel
examples: (T-7) A2L load finishes with focus on fallback -> lands on `#patch_sheet_body`
module: s19_app/tui/app/navigation.py

PatchEditorPanel.compose
req: R-PE-V2.28, R-PE-V2.29
in: None
out: ComposeResult widgets
func: wraps the `#patch_identity_ribbon` yielded by `LayoutMixin.compose()` inside a 1-row `Horizontal(id="patch_top_bar")` alongside a read-only `Static("", id="patch_lifecycle_stepper", classes="nowrap-ribbon", markup=False)` so the 4-stage stepper occupies 0 extra vertical rows and leaves `#patch_identity_ribbon`'s own width/ellipsis contract and `#patch_sheet_win`'s `1fr` height equation intact; yields all remaining widgets from `super().compose()` unchanged
examples: (T-8) `#patch_top_bar` height == 1, contains `#patch_identity_ribbon` and `#patch_lifecycle_stepper`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.primary_focus_target
req: R-PE-V2.23, R-PE-V2.26
in: None
out: Widget target
func: deterministic active-target focus resolver for Patch Editor: (1) if `#patch_raw_addr_input` exists (inc-3), is displayed, focusable, and has `region.area > 0`, returns it; (2) else if `self._sheet.rows` is non-empty and `#patch_sheet_body` is mounted, displayed, focusable, and `region.area > 0`, returns `#patch_sheet_body`; (3) else if `self._raw_target_override` is True and `#patch_entry_address_input` is displayed, focusable, and `region.area > 0`, returns it; (4) else returns `self` (`#patch_editor_panel`)
examples: (T-9) A2L rows loaded, no raw override -> `#patch_sheet_body`
examples: (T-10) empty startup state -> `#patch_editor_panel`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._lifecycle_stage
req: R-PE-V2.28
in: None
out: int stage
func: returns deterministic lifecycle stage `1..4`: `3` when `self._applied_in_ram` is True (save-back prompt open after Apply), else `4` when `self._written_to_disk` is True (disk write completed), else `2` when `self._entry_rows` is non-empty (staged entries exist in ledger), else `1` (Draft)
examples: (T-11) empty panel -> `1` (Draft)
examples: (T-12) 1 ledger entry -> `2` (Staged); after `show_save_prompt` -> `3` (Applied in RAM); after `show_before_after_prompt` -> `4` (Written to disk); after `note_staged` -> `2` (Staged)
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.refresh_lifecycle_stepper
req: R-PE-V2.28, R-PE-V2.29
in: None
out: None
func: builds a literal `rich.text.Text` rendering the 4-stage stepper using only `insight_style` semantic constants (`PURPLE`, `CYAN`, `YELLOW`, `GREEN`, `DGRAY`, zero raw hex literals); uses full labels (`1 Draft -> 2 Staged -> 3 Applied (RAM) -> 4 Written (disk)` with circled digits) when `self.content_region.width >= 92` (or unmeasured) and compact labels (`1 Draft -> 2 Staged -> 3 RAM -> 4 Disk` with circled digits) below 92 cols so `80x24` leaves `>= 38` cols for `#patch_identity_ribbon`; updates `#patch_lifecycle_stepper` safely when mounted
examples: (T-13) width 117, stage 3 -> highlights `③ Applied (RAM)` in bold `YELLOW`, `① Draft` and `② Staged` in `GREEN`, `④ Written (disk)` in `DGRAY`
examples: (T-14) width 77, stage 2 -> compact form `① Draft → ② Staged → ③ RAM → ④ Disk` fitting in <= 37 cells
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_responsive_chrome
req: R-PE-V2.28, R-PE-V2.29
in: None
out: None
func: toggles `-compact-height` class on `self` when `0 < self.content_region.height <= 22` (covering 80x24 where height is 19, off at 118x34/118x54/220x60), updates `-export-open` class from whether `#patch_saveback_row` is currently visible (not `.has_class("hidden")`), and calls `self.refresh_lifecycle_stepper()`
examples: (T-15) 80x24 (`content_region.height == 19`) -> `-compact-height` set, `#patch_doc_controls` docked at bottom of viewport
examples: (T-16) 118x34 (`content_region.height == 29`) -> `-compact-height` unset, normal flow unchanged
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_pipeline_validate
req: R-PE-V2.24
in: None
out: None
func: panel-local `alt+v` (`show=False`) handler that dispatches `self.request_action("validate_doc")`
examples: (T-17) press `alt+v` -> posts `ActionRequested("validate_doc")`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_pipeline_apply
req: R-PE-V2.24, R-PE-V2.26
in: None
out: None
func: panel-local `alt+a` (`show=False`) handler that dispatches `self.request_action("apply_doc")`
examples: (T-18) press `alt+a` with staged entry -> posts `ActionRequested("apply_doc")`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_pipeline_write
req: R-PE-V2.24, R-PE-V2.25
in: None
out: None
func: panel-local `alt+w` (`show=False`) handler; when `#patch_saveback_row` is mounted and visible (not `.has_class("hidden")`), delegates to `self._confirm_saveback()` (posting `SaveBackDecision`); when hidden, posts nothing and notifies `"Apply changes first (Alt+A) before writing file."` with `severity="warning"` and `markup=False`
examples: (T-19) press `alt+w` while save-back prompt is shown -> posts `SaveBackDecision(filename, width, fmt)`
examples: (T-20) press `alt+w` before Apply -> 0 messages posted, warning notification emitted
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_pipeline_save
req: R-PE-V2.24
in: None
out: None
func: panel-local `alt+j` (`show=False`) handler that dispatches `self.request_action("save_doc")`
examples: (T-21) press `alt+j` -> posts `ActionRequested("save_doc")`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_toggle_raw_target
req: R-PE-V2.24
in: None
out: None
func: panel-local `alt+r` (`show=False`) handler that toggles `self._raw_target_override`, calls `self._sync_raw_target_mode()`, and focuses the active target (in inc-2: switches `#patch_inspector` to Inspector and focuses `#patch_entry_address_input` when enabling raw mode, or returns to `#patch_sheet_body` when disabling with A2L rows present; inc-3 overrides `_sync_raw_target_mode` to switch the top canvas to `#patch_raw_target_pane`)
examples: (T-22) press `alt+r` -> switches to raw target and moves focus onto address input
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_raw_target_mode
req: R-PE-V2.24
in: None
out: None
func: extension hook invoked by `action_toggle_raw_target` and `refresh_entries`; in inc-2 switches `#patch_inspector` to `"patch_tab_inspector"` when `self._raw_target_override` is True; inc-3 extends this hook to drive `#patch_sheet_switcher`
examples: (T-23) `_raw_target_override=True` -> Inspector tab active
module: s19_app/tui/screens_directionb/patch_editor/panel.py

ActionsMixin._confirm_saveback
req: R-PE-V2.24, R-PE-V2.25, R-PE-V2.27
in: None
out: None
func: single helper shared by `#patch_saveback_confirm_button`, `Alt+W`, and `Enter` in `#patch_saveback_name_input`; reads `#patch_saveback_name_input.value`, `self._saveback_width`, and `self._saveback_format` and posts `self.SaveBackDecision(...)`
examples: (T-24) confirm with `"fw-patched.s19"`, `32`, `"s19"` -> posts `SaveBackDecision("fw-patched.s19", 32, "s19")`
module: s19_app/tui/screens_directionb/patch_editor/actions.py

ActionsMixin.on_input_submitted
req: R-PE-V2.27
in: Input.Submitted event
out: None
func: handles Enter in Patch Editor inputs: `#patch_entry_address_input` stops event and focuses `#patch_entry_bytes_input`; `#patch_entry_bytes_input` and `#patch_entry_value_input` stop event and call `self.request_action("add_entry")`; `#patch_saveback_name_input` stops event and calls `self._confirm_saveback()` when `#patch_saveback_row` is visible; ignores all other input ids
examples: (T-25) Enter in `#patch_entry_address_input` -> focus moves to `#patch_entry_bytes_input`
examples: (T-26) Enter in `#patch_entry_bytes_input` -> posts `ActionRequested("add_entry")`
examples: (T-27) Enter in `#patch_saveback_name_input` while prompt visible -> posts `SaveBackDecision`
module: s19_app/tui/screens_directionb/patch_editor/actions.py

ActionsMixin.show_save_prompt
req: R-PE-V2.25, R-PE-V2.26, R-PE-V2.28, R-PE-V2.29
in: str suggestion; str output_format; str apply_line
out: None
func: existing prompt reveal extended to set `self._applied_in_ram = True`, `self._written_to_disk = False`, sync `-export-open` and `refresh_lifecycle_stepper()`, and automatically focus `#patch_saveback_confirm_button` when attached on the active screen so a single Enter writes the patched file immediately
examples: (T-28) Apply succeeds -> `#patch_saveback_confirm_button` receives focus and stepper shows stage 3 `Applied (RAM)`
module: s19_app/tui/screens_directionb/patch_editor/actions.py

ActionsMixin.hide_save_prompt
req: R-PE-V2.28, R-PE-V2.29
in: None
out: None
func: hides `#patch_saveback_row`, clears `self._applied_in_ram = False`, updates `-export-open`, and refreshes lifecycle stepper so declining save-back drops from stage 3 back to stage 2 (or 1)
examples: (T-29) Don't save clicked -> stepper reverts from `Applied (RAM)` to `Staged`
module: s19_app/tui/screens_directionb/patch_editor/actions.py

ActionsMixin.show_before_after_prompt
req: R-PE-V2.28
in: None
out: None
func: reveals `#patch_before_after_row`, sets `self._written_to_disk = True`, `self._applied_in_ram = False`, and calls `refresh_lifecycle_stepper()` to promote stepper to stage 4 `Written (disk)`
examples: (T-30) Write file succeeds -> stepper shows stage 4 `Written (disk)`
module: s19_app/tui/screens_directionb/patch_editor/actions.py

ActionsMixin.hide_before_after_prompt
req: R-PE-V2.28
in: None
out: None
func: hides `#patch_before_after_row`, clears `self._written_to_disk = False`, and calls `refresh_lifecycle_stepper()`
examples: (T-31) new document loaded -> stepper resets out of stage 4
module: s19_app/tui/screens_directionb/patch_editor/actions.py

ActionsMixin._compose_doc_controls
req: R-PE-V2.24, R-PE-V2.29
in: None
out: ComposeResult widgets
func: preserves exact `#patch_doc_controls` and `#patch_export_dock` widget IDs, parentage, and `.patch-chip` / `.fill-accent` classes while updating button labels to `"Validate Alt+V"`, `"Apply loaded changes Alt+A"`, `"Save Alt+J"`, and `"Write file Alt+W"` so every key hint fits inside 75 cells at 80x24 and satisfies `TC-B94-12` (`"apply"` and `"loaded"`, 0 bare `"Apply"`)
examples: (T-32) `#patch_doc_apply_button` label `"Apply loaded changes Alt+A"`, `#patch_saveback_confirm_button` label `"Write file Alt+W"`
module: s19_app/tui/screens_directionb/patch_editor/actions.py

## Edges

NavigationMixin._resolve_focus_target ──▶ NavigationMixin._resolve_primary_target
when: active screen target exposes primary_focus_target
NavigationMixin._rehome_placeholder_focus_after_load ──▶ NavigationMixin._resolve_primary_target
when: post-load placeholder rehome resolves active screen target
NavigationMixin._resolve_primary_target ──▶ PatchEditorPanel.primary_focus_target
when: Patch Editor panel is the declared target
PatchEditorPanel.compose ──▶ ActionsMixin._compose_doc_controls
when: panel mounts the Commit Pipeline Bar and export dock
PatchEditorPanel.action_pipeline_write ──▶ ActionsMixin._confirm_saveback
when: Alt+W is pressed while save-back prompt is visible
PatchEditorPanel.action_toggle_raw_target ──▶ PatchEditorPanel._sync_raw_target_mode
when: Alt+R toggles raw target mode
ActionsMixin.on_input_submitted ──▶ ActionsMixin._confirm_saveback
when: Enter is pressed in the visible save-back filename input
ActionsMixin.show_save_prompt ──▶ PatchEditorPanel._sync_responsive_chrome
when: apply reveals the save-back prompt and updates stage 3
ActionsMixin.hide_save_prompt ──▶ PatchEditorPanel._sync_responsive_chrome
when: save-back prompt closes and clears stage 3
ActionsMixin.show_before_after_prompt ──▶ PatchEditorPanel.refresh_lifecycle_stepper
when: disk save-back succeeds and promotes stepper to stage 4
ActionsMixin.hide_before_after_prompt ──▶ PatchEditorPanel.refresh_lifecycle_stepper
when: document context resets and clears stage 4
PatchEditorPanel._sync_responsive_chrome ──▶ PatchEditorPanel.refresh_lifecycle_stepper
when: panel resizes, shows, or toggles export dock
PatchEditorPanel.refresh_lifecycle_stepper ──▶ PatchEditorPanel._lifecycle_stage
when: stepper repaints from current panel state
