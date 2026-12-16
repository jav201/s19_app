# Calibration multibyte UX, increment 2 graph

The prototype is this graph only, written as the differences from `inc-1` (`625953470`), updated for E3 findings F-1 through F-10. Four source files are touched: `s19_app/tui/app/navigation.py`, `s19_app/tui/screens_directionb/patch_editor/panel.py`, `s19_app/tui/screens_directionb/patch_editor/actions.py`, and `s19_app/tui/styles.tcss`. CSS rules are appended strictly at EOF using pure LF endings, scoped under `#patch_editor_panel`, with zero raw `#RRGGBB` literals (using only `$bg-panel`, `$rule`, `$fg-base`, `$accent-calm`) and zero occurrences of the case-insensitive substring `light` anywhere in rules or comments (preserving `test_b97_patch_editor.py`, `test_batch_e_inc1_flow_usability.py`, `test_batch_d_inc1_hardening.py`, `test_b97_flow_execution.py`, and `test_tui_patch_json.py`). `PatchEditorPanel` declares class-level defaults (`_applied_in_ram = False`, `_written_to_disk = False`, `_raw_target_override = False`, `_saveback_submitted = False`, `_last_stepper_width = 0`) so `PatchEditorPanel.__new__` unit tests remain safe, and uses zero `self.app` attribute accesses and zero in-class imports (C-7 purity guard `test_tc080_2_c7_purity_probe`). Shared interfaces exported for `inc-3`: `PatchEditorPanel.primary_focus_target`, `PatchEditorPanel.refresh_lifecycle_stepper`, and `PatchEditorPanel.action_toggle_raw_target`.

## Nodes

NavigationMixin._resolve_primary_target
req: R-PE-V2.23, R-PE-V2.26
in: Widget target
out: Widget resolved
func: duck-typed helper that checks `getattr(target, "primary_focus_target", None)`; when callable, invokes it and returns the preferred widget if non-None, `focusable`, `region.area > 0`, and `not self._focus_needs_rehome(preferred)`; otherwise returns `target` unchanged; keeps `navigation.py` decoupled from Patch Editor imports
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
func: when `declared` exposes callable `primary_focus_target`, sets `_focus_landing_fallback = target` if landing stayed on the outer container (`target.id == declared` and `target.primary_focus_target() is target`), and sets `_focus_landing_fallback = None` when landing reached a descendant inside `declared` (such as `#patch_sheet_body` or `#patch_entry_address_input`); preserves existing behavior for all other screens
examples: (T-5) landed on `#patch_sheet_body` inside `#patch_editor_panel` -> `_focus_landing_fallback is None`
examples: (T-6) landed on `#patch_editor_panel` before A2L loaded -> `_focus_landing_fallback is panel` (eligible for post-A2L rehome)
module: s19_app/tui/app/navigation.py

NavigationMixin._rehome_placeholder_focus_after_load
req: R-PE-V2.23
in: str | None switch; int layout_waits
out: None
func: existing post-load rehome updated (default `layout_waits=6`) to resolve `resolved = self._resolve_primary_target(target)`; when `resolved is focused`, `focused is self._focus_landing_fallback`, `callable(getattr(target, "primary_focus_target", None))`, and `layout_waits > 0`, reschedules via `call_after_refresh` with `layout_waits - 1` so async `A2LParameterPicker.ViewChanged` sheet population completes before landing on `#patch_sheet_body`
examples: (T-7) A2L load finishes while `#patch_editor_panel` holds fallback focus -> lands on `#patch_sheet_body` once rows populate
module: s19_app/tui/app/navigation.py

PatchEditorPanel.compose
req: R-PE-V2.28, R-PE-V2.29
in: None
out: ComposeResult widgets
func: wraps `#patch_identity_ribbon` yielded by `LayoutMixin.compose()` inside a 1-row `Horizontal(id="patch_top_bar")` alongside a read-only `Static("", id="patch_lifecycle_stepper", classes="nowrap-ribbon", markup=False)` so the 4-stage stepper occupies 0 extra vertical rows and leaves `#patch_identity_ribbon` and `#patch_sheet_win` height equations intact; yields all remaining widgets from `super().compose()` unchanged
examples: (T-8) `#patch_top_bar` height == 1, contains `#patch_identity_ribbon` and `#patch_lifecycle_stepper`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._is_panel_active
req: R-PE-V2.24, R-PE-V2.25, R-PE-V2.29
in: None
out: bool active
func: C-7 pure widget visibility check using ZERO `self.app` access: returns True only when `self.is_attached`, `self.screen.is_active` (False whenever any `ModalScreen` is stacked above the default screen), `self.region.area > 0`, and no ancestor in `self.ancestors_with_self` has class `"hidden"` or `display is False`; prevents hidden-panel and behind-modal focus steals and inactive shortcut leaks
examples: (T-9) Workspace active (`#screen_patch` hidden) or `WindowHelpScreen` modal stacked -> `False`
examples: (T-10) Patch Editor active and visible -> `True`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.primary_focus_target
req: R-PE-V2.23, R-PE-V2.26
in: None
out: Widget target
func: deterministic active-target focus resolver checking `_raw_target_override` BEFORE `_sheet.rows` via direct `self.query(...)` calls (preserving `R-PE.114` AST builder census): (1) when `self._raw_target_override` is True, returns `#patch_raw_addr_input` if mounted/visible/focusable, else `#patch_entry_address_input` if mounted/visible/focusable; (2) else when `self._sheet.rows` is non-empty and `#patch_sheet_body` is mounted/visible/focusable, returns `#patch_sheet_body`; (3) else if `#patch_raw_addr_input` is mounted/visible/focusable (inc-3 automatic no-A2L raw mode), returns it; (4) else returns `self`
examples: (T-11) `_raw_target_override=True` with A2L rows loaded -> `#patch_entry_address_input`
examples: (T-12) A2L rows loaded, no raw override -> `#patch_sheet_body`
examples: (T-13) empty startup state -> `#patch_editor_panel`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._lifecycle_stage
req: R-PE-V2.28
in: None
out: int stage
func: `__new__`-safe deterministic lifecycle stage `1..4`: `3` when `self._applied_in_ram` is True, else `4` when `self._written_to_disk` is True, else `2` when `getattr(self, "_entry_rows", ())` is non-empty, else `1` (Draft)
examples: (T-14) empty panel or `__new__` instance -> `1` (Draft)
examples: (T-15) 1 ledger entry -> `2` (Staged); after `show_save_prompt` -> `3` (Applied in RAM); after `show_before_after_prompt` -> `4` (Written to disk); after `note_staged` -> `2` (Staged)
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.refresh_lifecycle_stepper
req: R-PE-V2.28, R-PE-V2.29
in: None
out: None
func: builds a literal `rich.text.Text` rendering the 4-stage stepper using `WT_NARROW_GLYPHS`-verified non-colour-dependent state glyphs (`✓` completed, `●` active, `○` future) and existing `insight_style` semantic constants (`PURPLE`, `CYAN`, `YELLOW`, `GREEN`, `DGRAY`, zero raw hex literals); uses full labels (`✓ Draft → ✓ Staged → ● Applied (RAM) → ○ Written (disk)`, <= 55 cells) at panel width `>= 92` (or unmeasured) and compact labels (`✓ Draft → ✓ Staged → ● RAM → ○ Disk`, <= 35 cells) below 92 cols; tracks `_last_stepper_width` and schedules `call_after_refresh(self._apply_layout)` whenever cell width changes so `#patch_identity_ribbon` re-measures its exact width and preserves tail clipping; called synchronously in `on_mount` before `_apply_layout`
examples: (T-16) width 117, stage 3 -> `✓ Draft → ✓ Staged → ● Applied (RAM) → ○ Written (disk)` (55 cells, `NO_COLOR` distinguishes done/active/future)
examples: (T-17) width 77, stage 2 -> `✓ Draft → ● Staged → ○ RAM → ○ Disk` (35 cells, leaves >= 40 cells for `#patch_identity_ribbon`)
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_responsive_chrome
req: R-PE-V2.24, R-PE-V2.28, R-PE-V2.29
in: None
out: None
func: toggles `-compact-height` on `self` when `0 < self.content_region.height <= 22` (80x24 = 19, off at 120x30/118x34/118x54/220x60), toggles `-export-open` from `#patch_saveback_row` visibility (`not has_class("hidden")`), updates `#patch_pipeline_hints` width-responsively (`"Alt+V Val · Alt+A Apply · Alt+W Write · Alt+J Save · Alt+R Raw"` at `>= 106` cols else `"Alt+V/A/W/J · Alt+R Raw"`), and calls `self.refresh_lifecycle_stepper()`
examples: (T-18) 80x24 (`content_region.height == 19`) -> `-compact-height` set, `#patch_doc_controls` docked at bottom of viewport and compact hints painted unclipped
examples: (T-19) 118x34 (`content_region.height == 29`) -> `-compact-height` unset, full pipeline hints painted unclipped
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.set_image_mem_map
req: R-PE-V2.28
in: Mapping[int, int] | None mem_map
out: None
func: replaces retained `_mem_map`, updates `self._sheet.set_document`, resets `_applied_in_ram = False` and `_written_to_disk = False`, hides save-back and before-after prompts when `mem_map is None` (image unloaded), and calls `self.refresh_lifecycle_stepper()`
examples: (T-20) unload image (`mem_map=None`) after Written -> prompts hidden and stepper drops out of stage 4
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.refresh_entries
req: R-PE-V2.28
in: Sequence[object] rows; Mapping[int, int] | None | _Unset mem_map; object document; bool sheet
out: None
func: snapshots `prev_entries = self._sheet_entries(self._entry_rows)` BEFORE `super().refresh_entries(...)`; computes `new_entries = self._sheet_entries(rows)`; clears `_applied_in_ram = False` and `_written_to_disk = False` ONLY when `not new_entries or new_entries != prev_entries` (preserving Stage 3 on `patch.py:344` right after `apply_doc` while clearing stale Stage 3/4 on `_apply_entry_json_edit`, undo, redo, or parse_paste); never switches tabs; updates sheet when `sheet=True` and calls `self.refresh_lifecycle_stepper()`
examples: (T-21) `apply_doc` calls `show_save_prompt` then `refresh_entries` with identical entries -> Stage 3 preserved
examples: (T-22) `_apply_entry_json_edit` changes entry bytes after Write -> `new_entries != prev_entries` clears Stage 4 back to Stage 2
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.note_staged
req: R-PE-V2.28
in: str name; bool advance
out: None
func: marks panel dirty, clears `_applied_in_ram = False` and `_written_to_disk = False`, calls `self.hide_save_prompt()` if `#patch_saveback_row` is visible (closing the `_stage_bench_record` gap), calls `self.refresh_lifecycle_stepper()`, and advances sheet selection when `advance=True`
examples: (T-23) bench record staged while save-back prompt open -> save-back prompt closes and stepper returns to Stage 2
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_pipeline_validate
req: R-PE-V2.24
in: None
out: None
func: panel-local `alt+v` (`show=False`) handler guarded by `self._is_panel_active()`; dispatches `self.request_action("validate_doc")`
examples: (T-24) press `alt+v` on active Patch Editor -> posts `ActionRequested("validate_doc")`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_pipeline_apply
req: R-PE-V2.24, R-PE-V2.26
in: None
out: None
func: panel-local `alt+a` (`show=False`) handler guarded by `self._is_panel_active()`; dispatches `self.request_action("apply_doc")`
examples: (T-25) press `alt+a` with staged entry on active Patch Editor -> posts `ActionRequested("apply_doc")`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_pipeline_write
req: R-PE-V2.24, R-PE-V2.25
in: None
out: None
func: panel-local `alt+w` (`show=False`) handler guarded by `self._is_panel_active()`; when `#patch_saveback_row` is mounted and visible (not `.has_class("hidden")`), delegates to `self._confirm_saveback()`; when hidden, posts nothing and calls `self.notify("Apply changes first (Alt+A) before writing file.", severity="warning", markup=False)` (C-7 pure `Widget.notify`)
examples: (T-26) press `alt+w` while save-back prompt is shown -> posts single `SaveBackDecision`
examples: (T-27) press `alt+w` before Apply -> 0 messages posted, warning notification emitted
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_pipeline_save
req: R-PE-V2.24
in: None
out: None
func: panel-local `alt+j` (`show=False`) handler guarded by `self._is_panel_active()`; dispatches `self.request_action("save_doc")`
examples: (T-28) press `alt+j` on active Patch Editor -> posts `ActionRequested("save_doc")`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_toggle_raw_target
req: R-PE-V2.24
in: None
out: None
func: panel-local `alt+r` (`show=False`) handler guarded by `self._is_panel_active()`; toggles `self._raw_target_override`, invokes `self._sync_raw_target_mode(switch_tab=True)`, and calls `.focus()` directly on `#patch_raw_addr_input` (if mounted/displayed) or `#patch_entry_address_input` when enabling raw mode (avoiding 0-area synchronous region race after tab switch), or focuses `#patch_sheet_body` / `self` when disabling
examples: (T-29) press `alt+r` with A2L loaded -> switches to Inspector and focuses `#patch_entry_address_input`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_raw_target_mode
req: R-PE-V2.24
in: bool switch_tab
out: None
func: extension hook invoked by `action_toggle_raw_target` with `switch_tab=True`; switches `#patch_inspector` to `"patch_tab_inspector"` ONLY when `switch_tab and self._raw_target_override` so non-toggle refreshes never yank user tabs (`R-CHG-003.1`); inc-3 extends this hook to drive `#patch_sheet_switcher`
examples: (T-30) `_sync_raw_target_mode(switch_tab=True)` with override True -> Inspector tab active; `switch_tab=False` -> current tab preserved
module: s19_app/tui/screens_directionb/patch_editor/panel.py

ActionsMixin._reset_saveback_if_still_open
req: R-PE-V2.25
in: None
out: None
func: post-refresh recovery callback that clears `self._saveback_submitted = False` when `#patch_saveback_row` remained visible after a confirm attempt (for example when `S19TuiApp._refuse_if_busy()` declined the first click without closing the prompt), preventing permanent save-back lockout while keeping same-turn duplicate bursts deduplicated
examples: (T-31) prompt remains visible after busy refusal -> next refresh clears `_saveback_submitted` so subsequent `Alt+W` / `Enter` succeeds
module: s19_app/tui/screens_directionb/patch_editor/actions.py

ActionsMixin._confirm_saveback
req: R-PE-V2.24, R-PE-V2.25, R-PE-V2.27
in: None
out: bool posted
func: single idempotent helper shared by `#patch_saveback_confirm_button`, `Alt+W`, and `Enter` in `#patch_saveback_name_input`; checks `#patch_saveback_row` is visible and `not self._saveback_submitted`, sets `self._saveback_submitted = True`, posts `self.SaveBackDecision(name, bytes_per_line=self._saveback_width, output_format=self._saveback_format)`, schedules `call_after_refresh(self._reset_saveback_if_still_open)` for busy-refusal recovery, and returns True (returns False with zero messages on duplicate or hidden invocations)
examples: (T-32) first call while prompt visible -> posts `SaveBackDecision` and returns True; rapid second call before hide -> returns False, 0 duplicate writes
module: s19_app/tui/screens_directionb/patch_editor/actions.py

ActionsMixin.on_input_submitted
req: R-PE-V2.27
in: Input.Submitted event
out: None
func: handles Enter in Patch Editor inputs: `#patch_entry_address_input` stops event and focuses `#patch_entry_bytes_input`; `#patch_entry_bytes_input` and `#patch_entry_value_input` stop event and call `self.request_action("add_entry")`; `#patch_saveback_name_input` stops event and calls `self._confirm_saveback()`; ignores all other input ids
examples: (T-33) Enter in `#patch_entry_address_input` -> focus moves to `#patch_entry_bytes_input`
examples: (T-34) Enter in `#patch_entry_bytes_input` -> posts `ActionRequested("add_entry")`
examples: (T-35) Enter in `#patch_saveback_name_input` while prompt visible -> posts single `SaveBackDecision`
module: s19_app/tui/screens_directionb/patch_editor/actions.py

ActionsMixin.show_save_prompt
req: R-PE-V2.25, R-PE-V2.26, R-PE-V2.28, R-PE-V2.29
in: str suggestion; str output_format; str apply_line
out: None
func: existing prompt reveal extended to reset `self._saveback_submitted = False`, set `self._applied_in_ram = True` and `self._written_to_disk = False`, sync `-export-open` and stepper via `_sync_responsive_chrome()`, and call `confirm.focus()` ONLY when `self._is_panel_active()` is True (zero hidden-panel focus steal, zero `self.app` access)
examples: (T-36) Apply on active Patch Editor -> `#patch_saveback_confirm_button` focused, stepper stage 3; Apply while panel hidden -> focus untouched
module: s19_app/tui/screens_directionb/patch_editor/actions.py

ActionsMixin.hide_save_prompt
req: R-PE-V2.28, R-PE-V2.29
in: None
out: None
func: hides `#patch_saveback_row`, clears `self._applied_in_ram = False` and `self._saveback_submitted = False`, syncs `-export-open` and stepper via `_sync_responsive_chrome()`, and if focus sat inside `#patch_saveback_row` on an active panel returns focus cleanly to `self.primary_focus_target()` so focus never strands on a hidden button
examples: (T-37) Don't save clicked -> stepper reverts from `Applied (RAM)` to `Staged`
module: s19_app/tui/screens_directionb/patch_editor/actions.py

ActionsMixin.show_before_after_prompt
req: R-PE-V2.28
in: None
out: None
func: reveals `#patch_before_after_row`, sets `self._written_to_disk = True`, `self._applied_in_ram = False`, and calls `refresh_lifecycle_stepper()` to promote stepper to stage 4 `Written (disk)`
examples: (T-38) Write file succeeds -> stepper shows stage 4 `Written (disk)`
module: s19_app/tui/screens_directionb/patch_editor/actions.py

ActionsMixin.hide_before_after_prompt
req: R-PE-V2.28
in: None
out: None
func: hides `#patch_before_after_row`, clears `self._written_to_disk = False`, and calls `refresh_lifecycle_stepper()`
examples: (T-39) new document loaded -> stepper resets out of stage 4
module: s19_app/tui/screens_directionb/patch_editor/actions.py

ActionsMixin._compose_doc_controls
req: R-PE-V2.24, R-PE-V2.29
in: None
out: ComposeResult widgets
func: preserves exact `#patch_doc_controls` and `#patch_export_dock` widget IDs, parentage, `.patch-chip` / `.fill-accent` classes, and exact shipped button labels (`"Validate"`, `"Apply loaded changes"`, `"Save"`, `"Write file"` — keeping `test_tc_b97_32_patch_help_names_every_label` and `TC-B94-12` 100% green inside the 4-file budget) while mounting read-only `Static("", id="patch_pipeline_hints", classes="nowrap-legend", markup=False)` beside the 3 buttons inside `#patch_doc_controls` to show `Alt+V/A/W/J/R` hints unclipped at both 80x24 and 118x34
examples: (T-40) `#patch_doc_controls` contains the exact 3 shipped buttons plus `#patch_pipeline_hints` showing Alt shortcut hints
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
PatchEditorPanel.action_pipeline_validate ──▶ PatchEditorPanel._is_panel_active
when: Alt+V checks active panel visibility before dispatch
PatchEditorPanel.action_pipeline_apply ──▶ PatchEditorPanel._is_panel_active
when: Alt+A checks active panel visibility before dispatch
PatchEditorPanel.action_pipeline_save ──▶ PatchEditorPanel._is_panel_active
when: Alt+J checks active panel visibility before dispatch
PatchEditorPanel.action_pipeline_write ──▶ PatchEditorPanel._is_panel_active
when: Alt+W checks active panel visibility before dispatch
PatchEditorPanel.action_pipeline_write ──▶ ActionsMixin._confirm_saveback
when: Alt+W confirms visible save-back prompt
PatchEditorPanel.action_toggle_raw_target ──▶ PatchEditorPanel._is_panel_active
when: Alt+R checks active panel visibility before toggle
PatchEditorPanel.action_toggle_raw_target ──▶ PatchEditorPanel._sync_raw_target_mode
when: Alt+R switches raw target mode with switch_tab=True
ActionsMixin._confirm_saveback ──▶ ActionsMixin._reset_saveback_if_still_open
when: post-refresh recovery re-arms save-back if prompt stayed visible after busy refusal
ActionsMixin.on_input_submitted ──▶ ActionsMixin._confirm_saveback
when: Enter in visible save-back filename input confirms save-back
ActionsMixin.show_save_prompt ──▶ PatchEditorPanel._is_panel_active
when: prompt reveal gates Write file auto-focus on active visibility
ActionsMixin.show_save_prompt ──▶ PatchEditorPanel._sync_responsive_chrome
when: apply reveals save-back prompt and updates stage 3
ActionsMixin.hide_save_prompt ──▶ PatchEditorPanel._sync_responsive_chrome
when: save-back prompt closes and clears stage 3
ActionsMixin.show_before_after_prompt ──▶ PatchEditorPanel.refresh_lifecycle_stepper
when: disk save-back succeeds and promotes stepper to stage 4
ActionsMixin.hide_before_after_prompt ──▶ PatchEditorPanel.refresh_lifecycle_stepper
when: document context resets and clears stage 4
PatchEditorPanel.set_image_mem_map ──▶ PatchEditorPanel.refresh_lifecycle_stepper
when: image changes or unloads
PatchEditorPanel.refresh_entries ──▶ PatchEditorPanel.refresh_lifecycle_stepper
when: ledger entries refresh
PatchEditorPanel.note_staged ──▶ ActionsMixin.hide_save_prompt
when: staging closes any open save-back prompt
PatchEditorPanel.note_staged ──▶ PatchEditorPanel.refresh_lifecycle_stepper
when: staging updates lifecycle stage
PatchEditorPanel._sync_responsive_chrome ──▶ PatchEditorPanel.refresh_lifecycle_stepper
when: panel resizes, shows, or toggles export dock
PatchEditorPanel.refresh_lifecycle_stepper ──▶ PatchEditorPanel._lifecycle_stage
when: stepper repaints from current panel state
