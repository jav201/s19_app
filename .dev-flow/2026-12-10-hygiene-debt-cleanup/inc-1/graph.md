# Code-Wire delta — Batch A Inc 1 Hygiene & Pre-Existing Debt Cleanup

Stage E2 (E3 rulings `F1`–`F5` folded). Base `main @ c55c1b2e2` (`fix/hygiene-debt-cleanup`). Source file budget: `4/4` (`s19_app/tui/app/project_load.py`, `s19_app/tui/app/core.py`, `s19_app/tui/screens_directionb/patch_editor/sheet.py`, `s19_app/tui/screens_directionb/memory_map.py`).

**Shared DOM, Canon, Session & Law-Guard contracts preserved:**
- `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `_FOCUS_TARGETS`, `ENABLE_COMMAND_PALETTE = True`, and single `_reset_project_session` caller (`_install_prepared_project`) remain untouched.
- `sheet.py` stays C-7 pure with zero raw `#RRGGBB` literals and zero service/engine imports.
- All 4 modified source files pass `tui_lint.py` with `0` errors and `0` warnings.

## Nodes

core.rail_check_editor_glyph_and_full_cal_init
req: R-HYG.2, R-HYG.4, R-HYG.6
in: RAIL_ENTRIES_B94, S19TuiApp class-level defaults
out: 1-cell '✓' glyph on check_editor rail entry and class-level default S19TuiApp._full_cal_compare_last_result = None (0 new self.* assignments in core.py)
func: Replace 2-cell glyph '✔' (U+2714) with 1-cell '✓' (U+2713) on the "check_editor" RailEntry in RAIL_ENTRIES_B94 (and update stale comment at line 133) while preserving ASCII fallback 'K' and 12-entry rail order so tui_lint.py exits 0 on core.py. Declare _full_cal_compare_last_result: Optional[Any] = None as a class-level default on S19TuiApp (core.py:243-256, per E3 F1) so cold app instances read None while preserving core.py's self.* AST census unchanged.
module: s19_app/tui/app/core.py
examples: (R-HYG.4/1) RAIL_ENTRIES_B94 check_editor glyph == '✓' and tui_lint.py core.py reports 0E/0W
examples: (R-HYG.2/1) S19TuiApp(base_dir=tmp)._full_cal_compare_last_result is None at cold init

project_load.full_cal_reset_and_snapshot_domain
req: R-HYG.2, R-HYG.6
in: _SESSION_SNAPSHOT_NAMES, ProjectLoadMixin._reset_project_session
out: _full_cal_compare_last_result tracked in session snapshot and cleared to None on project load-over
func: Add "_full_cal_compare_last_result" to _SESSION_SNAPSHOT_NAMES (sorted alongside "_diff_last_result") and reset self._full_cal_compare_last_result = None inside _reset_project_session() under S8 (alongside _diff_last_result, _mac_diff_last_result, _a2l_diff_last_result, and _cdfx_last_plan) so loading a new project clears any prior Full Calibration Set Compare result from session state and Reports Hub without altering the single caller invariant (_install_prepared_project).
module: s19_app/tui/app/project_load.py
examples: (R-HYG.2/1) seed app._full_cal_compare_last_result on P1, load P2 -> attribute resets to None and cold vs load-over _session_snapshot() match

patch_editor.sheet_v2_os_clipboard_inputs
req: R-HYG.3, R-HYG.6
in: StagingSheet.compose (#v2_inp_dec, #v2_inp_hex, #v2_inp_utf)
out: all four Patch Editor V2 base inputs construct OsClipboardInput (0 bare Input constructions repo-wide)
func: Replace the three bare Input(..., id="v2_inp_dec"|"v2_inp_hex"|"v2_inp_utf", classes="v2-inp", compact=True) instantiations in StagingSheet.compose (and update annotations at lines 142-144) with OsClipboardInput(..., compact=True) so OS clipboard routing (Ctrl+C/X/V, right-click paste) and Ctrl+A select-all work uniformly across Phys, Dec, Hex, and UTF-8 fields and the repository AST census reports Input == 0 and OsClipboardInput == 68. Keep sheet.py C-7 and zero-hex pure.
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (R-HYG.3/1) mount Patch Editor V2 -> #v2_inp_dec, #v2_inp_hex, #v2_inp_utf are OsClipboardInput instances where Ctrl+A selects full value and AST census has Input == 0

memory_map.owning_screen_auto_select_focus
req: R-HYG.5, R-HYG.6
in: MemoryMapPanel._apply_auto_selection, MemoryMapPanel._reassert_row_focus_after_layout
out: RegionRow focus assigned to MemoryMapPanel's owning screen (self.screen) and deterministically restored after layout paints row geometry
func: Replace self.app.screen.set_focus(row) with self.screen.set_focus(row) inside MemoryMapPanel._apply_auto_selection() under the existing row.focusable and self._is_displayed() guard and try/except block. When row.region.area <= 0 at focus time, schedule bounded post-layout helper _reassert_row_focus_after_layout(row, generation, waits=3) via call_after_refresh so if an intervening _rehome_focus_after_load() mistakes the freshly mounted 0x0 RegionRow for a hidden widget and resets focus to MemoryMapPanel (self), focus restores onto the painted RegionRow once row.region.area > 0 (guarded on matching _render_generation, _is_displayed(), matching _selected_cell_start, and screen.focused in (self, None) so hidden maps and operator focus are never stomped).
module: s19_app/tui/screens_directionb/memory_map.py
examples: (R-HYG.5/1) open ModalScreen over visible #screen_map, run _apply_auto_selection(), dismiss ModalScreen -> app.focused is the auto-selected RegionRow; pre-layout 0x0 RegionRow clobbered by _rehome_focus_after_load() -> post-layout re-assertion restores RegionRow with area > 0
