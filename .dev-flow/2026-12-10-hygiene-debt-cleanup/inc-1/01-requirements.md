# Inc 1 Requirements — Hygiene & Pre-Existing Debt Cleanup

- **Batch:** `2026-12-10-hygiene-debt-cleanup`
- **Increment:** `inc-1`
- **User Story:** `US-HYG-1`
- **US-HYG-1:** As a maintainer running repository canon, clipboard, session-reset, focus, and TUI lint gates on `main`, I want all pre-existing debt items (14 non-EARS prior-batch `REQUIREMENTS.md` rows, unclassified `_full_cal_compare_last_result` / `_n1_open_group` session attributes, 3 bare `Input` fields in Patch Editor V2, 2-cell `'✔'` glyph in `core.py:140`, `MemoryMapPanel` modal-overlay `set_focus` race, and 2 N1-drifted Check Editor test assertions) resolved cleanly so every gate is green with zero masked failures.
- **Target Source Files (`4/4`):**
  - `s19_app/tui/app/project_load.py`
  - `s19_app/tui/app/core.py`
  - `s19_app/tui/screens_directionb/patch_editor/sheet.py`
  - `s19_app/tui/screens_directionb/memory_map.py`
- **Shared Interfaces & Contracts Preserved:**
  - `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `_FOCUS_TARGETS`, `ENABLE_COMMAND_PALETTE = True`, `project_load.py` single `_reset_project_session` caller (`_install_prepared_project`), `sheet.py` C-7 purity (zero raw `#RRGGBB` hex literals, zero service/engine imports), `memory_map.py` synchronous owning-screen focus semantics (`LLR-116.5` / `HLR-131`), and `REQUIREMENTS.md` `R-DOC-CANON.1`–`.11`.
  - Registered legacy test updates:
    1. `tests/test_b100_session_reset.py`: classify `_n1_open_group` in `SNAPSHOT_EXCLUSIONS`, seed `_full_cal_compare_last_result` in `_seed_p1_derived_state`, and add `_full_cal_compare_last_result` + `_n1_open_group` to `_CENSUS_AT_12B_BASE` (matching prior-batch `_a2l_diff_last_result` / `_diff_hub_mode` precedent).
    2. `tests/test_b103_clipboard_core.py`: update measured `OsClipboardInput` AST census `55 -> 68` (65 existing + 3 upgraded from bare `Input`; `Input == 0`).
    3. `tests/test_tui_directionb.py:504`: update `EXPECTED_RAIL` `"check_editor"` glyph `'✔' -> '✓'`.
    4. `tests/test_b97_check_editor.py`: pin explicit post-N1/U1 constant `field_w = {(118, 54): 26, (220, 60): 56}[size]` in `test_tc_b97_10` (E3 F3), and in `test_tc_b97_45` remove retired hidden `HEADER` from `_groups(tab)` (keeping all 9 live focus-chain groups) while asserting visible `#n1_folder` and pressing visible `#n1_help` opens `WindowHelpScreen("check_editor")`.
    5. `tests/test_id_registry.py`: bump measured `EXPECTED_SCANNED_TEST_FILES` `412 -> 413` for `tests/test_hygiene_debt_cleanup.py`.

## EARS Requirements

### R-HYG.1 — Strict EARS canon compliance across `REQUIREMENTS.md` (`R-NAV-N1.*` & `R-CDFX-EXP.*`)
- **Story:** `US-HYG-1`
- **Pass threshold:** `3/3`
- **Negative control (`M1`):** Revert any one of the 14 rewritten rows (`R-NAV-N1.5`, `R-NAV-N1.10`, `R-CDFX-EXP.2`, `.7`, `.9`–`.18`) back to a missing form opening or duplicate `shall` so `R-DOC-CANON.3` or `R-DOC-CANON.4` fails.
- **Statement:** The system shall conform all 14 pre-existing prior-batch rows in `REQUIREMENTS.md` (`R-NAV-N1.5`, `R-NAV-N1.10`, `R-CDFX-EXP.2`, `R-CDFX-EXP.7`, `R-CDFX-EXP.9` through `R-CDFX-EXP.18`) to strict single-obligation EARS form without altering their technical obligations so all 11 `R-DOC-CANON` checks in `tests/test_requirements_canon.py` pass with `0` offenders across the entire canon.

### R-HYG.2 — Complete session reset and census classification for `_full_cal_compare_last_result` and `_n1_open_group`
- **Story:** `US-HYG-1`
- **Pass threshold:** `3/3`
- **Negative control (`M2a` / `M2b`):** (`M2a`) Omit `self._full_cal_compare_last_result = None` inside `_reset_project_session` so a seeded Full Calibration Compare result leaks across a project load-over; (`M2b`) omit `_full_cal_compare_last_result` from `_SESSION_SNAPSHOT_NAMES` or `_n1_open_group` from `SNAPSHOT_EXCLUSIONS` so `TC-B100-09` reports unclassified census names.
- **Statement:** When `_reset_project_session` runs during a project load-over, the system shall reset `self._full_cal_compare_last_result` to `None`, declare class-level default `_full_cal_compare_last_result: Optional[Any] = None` on `S19TuiApp` (preserving `core.py`'s `self.*` assignment census per E3 F1), include `"_full_cal_compare_last_result"` in `_SESSION_SNAPSHOT_NAMES`, and classify `"_n1_open_group"` in `SNAPSHOT_EXCLUSIONS` as transient UI navigation state so `tests/test_b100_session_reset.py` reports `0` unclassified census names and `0` cross-project leaks.

### R-HYG.3 — Upgrade Patch Editor V2 base inputs (`#v2_inp_dec`, `#v2_inp_hex`, `#v2_inp_utf`) to `OsClipboardInput`
- **Story:** `US-HYG-1`
- **Pass threshold:** `3/3`
- **Negative control (`M3`):** Revert `#v2_inp_dec`, `#v2_inp_hex`, or `#v2_inp_utf` in `s19_app/tui/screens_directionb/patch_editor/sheet.py` back to stock `Input` so bare-`Input` count is non-zero and `Ctrl+A` fails to select all inside that base field.
- **Statement:** The system shall instantiate `#v2_inp_dec`, `#v2_inp_hex`, and `#v2_inp_utf` in `s19_app/tui/screens_directionb/patch_editor/sheet.py` as `OsClipboardInput(..., compact=True)` so OS clipboard routing and `Ctrl+A` select-all work across all four Patch Editor V2 base inputs and the repository AST text-box census reports `0` bare `Input` constructions (`68` `OsClipboardInput`s).

### R-HYG.4 — Replace 2-cell `'✔'` with 1-cell `'✓'` in `RAIL_ENTRIES_B94` (`core.py:140`)
- **Story:** `US-HYG-1`
- **Pass threshold:** `3/3`
- **Negative control (`M4`):** Restore `'✔'` (`U+2714`) on `RAIL_ENTRIES_B94`'s `"check_editor"` entry so `tui_lint.py s19_app/tui/app/core.py` fails with `TUI-GLYPH-01`.
- **Statement:** The system shall use 1-cell glyph `'✓'` (`U+2713`) with ASCII fallback `'K'` on the `"check_editor"` entry of `RAIL_ENTRIES_B94` in `s19_app/tui/app/core.py` so `tui_lint.py` reports `0` errors and `0` warnings on `s19_app/tui/app/core.py` while preserving the 12-entry rail order and `EXPECTED_RAIL` parity.

### R-HYG.5 — Owning-screen focus (`self.screen`) and bounded post-layout re-assertion in `MemoryMapPanel._apply_auto_selection`
- **Story:** `US-HYG-1`
- **Pass threshold:** `3/3`
- **Negative control (`M5a` / `M5b`):** (`M5a`) Keep `self.app.screen.set_focus(row)` in `s19_app/tui/screens_directionb/memory_map.py` so triggering `_apply_auto_selection` while an overlying `ModalScreen` sits on top of `app.screen_stack` steals modal focus and drops `RegionRow` focus when the modal pops; (`M5b`) omit `_reassert_row_focus_after_layout` when `row.region.area <= 0` so an intervening `_rehome_focus_after_load()` leaves focus stranded on `MemoryMapPanel` after layout paints `row`.
- **Statement:** When `MemoryMapPanel._apply_auto_selection` focuses the resolved `RegionRow` while `row.focusable` and `self._is_displayed()` hold, the system shall invoke `self.screen.set_focus(row)` on the panel's owning `Screen` rather than `self.app.screen.set_focus(row)` and schedule bounded post-layout re-assertion (`_reassert_row_focus_after_layout`) whenever `row.region.area <= 0` (re-focusing `row` only if the render/selection is still current, the panel is displayed, `row.region.area > 0`, and owning-screen focus sits on `self` or `None`) so neither an overlying modal nor a pre-layout `_rehome_focus_after_load` clobber drops `RegionRow` focus.

### R-HYG.6 — Reconcile N1/U1 Check Editor test drift and preserve repository law guards
- **Story:** `US-HYG-1`
- **Pass threshold:** `3/3`
- **Negative control (`M6`):** Fail to reconcile `test_tc_b97_10` / `test_tc_b97_45` in `tests/test_b97_check_editor.py`, mutate `S19TuiApp.BINDINGS` / `SCREEN_CONTAINER_IDS` / `WINDOW_KEYS`, or introduce a raw `#RRGGBB` literal / `tui_lint` error across the 4 modified source files.
- **Statement:** The system shall reconcile `tests/test_b97_check_editor.py` (`test_tc_b97_10` post-N1/U1 field width at `118×54` and `test_tc_b97_45` retired `.db-screen-header` buttons delegated to `#n1_folder` / `#n1_help`) so `tests/test_b97_check_editor.py` passes cleanly while preserving `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `C-7` purity on `sheet.py`, single `_reset_project_session` call site (`_install_prepared_project`), and `tui_lint.py` `0` errors / `0` warnings across all 4 modified source files.
