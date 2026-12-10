# Batch A E6 Closeout — `2026-12-10-hygiene-debt-cleanup`

- **Branch:** `fix/hygiene-debt-cleanup` (branched from `main @ c55c1b2e2`)
- **Canon Fold:** `REQUIREMENTS.md` section `S15.10g` (`R-HYG.1`..`R-HYG.6`, 6 active requirements, 0 withdrawn) + `US-HYG-1` (status `active`), plus strict EARS conformance of 14 pre-existing prior-batch rows (`R-NAV-N1.5`, `R-NAV-N1.10`, `R-CDFX-EXP.2`, `.7`, `.9`–`.18`).
- **Source Footprint (`4/4` budget):**
  - `s19_app/tui/app/core.py` (1-cell `'✓'` on `check_editor` rail entry; class-level default `_full_cal_compare_last_result: Optional[Any] = None`)
  - `s19_app/tui/app/project_load.py` (`_full_cal_compare_last_result` added to `_SESSION_SNAPSHOT_NAMES` and reset in `_reset_project_session`)
  - `s19_app/tui/screens_directionb/patch_editor/sheet.py` (`#v2_inp_dec`, `#v2_inp_hex`, `#v2_inp_utf` upgraded to `OsClipboardInput(..., compact=True)`)
  - `s19_app/tui/screens_directionb/memory_map.py` (owning-screen `self.screen.set_focus(row)` + bounded post-layout `_reassert_row_focus_after_layout`, CRLF preserved)

## Verification Summary
- **Acceptance Suite (`tests/test_hygiene_debt_cleanup.py`):** `6/6 PASSED` (RED `6 failed` -> GREEN `6 passed`).
- **Semantic Negative Controls:** `9/9 KILLED` (`M1`, `M2a`, `M2b`, `M3`, `M4`, `M5a`, `M5b`, `M6a`, `M6b`, `0` CRASH).
- **Requirements Canon (`tests/test_requirements_canon.py`):** `11/11 PASSED` (`0` offenders across entire `REQUIREMENTS.md`, including all 6 newly folded `R-HYG.*` rows).
- **Registry & Docs Canon:** `tests/test_id_registry.py` `12/12 PASSED` (`EXPECTED_SCANNED_TEST_FILES = 413`), `tests/test_docs_canon.py` `2/2 PASSED`.
- **Previously Failing Suites Now Green:**
  - `tests/test_b100_session_reset.py`: `100% PASSED` (`0` unclassified census names, `_full_cal_compare_last_result` verified reset on load-over).
  - `tests/test_b103_clipboard_core.py` AST census (`Input == 0`, `OsClipboardInput == 68`) & guard: `PASSED`.
  - `tests/test_b97_check_editor.py`: `36/36 PASSED`.
  - `tests/test_b100_focus.py::test_tc_b100_12_map_load_keeps_the_region_row_and_down_walks_it`: `10/10` consecutive stress runs + suite run `PASSED`.
  - `tests/test_tui_directionb.py` rail/glyph + `tests/test_patch_v2_workbench.py` + all 3 U1 `core.py` AST guards: `PASSED`.
- **Static TUI Lint (`tui_lint.py --strict` across all 4 modified source files):** `0 error(s), 0 warning(s)`.
- **Trace & Canon Integrity (`trace_check.py --canon REQUIREMENTS.md`):** `1 US, 6 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, CANON, 0 gap(s)`.

## Disclosed Items Deferred to Batch B (U2) / Out of Scope
1. **`tests/test_map_click_chain.py` (`3` failures: `test_ac6_band_segment_*`, `test_ac6_gap_hatch_segments_are_not_clickable`):** Confirmed pre-existing from Batch U1 Inc 2 (`18dd2b503`) due to `s19_app/tui/styles.tcss:5331` (`#memory_map_panel:focus { border-left: thick $accent-calm; }`) shifting `.map-band-bar.region.x` by 1 column mid-click. Scheduled into **Batch B (U2 Inc 1)** where `styles.tcss` is in the 4-file source budget.
2. **`tests/__snapshots__/test_tui_snapshot/*.svg`:** Skipped cleanly because optional dev plugin `pytest-textual-snapshot` is not installed in `deskenv` (per operator approval).
3. **Remaining `tui_lint.py s19_app/tui` findings outside Batch A's 4 files (`19` errors, `5` warnings across untouched modules):** Scheduled into **Batch B (U2 Inc 4 & Inc 5)** to drive repo-wide `tui_lint` to `0E/0W`.
