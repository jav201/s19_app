# Batch U1 E6 Closeout — `2026-12-09-u1-shell-focus-nav`

- **Branch:** `feat/u1-shell-focus-nav` (branched from `main @ aa0c4537b`)
- **Operator Prototype Verdict:** Variant B — Balanced Workbench (4-row shell: 1-row N1 menubar + 1-row live status/conditional-busy ribbon with collapsible `[Log ▴]` drawer + reconciled 2-row KeyBar; Design B single-palette upgrade on `CommandBar` keeping `OsClipboardInput` and Windows/Linux OS clipboard support)
- **Canon Fold:** `REQUIREMENTS.md` section `S15.10f` (`R-U1.1`..`R-U1.23`, 27 active requirements, 0 withdrawn) + 4 User Stories (`US-U1-1`..`US-U1-4`, status `active`)
- **Cumulative Source Footprint:** 9 source files across 4 bounded increments (`3/4`, `4/4`, `4/4`, `4/4`, `+1039 / -168` lines):
  - `s19_app/tui/app/compose_screens.py`
  - `s19_app/tui/app/core.py`
  - `s19_app/tui/app/navigation.py`
  - `s19_app/tui/app/shell.py`
  - `s19_app/tui/command_bar.py`
  - `s19_app/tui/os_clipboard_input.py`
  - `s19_app/tui/styles.tcss`
  - `s19_app/tui/top_menu.py`
  - `s19_app/tui/window_help.py`

## Increment Summary

| Inc | Commits (docs / feat) | Requirements | Source Files | Acceptance Suite | Semantic Mutants | E3 / E5 Verdicts | Real GNOME VTE Evidence (`ready=True`) |
|---|---|---|---|---|---|---|---|
| Inc 1 | `29d5db8f6` / `648d4f1d6` | `R-U1.1`, `R-U1.2.1`–`R-U1.2.3`, `R-U1.3.1`–`R-U1.3.2`, `R-U1.4`–`R-U1.6` (9) | `core.py`, `shell.py`, `styles.tcss` (`3/4`) | `tests/test_u1_inc1_shell_chrome.py` (`9/9`) | `13/13 KILLED` (`0` CRASH) | E3 ruled (10) / E5 `PASS` | `inc-1/evidence/vte-inc1-{workspace-136x48,drawer-open-136x48,issues-80x24}.png` |
| Inc 2 | `90036dce1` / `18dd2b503` | `R-U1.7`, `R-U1.8.1`–`R-U1.8.2`, `R-U1.9`–`R-U1.11` (6) | `os_clipboard_input.py`, `top_menu.py`, `navigation.py`, `styles.tcss` (`4/4`) | `tests/test_u1_inc2_focus_chrome.py` (`6/6`) | `10/10 KILLED` (`0` CRASH) | E3 ruled (10) / E5 `PASS WITH MINORS` (E5-1..4 fixed; E5-5a fixed in E6) | `inc-2/evidence/vte-inc2-{map-focus-136x48,mac-136x48,patch-80x24}.png` |
| Inc 3 | `79ab7a1c3` / `a45a0cf4a` | `R-U1.12`–`R-U1.17` (6) | `command_bar.py`, `core.py`, `navigation.py`, `top_menu.py` (`4/4`) | `tests/test_u1_inc3_palette_nav.py` (`6/6`) | `12/12 KILLED` (`0` CRASH) | E3 `GO WITH RULINGS` (12) / E5 `PASS` | `inc-3/evidence/vte_{palette_flc_136x48,reports_hub_136x48,calibrate_dropdown_80x24}.png` |
| Inc 4 | `218c64917` / `a1407d81c` | `R-U1.18`–`R-U1.23` (6) | `window_help.py`, `navigation.py`, `compose_screens.py`, `core.py` (`4/4`) | `tests/test_u1_inc4_keybar_help_bracket.py` (`6/6`) | `10/10 KILLED` (`0` CRASH) | E3 `GO WITH RULINGS` (6) / E5 `PASS WITH MINORS` (E5-1..3 fixed) | `inc-4/evidence/vte_{reports_hub_keybar_136x48,diff_full_cal_keybar_136x48,diff_help_modal_80x24}.png` |
| **Total** | **8 commits + E6** | **27 active (`0` withdrawn)** | **9 unique files (`≤4`/inc)** | **27/27 PASSED** | **45/45 KILLED (`0` CRASH)** | **All E3 & E5 gates closed** | **12/12 real VTE PNGs verified** |

## E6 Verification Commands & Results

1. **Inc 2 E5-5a carryover fix (`tests/test_b103_clipboard_core.py:1887-1890`):**
   - Opened `#command_palette` via `app.action_focus_palette()` before focusing `#palette_input` (`OsClipboardInput`) so `test_r_paste_21_4_outside_clipboard_files_fails_before_open` honors `R-U1.9` (never focuses a hidden `0×0` input).
   - Command: `env -u NO_COLOR -u DISPLAY -u WAYLAND_DISPLAY python -m pytest tests/test_b103_clipboard_core.py::test_r_paste_21_4_outside_clipboard_files_fails_before_open -v` -> **`1 passed in 2.07s`**.
2. **Cumulative E6 Acceptance, Canon & Registry Sweep:**
   - Command: `env -u NO_COLOR -u DISPLAY -u WAYLAND_DISPLAY python -m pytest tests/test_requirements_canon.py tests/test_id_registry.py tests/test_docs_canon.py tests/test_u1_inc1_shell_chrome.py tests/test_u1_inc2_focus_chrome.py tests/test_u1_inc3_palette_nav.py tests/test_u1_inc4_keybar_help_bracket.py tests/test_b103_clipboard_core.py::test_r_paste_21_4_outside_clipboard_files_fails_before_open -v`
   - Result: **`51 passed, 2 failed in 201.17s`**:
     - `tests/test_u1_inc1_shell_chrome.py`: **`9/9 PASSED`**
     - `tests/test_u1_inc2_focus_chrome.py`: **`6/6 PASSED`**
     - `tests/test_u1_inc3_palette_nav.py`: **`6/6 PASSED`**
     - `tests/test_u1_inc4_keybar_help_bracket.py`: **`6/6 PASSED`**
     - `tests/test_id_registry.py`: **`12/12 PASSED`** (`EXPECTED_SCANNED_TEST_FILES = 412`)
     - `tests/test_docs_canon.py`: **`2/2 PASSED`**
     - `tests/test_b103_clipboard_core.py::test_r_paste_21_4_outside_clipboard_files_fails_before_open`: **`1/1 PASSED`**
     - `tests/test_requirements_canon.py`: **`9/11 PASSED`** — **`0` `R-U1.*` offenders** across all 11 `R-DOC-CANON` checks; the 2 failures are strictly pre-existing prior-batch rows on `main @ aa0c4537b` (`R-NAV-N1.5`, `R-NAV-N1.10`, `R-CDFX-EXP.2/7/9..18`, lines 9051–9081; disclosed below).
3. **Cumulative Trace & Canon Check (`trace_check.py`):**
   - Command: `python ~/.agents/skills/dev-flow/trace_check.py --req .dev-flow/2026-12-09-u1-shell-focus-nav/inc-{1,2,3,4}/01-requirements.md --tests tests --base aa0c4537b --src s19_app --canon REQUIREMENTS.md`
   - Result: **`trace_check: 4 US, 27 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, CANON, 0 gap(s)`**.
4. **Static TUI Lint (`tui_lint.py` across all 8 modified `.py` source files):**
   - Result: **`0` new errors, `0` warnings** across `compose_screens.py`, `core.py`, `navigation.py`, `shell.py`, `command_bar.py`, `os_clipboard_input.py`, `top_menu.py`, `window_help.py` (sole output line is pre-existing untouched `s19_app/tui/app/core.py:140` `'✔'` in `RAIL_ENTRIES_B94`).
5. **Per-Increment Targeted Regressions (closed during E4/E5):**
   - Inc 1–4 regression sweeps verified `test_b97_key_bar.py` (`37/37`), `test_b101_help_legend_docs.py -k r_whelp` (`27/27`), `test_b101_reach_and_reports_escape.py` (`34/34`), `test_b100_focus.py` (`39/39`), `test_top_menu.py` + `test_nav_n1_cutover.py`, `test_tui_commandbar.py`, `test_tui_diff_screen.py`, `test_tui_directionb.py`, `test_window_usage_help.py`, `test_changes_file_notation_help.py`, and B100 modal priority guards (`3/3`).

## Pre-Existing / Out-of-Scope Disclosures (Fail-Loud)

The following items existed on `main @ aa0c4537b` prior to Batch U1 and were intentionally left untouched to keep Batch U1 strictly surgical:
1. **`tests/test_requirements_canon.py` (`2` pre-existing failures):** `R-DOC-CANON.3` and `R-DOC-CANON.4` flag 11 pre-existing rows from earlier batches (`R-NAV-N1.5`, `R-NAV-N1.10`, `R-CDFX-EXP.2/7/9..18` at `REQUIREMENTS.md:9051-9081`). All 27 new `R-U1.*` rows pass all 11 canon checks with `0` offenders.
2. **`tests/test_b100_session_reset.py::test_tc_b100_09_domain_matches_the_live_source_census`:** 2 pre-existing `S19TuiApp` attributes from prior batches (`_full_cal_compare_last_result`, `_n1_open_group`). Batch U1 introduced **`0`** new `S19TuiApp` instance attributes across all 4 increments (proven by `test_r_u1_6`, `test_r_u1_11`, `test_r_u1_17`, `test_r_u1_23`).
3. **`tests/test_b100_focus.py::test_tc_b100_12_map_load_keeps_the_region_row_and_down_walks_it`:** Pre-existing intermittent timing race in untouched `s19_app/tui/screens_directionb/memory_map.py:1899` (`self.app.screen.set_focus(row)` vs `LoadDialog` pop).
4. **`tests/test_b103_clipboard_core.py`:** 2 pre-existing bare-`Input` census failures (`65 == 55` / `Input: 3`) from Patch Editor V2 (`#v2_inp_dec`, `#v2_inp_hex`, `#v2_inp_utf`).
5. **`tests/test_b97_check_editor.py`:** 2 pre-existing N1 failures (`test_tc_b97_10[size0]`, `test_tc_b97_45:899`).
6. **`s19_app/tui/app/core.py:140`:** Pre-existing untouched `TUI-GLYPH-01` (`'✔'` in `RAIL_ENTRIES_B94`).
7. **`tests/__snapshots__/test_tui_snapshot/*.svg`:** Pre-U1 canonical SVG snapshots still depict retired chrome / `^p palette` (not part of the standard PR lane; regenerate in a dedicated snapshot refresh if desired).
