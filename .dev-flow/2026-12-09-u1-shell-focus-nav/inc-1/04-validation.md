# Inc 1 Validation Record — Variant B Shell Chrome & Collapsible Log Drawer

- **Batch:** `2026-12-09-u1-shell-focus-nav`
- **Increment:** `inc-1`
- **Branch:** `feat/u1-shell-focus-nav` (base `main @ aa0c4537b`)
- **Source Files Modified (`3/4`):**
  - `s19_app/tui/app/core.py`
  - `s19_app/tui/app/shell.py`
  - `s19_app/tui/styles.tcss` *(90 lines appended strictly after line 5184; `b514b07` guarded prefix byte-identical; `0` raw `#RRGGBB` literals)*
- **Test Files Added / Updated:**
  - `tests/test_u1_inc1_shell_chrome.py` *(new — 9 full requirement tests)*
  - `tests/test_b100_busy.py` *(updated `test_tc_b100_50_the_bar_keeps_its_row_when_idle` per E3 Ruling #7 supersession of `LLR-176.1s`)*
  - `tests/test_b97_key_bar.py` *(updated `GLOBAL_TEXTS_80`, `TC-B97-70`, `TC-B97-71`, `AT-B97-25` per E0 Ruling R2 & E3 Ruling #7 for reclaimed `+2 cols` / `+9 rows`)*
  - `tests/test_id_registry.py` *(bumped `EXPECTED_SCANNED_TEST_FILES` `408 -> 409`)*
- **E3 Design & Security Review:** `E3-rulings.md` — 10 findings ruled and folded prior to E4; `codewire_lint.py` on final `graph.md`: `not read=0 nodes=11 entities=0 edges=0` (exit 0).
- **E5 Independent Code & Security Review:** Initial pass returned `NEEDS FIX` (`F1` BLOCKER `design-gap` on `Escape` bypassing `App._on_key -> _check_bindings()`, `F2` MAJOR `design-gap` on drawer `border-top` pushing bar to `6` rows, `F3` MAJOR `impl` on `Full/Partial` gaps, plus `F4`–`F7` MINORs). All 7 findings fixed in code, tests, requirements, and graph; re-verification pass returned **`Verdict: PASS`** (`9/9` test cases audited `full`, zero remaining findings).

## Evidence Files

- RED on base `29d5db8f6` (`9 failed in 11.98s`, zero import errors): `evidence/e4-red.txt`
- GREEN post-E5 fixes (`9 passed in 23.73s`): `evidence/e4-green.txt`
- Isolated negative-control mutant battery (`13/13 KILLED`, with mutation descriptions and failing assertion excerpts): `evidence/e4-mutants.txt`
- Initial regression & law-guard sweep (includes explicit documentation of 2 pre-existing `test_b100_session_reset.py` failures on `aa0c4537b`): `evidence/e5-regressions.txt`
- Post-E5 regression & law-guard re-check (`55 passed` + `109 passed` + `32 passed` + `1 passed` + `tui_lint.py` `0` new issues): `evidence/e5-recheck.txt`
- Real GNOME VTE visual proof (`DISPLAY=:1`, `ready=True`, visually inspected):
  - `evidence/vte-inc1-workspace-136x48.png` (`136×48` loaded Workspace, 1-row idle status ribbon `Log (3) ▴`, zero screen padding, hidden Header)
  - `evidence/vte-inc1-issues-80x24.png` (`80×24` loaded `case_04_bad_checksums` Issues Report, 1-row compact filter chips, visible `WARNINGS` rows — previously crushed to 0 rows)
  - `evidence/vte-inc1-drawer-open-136x48.png` (`136×48` Workspace with open borderless tonal `$odd-row` `#status_log_drawer`, exact `4`-row drawer / `5`-row total bar, `Log (3) ▾`)

## Requirement Verification Matrix

| Req ID | Case ID | Mark | Test Function (`tests/test_u1_inc1_shell_chrome.py`) | Negative Controls | Result |
|---|---|---|---|---|---|
| `R-U1.1` | `R-U1.1/1` | `full` | `test_r_u1_1_zero_screen_padding_and_hidden_header` | `M1` KILLED | PASS |
| `R-U1.2.1` | `R-U1.2.1/1` | `full` | `test_r_u1_2_1_idle_status_ribbon_is_one_row_bar_hidden` | `M2a` KILLED | PASS |
| `R-U1.2.2` | `R-U1.2.2/1` | `full` | `test_r_u1_2_2_busy_inline_bar_fits_80_cols_zero_jump` | `M2b` KILLED | PASS |
| `R-U1.2.3` | `R-U1.2.3/1` | `full` | `test_r_u1_2_3_last_end_busy_hides_bar_overlap_and_stale_guarded` | `M2c` KILLED | PASS |
| `R-U1.3.1` | `R-U1.3.1/1` | `full` | `test_r_u1_3_1_log_drawer_click_and_ctrl_j_toggle_and_input_safe` | `M3a`, `M3a_h` KILLED | PASS |
| `R-U1.3.2` | `R-U1.3.2/1` | `full` | `test_r_u1_3_2_escape_collapses_drawer_with_modal_dropdown_precedence` | `M3b_fg`, `M3b_ev` KILLED | PASS |
| `R-U1.4` | `R-U1.4/1` | `full` | `test_r_u1_4_hostile_log_text_scrubbed_on_compositor_and_count_toggle` | `M4_tog`, `M4_rnd` KILLED | PASS |
| `R-U1.5` | `R-U1.5/1` | `full` | `test_r_u1_5_issues_80x24_compact_filters_and_visible_rows` | `M5` KILLED | PASS |
| `R-U1.6` | `R-U1.6/1` | `full` | `test_r_u1_6_workspace_136x48_reclaimed_height_inset_and_guards` | `M6_ins`, `M6_att` KILLED | PASS |

## Law-Guard & Regression Results

- **`test_u1_inc1_shell_chrome.py`:** `9 passed` (`evidence/e4-green.txt`)
- **`test_id_registry.py` + `test_b97_key_bar.py`:** `50 passed in 226.94s` (post-F7 docstring-only edit re-verified with `test_id_registry.py` in `evidence/e5-recheck.txt`)
- **`test_b97_flow_execution.py::test_tc_b97_flow_execution_css_section_is_scoped` (`b514b07` CSS guard):** PASS (`evidence/e5-recheck.txt`)
- **`test_tui_patch_json.py::test_tc079_5c_hue_census_is_complete` (hue census):** PASS (`evidence/e5-recheck.txt`)
- **`test_b100_busy.py -k "not tc_b100_53"` (incl. `LLR-176.2a` AST guard & updated `TC-B100-50`):** `109 passed` (`evidence/e5-recheck.txt`)
- **`test_tui_commandbar.py -k "b78 or b79"` (incl. `TC-B79-02`, `AT-B78-08`/`11`):** `32 passed` (`evidence/e5-recheck.txt`)
- **`test_deps_seam_law.py`, `test_tui_theme.py`, `test_top_menu.py`:** PASS (`evidence/e5-recheck.txt`)
- **`tui_lint.py s19_app/tui/app/core.py s19_app/tui/app/shell.py s19_app/tui/styles.tcss`:** `0` errors / `0` warnings in `shell.py` and `styles.tcss`; `1` pre-existing untouched `TUI-GLYPH-01` at `s19_app/tui/app/core.py:140` (`✔`) outside Inc 1 scope (`evidence/e5-recheck.txt`).

## Pre-Existing Issues Outside Inc 1 Scope (Fail-Loud Disclosure)

1. **`tests/test_b100_session_reset.py` (2 pre-existing failures on `main @ aa0c4537b`):** `test_tc_b100_09_domain_matches_the_live_source_census` and `test_tc_b100_09_twelve_b_adds_exactly_the_quit_flag` fail on base `main` due to `_full_cal_compare_last_result` and `_n1_open_group` added in Dec 8–9 commits (`evidence/e5-regressions.txt`). Inc 1 added **zero** `self.*` attributes (verified by AST diff in `test_r_u1_6` and mutant `M6_att`). Not masked or modified in Inc 1.
2. **`s19_app/tui/screens_directionb/full_cal_compare.py:653`:** Pre-existing Python 3.12-only f-string backslash syntax (fails under Python 3.11 `s19env`; all Inc 1 runs executed under `deskenv` Python 3.12.16 / Textual 8.2.8).
3. **`s19_app/tui/app/core.py:140`:** Pre-existing `TUI-GLYPH-01` (`'✔'` U+2714 on `check_editor` rail entry; untouched in Inc 1).
4. **Full ~409-module `pytest` sweep:** Deferred to Batch U1 closeout (E6) per `/dev-flow` cadence.

## Trace Check

```text
$ python trace_check.py --req .dev-flow/2026-12-09-u1-shell-focus-nav/inc-1/01-requirements.md --base aa0c4537b --src s19_app
trace_check: 1 US, 9 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)
```
