# Inc 4 Validation Record — `N1` Shell Cutover & Batch Closeout

- **Batch:** `2026-12-08-patch-v2-and-nav-n1`
- **Increment:** `inc-4` (Final)
- **Branch / Base:** `feat/patch-v2-and-nav-n1` (Inc 4 base `e200fa639`; batch base `0a4178992`)
- **Source Files Modified (`3/4` budget):**
  - `s19_app/tui/app/core.py`
  - `s19_app/tui/app/navigation.py`
  - `s19_app/tui/styles.tcss`
- **Canon & Review Artifacts:**
  - `REQUIREMENTS.md` *(folded S15.10c: `R-PE-V2.1`..`R-PE-V2.14`, `R-NAV-N1.1`..`R-NAV-N1.12`, and `US-PE-V2-1/2`, `US-NAV-N1-1/2`)*
  - `.dev-flow/2026-12-08-patch-v2-and-nav-n1/batch-review.html` *(offline HTML review board with 5 real GNOME VTE `136×48` captures)*
- **Test Files Modified (uncapped):**
  - `tests/test_nav_n1_cutover.py` *(new — 6 end-to-end tests covering `R-NAV-N1.7`..`R-NAV-N1.12`)*
  - `tests/test_id_registry.py` *(bumped `EXPECTED_SCANNED_TEST_FILES` `399 -> 400`)*
  - `tests/test_p279_i1f_nav.py` *(reconciled retired `#rail_slot` narrow width `4 -> 0`)*
- **Evidence Log:** `.dev-flow/2026-12-08-patch-v2-and-nav-n1/inc-4/evidence/inc4-verification.txt`

## Requirement Verification Matrix

| Req ID | Test Function | TDD RED | TDD GREEN | Mutant ID | Mutant Verdict |
| --- | --- | --- | --- | --- | --- |
| `R-NAV-N1.7` | `test_r_nav_n1_7_shell_mounts_menubar_hides_rail_and_reclaims_width` | FAILED | PASSED | `M21` | KILLED |
| `R-NAV-N1.8` | `test_r_nav_n1_8_alt_hotkeys_and_click_toggle_dropdown_without_reflow` | FAILED | PASSED | `M22` | KILLED |
| `R-NAV-N1.9` | `test_r_nav_n1_9_dropdown_and_direct_shortcuts_sync_menubar_and_crumb` | FAILED | PASSED | `M23` | KILLED |
| `R-NAV-N1.10` | `test_r_nav_n1_10_menubar_help_and_dynamic_folder_chip_delegation` | FAILED | PASSED | `M24` | KILLED |
| `R-NAV-N1.11` | `test_r_nav_n1_11_reclaimed_width_gives_patch_v2_full_workbench_budget` | FAILED | PASSED | `M25` | KILLED |
| `R-NAV-N1.12` | `test_r_nav_n1_12_n1_cutover_preserves_screen_ids_and_zero_raw_hex_in_python` | FAILED | PASSED | `M26` | KILLED |

## Gate Summary

- **Inc 4 Integration Suite:** `6 passed in 9.40s` (`0` skipped, `0` failed).
- **Negative-Control Mutants:** `6/6 KILLED` (`M21`..`M26`); **Batch Total: `26/26 KILLED`**.
- **TUI Static Lint (`tui_lint.py --strict` across all batch-authored files):** `0 error(s), 0 warning(s)`.
- **Combined Batch + Law-Guard Suites:** `97/97` passing + `19/19` `test_p279_i1f_nav.py` + `12/12` `test_id_registry.py`.
- **Real GNOME VTE (`136×48`) Visual Inspection:** `5/5` PNGs visually verified (`shipped_workspace.png`, `shipped_value.png`, `shipped_ascii.png`, `shipped_map.png`, `shipped_dropdown.png`).
- **Traceability (`trace_check.py`):**
  - Inc 4 (`--base e200fa639`): `trace_check: 3 US, 6 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)`
  - Full batch (`--base 0a4178992 --canon REQUIREMENTS.md`): `trace_check: 4 US, 26 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, CANON, 0 gap(s)`
