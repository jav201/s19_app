# Inc 4 Validation Record — Mode-Aware KeyBar, `? Help` Reconciliation & Compare Hub `]` Guard

- **Batch:** `2026-12-09-u1-shell-focus-nav`
- **Increment:** `inc-4`
- **Branch:** `feat/u1-shell-focus-nav` (increment base `a45a0cf4a`, E1–E3 docs commit `218c64917`, batch base `main @ aa0c4537b`)
- **Source Files Modified (`4/4`):**
  - `s19_app/tui/window_help.py` (curated 7-token Row 1 dropping duplicate `^p palette` in `global_tokens(app)` so all 7 fit whole at `80×24` per E0 R2 / `R-U1.18`; removed Shift-required `KeyEntry("U", when="has_image")` from `WINDOW_KEYS["workspace"]` while preserving 13-window parity per E0 R2 / `R-U1.19`; added `SUBVIEW_KEYS`, `_SUBVIEW_OPEN_ACTIONS`, `resolve_subview_tokens()`, `subview_tag()`, and `KeyBar._active_surface()` for live mode-aware Row 2 across `reports_hub`, `diff_a2l`, `diff_mac`, `diff_full_cal`, and `patch_cdfx` per `R-U1.20`; authored 5-step plain-prose `WINDOW_HELP_SECTIONS` entries for `"mac"`, `"issues"`, and `"diff"` automatically mapped in `HELP_KEY_WINDOW` with `max_scroll_y >= 2` at `80×24` per `R-U1.21` / E3 F4; C-7 pure, `0` raw hex, only `label="more"`)
  - `s19_app/tui/app/navigation.py` (added guarded `self.refresh_bindings()` inside `_sync_top_menu()` for immediate timer-free Row 2 repaints under stationary focus per `R-U1.20`; added `_active_window_help_key()` and routed `on_top_menu_bar_help_requested()` (`#n1_help`) to `open_window_help()` across all 14 surfaces while keeping stock `action_show_help_panel()` intact per `R-U1.21`; added `_diff_ab_panel_claims_bracket()` and modal-/visibility-guarded `right_square_bracket` (`]`) handler in `NavigationMixin.on_key` per `R-U1.22` / E3 F2; `0` new `self.*` attrs)
  - `s19_app/tui/app/compose_screens.py` (wrapped `#screen_issues`, `#screen_diff`, and `#screen_mac` in `WindowSection("issues"|"diff"|"mac", ...)` preserving exact IDs/classes and `0` new `self.*` attrs per `R-U1.21`)
  - `s19_app/tui/app/core.py` (wrapped `#screen_reports_hub` in `WindowSection("reports", ...)` preserving exact ID/classes, frozen `BINDINGS`/`SCREEN_CONTAINER_IDS`/`_FOCUS_TARGETS`/`ENABLE_COMMAND_PALETTE`, and `0` new `self.*` attrs per `R-U1.21` / `R-U1.23`)
- **Test Files Added / Updated:**
  - `tests/test_u1_inc4_keybar_help_bracket.py` *(new — 6 full requirement tests)*
  - Registered legacy updates (E0 R2, E3 F1/F6, named supersession): `tests/test_b97_key_bar.py`, `tests/test_nav_n1_cutover.py`, `tests/test_u1_inc2_focus_chrome.py`, `tests/test_u1_inc3_palette_nav.py`, `tests/test_tui_diff_screen.py`, `tests/test_tui_directionb.py`, `tests/test_window_usage_help.py`, `tests/test_changes_file_notation_help.py`, `tests/test_b101_help_legend_docs.py`, `tests/test_discoverability.py`, `tests/test_help_toggle_and_a2l_panel.py`, `tests/test_tui_check_editor.py`, `tests/test_b101_reach_and_reports_escape.py`, `tests/test_id_registry.py` (`411 -> 412`).
- **E3 Design & Security Review:** `E3-rulings.md` — Verdict `GO WITH RULINGS` (1 BLOCKER `F1`, 3 MAJOR `F2`–`F4`, 2 MINOR `F5`–`F6` + 5 Full/Partial test upgrades); all 6 folded before E4. `codewire_lint.py` exit 0: `not read=0 nodes=8 entities=0 edges=0`.
- **E5 Independent Code & Security Review:** Verdict **`PASS WITH MINORS`** (`0` BLOCKER, `0` MAJOR, `5` MINOR `E5-1`..`E5-5`; 10 live edge-case probes all passing). Polished `E5-1` (portable `sys.executable` + `Path.home()`), `E5-2` (synced `02-test-cases.md` + added `k Legend` click check on `diff/a2l`), and `E5-3` (explicit `#screen_patch` focus precondition, modal `]` delivery probe, `#diff_path_a` Input `]`), re-verified `6 passed in 38.51s` (`6/6` **`full`**).

## Evidence Files

- RED on E1–E3 commit `218c64917` (`6 failed`, all 6 genuine `AssertionError`s): `evidence/e4-red.txt`
- GREEN post-E5 polish (`6 passed in 38.51s`, `6/6` `full`): `evidence/e4-green.txt`
- Isolated negative-control mutant battery (`10/10 KILLED` on genuine `AssertionError`, zero `SURVIVED`, zero `CRASH`): `evidence/e4-mutants.txt`
- Regression & law-guard sweep (`126/126` Part 1 after `_toolkit_binding_actions` fix + `37/37` `test_b97_key_bar.py` + `27/27` `test_b101_help_legend_docs.py -k r_whelp` + `34/34` `test_b101_reach_and_reports_escape.py` & diff/directionb/check_editor re-verify = ~224 passed, 0 failures; `tui_lint.py` `0E/0W` on `window_help.py`, `navigation.py`, `compose_screens.py` and only pre-existing `core.py:140`): `evidence/e5-regressions.txt`
- Real GNOME VTE visual proof (`DISPLAY=:1`, `ready=True`, visually inspected):
  - `evidence/vte_reports_hub_keybar_136x48.png` (`136×48` `Reports Hub` showing curated 7-token Row 1 + `Reports Hub  space Toggle selection` Row 2)
  - `evidence/vte_diff_full_cal_keybar_136x48.png` (`136×48` `Full Cal Set Compare` showing `Full Cal Set Compare  k Legend` Row 2 without dead `A2B Diff` keys)
  - `evidence/vte_diff_help_modal_80x24.png` (`80×24` `Compare Hub` `WindowHelpScreen` opened via `?` + whole 7-token Row 1 visible in background)

## Requirement Verification Matrix

| Req ID | Case ID | Mark | Test Function (`tests/test_u1_inc4_keybar_help_bracket.py`) | Negative Controls | Result |
| --- | --- | --- | --- | --- | --- |
| `R-U1.18` | `R-U1.18/1` | `full` | `test_r_u1_18_keybar_row1_seven_globals_no_dup_palette_fits_80x24` | `M18` KILLED | PASS |
| `R-U1.19` | `R-U1.19/1` | `full` | `test_r_u1_19_workspace_row2_omits_shift_unload_keeps_binding_and_palette` | `M19` KILLED | PASS |
| `R-U1.20` | `R-U1.20/1` | `full` | `test_r_u1_20_mode_aware_keybar_row2_reports_compare_and_cdfx` | `M20a`, `M20b` KILLED | PASS |
| `R-U1.21` | `R-U1.21/1` | `full` | `test_r_u1_21_window_help_all_14_surfaces_menubar_and_question_key` | `M21a`, `M21b` KILLED | PASS |
| `R-U1.22` | `R-U1.22/1` | `full` | `test_r_u1_22_right_bracket_guard_on_compare_hub_preserves_paging_and_routes` | `M22a`, `M22b` KILLED | PASS |
| `R-U1.23` | `R-U1.23/1` | `full` | `test_r_u1_23_inc4_law_guards_zero_attrs_frozen_surfaces_and_c7_purity` | `M23a`, `M23b` KILLED | PASS |

## Trace Check

```text
$ python trace_check.py --req .dev-flow/2026-12-09-u1-shell-focus-nav/inc-4/01-requirements.md --base a45a0cf4a --src s19_app
trace_check: 1 US, 6 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)

$ python trace_check.py --req .dev-flow/2026-12-09-u1-shell-focus-nav/inc-1/01-requirements.md .dev-flow/2026-12-09-u1-shell-focus-nav/inc-2/01-requirements.md .dev-flow/2026-12-09-u1-shell-focus-nav/inc-3/01-requirements.md .dev-flow/2026-12-09-u1-shell-focus-nav/inc-4/01-requirements.md --base aa0c4537b --src s19_app
trace_check: 4 US, 27 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)
```
