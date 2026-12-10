# Inc 3 Validation Record — Unified Palette (`Ctrl+K`/`Ctrl+P`), N1 Menu Reconciliation, `Reports Hub` `Esc` & Search-`Esc` Focus Return

- **Batch:** `2026-12-09-u1-shell-focus-nav`
- **Increment:** `inc-3`
- **Branch:** `feat/u1-shell-focus-nav` (increment base `18dd2b503`, E1–E3 docs commit `79ab7a1c3`, batch base `main @ aa0c4537b`)
- **Design Decision:** Operator-locked **Design B** — upgrade `CommandBar` into the single unified fuzzy palette (`Ctrl+K` & `Ctrl+P`, keeping `#palette_input` `OsClipboardInput` with `Ctrl+A` and Windows/Linux OS `Ctrl+V` support and retiring Textual's empty 2nd `CommandPalette` modal without mutating frozen `S19TuiApp.BINDINGS` or `ENABLE_COMMAND_PALETTE = True`).
- **Source Files Modified (`4/4`):**
  - `s19_app/tui/command_bar.py` (`PaletteDismissed` message; synchronous `_render_palette` + `_sync_palette_highlight` async-clear reconciliation per E3 F2; `open_palette` `prevent(Input.Changed)` per E5-2; `on_key` `escape`/`down`/`up` with `stop()`+`prevent_default()` per E3 F9; deterministic tiered fuzzy scoring `_score_palette_entry`/`_current_filtered_entries` using `textual.fuzzy.Matcher.match()` only, strip-first, `markup=False`, AST-clean per E3 F7/F8/F12; clamped highlight dispatch in `on_input_submitted`)
  - `s19_app/tui/app/core.py` (3 Compare Hub `EXTRA_PALETTE_ENTRIES`; `action_command_palette` override guarded on `len(self.screen_stack) == 1` keeping `ENABLE_COMMAND_PALETTE = True` per E3 F11; deleted Inc 1's temporary `S19TuiApp.on_key`; `key_escape` closes visible `#screen_reports_hub` via `_close_reports_hub()` before `#status_log_drawer`; `0` new `self.*` attrs)
  - `s19_app/tui/app/navigation.py` (pairwise-distinct `Page+ (PgDn)`/`Page- (PgUp)` in `_build_palette_entries`; `_open_compare_hub_mode` + 3 Compare actions; `action_focus_palette` modal guard & dropdown close + `on_command_bar_palette_dismissed`; `_toggle_top_menu_group` closes open palette per E3 F5; all 6 `NAV_GROUP_ACTIONS` routed in `on_top_dropdown_action_selected`; `action_open_split_join_export` double-open guard + top-menu sync per E3 F3; `_close_reports_hub()` matching `reports.py:1959-1964`; `_n1_subview` + `_sync_top_menu` hiding `#n1_folder` on Reports Hub + `_resolve_subview_focus_target` prioritizing `#rpt_hub_table` per E3 F6; `NavigationMixin.on_key` modal-guarded 7-level `Escape` ladder returning live visible focus from `_FIND_GOTO_INPUT_IDS` without cascading into `key_escape`; `0` new `self.*` attrs)
  - `s19_app/tui/top_menu.py` (`NAV_GROUP_ACTIONS` reconciled with `operations` (`◈`), `viewer_settings` (`≡`), `split_join` (`⊞`), `reports_hub` (`▤`), keeping `NAV_GROUPS` strictly 1:1 with `SCREEN_CONTAINER_IDS` and pure 1-cell geometric glyphs; `TopMenuBar.sync()` scrub-first live breadcrumbs & active group highlight for `Reports Hub` (`flows`) and `split_join` (`calibrate`, wide & `80×24` compact); C-7/C-17 pure, `0` raw hex)
- **Test Files Added / Updated:**
  - `tests/test_u1_inc3_palette_nav.py` *(new — 6 full requirement tests)*
  - `tests/test_tui_commandbar.py` *(registered R1/F1 updates: `test_tc007` `extra` set +3 Compare actions, `test_at_b78_03` `live_deltas` +3 Compare actions without regenerating frozen 38-row artifact, `test_at_b78_07` `palette_after is False`)*
  - `tests/test_top_menu.py` *(registered F1 update: `test_r_nav_n1_4` `seen_visible` lists +4 `n1_act_*`)*
  - `tests/test_u1_inc1_shell_chrome.py` *(registered F10 update: line 388/462 live visible focus check captured before teardown)*
  - `tests/test_b100_load_dialog.py`, `tests/test_b100_save_dialog.py`, `tests/test_b100_load_question.py` *(registered F1 update: assert `ctrl+p` stays inert over modals with `palette_is_open is False`, then explicitly push 3rd modal via `app.action_show_legend()` so S9b-1 depth-3 `ctrl+s`/`ctrl+l` guard stays non-vacuous)*
  - `tests/test_id_registry.py` *(measured `EXPECTED_SCANNED_TEST_FILES` `410 -> 411`)*
- **E3 Design & Security Review:** `E3-rulings.md` — Verdict `GO WITH RULINGS` (4 BLOCKER `F1`–`F4`, 5 MAJOR `F5`–`F9`, 3 MINOR `F10`–`F12`, plus 6 Full/Partial test upgrades); all 12 folded into `01-requirements.md`, `02-test-cases.md`, and `graph.md` before E4. `codewire_lint.py` exit 0: `not read=0 nodes=14 entities=0 edges=0`.
- **E5 Independent Code & Security Review:** Initial pass returned `NEEDS FIX` (`0` BLOCKER, `1` MAJOR `E5-1`, `3` MINOR `E5-2`..`E5-4`). All 4 findings fixed (`E5-1` non-vacuous tiered ranking assertions `"load"`/`"map"`/`"a2l"` + 12th mutant `M13d`; `E5-2` `prevent(Input.Changed)` in `open_palette()` + same-tick regression check; `E5-3` frozen `window_help.WINDOW_KEYS` AST check; `E5-4` updated stale comments/docstrings) and independently re-verified by the E5 Reviewer -> Final Verdict: **`PASS`** (`0` BLOCKER, `0` MAJOR, `0` MINOR; `6/6` cases audited **`full`**).

## Evidence Files

- RED on E1–E3 commit `79ab7a1c3` (`6 failed`, all 6 genuine `AssertionError`s): `evidence/e4-red.txt`
- GREEN post-E5 polish (`6 passed in 39.61s`, `6/6` audited `full`): `evidence/e4-green.txt`
- Isolated negative-control mutant battery (`12/12 KILLED` on genuine `AssertionError`, zero `SURVIVED`, zero `CRASH`): `evidence/e4-mutants.txt`
- Regression & law-guard sweep (`212/214` initial Part 1 + `9/9` re-verified `test_u1_inc1_shell_chrome.py` + `3/3` B100 modal guards + `16/16` post-E5 `commandbar`/`top_menu`/`id_registry` + `tui_lint.py` `0E/0W` on `command_bar.py`, `navigation.py`, `top_menu.py` and only pre-existing `core.py:140` `'✔'`): `evidence/e5-regressions.txt`
- Real GNOME VTE visual proof (`DISPLAY=:1`, `ready=True`, visually inspected):
  - `evidence/vte_palette_flc_136x48.png` (`136×48` unified `#command_palette` via `Ctrl+P` path, fuzzy `"flc"` showing `"Flow Execution"` highlighted on row 0 + `"Full Cal Set Compare"`)
  - `evidence/vte_reports_hub_136x48.png` (`136×48` `Reports Hub` open from `patch` showing `"▤ Reports Hub"` breadcrumb, `Flows` active group, `#n1_folder` hidden, `#rpt_hub_table` focused)
  - `evidence/vte_calibrate_dropdown_80x24.png` (`80×24` compact menubar + floating `CALIBRATE (Alt+3)` 6-item dropdown fitting cleanly with zero clipping or reflow)

## Requirement Verification Matrix

| Req ID | Case ID | Mark | Test Function (`tests/test_u1_inc3_palette_nav.py`) | Negative Controls | Result |
| --- | --- | --- | --- | --- | --- |
| `R-U1.12` | `R-U1.12/1` | `full` | `test_r_u1_12_unified_palette_ctrl_k_and_ctrl_p_no_second_modal` | `M12` KILLED | PASS |
| `R-U1.13` | `R-U1.13/1` | `full` | `test_r_u1_13_palette_fuzzy_arrows_empty_state_and_esc_dismiss` | `M13a`, `M13b`, `M13c`, `M13d` KILLED | PASS |
| `R-U1.14` | `R-U1.14/1` | `full` | `test_r_u1_14_deduped_palette_labels_and_compare_hub_entries` | `M14a`, `M14b` KILLED | PASS |
| `R-U1.15` | `R-U1.15/1` | `full` | `test_r_u1_15_reconciled_n1_dropdown_actions_and_taxonomy_parity` | `M15` KILLED | PASS |
| `R-U1.16` | `R-U1.16/1` | `full` | `test_r_u1_16_reports_hub_esc_close_and_live_breadcrumbs` | `M16a`, `M16b` KILLED | PASS |
| `R-U1.17` | `R-U1.17/1` | `full` | `test_r_u1_17_search_esc_returns_live_focus_and_law_guards` | `M17a`, `M17b` KILLED | PASS |

## Pre-Existing & Tracked Items Outside Inc 3 Scope (Fail-Loud Disclosure)

1. **`tests/test_b100_focus.py::test_tc_b100_12_map_load_keeps_the_region_row_and_down_walks_it`:** Intermittent pre-existing timing race in untouched `s19_app/tui/screens_directionb/memory_map.py:1899` (`self.app.screen.set_focus(row)` inside `except Exception: pass` when `LoadDialog` pops on the same tick; confirmed `4/4` pass in isolated trace and independently verified by E5 Reviewer as pre-existing / untouched by Inc 3).
2. **`s19_app/tui/app/core.py:140` (`RAIL_ENTRIES_B94` `'✔'`):** Pre-existing untouched `TUI-GLYPH-01` finding outside Inc 3 scope; tracked for Batch U1 closeout / follow-up.
3. **KeyBar Row 1/Row 2 mode awareness (`^p palette` duplicate hint & `Reports Hub` Row 2 badge), `?` Help modal reconciliation, `]` Flow Execution guard, and full ~411-module E6 closeout sweep:** Scheduled in **Batch U1 Inc 4** (`PLAN.md`).

## Trace Check

```text
$ python trace_check.py --req .dev-flow/2026-12-09-u1-shell-focus-nav/inc-3/01-requirements.md --base 18dd2b503 --src s19_app
trace_check: 2 US, 6 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)

$ python trace_check.py --req .dev-flow/2026-12-09-u1-shell-focus-nav/inc-1/01-requirements.md .dev-flow/2026-12-09-u1-shell-focus-nav/inc-2/01-requirements.md .dev-flow/2026-12-09-u1-shell-focus-nav/inc-3/01-requirements.md --base aa0c4537b --src s19_app
trace_check: 3 US, 21 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)
```
