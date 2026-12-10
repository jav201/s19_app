# Inc 2 Validation Record — Focus Architecture, Dual-Channel Cues & `Ctrl+A` Select-All

- **Batch:** `2026-12-09-u1-shell-focus-nav`
- **Increment:** `inc-2`
- **Branch:** `feat/u1-shell-focus-nav` (increment base `648d4f1d6`, batch base `main @ aa0c4537b`)
- **Source Files Modified (`4/4`):**
  - `s19_app/tui/os_clipboard_input.py` (`Binding("ctrl+a", "select_all", "Select all", show=False)`)
  - `s19_app/tui/top_menu.py` (`can_focus=False` on all 6 menubar buttons, padding-invariant `< 100` compact mode + live `on_resize` incl. open dropdown re-clamp, hardened C-17 `_scrub_plain` stripping BEL/ST OSC + 7-bit/8-bit CSI + C0/DEL/C1, `TopDropdown` `offset: 1 1` + horizontal clamp)
  - `s19_app/tui/app/navigation.py` (frame-0 `EmptyStatePanel` sync claim + `call_after_refresh` retry in `_focus_activity_rail`, scoped `EmptyStatePanel` fallback with zero hidden `RailItem` leaks, full-ancestor `_focus_needs_rehome`, `_resolve_subview_focus_target`, guarded `_rehome_hidden_focus_after_subview`, keyword-only `_sync_top_menu(*, rehome_subview=True)`, `EmptyStatePanel` load re-home; `0` new `self.*` attrs)
  - `s19_app/tui/styles.tcss` *(appended strictly after Inc 1 line `5274`; `b514b07` guarded prefix & Inc 1 prefix byte-identical; Calm Dark tokens only, `0` raw `#RRGGBB` literals; `#mac_page_controls` 1-row horizontal layout; dual-channel `:focus` / `:focus-within` cues killing all `TUI-RUN-FOC-01`/`FOC-02` errors)*
- **Test Files Added / Updated:**
  - `tests/test_u1_inc2_focus_chrome.py` *(new — 6 full requirement tests)*
  - `tests/test_u1_inc1_shell_chrome.py` *(updated line 372 per E3 F5: `set_focus(None)` + non-dropdown assertion since `#n1_grp_work` now has `can_focus=False`)*
  - `tests/test_b100_focus.py` *(re-pinned 2 N1-obsoleted assertions at lines 398, 824 per E3 F5 from hidden `rail_item_workspace` / `window_help_workspace` to visible `empty_state_panel` with `area > 0`)*
  - `tests/test_id_registry.py` *(bumped `EXPECTED_SCANNED_TEST_FILES` `409 -> 410`)*
- **E3 Design & Security Review:** `E3-rulings.md` — 4 BLOCKERs, 3 MAJORs, 3 MINORs found via live Textual 8.2.8 probes; all 10 ruled and folded before E4.
- **E5 Independent Code & Security Review:** Returned **`Verdict: PASS WITH MINORS`** (`0` BLOCKERs, `0` MAJORs, `5` MINORs `E5-1`..`E5-5`). Applied surgical fixes for `E5-1` (`#empty_state_panel:focus` specificity), `E5-2` (open `TopDropdown` live resize re-clamp), `E5-3` (added `4/4` `check_tab_json` pairwise-distinct assertion + `#check_pane_json:focus` + removed non-focusable `#mac_scroll` from docs), and `E5-4` (added ST-terminated OSC & `ast.Import` checks); `E5-5` tracked below for E6 closeout. `codewire_lint.py` on final `graph.md`: `not read=0 nodes=13 entities=0 edges=0` (exit 0).

## Evidence Files

- RED on base `90036dce1` (`6 failed`, genuine behavioral `AssertionError`s verified): `evidence/e4-red.txt`
- GREEN post-E5 polish (`6 passed in 85.92s`, `6/6` genuine `full`): `evidence/e4-green.txt`
- Isolated negative-control mutant battery (`10/10 KILLED` on genuine `AssertionError`, zero crashes, with concrete mutation descriptions & failure excerpts): `evidence/e4-mutants.txt`
- Regression & law-guard sweep (`68 passed` Part 1 + `39 passed` `test_b100_focus.py` + `tui_lint.py` `0 error(s), 0 warning(s)` across all 4 source files): `evidence/e5-regressions.txt`
- Post-E5 polish re-check (`codewire_lint` exit 0, `tui_lint` `0E/0W`, `14 passed` across `test_top_menu.py`, `test_nav_n1_cutover.py`, `b514b07` CSS guard, `hue_census`): `evidence/e5-recheck.txt`
- Real GNOME VTE visual proof (`DISPLAY=:1`, `ready=True`, visually inspected):
  - `evidence/vte-inc2-patch-80x24.png` (`80×24` Patch Editor — compact `Work Inspect Calib Flows | ✎ Patch Editor ? patches/` menubar + left-edge dual-channel focus rail)
  - `evidence/vte-inc2-mac-136x48.png` (`136×48` MAC View — horizontal 1-row `#mac_page_controls` with `Page Prev` lit in dual-channel focus)
  - `evidence/vte-inc2-map-focus-136x48.png` (`136×48` Memory Map — focused `RegionRow` preserving green entropy fg hue + `$odd-row` bg + bold underline)

## Requirement Verification Matrix

| Req ID | Case ID | Mark | Test Function (`tests/test_u1_inc2_focus_chrome.py`) | Negative Controls | Result |
|---|---|---|---|---|---|
| `R-U1.7` | `R-U1.7/1` | `full` | `test_r_u1_7_os_clipboard_input_ctrl_a_select_all_and_home_preserved` | `M7` KILLED | PASS |
| `R-U1.8.1` | `R-U1.8.1/1` | `full` | `test_r_u1_8_1_top_menubar_excluded_from_tab_ring_but_clickable` | `M8a` KILLED | PASS |
| `R-U1.8.2` | `R-U1.8.2/1` | `full` | `test_r_u1_8_2_top_menubar_responsive_80_col_crumb_folder_and_dropdown` | `M8b_w`, `M8b_dd` KILLED | PASS |
| `R-U1.9` | `R-U1.9/1` | `full` | `test_r_u1_9_no_hidden_rail_or_zero_area_subview_focus_leaks` | `M9a`, `M9b` KILLED | PASS |
| `R-U1.10` | `R-U1.10/1` | `full` | `test_r_u1_10_dual_channel_focus_visible_delta_and_mac_controls` | `M10a`, `M10b` KILLED | PASS |
| `R-U1.11` | `R-U1.11/1` | `full` | `test_r_u1_11_css_append_only_c7_c17_and_zero_new_attrs` | `M11a`, `M11b` KILLED | PASS |

## Pre-Existing & Tracked Items Outside Inc 2 Scope (Fail-Loud Disclosure)

1. **`Esc` from Search (`_FIND_GOTO_INPUT_IDS`) returning live focus:** Deferred explicitly to **Inc 3**, where `s19_app/tui/app/core.py` (holding Inc 1's `S19TuiApp.on_key` pre-hook) is already in the `4/4` budget alongside `CommandPalette` `Esc` and `Reports Hub` `Esc`.
2. **Patch V2 3 bare `Input` widgets (`#v2_inp_dec`, `#v2_inp_hex`, `#v2_inp_utf`, E3 F8):** Logged as carry item for a future Patch V2 increment; all `68` `OsClipboardInput` widgets now support `Ctrl+A` select-all.
3. **`tests/test_b103_clipboard_core.py::test_r_paste_21_4_outside_clipboard_files_fails_before_open` (E5-5a):** Legacy test focused `app.query_one(OsClipboardInput)` at frame 0 — which resolved to hidden `#palette_input` (`0×0`) — now properly re-homed off hidden widgets under `R-U1.9`. Tracked for E6 closeout update (open `#command_palette` or focus a visible `OsClipboardInput`) alongside the 2 pre-existing `test_b103_clipboard_core.py` census failures (`65 == 55` / `Input: 3`) and 2 pre-existing N1 failures in `test_b97_check_editor.py` (`test_tc_b97_10[size0]`, `test_tc_b97_45:899`).
4. **Full ~410-module `pytest` sweep:** Deferred to Batch U1 closeout (E6) per `/dev-flow`.

## Trace Check

```text
$ python trace_check.py --req .dev-flow/2026-12-09-u1-shell-focus-nav/inc-2/01-requirements.md --base 648d4f1d6 --src s19_app
trace_check: 1 US, 6 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)

$ python trace_check.py --req .dev-flow/2026-12-09-u1-shell-focus-nav/inc-1/01-requirements.md .dev-flow/2026-12-09-u1-shell-focus-nav/inc-2/01-requirements.md --base aa0c4537b --src s19_app
trace_check: 2 US, 15 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)
```
