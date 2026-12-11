# Inc 2 Validation — Batch D Tier 1 Hardening (`B4` + `B5`)

- **Batch:** `2026-12-11-batch-d-tier1-hardening`
- **Increment:** `inc-2`
- **Branch:** `feat/batch-d-tier1-hardening`
- **Runtime Source Budget:** `3/4` (`s19_app/tui/screens_directionb/patch_editor/panel.py`, `s19_app/tui/styles.tcss`, `s19_app/tui/flow_screens.py`)
- **Independent E3 Review:** `cb48e17b-9d87-4cb0-a615-8353b7aa1dc0` (`NO-GO: 2B/4M/4m/7P` -> all 10 rulings `R-E3-1`..`R-E3-10` folded prior to E4)
- **Independent E5 Review:** `f13c90fe-3a62-41c8-83ac-b8fa1dd3195a` (**`PASS`**: `0 BLOCKER`, `0 MAJOR`, `5 MINOR`, `10 PASS`; minor polish folded and re-verified `27/27`)

## Evidence Summary

| Gate | Command / Artifact | Result |
|---|---|---|
| E4 RED baseline | `.dev-flow/2026-12-11-batch-d-tier1-hardening/inc-2/evidence/e4-red.txt` | `7 failed` (`test_batch_d_inc2_hardening.py` `4/4`, `test_flow_builder_render.py`, `test_tui_patch_editor_b94.py`, `test_b101_flow_names_ui.py`) |
| E4 GREEN suite | `.dev-flow/2026-12-11-batch-d-tier1-hardening/inc-2/evidence/e4-green.txt` + E5 independent runs | `145` passed (`142` Part 1 + `test_r_tui_044_1_walk_single_line_round_trip[patch]` + `AT-I1b-6` Linux `2/2`, `2` WinCI-only skipped); E5 independent `69 + 118 + 2 + 2 = 191` passed; post-polish `27/27` passed |
| Isolated Semantic Mutants | `.dev-flow/2026-12-11-batch-d-tier1-hardening/inc-2/evidence/e4-mutants.txt` | **`8/8 KILLED, 0 SURVIVED`** (`M5a`, `M5b`, `M6a`, `M6b`, `M7a_nosink`, `M7a_nosafetext`, `M7b`, `M8`) |
| `codewire_lint.py` | `codewire_lint.py inc-2/graph.md` | `not read=0 nodes=3 entities=0 edges=0` |
| `tui_lint.py --strict` | `tui_lint.py --strict s19_app/tui` | `tui_lint: 0 error(s), 0 warning(s)` |
| Python 3.11 AST + PEP 701 | Real CPython 3.11 + `test_r_bd_8_inc2_static_hygiene_and_append_only_tcss` | `13/13` Inc 2 Python files clean |
| `trace_check.py` | Verbatim output appended below | `0 gap(s)` |

## Requirement-to-Test Trace Matrix

| Req ID | Test Node(s) | Negative Control | Status |
|---|---|---|---|
| `R-BD.5a` | `tests/test_batch_d_inc2_hardening.py::test_r_bd_5_patch_inspector_expands_on_non_script_tabs_and_unclips_controls`, `tests/test_b103_copy_paste_matrix.py -k AT-I1b-6`, `tests/test_b103_clipboard_matrix.py::test_r_tui_044_1_walk_single_line_round_trip[patch]`, `tests/test_b103_inc10_g2_arms.py`, `tests/test_tui_patch_editor_b94.py::test_at_b94_03_expanded_editor_primary_surface` | `M5a_drop_expanded_toggle` (`KILLED`) | PASS |
| `R-BD.5b` | `tests/test_patch_v2_workbench.py::test_r_pe_v2_9_split_workbench_zero_hscroll_and_slimmer_lands_in`, `tests/test_nav_n1_cutover.py::test_r_nav_n1_11_reclaimed_width_gives_patch_v2_full_workbench_budget`, `tests/test_batch_d_inc2_hardening.py::test_r_bd_5_patch_inspector_expands_on_non_script_tabs_and_unclips_controls` | `M5b_unconditional_height_13` (`KILLED`) | PASS |
| `R-BD.6a` | `tests/test_tui_patch_layout.py::test_at064{a,b,c}*`, `tests/test_tui_patch_card.py::test_at080d_reachable_with_card`, `tests/test_batch_d_inc2_hardening.py::test_r_bd_6_v2_button_homes_and_chip_guards_remain_active` | `M6a_remove_v2_right_pane_home` (`KILLED`) | PASS |
| `R-BD.6b` | `tests/test_tui_patch_chips.py` (`test_at076a`, `test_at076b`, `test_tc076_1`, `test_tc076_2`), `tests/test_batch_d_inc2_hardening.py::test_r_bd_6_v2_button_homes_and_chip_guards_remain_active` | `M6b_strip_v2_btn_class` (`KILLED`) | PASS |
| `R-BD.7a` | `tests/test_flow_builder_render.py::test_at088b_every_render_sink_renders_hostile_literally`, `tests/test_tui_flow_execution_report_f2.py`, `tests/test_batch_d_inc2_hardening.py::test_r_bd_7_flow_cap_static_sink_and_drawer_status_contracts` | `M7a_drop_sink_marker` & `M7a_drop_safe_text_wrap` (`KILLED`) | PASS |
| `R-BD.7b` | `tests/test_b101_flow_names_ui.py` (`test_r_fb_save_8_1_refused_home_status`, `test_r_fx_set_15_1_refused_home_status`, `test_at_i9_3_linked_homes_refuse_saves`, `test_at_i9_2_save_load_run_with_clean_name`), `tests/test_batch_d_inc2_hardening.py::test_r_bd_7_flow_cap_static_sink_and_drawer_status_contracts` | `M7b_skip_drawer_open` (`KILLED`) | PASS |
| `R-BD.8` | `tests/test_batch_d_inc2_hardening.py::test_r_bd_8_inc2_static_hygiene_and_append_only_tcss`, `tests/test_batch_c_focus_and_css.py`, `tests/test_batch_d_inc1_hardening.py`, `tests/test_u1_inc1_shell_chrome.py`, `tests/test_u1_inc2_focus_chrome.py`, `tests/test_u2_inc1_layout_contrast_map.py`, `tests/test_tui_theme.py`, `tests/test_id_registry.py` (`422`) | `M8_inject_hex_in_tcss_tail` (`KILLED`) | PASS |

## Verbatim `trace_check.py` Output

```text
trace_check: 1 US, 7 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)
trace_check: 3 US, 14 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)
```
