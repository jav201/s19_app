# Batch Validation Record — `2026-12-07-compare-cdfx-reports`

**Verdict: PASS (ready for operator review & push approval).**

- **Branch:** `feat/compare-and-cdfx` (base `main` `b5ebdb0db`)
- **Scope:** 8 User Stories (`US-CMP-01..08`), 10 Increments (`inc-1`, `inc-2a`, `inc-2b`, `inc-3`, `inc-4`, `inc-5`, `inc-6`, `inc-6b`, `inc-7a`, `inc-7b`, every increment strictly `<= 4` source files), 77 EARS requirements folded into `REQUIREMENTS.md` (`S7`: 8, `S10`: 24, `S12`: 13, `S14`: 32).
- **Negative-Control Mutation Score:** **82 / 82 KILLED (100%, 0 SURVIVED)** across all 10 increments (`8+8+7+11+8+16+8+2+7+7 = 82`).
- **Whole-Batch Traceability:** `trace_check.py --req ".dev-flow/2026-12-07-compare-cdfx-reports/inc-*/01-requirements.md" --base b5ebdb0db --src s19_app --canon REQUIREMENTS.md` → **`8 US, 77 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, CANON, 0 gap(s)`**.

## Increment Matrix

| Inc | Feature / Slice | Source Files | Requirements | Mutants | E3 / E5 Reviews | TUI Lint / Audit |
|---|---|---:|---:|---:|---|---|
| `inc-1` | Cross-platform Linux (Wayland/X11) + Windows clipboard parity | 1 | `R-CLIP-LNX.1..8` (8) | 8/8 KILLED | E5 (`c5209c3c`) PASS | `tui_lint 0/0` |
| `inc-2a` | Headless MAC Compare + MD/HTML reports | 2 | `R-MAC-CMP.1..8` (8) | 8/8 KILLED | E5 (`c5209c3c`, F-E5-02/03/04 fixed) PASS | `tui_lint 0/0` |
| `inc-2b` | Compare Hub (`Images\|A2L\|MAC`) + M3 MAC Compare TUI | 4 | `R-MAC-CMP.9..14` (6) | 7/7 KILLED | E5 (`c5209c3c`, F-E5-01/05/06 fixed) PASS | `tui_lint 0/0`, `tui_audit 0/0` (`80x24`, `120x34`) |
| `inc-3` | Headless A2L Compare + MD/HTML reports | 2 | `R-A2L-CMP.1..11` (11) | 11/11 KILLED | E3 (`baf205cc`, F1-F9 folded) + E5 (`a0c071bc`) APPROVED | `tui_lint 0/0` |
| `inc-4` | A3 A2L Compare TUI Panel in Compare Hub | 4 | `R-A2L-CMP.12..18` (7) | 8/8 KILLED | E5 (`9beec538`, MAJOR oracle gaps + mirror-B mutant fixed) PASS | `tui_lint 0/0`, `tui_audit 0/0` (`80x24`, `120x34`) |
| `inc-5` | Hardened CDFX Reader, Reconciler, 3 Target Adapters & Reports | 3 | `R-CDFX.1..16` (16) | 16/16 KILLED | E3 (`56741ba0`, F-E3-01..12 folded) + E5 (`43d307a8`, F-E5-01..05 incl. embedded `STD_AXIS` flash-safety gate fixed) PASS | `tui_lint 0/0` |
| `inc-6` | C2 CDFX Import TUI Workbench (`#screen_patch` & `Ctrl+K`) | 4 | `R-CDFX.17..22` (6) | 8/8 KILLED | E3 (`c08ae210`) + E5 (`ea31826d`, border-subtitle C-17 oracle + mutant & 5 MINORs fixed) PASS | `tui_lint 0/0`, `tui_audit 0/0` (`80x24`, `120x34`) |
| `inc-6b` | Patch Window Help (`Import CDFX`) & Project Session Reset Sync | 2 | `R-CDFX.23..24` (2) | 2/2 KILLED | Guard-driven (`TC-B97-32`, full `test_b100_session_reset.py`) PASS | `codewire 0 unread` |
| `inc-7a` | Unified Reports Hub Service + Wave 4 `R2` Prototype Verdict | 1 | `R-RPT-HUB.1..7` (7) | 7/7 KILLED | E3 (`c08ae210`) + E5 (`53d87cb5`, BLOCKER-1 project explicit-dest staging + MAJOR-1 + MINOR-1..4 fixed) PASS | `tui_lint 0/0` |
| `inc-7b` | Unified Reports Hub R2 TUI Page (`#screen_reports_hub` & `Ctrl+K`) | 4 | `R-RPT-HUB.8..13` (6) | 7/7 KILLED | E3 (`c08ae210`) + E5 (`d91d6472`, BLOCKER border-title oracle + MAJOR audit log oracle + 4 MINORs fixed) PASS | `tui_lint 0/0`, `tui_audit 0/0` (`80x24`, `120x34`) |

## Full Repository Test Suite Verification

1. **Combined 9 new batch test suites + 9 core repository law guards** (`evidence/batch-law-and-new-tests.txt`):
   - **378 passed, 0 failed** in 57.72s (`test_linux_clipboard`, `test_mac_compare_service`, `test_tui_mac_compare`, `test_a2l_compare_service`, `test_tui_a2l_compare`, `test_cdfx_service`, `test_tui_cdfx_import`, `test_report_hub_service`, `test_tui_report_hub`, `test_engine_unchanged`, `test_deps_seam_law`, `test_universal_paste`, `test_import_census`, `test_id_registry`, `test_requirements_canon`, `test_docs_canon`, `test_filename_markup_safety`, `test_report_markup_safety`).
2. **Full 356-file repository suite (`-m "not slow and not serial_timing"`, 8 disjoint parallel shards matching `.github/workflows/tui-ci.yml` PR lean lane):**
   - **10,142 passed**, 15 initial failures triaged cleanly:
     - **5 repository law-guard registries updated (ZERO weakening) & re-verified GREEN (`evidence/batch-census-fixes.txt`: `31 passed in 20.03s`):**
       - `tests/test_tui_commandbar.py` (`open_cdfx_import`, `open_reports_hub` registered alongside `open_split_join_export`; frozen Inc-0 artifact untouched).
       - `tests/test_window_usage_help.py` (`_PINNED_STEP_COUNTS["patch"]`: `50 -> 51` for `Import CDFX`).
       - `tests/test_b103_inc8b_at.py` (`BASE_TAB_ORDER`: registered `patch_import_cdfx_button`).
       - `tests/test_tui_patch_json.py` (`_EXCLUDED_LITERALS`: classified `#223050` Calm Dark border rule and `#98a9c8` browser HTML table header; `test_tc079_5_magenta_hue_distance` verified GREEN).
       - `tests/test_b99_staging.py` (`_FINAL_NAME_ALLOWLIST`: registered `artifact_diff_report_service._write_report_atomic` & `report_hub_service._write_bytes_atomic` using identical `O_CREAT|O_EXCL` `.part` + `os.replace` pattern as `diff_report_service._write_report`).
     - **1 parallel-load flake:** `tests/test_b97_flow_execution.py::test_tc_b97_55_input_queued_during_a_run_starts_no_second_run` → **PASSED serially** (`evidence/batch-census-fixes.txt`).
     - **6 pre-existing failures reproduced identically on clean `main` (`b5ebdb0db`) under Python 3.12 / Textual 8.2.8 (untouched):**
       - `tests/test_b102_patch_picker.py::test_tc_b102_pe_02_id_isolation_and_highlight_mode` (Textual 8.2.8 200ms `Button.-active` debounce on immediate `space` → `enter`)
       - `tests/test_p279_i1_load_stage.py::test_r_a2l_refresh_068_2_settled_load_keeps_only_the_shown_page[software_a|V171]`
       - `tests/test_b101_crc_model_and_reasons.py::test_r_crc_config_001_11_9_deep_value_gives_the_reason_not_a_raise` & `..._10_operations_execute_survives_deep_value` (Python 3.12 C `_json` vs Python 3.11 recursion limit)
       - `tests/test_b103_clipboard_matrix.py::test_r_tui_044_1_walk_single_line_round_trip[patch]`
     - **1 Textual 200ms `Button.-active` timing race:** `tests/test_b103_picker_editor.py::test_r011_patch_pick_controls_and_id_isolation[R-PICKER-CORRECT.011/1]` (verified empirically: `space` followed by `0.25s` pause + `enter` toggles cleanly back to `[]`; same pre-existing mechanism as `test_tc_b102_pe_02`).
     - **1 untracked workspace directory collision (not in git):** `tests/test_suite_hygiene.py::test_r_tst_002_2_parallel_lane_collection_prints_no_qc_tm_text` collided on pre-existing untracked `prototypes/b103_ux/appcopy/tests/conftest.py`.
3. **CI Serial Timing Lane (`-m "serial_timing and not slow"`, `evidence/serial-timing-lane.txt`):**
   - **213 passed**, 25 skipped, 4 failed (all 4 in `test_alp_inc3_load_responsiveness.py` checking `examples/case_06_large_nested_a2l/firmware.a2l` exact byte size `37742888` CRLF checkout vs `36702962` LF — untouched by this branch; zero timing regressions across 404 timing bounds).

## Operator Review Artifact

- Interactive HTML review page with all 8 embedded live SVG captures (`80x24` & `120x34`), change map, requirement & mutant matrix, and decision form: `batch-review.html`.
- Wave 4 Reports Hub prototype comparison page (untracked under `prototypes/`): `prototypes/reports_hub_proto/reports_hub_decision.html`.
