# Inc 6 Validation — Final 1-Cell Glyphs (`legend`, `rail`, `segment_split_view`, `flow_report_service`) → Repo-Wide `tui_lint --strict` `0E/0W` (`UX-17` part 3)

- **Batch:** `2026-12-10-u2-layout-linux-ergonomics`
- **Increment:** `inc-6` (`R-U2.29`..`R-U2.33`, `US-U2-4`)
- **Branch:** `feat/u2-layout-linux-ergonomics` (base `a2188388c`)
- **Source Budget:** `4/4` SOURCE files (`s19_app/tui/legend.py`, `s19_app/tui/rail.py`, `s19_app/tui/segment_split_view.py`, `s19_app/tui/services/flow_report_service.py`)
- **Independent E3 Reviewer:** `61073677-cbb5-4b9e-9593-0530a927a0e5` (`GO WITH RULINGS` `R1`–`R5`, all folded in `a4b07d63b`)
- **Independent E5 Reviewer:** `7ae44f5b-c90c-4b31-9221-11c2a2f272da` (`PASS WITH MINORS` — `0 BLOCKER`, `0 MAJOR`, `2 MINOR` test-hardening nits in `tests/test_u2_inc6_static_gates_zero.py`, `0` production defects; both nits polished and re-verified)

## 1. Requirement Coverage & RED → GREEN Proof

- **RED before implementation:** `tests/test_u2_inc6_static_gates_zero.py` ran `5/5 FAILED` against unmodified source files (`workspace` Legend card contained `⚠`, `RAIL_ENTRIES` Checks used `☑`, `SplitJoinWindow._state_text()` emitted `⚠ 4 B would clobber...`, `_STATUS_GLYPH[BLOCK_STATUS_ERROR]` used `✖`, and `EXPECTED_SCANNED_TEST_FILES` was `418`).
- **GREEN after implementation:** `tests/test_u2_inc6_static_gates_zero.py` passed `5/5 GREEN` (`3.21s`).
- **Post-E5-polish verification:** `tests/test_u2_inc6_static_gates_zero.py`, `tests/test_u2_inc5_static_gates_part2.py`, `tests/test_u2_inc4_static_gates_part1.py`, and `tests/test_id_registry.py` passed `27/27 GREEN` (`12.01s`) after polishing both E5 minors.

## 2. Semantic Negative-Control Mutants (`12/12 KILLED`)

Evidence file: `evidence/e4-mutants.txt` (executed with `python -B` / `PYTHONDONTWRITEBYTECODE=1`)

- `M29_legend_ws` (`legend.py:589` `!4 OOO` → `⚠4 OOO`): **KILLED**
- `M29_legend_mac` (`legend.py:752` `! VVT_TEMP` → `⚠ VVT_TEMP`): **KILLED**
- `M29_legend_issues` (`legend.py:796` `!/•` → `⚠/•`): **KILLED**
- `M30_rail_checks` (`rail.py:89` `"▪"` → `"☑"`): **KILLED**
- `M31a_conflict` (`segment_split_view.py:1849` `"! "` → `"⚠ "`): **KILLED**
- `M31b_guard` (`segment_split_view.py:1854` `"! GUARD"` → `"⚠ GUARD"`): **KILLED**
- `M31c_empty` (`segment_split_view.py:1862` `"! "` → `"⚠ "`): **KILLED**
- `M31d_doc` (`segment_split_view.py:30` docstring `"! GUARD"` → `"⚠ GUARD"`): **KILLED**
- `M32_flow_rpt` (`flow_report_service.py:145` `"✗"` → `"✖"`): **KILLED**
- `M33a_lint_repo` (`flow_report_service.py:145` `"✗"` → `"✖"` targeted at `test_r_u2_33`): **KILLED**
- `M33b_crlf` (`rail.py` CRLF → LF): **KILLED**
- `M33c_lf` (`flow_report_service.py` LF → CRLF): **KILLED**
- **Summary:** `total=12 KILLED=12 SURVIVED=0 CRASH=0`.

## 3. Static, Security & Line-Ending Gates — **Repo-Wide `0E/0W` Milestone**

- **`tui_lint.py --strict s19_app/tui`:** **`0 error(s), 0 warning(s)`** (`rc=0`) across the ENTIRE `s19_app/tui` package!
- **`tui_lint.py --json s19_app/tui`:** exact `{"errors": 0, "warnings": 0, "findings": []}` (`rc=0`).
- Pure CRLF preserved (`bare_lf=0, bare_cr=0`) on `legend.py`, `rail.py`, `segment_split_view.py`, and CRLF legacy tests (`test_legend_n8.py`, `test_b101_inplace_views.py`, `test_b101_split_join_band.py`, `test_b101_inc13_perf.py`); pure LF preserved (`crlf=0, bare_cr=0`) on `flow_report_service.py`, `test_tui_directionb.py`, `test_id_registry.py`, and `test_u2_inc6_static_gates_zero.py`.
- `TC-B100-09` (`0` new `S19TuiApp` `self.*` attrs) and `SCREENS_MODULES_AT_BASE` untouched.

## 4. Targeted Regressions (`172 passed, 0 failed`)

- `11` full suites (`test_u2_inc6_static_gates_zero.py`, `test_u2_inc5_static_gates_part2.py`, `test_u2_inc4_static_gates_part1.py`, `test_legend_n8.py`, `test_tui_legend.py`, `test_b101_split_join_band.py`, `test_b101_inc13_perf.py`, `test_flow_report_service.py`, `test_flow_report_fusion.py`, `test_flow_report_ac6_golden.py`, `test_id_registry.py`): **`156 passed, 0 failed`** (`QC-TM: 4 bounds, 0 under 20% margin`).
- `test_b101_inplace_views.py -k "seg_prev or seg_exp"`: **`5 passed, 0 failed`**.
- `test_tui_directionb.py -k "rail"`: **`6 passed, 0 failed`**.
- `test_b100_session_reset.py -k "b100_09 or attrs"`: **`5 passed, 0 failed`**.
- Independent E5 verification across 12 test invocations: **`144 passed, 0 failed`**.
- **Advisory SVG Snapshot Drift (E3 `R5`):** **`19 of 29`** non-blocking baselines under `tests/__snapshots__/test_tui_snapshot/` reflect `☑` → `▪` (4 also reflect Inc 5 `⚠` → `!`); deferred to one canonical-CI `snapshot-regen.yml` run post-merge.

## 5. E5 Minor Findings Resolution

- **MINOR-1:** Tightened `_has_pure_crlf()` in `tests/test_u2_inc6_static_gates_zero.py` to also reject bare `\r` (`b"\r" not in stripped`).
- **MINOR-2:** Tightened conflict span check in `test_r_u2_31` to assert full-line `(start, end)` range `[(c_text.plain, S_WARN_B)]`.
- Re-ran `12/12` mutants (`KILLED`) and post-polish gate suites (`GREEN`).
