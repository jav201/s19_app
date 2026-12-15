# Corrections, CI-green batch end

## The full run

One full run of the branch head `82b6b3108`, in CI's order: lane 1 (`-n 8 -m "not serial_timing"`), then lane 2 (`-m serial_timing`, serial). Inventory and both summaries: `evidence/end-full-run.txt`.

| Lane | Tests | Failed | Time |
|---|---|---|---|
| 1 | 11 061 | 1 (R-PE-BENCH.95/1) | 70 min |
| 2 | 272 | 1 (R-PE-BENCH.97/3) | 52 min |

The 25 failures of the batch-head run (`inc-5/evidence/head-full-run.txt`) did not come back.

Lane order (inc-5 F-6): this run used CI's order. R-PE-BENCH.102/2 passed in lane 2 after lane 1, at 0.121 s against its 0.3 s bound (59.7 % margin, QC-TM line in lane 2's transcript).

## C-1 · R-PE-BENCH.95/1, fixed

- **Failure:** lane 1, `the decode lasted 0.594 s, not inside the 0.2 s grace (load 6.06 6.03 5.89)`.
- **Cause, two parts:**
  1. **Unmarked timing test.** The test asserts a wall-clock interval, but its stamps come back through `run(...)`. The census cannot follow a returned value, so the test was not counted as a timing test. Without the `serial_timing` mark it ran in the parallel lane under load.
  2. **Too tight even when idle.** The test lets the decode go 0.15 s after it starts, which leaves 50 ms for the result to reach the screen. The RTX PC needs more than that with nothing else running: it took 0.202–0.208 s, failing 3 runs out of 3, each run alone (`evidence/end-red-95-1-release.txt`).
- **Requirement:** R-PE-BENCH.95 (text unchanged). R-TST.2 (every timing test carries `serial_timing`) and R-TST.41 (every upper timing bound is reported) now hold for this test.
- **Fix:** files `tests/test_b103_inc9b_w.py`.
  - The bound is now written as `report_margin("R-PE-BENCH.95/1 decode inside the grace", …, GRACE_S)`. The value is still 0.2 s; this only reports the margin.
  - The test carries `@pytest.mark.serial_timing`.
  - ~~The decode is released at 0.12 s instead of 0.15 s.~~ **Withdrawn at the END run:** R-TST.049 refuses an arm this branch wraps that changes beyond its marker and its `report_margin` wraps (`test_r_tst_049_wrapped_arms_change_nothing_else`). The release stays 0.15 s on this branch; the 0.12 s release is a follow-up after the merge, when the arm is already wrapped on `main` (backlog row "95/1 release"). Until then 95/1 can fail on a host whose result hand-off exceeds 50 ms (the RTX PC, idle).
- **RED first:**
  - With only the bound reported, the census guard names the test: `timing arm without serial_timing: …test_r_pe_bench_95_1_…` (`evidence/end-red-95-1-guard.txt`).
  - With the release at 0.15 s, the RTX PC fails 3 runs out of 3 (above).
- **GREEN:**
  - The census guard and the margin guard: 2 passed.
  - 95/1 serial on the RTX PC with the 0.12 s release (withdrawn, kept as the follow-up's evidence): 5 passed out of 5.
  - Negative control: with `BUSY_GRACE_S = 0` in a scratch copy of the product, the test fails on `cue painted 0.026 s after the ask` (`evidence/end-green-95-1.txt`).
- **Not fixed here:** the census blind spot itself, an interval returned through a helper. Sent to the backlog (`BACKLOG-2026-12-13-ci-green-carries.md`, row "census").

## C-4 · END run, inc-5 suite: R-PE-BENCH.94/4, .101/6, .102/2, ruled with no change

- **Failure:** the END suite re-run failed these three in inc-5's timing lane. They passed at inc-5 E4.
- **Cause:** load from the conductor's own record checks. While the lane ran, the conductor extracted the repository 50 times to diagnose the END-records gaps.
- **Evidence:** quiet re-runs, serial.
  - This PC: 3 passed in both rounds; margins 42–75 % (`evidence/end-trio-local.txt`).
  - The idle RTX PC: 102/2 failed once at 0.404 s against 0.3 s, then passed at 7.7 %; 94/4 at 21.7 % (`evidence/end-trio-rtx.txt`).
  - The RTX PC is therefore not used as a timing reference. These rows are already load-sensitive rows in the backlog brief.
- **Requirement:** R-PE-BENCH.94, .101, .102 (unchanged). **Files:** none.

## C-2 · R-PE-BENCH.97/3, ruled with no change

- **Failure:** lane 2, `max gap 0.579 s over 41 gaps (load 2.10 1.68 1.70)`, against a 0.5 s bound.
- **Cause:** load from the conductor's own work, not the app. While lane 2 was running (08:50–08:52 local), the conductor:
  - bundled the 145 MB branch;
  - copied it to the RTX PC;
  - pushed `fix/ci-green`.

  The failure appeared on screen right after that window.
- **Evidence:** quiet re-runs, serial, pass with a maximum gap of 0.17–0.26 s, a margin of 49–66 %:
  - this PC, 3 runs out of 3 (`evidence/end-r97-3-local.txt`);
  - the RTX PC, 3 runs out of 3 (`evidence/end-r97-3-rtx.txt`).
- **Requirement:** R-PE-BENCH.97 (unchanged). **Files:** none.

## C-3 · canon fold

Three canon rows changed while folding the batch into `REQUIREMENTS.md`. The batch text of R-CHIP-001.9 and R-CHIP-001.10 replaced the older canon text. For R-PE-DEF.70, the text ruled at inc-2 F-14 was added.

| Id | Before (canon at `82b6b3108`) | After (canon at `55d0c75f8`) |
|---|---|---|
| R-CHIP-001.9 | … shall refuse to open it with the status `Refused to open <target>: not a real folder inside <chip root name>/`. | … shall refuse to open it with the warning toast `Refused to open <target>: not a real folder inside <chip root name>/` as plain text. |
| R-CHIP-001.10 | … shall show the status `Opened folder: <path>`. | … shall show the toast `Opened folder: <path>` as plain text. |
| R-PE-DEF.70 | … formula text in the staging sheet as plain text. | … formula text in the staging sheet as plain text, cut with `…` where it is wider than its fitted column. |

Files: `REQUIREMENTS.md`.

## C-5 · PR #217 CI run 49134999707: 10 failures: 9 fixed, 1 ruled

- **Failure:** PR CI on `f063c0f6b`. All 4 `tui-ci` shards failed: 9 tests in lane 1, plus 1 in lane 2 of shard 1. `snapshot` and `clipboard-windows` passed. Compared with the last `main` run, 48921232369:
  - 7 of the 9 lane-1 tests passed there;
  - R-A2L-REFRESH.024/1 already failed there;
  - R-U1.10 never ran there (that run timed out at 91 %).
- **Method:** two diagnosis workers (DeepSeek), each in a detached copy of the branch. The conductor reviewed every diff, then re-derived RED and GREEN.
  - RED and GREEN are compared on one core shared with 3 busy loops, `CI=true` (`evidence/c5-red-green-starved.txt`).
  - The save race is compared on 2 cores, `-n 8` (`evidence/c5-b100-*.txt`).
  - Law guards: 102 passed (`evidence/c5-guards.txt`).

| Test | Cause | Ruling | Evidence |
|---|---|---|---|
| TC-B100-65 ×3 (`save_dialog`), TC-B100-71 (`active_variant`), AT-B100-07 (`project_check`) | **Test race.** The load's `done()` gate reads `current_file`, which is set before the `file_load` busy run ends (`end_busy` is deferred through `call_after_refresh`). A save sent then is refused, `Request refused while busy` (HLR-177a, the intended guard). The same deferral makes AT-B100-07 read the log line before the summary is painted. | **Fixed.** The helpers wait `wait_until(not app._busy.runs)` (the project-load run, for AT-B100-07) before acting. Files: the 3 test files. | **Pre-existing:** `origin/main` fails 5 of 5 rounds (54 tests, 1–3 failures each, `c5-b100-main-red.txt`). Fixed: 5 of 5 rounds, 54 passed (`c5-b100-green.txt`). |
| R-PE-BENCH.98/2 | **Observation race.** The helper polled for the new entry with 3 ms pauses, then read the ledger. On a loaded runner a pause outlasts the 0.1 s step gap, so the ledger step had already run. | **Fixed by the conductor.** The worker's version read the row count inside `stage_record`, before the refresh starts, so it passed under the very defect it guards (**vacuous, rejected**). The helper now reads the ledger when the record stage's synchronous call returns, by wrapping `_run_refresh_steps`. | RED base 3 of 3, GREEN 3 of 3. Negative control M98 (no step gap): the new and the previous test both fail on their assertion (`c5-negative-controls.txt`). |
| R-PE-BENCH.95/2 | **The poll count measured the test's own loop.** `only 5 polls in 1 s` on CI; 3–5 under starvation. | **Fixed by the conductor.** The worker's `seen[0][0] <= 0.3` was trivially true (the first sample is taken at 0 s), so it is not kept. The loop now always takes its last sample at or after 1 s with the summaries still gated, and the test asserts that. A persisting cue cannot be missed, however few polls the runner allows. | RED base 3 of 3, GREEN 3 of 3. Negative control M95 (summaries counted, asked and ticked as busy jobs): both versions fail on `cue painted … into a page turn's gated summaries`. |
| R-A2L-REFRESH.024/1 | **Wall-clock equality.** The busy line's `mm:ss` field ticked between the two reads (`00:00` → `00:01`). | **Fixed.** The test compares the label and the step, not the ticking elapsed field. | It already failed on `main`'s CI run. It does not reproduce locally: base 3 of 3 passed. GREEN 3 of 3. |
| R-PE-BENCH.100/1 (lane 2) | `idle look came 0.748 s` against 0.6 s, at load 2.48. The worker proposed a product line: `_busy_tick()` at the end of `_job_done` for decode/preview, which avoids one 0.1 s timer hop. | **No change (runner load), like C-2/C-4.** No local RED: base passed in every starved round. A product change without RED is not taken; it is sent to the backlog with the worker's measurement (0.10 s → 0.04 s). | `c5-red-green-starved.txt` holds no row for it. The starved base runs were printed only, not saved. |
| R-U1.10 | **Test race with the map's deferred auto-focus.** `Direct focus deltas failed: {'RegionRow': False}`. Under load the first row is focused while its region is still 0×0 (layout pending). The test's blur is undone by the map's post-layout re-assert (`memory_map.py` `_reassert_row_focus_after_layout`, LLR-116.5, which re-focuses only when focus sits on the panel or nothing), so both captures are the focused look. The cue itself paints once the map settles: no product defect. Found by a third worker, building on the conductor's probes; the first worker's 1 s delta wait did not fix it and is not kept. | **Fixed (C-5b, commit after `dd53050a4`).** Before the delta check, wait `wait_until(rr.region.area > 0)` plus one frame. File: `tests/test_u1_inc2_focus_chrome.py`. | RED base 3 of 3 (`c5-red-green-starved.txt`). GREEN starved 3 of 3. Negative control (the `.map-region-row:focus` rule removed) fails on its assertion (`c5b-u1-10-starved.txt`). Unstarved, the file plus hygiene: 89 passed (`c5b-u1-10-unstarved.txt`). |

## C-6 · PR #217 CI run 49210365208: 2 failures, fixed at their sites

- **Failure:** CI on `6efcb4227`. Shards 0 and 3 passed; shards 1 and 2 each failed 1 test in lane 1:
  - TC-B99-UX-C10 (`test_b99_staging.py`), `timed out waiting for the Save dialog`;
  - R-PE-BENCH.22/1–2 (`test_b103_inc9_w_select.py`, through `tests/support/b103_inc8_p.py::drive`), `the image did not load`.

  Both captured logs end in `Request refused while busy: Loading <file>`. This is the C-5 race family: the next session action is sent after the previous load's install, but before its deferred `end_busy`.
- **First fix, rejected by its own impact run.** `settle_workers` was made to also wait for `not app._busy.runs` (ruling Q6's one helper). The run over the 62 files that use it failed 33 + 5 (`evidence/c6-impact.txt`):
  - `'ModalHost' object has no attribute '_busy'`, because the helper also serves non-app hosts;
  - R-PE-BENCH.22/1–2 failed on its decode count (`evidence/c6-red-green-starved.txt`), because a settle placed after the image load changed what the test observes.

  The helper is unchanged. Separately, `test_alp_inc3` fails locally on `case_06 fixture moved or changed size`, a local fixture, not this change.
- **Fix, at the two sites:** a bounded wait for `not app._busy.runs`, exactly between the two session actions.
  - `tests/support/b103_inc8_p.py::drive`: between the A2L load and the image load.
  - `tests/test_b99_staging.py` C10: between the load and the save.
- **RED:** the CI run only. Locally, base `6efcb4227` passes 3 of 3 even starved.
- **GREEN:**
  - Starved, 3 of 3 each (`evidence/c6-site-green-starved.txt`).
  - Impact over the 50 test files that reach `drive` (directly or via `b103_clipboard` / `b103_inc9_w`) plus `test_b99_staging.py`: lane 1 1,694 passed, 111 skipped; lane 2 66 passed (`evidence/c6-site-impact.txt`).
- **Not done here:** other sites of the same shape that have not failed yet. The read-only DeepSeek census hit its 90-minute limit with no report. The sweep is in the backlog brief (row "C-6 busy race") as a mechanical, script-driven census.
- **Requirement:** HLR-177a (unchanged). **Files:** `tests/support/b103_inc8_p.py`, `tests/test_b99_staging.py`.

## C-7 · PR #217 CI run 49235939275: 0 lane-1 failures; 2 lane-2 timing failures (1 fixed, 1 known C-1 carry)

- **Failure:** CI on `b9ebb3d04`. All 4 shards passed lane 1 with 0 failures (~10,732 passed); `snapshot`, `clipboard-windows`, and shards 2–3 passed completely. Two lane-2 (`serial_timing`) tests failed:
  1. **Shard 1 — R-PE-BENCH.101/3** (`tests/test_b103_inc9b_s.py`), `the idle look came 0.429 s after the refusal; the bound is 0.3 s` (`LOW -43.0%`).
  2. **Shard 0 — R-PE-BENCH.95/1** (`tests/test_b103_inc9b_w.py`), `the decode lasted 0.213 s, not inside the 0.2 s grace (load 1.06 1.49 2.70)` (`LOW -6.7%`).
- **Cause & rulings:**
  - **R-PE-BENCH.101/3 (and sibling .101/4) — FIXED.** `tests/test_b103_inc9b_s.py` was the only file in the `R-PE-BENCH.100/.101/.102` family (`inc9b_at.py` ×3, `inc9b_w.py` ×5, `inc9_w_jobs.py` ×5) still using a bare `IDLE_LATENCY_S = 0.3` instead of `timing_bound(IDLE_LATENCY_S)` (`0.3 s` locally, `0.6 s` on CI). No product defect: `s19_app/tui/app/patch.py:451–454` executes `set_status(NO_A2L)` and `sheet.record_done` → `_busy_tick` → `_busy_idle_look` synchronously in the same UI-thread handler (runs 1–2 measured `0.023 s` and `0.029 s`; run 3 hit a runner stall where the 256-byte `.s19` load right before took `0.851 s`). Both `101/3` and `101/4` were already wrapped on `main`, so `R-TST.49` permits wrapping their bound in `timing_bound(IDLE_LATENCY_S)`.
  - **R-PE-BENCH.95/1 — NO CHANGE (known C-1 carry).** Passed CI runs 1 and 2 at `0.151 s / 0.200 s` (24.3–24.5% margin); run 3 exceeded the 50 ms hand-off slack by 13 ms under runner load. As ruled at C-1 (`19c2e9d82`), changing `0.15 → 0.12 s` on this branch is forbidden by `R-TST.49` and stays the first post-merge follow-up (backlog row "95/1 release").
- **RED:** CI run 49235939275 shard 1 (`0.429 s > 0.300 s`). Locally on base `d00e0e925` with `CI=true`, `101/3` still ran against `0.300 s` (starved 0.135–0.181 s / 0.300 s).
- **GREEN (`evidence/c7-red-green-starved.txt`, `evidence/c7-guards.txt`):**
  - Unstarved, `CI` unset (bound stays `0.300 s`): full `test_b103_inc9b_s.py` 10 passed (`101/3` 0.018 s, `101/4` 0.026 s).
  - Unstarved, `CI=true` (bound `0.600 s`): 2 passed (`101/3` 0.017 s, `101/4` 0.016 s).
  - Starved (`taskset -c 0` + 3 busy loops, `CI=true`), 3 rounds: 6/6 passed (`101/3` 0.159–0.271 s / 0.600 s, 54.9–73.5% margin; `101/4` 0.077–0.080 s / 0.600 s, 86.7–87.1% margin).
  - Negative control (`record_done` delayed 0.7 s on refusal, `CI=true`): both `101/3` (0.743 s) and `101/4` (0.744 s) fail on their `0.6 s` assertion.
  - Law guards (`test_suite_hygiene`, `test_engine_unchanged`, `test_no_private_tokens`, `test_deps_seam_law`, `test_requirements_canon`, `test_id_registry`): 117 passed.
- **Requirement:** R-PE-BENCH.101 (unchanged). **Files:** `tests/test_b103_inc9b_s.py`.

## C-8 · PR #217 CI run 49391770741: 1 failure (C-5/C-6 busy-race family) + script-driven twin sweep

- **Failure:** CI on `6661ff781`. Shards 1, 2, 3, `snapshot`, `clipboard-windows`, and shard 0 lane 2 (including `R-PE-BENCH.95/1` at `0.151 s / 0.200 s`) all passed. Only 1 test failed across the entire suite:
  - Shard 0 lane 1: `tests/test_b97_key_bar.py::test_tc_b97_69_page_keys_do_nothing_where_disabled`, `AssertionError: did not settle: A2L loaded`, with captured log `Request refused while busy: Loading prg.s19` (HLR-177a).
- **Cause:** The test waited only for `app.current_file is not None` (installed in phase 1 of the multi-phase load tail) before immediately calling `app.load_a2l_from_path(DEMO_A2L)`, losing to the deferred `end_busy` on a loaded runner — the exact C-5/C-6 race family.
- **Script-driven census & fix (21 test/support files, 0 product files):** Ran a Python AST/source census across `tests/` (closing the C-6 backlog sweep) for setup sequences that send a second session action (`load_*`, `action_save_project`, `_handle_save_dialog`, `action_select_variant`) after a previous load without waiting for `not app._busy.runs`. Added a bounded `not app._busy.runs` wait at `test_b97_key_bar.py` and the 20 unambiguous twin setup sites (`b97_fixtures.py`, `test_b99_staging.py`, `tests/support/b100_projects.py`, `test_b100_load_dialog.py`, `test_b100_save_dialog.py`, `test_b100_reuse.py`, `test_b100_workers.py`, `test_b102_a2l_refresh.py`, `test_b102_patch_picker.py`, `test_b103_clipboard_tail.py`, `test_b103_copy_paste_matrix.py`, `test_b103_copy_quit_dialog.py`, `test_b103_copy_views.py`, `test_b103_inc10_g2_arms.py`, `test_b103_inc8_a2_app.py`, `test_b103_inc8_at.py`, `test_b103_inc8b_at.py`, `test_b103_picker_editor.py`, `test_list_record_filter.py`, `test_tui_variants.py`). In `tests/support/b100_projects.py::save_case01_project`, `not app._busy.runs` is folded into the existing `done`/`current_project` predicates so the pinned `wait_until` count of `R-TST.20/21/24` stays exact.
- **RED:** CI run 49391770741 shard 0 + local starved (`taskset -c 0` + 3 busy loops, `CI=true`) on base `6661ff781`: `test_tc_b97_69_page_keys_do_nothing_where_disabled` failed on round 1 with `AssertionError: did not settle: A2L loaded` (`evidence/c8-red-green-starved.txt`).
- **GREEN:**
  - Starved (`taskset -c 0` + 3 busy loops, `CI=true`), 3 rounds: 3/3 passed (`82.10 s`, `75.89 s`, `77.76 s`; `evidence/c8-red-green-starved.txt`).
  - Impact across 25 touched/caller test files (`evidence/c8-impact.txt`): `compileall` clean; lane 1 `1,295 passed, 140 skipped, 1 xfailed`; lane 2 `53 passed, 2 skipped` (0 under 20% margin); post-adjustment `test_b100_reuse` + `test_b100_load_dialog` `175 passed, 22 skipped`.
  - Law guards (`evidence/c8-guards.txt`): 117 passed (`test_suite_hygiene`, `test_engine_unchanged`, `test_no_private_tokens`, `test_deps_seam_law`, `test_requirements_canon`, `test_id_registry`).
- **Requirement:** HLR-177a (unchanged). **Files:** the 21 test/support files listed above (0 source files).

## Batch extraction, `extract/diff-report.md`

How it was made:
- **Marks:** written into a throwaway clone of `15e189031`; the working tree was never marked. The marks tool parses Python only, so its copies of the five graphs dropped the 12 node blocks whose module is not a `.py` file (workflows, `pyproject.toml`, `.tcss`, a text record).
- **Extraction:** read the five committed graphs, layered inc-1 to inc-5, over the 37 Python files they name.
- **Result:** 86 graph nodes, 66 marks, 23 real calls, 94 findings (92 drift, 2 info).

Rulings, by kind; no node is updated:

| Kind | Count | Ruling |
|---|---|---|
| Graph node without mark | 20 | Not code drift.<br>• 12 are non-Python nodes (no mark is possible).<br>• `pytest_report_header` was removed by inc-5; its node records the removal.<br>• 7 are constants, a class attribute and data with no `def`. |
| Graph input not a parameter / parameter not a graph input | 12 + 21 | Test nodes. The graph's inputs are the data each test observes (a workflow text, the palette actions, a painted colour). The code's parameters are pytest fixtures (`tmp_path`, `monkeypatch`, `defc_dir`, …). The contract is held at the level of what is observed. |
| Input type mismatch | 4 | The code's annotation is compatible: wider (`Mapping` for `dict`, `dict \| None` with default `None`) or more concrete (`S19TuiApp` for `App`, bare `list`). |
| Parameter unannotated | 12 | 7 in tests (no rule). 5 in two product methods, `StagingSheet._paint_v2_pane` (`row`, `preview`) and `ArrayBenchSheet._derive` (`definition`, `decoded`, `values`). Their signatures predate this batch and it did not change them, so these go to the backlog (type hints at the next change of either method). |
| Default value mismatch | 7 | The code adds optional defaults; every caller the graph names still passes the value. |
| Output type mismatch / return unannotated | 13 + 3 | Test nodes: the graph models the test's verdict (`bool`, `list[str]` of failure lines), and a pytest test returns `None` and asserts. |
| Info | 2 | `tui_ci_job` and `pytest_report_header`: inc-5 replaced them, as intended. |

## END stage, first run: FAIL, open

- **END-suite:**
  - inc-1 to inc-4: their suites passed.
  - inc-5: R-TST.049 refused the withdrawn release change (C-1). The timing lane failed under the conductor's own load (C-4).
- **END-trace:** PASS.
- **END-records:** 10 gaps, `inc-<n>: stage E4|E5 ran on other inputs`, for every increment. This is a tooling defect, not stale work:
  - The stage fingerprint hashes `{tests}` as it is on disk, leaving out only dot and `__pycache__` folders. That includes the git-ignored `tests/_artifacts/` (185 files, none changed since 2026-10-26).
  - END judges each record on a tree extracted from git, where that folder does not exist.
  - Evidence: no `src` value (`s19_app`, `.github`, `.`, `tests`, `s19_app/tui`) clears any E4/E5 record, inc-5's known `.github` included.
- **Second defect, found while testing the first ruling:** END judges all ten records with one `src`, but each increment's trace runs from its own base and its slice differs. At the head:
  - inc-1 passes only with `.github` (13 gaps under `s19_app`);
  - inc-2 to inc-4 pass only with `s19_app` (2 gaps each under `.github`);
  - inc-5 passes only with `.github`.

  Moving `tests/_artifacts/` and re-running cannot pass END.
- **Operator ruling, 2026-12-13:** fix the dev-flow tool in a separate session (each record keeps the `src` it ran with; the fingerprint skips git-ignored files), then re-run this batch's END. The batch stays open, with END owed. PR #217 may squash-merge once its CI is green.
