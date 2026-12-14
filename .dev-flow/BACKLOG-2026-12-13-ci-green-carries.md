# Backlog — carries of the CI-green batch (`2026-12-12-ci-green`)

- **Logged:** 2026-12-13, at the batch end, from the rulings of inc-1 … inc-5 and the batch-end full run.
- **Rule:** each row points at its finding; the evidence stays in the rulings file it names. Nothing here is re-ruled.
- **Lane:** rows marked **B** belong to the process lane ([`BACKLOG-PROCESS.md`](BACKLOG-PROCESS.md)); the rest belong to the code lane ([`BACKLOG-CODE.md`](BACKLOG-CODE.md)). Both lane files point here.

## To the curve-editor batch (it redesigns the bench pane these touch)

| Finding | One line | Where |
|---|---|---|
| inc-2 F-15 | A finite pair whose difference overflows paints `max \|Δ\| inf` in the summary line | `2026-12-12-ci-green/inc-2/03-rulings.md` |
| inc-2 F-16 | R-PE-BENCH.16.9: a non-numeric edit on a text element shows `✗ refused` | same |
| inc-2 F-18 | `_summary_line` recomputes staged changes instead of reading the worker's `BenchState.staged_delta` | same |
| inc-2 F-20 | Two NaN values compare equal by value; compare stored bytes, or narrow the Definitions | same |
| inc-2 F-10 | R-PE-DEF.93 says "at any view width", but below V 48 the fitted grid stays 48 wide and Unit/Limits cannot be reached | same |

## Code lane — product

| Finding | One line | Where |
|---|---|---|
| inc-3 F-4 | `#n1_folder` is mouse-only; the Patch Editor, Checks, Check Editor and CRC Designer folder targets have no keyboard route | `inc-3/03-rulings.md` |
| inc-3 F-14 | Folder opener: add `start_new_session=True` on POSIX (R-CHIP-001.21), with a session-id test | same |
| inc-3 F-15 | No product path closes a project: retire R-CHIP-001.5 or name the event; R-CHIP-001.5/1 stays partial | same |
| inc-3 E5 note | Two older `Path.exists()` crash routes (`update_project_labels`, the Reports chip's mount) re-raise EACCES/EIO | `inc-3/04-validation.md` |
| C-5 timer hop | R-PE-BENCH.100/1: a decode/preview result restores the idle look only on the next 0.1 s `_busy_tick`. Calling `_busy_tick()` at the end of `_job_done` (as `record_done` does) measured 0.10 s → 0.04 s. Not taken at C-5 for want of a RED. | same |

## Code lane — tests and CI

| Finding | One line | Where |
|---|---|---|
| inc-1 F-8 | Branch protection: a required check must name the 4 matrix checks `tui-ci (0)` … `tui-ci (3)`, or add a fan-in job (operator decision) | `inc-1/03-rulings.md` |
| inc-1 F-15 | R-TST.205/3 compares the id lists of two collections, not that an id names the same case in both | same |
| inc-1 F-17 | No local run of the sharded serial lane is in evidence; the first CI run of the batch head is its verdict | same |
| inc-5 F-3 | The clipboard job budget comment names 3 unlimited steps; the job has 7 | `inc-5/03-rulings.md` |
| inc-5 F-4 | The lane reader reads a step's outcome, not its conclusion; refuse `continue-on-error` on any setup step | same |
| inc-5 F-5 | R-TST.217's planted failure covers the gate route only; add one planted-failure hold arm | same |
| inc-5 F-8 | Two display assertions in the copy-views fixture follow the deletion and cannot fail; remove them | same |
| inc-5 E4 | The two LinuxX clipboard arms now skip on every machine (R-TST.220); they need a private display harness to run without the real clipboard | `inc-5/03-rulings.md` §E4 |
| census | The timing-arm census cannot see an interval returned through a helper (`asked, done = run(...)`); R-PE-BENCH.95/1 was found by the full run, not by the guard. Teach the census to follow returns, or sweep for unmarked clock-stamp tests | `2026-12-12-ci-green/05-corrections.md` |
| 95/1 release | After the merge, release R-PE-BENCH.95/1's decode at 0.12 s (still past the 0.1 s tick); at 0.15 s it fails 3/3 on an idle RTX PC (0.202–0.208 s); evidence of the 0.12 s run kept | `2026-12-12-ci-green/05-corrections.md` C-1 |
| timing | `tc_b100_05` once took 2.278 s; the held-worker cause is contradicted, source unknown | `inc-5/03-rulings.md` §E4 |
| timing | `test_r033_key_ack_instrument_controls[busy-worker-not-penalized]` failed once at 1.970 s | same |
| timing | R-PE-BENCH.102/2 and .94/4 sit near their bounds under load | same; `inc-5/evidence/r102-2-ab.txt` |
| C-6 busy race | Sweep the suite for test sites that send a load or save after waiting only for the previous load's installed state (`current_file`, `current_project`, A2L tags, fixed pauses, or `settle_workers`, whose 2 pauses miss the deferred `end_busy`). They lose to `Request refused while busy` on a loaded runner: 7 tests so far (C-5, C-6). The fix is a bounded `not app._busy.runs` wait between the two actions. A global `settle_workers` change is refused (`evidence/c6-impact.txt`). Do the census with a script, not a model (the model attempt timed out). | `2026-12-12-ci-green/05-corrections.md` C-6 |

## Code lane — canon

| Item | One line | Where |
|---|---|---|
| R-TST.17 | Withdrawn but kept in `REQUIREMENTS.md`, because `id-map.tsv` line 194 needs a canon row; retire it with its id-map line | `REQUIREMENTS.md`, `docs/requirements/id-map.tsv` |
| CTX-HELP | The "No section" note in the CTX-HELP definitions is stale | `REQUIREMENTS.md` |
| hints | `StagingSheet._paint_v2_pane` (`row`, `preview`) and `ArrayBenchSheet._derive` (`definition`, `decoded`, `values`) have unannotated parameters (pre-existing); annotate at their next change | `2026-12-12-ci-green/05-corrections.md` §Batch extraction |

## Process lane (B)

| Finding | One line | Where |
|---|---|---|
| END records | The dev-flow stage fingerprint walks `{tests}` on disk and keeps git-ignored folders such as `tests/_artifacts/` (185 files), while END judges each record on a tree extracted from git, so every E4/E5 record reads "ran on other inputs"; and END judges every record with one `src` although each increment's slice differs (no single value passes inc-1 and inc-2..4). Operator ruling 2026-12-13: fix both in a separate session, then re-run this batch's END | `2026-12-12-ci-green/05-corrections.md` §END |
| inc-5 F-2 | A machine whose login or host is not in the digest list is not caught; add a session-close step that hashes the running login and host and warns when either is unlisted | `inc-5/03-rulings.md` |
| trace slice | The dev-flow trace with `src=.` counts every untracked file (241 gaps on this checkout), so an increment with no product file had to use `src=.github` | `inc-5/03-rulings.md` §E4 |
