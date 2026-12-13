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
  - The decode is released at 0.12 s instead of 0.15 s. That is still after the first cue tick at 0.1 s, so the decode is still running when that tick checks it, and the grace is still what keeps the cue away.
- **RED first:**
  - With only the bound reported, the census guard names the test: `timing arm without serial_timing: …test_r_pe_bench_95_1_…` (`evidence/end-red-95-1-guard.txt`).
  - With the release at 0.15 s, the RTX PC fails 3 runs out of 3 (above).
- **GREEN:**
  - The census guard and the margin guard: 2 passed.
  - 95/1 serial on the RTX PC: 5 passed out of 5.
  - Negative control: with `BUSY_GRACE_S = 0` in a scratch copy of the product, the test fails on `cue painted 0.026 s after the ask` (`evidence/end-green-95-1.txt`).
- **Not fixed here:** the census blind spot itself, an interval returned through a helper. Sent to the backlog (`BACKLOG-2026-12-13-ci-green-carries.md`, row "census").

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
