# Validation, CI-green increment 5 (stale test oracles, CI gate, same verdict on any machine)

## Verdict

PASS

## Runs

- Increment suite (`suite.json`, runner `evidence/suite_lanes.py`): the changed nodes in the CI's two lanes, the non-slow timing lane first on the quiet host, then the parallel lane. The `slow` timing arms (R-PE-BENCH.94, .97, .98 and the case06 arms) exceed the stage's time limit; their runs are `evidence/g2-green-slow.txt` and `evidence/g3-green-alp-then-b100.txt`.
- RED on base `31ab73d91` for each behaviour that exists there: `evidence/g1-red-base-old-tests.txt` and `evidence/g1-red-base-new-tests.txt` (report test on a home folder named `h`, the privacy gates on a home folder named `home`, the display assertions, the workflow pins, the shard header under `-q`), `evidence/g2-red-base-96-2-original.txt` with `evidence/g2-red-base-96-2-original-under-M5.txt` (the old oracle failed the correct product and passed the mutant), `evidence/g3-red-base-parse-then-b100.txt` (the key pair never acknowledged; the save test 0.265 s right after it), `evidence/g4-red-base-original.txt` (6 failed, each for the stale reason).
- GREEN on the working tree per group: `evidence/g1-green-lane1.txt`, `evidence/g1-green-lane2.txt`, `evidence/g2-green-both-files.txt`, `evidence/g3-green-p279.txt`, `evidence/g3-green-rulings-rerun.txt`, `evidence/g4-green-five-files.txt`.
- Oracle fixes on a product that already behaves right: each group's product mutants, in `evidence/g1-negative-controls.txt` and in the battery below.
- R-PE-BENCH.102/2: the base and inc-5 border helpers alternated on one arm, `evidence/r102-2-ab.txt` (both 0.07 s to 0.19 s against 0.3 s).
- Law guards on `c09dc51ed`: `evidence/law-guards.txt`, 372 passed, 0 failed.
- RED before the E5 fix: `evidence/red-e5-f1.txt` (2 failed on their assertions), and after the reviewer's re-read `evidence/red-e5-f1-dashed.txt` (a listed token holding a dash). After the fix: `evidence/green-e5-f1-dashed.txt`, 146 passed over every privacy gate and law guard that reads the scan.
- Inventory that set the scope: `evidence/head-full-run.txt` (the batch head's full run, 7 parallel and 18 serial failures).

## Mutant score

24/24 killed (`evidence/mutants.txt`, runner `evidence/mutant_runner.py`, one anchor per requirement with its own test command).

## Review verdicts

PASS, no open MAJOR. Code and security review, one pass, on commit `c09dc51ed`:
- F-1 (BLOCKER): the shared private-token scan split a word only on `-`, so a listed token joined to a domain or by underscores was missed. Fixed test first: the scan checks every run of a word bounded by its edges or a `-`, `.` or `_`, with negative controls for each form. The reviewer's first re-read found a listed token holding a dash still missed; the second fix covers it, and the reviewer re-read it.
- F-2 to F-6 and F-8 (MINOR): deferred to the backlog with their reasons in `03-rulings.md`; F-6 sets the batch-end run's lane order.
- F-7, F-9, F-10 (MINOR): rejected with reasons in `03-rulings.md`.

## Not run

- The GitHub runner: the compile-gated lane conditions and the Windows clipboard limits are read by a model of GitHub's condition rules; the first CI run on the branch is their real check.
- A real display: the two LinuxX clipboard arms now skip on every machine, by US-2.
- The full suite and the CI shards: these run at the batch end, in CI's lane order.
- The source of the save test's 2.278 s in the batch head's serial lane: the held-worker suspect is contradicted, and the batch-end run decides it.
