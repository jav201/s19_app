# Validation, CI-green increment 1 (CI sharding, Python 3.11 compile step, test collection)

## Verdict

PASS

## Runs

- Increment suite green (169 passed): `evidence/green.txt`; the E4 stage line re-ran it after the E5 case-mark and ruling edits.
- RED on base for each behaviour the increment adds: `evidence/red-base.txt`.
- Mutant battery, 16 anchors, run twice in a scratch copy: `evidence/mutants.txt`, with the runner `evidence/mutant_runner.py`.
- Law guards on commit `25b380ad0`, which carries inc-1: `evidence/law-guards.txt`. 227 passed, 3 failed, and none of the 3 involves an inc-1 file: the safe-text import census belongs to inc-4 R-HYG.7, the clipboard count to inc-2 R-HYG.3, and the address census to a new inc-3 test, fixed at inc-3 E5.

## Mutant score

16/16 killed.

## Review verdicts

PASS, no open MAJOR. Code and security review, one pass: five MINOR findings, F-13 to F-17 in `03-rulings.md`. F-16 is fixed (the E1 After text of R-TST.10 to R-TST.12). F-13, F-14 and F-15 are deferred to inc-5, and F-17 to the first GitHub run.

## Not run

- The real GitHub Actions run of the 4 shard jobs: it waits for the operator's push decision at the batch end.
- The serial lane of shards 0, 2 and 3 locally: only shards 0 and 1 of the parallel lane ran in the mutant battery.
- actionlint on the workflow file: it is not installed on this machine.
- Windows and macOS: the CI matrix runs Linux only.
