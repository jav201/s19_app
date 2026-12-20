# Validation, increment 4

## Verdict

PASS

## Runs

Base-tree RED transcript (43 failed, 3 preservation invariants passed across 46 blind tests): `evidence/red.txt`.
Final GREEN transcript (55 passed across `tests/test_vh_inc4_validation_policy.py` plus 374 passed, 0 skipped, 1 pre-existing expected failure across the 18-module `inc-4/suite.json`): `evidence/green.txt`.
Post-remediation mutant transcript: `evidence/mutants.txt`.
Layered Code-Wire extraction of increments 1 through 3: `extract/extract.json` and `extract/diff-report.md` (80/80 marks matched, 133 real calls, 0 parse failures).
Additional suites verified clean: `tests/test_b101_inc11_acceptance.py` (exact clean/faulty demo summary & paging pins) and `tests/test_tui_directionb.py` (186 passed, locked engine test files byte-identical to `main`).

## Mutant score

7/7 killed (100%, 0 survived, 0 timeout) across all 7 active requirements (`R-VH-020`, `R-VH-021`, `R-VH-022`, `R-VAL.31`, `R-VAL.33`, `R-VH-023`, `R-VH-024`).

## Review verdicts

PASS, no open finding. Independent E3 design & security review raised 11 findings (`F-1`..`F-11`: 6 BLOCKER, 4 MAJOR, 1 MINOR); all 11 ruled fixed before E4. Independent E5 code & security review raised 0 BLOCKER, 3 MAJOR (`F-12`..`F-14`), and 5 MINOR (`F-15`..`F-19`) findings; all 8 fixed test-first (9/9 RED to 55/55 GREEN regression tests added), 7/7 mutants re-killed, 55/55 test cases audited `full`, and E4/E5 re-sealed cleanly.

## Not run

Full 445-file repository regression suite, full-batch layered Code-Wire extraction across increments 1 through 4, and canonical `REQUIREMENTS.md` folding are deferred to Batch END per dev-flow.
