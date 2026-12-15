# Validation, increment 1

## Verdict

PASS

All three requirements (`R-TST.222`, `R-TST.223`, `R-PE-BENCH.95`) and all six test cases in `02-test-cases-ci.md` pass on `a917c12ae` with zero gaps, zero private tokens, and zero open review findings.

## Runs

- RED before workflow implementation (5/5 fan-in tests failed on base workflow without `tui-ci-done`): `evidence/red-fanin.txt`
- GREEN fan-in workflow tests (7 passed, including `R-TST.222`, `R-TST.223`, `R-TST.10`, `R-TST.13`) plus hardening and doc hygiene (`52 passed`): `evidence/green-fanin.txt`
- GREEN 5 consecutive serial runs of `R-PE-BENCH.95/1` at `0.12 s` release (`0.135 s` to `0.159 s / 0.200 s`, 0 bounds under 20 percent margin): `evidence/green-95-1-5x.txt`
- Mutant battery (7/7 killed on exact expected assertions): `evidence/mutants.txt`
- Repository `compileall -q -f s19_app tests` (`rc=0`) and 174 repository law guards (1 serial timing passed with 49.9 percent and 66.6 percent margin; 173 parallel passed across `test_suite_hygiene.py`, `test_engine_unchanged.py`, `test_no_private_tokens.py`, `test_deps_seam_law.py`, `test_requirements_canon.py`, `test_id_registry.py`, `test_batch_d_inc3_hardening.py`, `test_b101_doc_hygiene.py`): `evidence/e5-guards.txt`

## Mutant score

7/7 killed (100 percent) across `R-TST.222/1`, `R-TST.222/2`, `R-TST.222/3`, `R-TST.222/4`, `R-TST.223/1`, `R-TST.223/2`, and `R-PE-BENCH.95/1` (`BUSY_GRACE_S = 0.0` killed on the painted-cue assertion while finishing inside the 0.2 s grace).

## Review verdicts

PASS, zero open findings.

- E3 independent design and security review: 7 findings (`F-1` through `F-7`: 3 MAJOR, 4 MINOR), all ruled `fixed` in `03-rulings.md` and folded into `01-requirements.md`, `graph.md`, and E4 before build.
- E5 independent code and security review: 5 findings (`F-8` through `F-12`: 3 MAJOR, 2 MINOR), all ruled `fixed` in `03-rulings.md`, verified fixed on `a917c12ae` with all 6 mutated workflow probes killed (`M-SHELL-COMMENT-INJ`, `M-COMMENT-STEP`, `M-FOLDED`, `M-BLOCK-COMMENT`, `M-DUP-PERM`, `M-DUP-IF`) and `02-test-cases-ci.md` `full`/`partial` marks audited; final verdict PASS.

## Not run

- Live GitHub Actions execution of `tui-ci done` on pull request and push events, and remote `ubuntu-latest` timing margin measurement for `R-PE-BENCH.95/1`: requires pushing `feat/ci-fanin-and-95-1` and opening a pull request (held for explicit operator approval).
- GitHub branch protection update on `main` requiring `tui-ci done`: external repository mutation held until post-merge explicit operator approval of the exact `gh api` command.
- Unrelated `slow` tests and non-touched UI suites outside `suite.json` and the 8 repository law-guard modules: deferred to CI shards upon pull request.
