# Increment plan

Commission (operator, 2026-12-13 and 2026-12-14): post-merge CI follow-ups after PR 217 (`bca4d2fde`) — add a single `tui-ci done` fan-in job to `.github/workflows/tui-ci.yml` so branch protection requires one check instead of four shard names, and release `R-PE-BENCH.95/1` at `0.12 s` instead of `0.15 s` (blocked during PR 217 by `R-TST.49`, now legal on `main`). Branch protection itself is an external GitHub API setting executed only after the PR merges and the operator approves the exact `gh api` call.

Facts at E0:
- `main` (`bca4d2fde`) runs 4 `tui-ci` matrix shards (`tui-ci (0)` through `tui-ci (3)`) plus push-only `tui-ci-heavy`, with no fan-in job and no `required_status_checks` configured on GitHub branch protection.
- `tests/test_b103_inc9b_w.py::test_r_pe_bench_95_1_a_decode_that_ends_inside_the_grace_never_paints_the_cue` is already wrapped with `serial_timing` and `report_margin` on `main`, so changing its decode gate timer from `0.15 s` to `0.12 s` no longer trips `R-TST.49`. At `0.15 s` it failed 2 of 5 PR 217 CI runs (`0.213 s` and `0.217 s` against the `0.2 s` grace) and 3 of 3 idle runs on the RTX PC (`0.202` to `0.208 s`); at `0.12 s` it stayed past the first `0.1 s` cue tick and passed 5 of 5 on the RTX PC while failing its `BUSY_GRACE_S = 0` negative control.
- `REQUIREMENTS.md` S0.14b ends at `R-TST.221`, so the fan-in job takes `R-TST.222` (job declaration, `needs`, `if: always()`) and `R-TST.223` (gate failure condition, one response per row); `R-PE-BENCH.95` keeps its canonical text unchanged.
- Scope stays under 1 source file (`.github/workflows/tui-ci.yml`), 2 test files (`tests/test_suite_hygiene.py`, `tests/test_b103_inc9b_w.py`), and canon/docs (`REQUIREMENTS.md`, `CLAUDE.md`); 0 engine-frozen files and 0 `s19_app/` product modules are touched.

| Increment | Stories | Scope | Order | Shared interfaces |
|---|---|---|---|---|
| inc-1 | US-1, US-2 | Add the `tui-ci done` fan-in job to `.github/workflows/tui-ci.yml` with workflow hygiene tests (`R-TST.222`, `R-TST.223`), and lower `R-PE-BENCH.95/1`'s decode release timer from `0.15 s` to `0.12 s` in `tests/test_b103_inc9b_w.py` | 1 | none |

## User stories

**US-1.** As an operator, I want a single `tui-ci done` fan-in check that fails unless every `tui-ci` shard succeeded and `tui-ci-heavy` succeeded or was skipped, so that branch protection on `main` can require one stable check name.

**US-2.** As an operator, I want `R-PE-BENCH.95/1` to release its gated decode at `0.12 s` instead of `0.15 s`, so that the test still exercises the `0.1 s` cue tick inside the `0.2 s` grace without flaking on runner hand-off jitter.
