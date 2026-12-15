# Requirements, CI fan-in and 95/1 release, increment 1

## User stories

**US-1.** As an operator, I want a single `tui-ci done` fan-in check that fails unless every `tui-ci` shard succeeded and `tui-ci-heavy` succeeded or was skipped, so that branch protection on `main` can require one stable check name.

**US-2.** As an operator, I want `R-PE-BENCH.95/1` to release its gated decode at `0.12 s` instead of `0.15 s`, so that the test still exercises the `0.1 s` cue tick inside the `0.2 s` grace without flaking on runner hand-off jitter.

## Scope

- In, workflow and hygiene tests (US-1): add a single fan-in job `tui-ci-done` (display name `tui-ci done`, `if: always()`, `needs: [tui-ci, tui-ci-heavy]`, `runs-on: ubuntu-latest`, `timeout-minutes: 5`, one bash step reading `needs.tui-ci.result` and `needs.tui-ci-heavy.result`, no checkout and no pytest invocation) to `.github/workflows/tui-ci.yml`, guarded by workflow hygiene tests in `tests/test_suite_hygiene.py`. Split the prior single-row draft into two canonical requirements (`R-TST.222` and `R-TST.223`, one response per row) to fold into `REQUIREMENTS.md` S0.14b at batch end, and note `tui-ci done` in `CLAUDE.md`'s CI paragraph.
- In, timing test release slack (US-2): in `tests/test_b103_inc9b_w.py`, change the decode gate release timer in `test_r_pe_bench_95_1_a_decode_that_ends_inside_the_grace_never_paints_the_cue` from `0.15 s` to `0.12 s` (and update its docstring). The `0.12 s` hold stays past the first `0.1 s` cue tick while expanding the result hand-off margin from `50 ms` to `80 ms` inside the unchanged `0.2 s` product grace (`BUSY_GRACE_S`). Because `main` (`bca4d2fde`) already carries the `serial_timing` marker and `report_margin` wrap on this arm, `R-TST.49` permits the change without weakening any guard. Canon row `R-PE-BENCH.95` keeps its text unchanged.
- No new test module: all tests live in existing test files (`tests/test_suite_hygiene.py`, `tests/test_b103_inc9b_w.py`), keeping the scanned test-module count in `tests/test_id_registry.py` unchanged.
- Out: setting GitHub branch protection on `main` is an external API mutation executed only after this PR merges and the operator explicitly approves the exact `gh api` call. No `s19_app/` product module or engine-frozen file is edited.

## Definitions

```text
fan-in job         The single GitHub Actions job `tui-ci-done` (displayed as
                   `tui-ci done`) in `.github/workflows/tui-ci.yml` that
                   aggregates the `tui-ci` shard matrix and `tui-ci-heavy`
                   into one stable required status check name.
grace              (CTX-PE-BENCH) The 0.2 s busy-cue grace period
                   (`BUSY_GRACE_S = 0.2`) before the staging sheet paints its
                   amber busy border and BUSY pill; the cue tick runs every
                   0.1 s.
idle look          (CTX-PE-BENCH) The staging sheet window border and title
                   with no busy cue (`STAGING SHEET` title, border not amber).
```

## Requirements

New rows take ids after `R-TST.221`, the last row of `REQUIREMENTS.md` S0.14b. `R-PE-BENCH.95` keeps its exact canonical text.

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TST.222 | The system shall provide a `tui-ci` workflow fan-in job displayed as `tui-ci done` that depends on `tui-ci` and `tui-ci-heavy`, runs on every outcome, and runs one shell step with no checkout and no test runner. [US-1] | 4/4 job checks: display name equals `tui-ci done`, needs lists `tui-ci` and `tui-ci-heavy`, job condition equals `always()`, and the job holds 1 shell step with no `uses:` checkout and no pytest invocation | a mutant that changes the fan-in display name or drops the unconditional run condition |
| R-TST.223 | If `tui-ci` concludes other than `success`, or `tui-ci-heavy` concludes other than `success` or `skipped`, then the system shall fail the `tui-ci done` job. [US-1] | 7/7 outcome pairs executed under bash: `(success, success)` and `(success, skipped)` exit 0; `(failure, success)`, `(cancelled, success)`, `(skipped, success)`, `(success, failure)` and `(success, cancelled)` exit non-zero | a mutant that lets a failed shard or a failed heavy job exit zero |
| R-PE-BENCH.95 | While no busy job has reached the grace, the system shall keep the staging sheet window in its idle look. [US-2] | 5/5 serial runs release the gated decode at `0.12 s` (past the `0.1 s` tick), finish inside `0.2 s`, and paint no busy border or title at any refresh | a mutant that sets `BUSY_GRACE_S` to `0` so the cue paints at the `0.1 s` tick |

## Slice

| Function | File | Requirements |
|---|---|---|
| tui_ci_done_job | .github/workflows/tui-ci.yml | R-TST.222, R-TST.223 |
| _job_field, _job_needs, _fan_in_job, fan-in hygiene tests | tests/test_suite_hygiene.py | R-TST.222, R-TST.223 |
| test_r_pe_bench_95_1_a_decode_that_ends_inside_the_grace_never_paints_the_cue | tests/test_b103_inc9b_w.py | R-PE-BENCH.95 |
