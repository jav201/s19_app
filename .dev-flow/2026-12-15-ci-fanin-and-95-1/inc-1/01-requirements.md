# Requirements, CI fan-in and 95/1 release, increment 1

## User stories

**US-1.** As an operator, I want a single `tui-ci done` fan-in check that fails unless every `tui-ci` shard succeeded and `tui-ci-heavy` succeeded or was skipped, so that branch protection on `main` can require one stable check name.

**US-2.** As an operator, I want `R-PE-BENCH.95/1` to release its gated decode at `0.12 s` instead of `0.15 s`, so that the test still exercises the `0.1 s` cue tick inside the `0.2 s` grace without flaking on runner hand-off jitter.

## Scope

- In, workflow and hygiene tests (US-1): add a single fan-in job `tui-ci-done` (display name `tui-ci done`, `permissions: {}`, `if: always()`, `needs: [tui-ci, tui-ci-heavy]`, `runs-on: ubuntu-latest`, `timeout-minutes: 5`, no job-level or step-level `continue-on-error`, one ungated bash step binding `SHARDS_RESULT` and `HEAVY_RESULT` via `env` with no `${{` in `run`, no checkout, and no pytest invocation) to `.github/workflows/tui-ci.yml`, placed directly after `tui-ci-heavy` (preserving `snapshot` unchanged for `R-TST.13`). Guard it in `tests/test_suite_hygiene.py`, and harden the workflow text parsers (`_step_run` chomping indicators `|-`/`|+`/`>-`/`>+`, inline comments on block headers, dynamic body indent, and YAML folded-scalar folding; `_job_steps` 6-space inter-step comment skipping; `#` comment skipping in `_step_env` and `_workflow_jobs`; quote-aware `_strip_yaml_comment`; duplicate-key refusal in `_job_field` and `_job_needs`; scalar and commented block `needs:` in `_job_needs`; plus planted parser checks). Split the prior single-row draft into two canonical requirements (`R-TST.222` and `R-TST.223`, one response per row) to fold into `REQUIREMENTS.md` S0.14b at batch end, and note `tui-ci done` inside the existing CI paragraph of `CLAUDE.md`.
- In, timing test release slack (US-2): in `tests/test_b103_inc9b_w.py`, change the decode gate release timer in `test_r_pe_bench_95_1_a_decode_that_ends_inside_the_grace_never_paints_the_cue` from `0.15 s` to `0.12 s` (and update its docstring), and walk to `DISPLAY` then run `gc.collect()` before installing the compositor hook, gate, and stamps and walking to `MAP` so cold-checkout Gen-2 GC pauses (about 90 ms without pytest pycache) cannot land inside the 0.2 s grace. The `0.12 s` hold stays past the first `0.1 s` cue tick while expanding the result hand-off margin from `50 ms` to `80 ms` inside the unchanged `0.2 s` product grace (`BUSY_GRACE_S`). Because `main` (`bca4d2fde`) already carries the `serial_timing` marker and `report_margin` wrap on this arm, `R-TST.49` permits the change without weakening any guard. Canon row `R-PE-BENCH.95` keeps its text unchanged.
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
| R-TST.222 | The system shall provide a `tui-ci` workflow fan-in job displayed as `tui-ci done` on `ubuntu-latest` with empty permissions, a 5-minute job limit, unconditional execution, dependencies on `tui-ci` and `tui-ci-heavy`, and one ungated shell step with no checkout, no test runner, no error suppression, and both upstream results passed via environment variables. [US-1] | 12/12 structural checks: display name `tui-ci done`, `permissions: {}`, `runs-on: ubuntu-latest`, `timeout-minutes: 5`, job `continue-on-error` absent, `if: always()`, `needs` equal to `tui-ci` and `tui-ci-heavy`, exactly 1 step with `if` absent, `continue-on-error` absent, `uses` absent, `shell` absent or `bash`, `env` binding `SHARDS_RESULT` and `HEAVY_RESULT` to the two `needs` results, and `run` holding no pytest invocation and no `${{` template interpolation | a mutant that changes the display name, adds `continue-on-error: true`, or drops `if: always()` |
| R-TST.223 | If `tui-ci` concludes other than `success`, or `tui-ci-heavy` concludes other than `success` or `skipped`, then the system shall fail the `tui-ci done` job. [US-1] | 28/28 outcome pairs executed under `bash --noprofile --norc -eo pipefail` with a minimal scrubbed environment (the 5x5 Cartesian product of `success`, `failure`, `cancelled`, `skipped` and empty string plus 3 unset-variable pairs): 2 green pairs exit 0 and 26 non-green pairs exit non-zero | a mutant whose shell gate lets `(failure, skipped)` or `(success, failure)` exit zero |
| R-PE-BENCH.95 | While no busy job has reached the grace, the system shall keep the staging sheet window in its idle look. [US-2] | 5/5 serial runs release the gated decode at `0.12 s` (past the `0.1 s` tick), finish inside `0.2 s`, and paint no busy border or title at any refresh | a mutant that sets `BUSY_GRACE_S` to `0` so the cue paints at the `0.1 s` tick |

## Slice

| Function | File | Requirements |
|---|---|---|
| tui_ci_done_job | .github/workflows/tui-ci.yml | R-TST.222, R-TST.223 |
| _workflow_jobs, _job_steps, _step_run, _step_env, _strip_yaml_comment, _job_field, _job_needs, _fan_in_job, fan-in and parser hygiene tests | tests/test_suite_hygiene.py | R-TST.222, R-TST.223 |
| test_r_pe_bench_95_1_a_decode_that_ends_inside_the_grace_never_paints_the_cue | tests/test_b103_inc9b_w.py | R-PE-BENCH.95 |
| CI workflow documentation paragraph | CLAUDE.md | R-TST.222, R-TST.223 |
