# Rulings, increment 1

E3 independent design and security review findings (`2026-12-15`), all ruled and folded into `01-requirements.md`, `graph.md`, and the E4 plan before implementation.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | MAJOR | fixed | `01-requirements.md` `R-TST.223`; `graph.md` `tui_ci_done_job` and `test_r_tst_223_fan_in_gate_refuses_a_non_green_shard_and_accepts_a_skipped_heavy` |
| F-2 | E3 | MAJOR | fixed | `01-requirements.md` `R-TST.222`; `graph.md` `test_r_tst_222_fan_in_job_displays_the_one_required_check` and `test_r_tst_222_fan_in_has_one_shell_step_without_checkout_or_tests` |
| F-3 | E3 | MAJOR | fixed | `tests/test_suite_hygiene.py` `_workflow_jobs`, `_step_run`, `_step_env`; `graph.md` |
| F-4 | E3 | MINOR | fixed | `01-requirements.md` `R-TST.223`; `graph.md` `test_r_tst_223_fan_in_gate_refuses_a_non_green_shard_and_accepts_a_skipped_heavy` |
| F-5 | E3 | MINOR | fixed | `01-requirements.md` `R-TST.222`; `graph.md` `tui_ci_done_job`; `.github/workflows/tui-ci.yml` |
| F-6 | E3 | MINOR | fixed | `01-requirements.md` Slice; `graph.md` `claude_md_ci_paragraph`; `CLAUDE.md` |
| F-7 | E3 | MINOR | fixed | `graph.md` `_job_needs` and `test_r_tst_222_fan_in_needs_the_shards_and_the_heavy_job` |
| F-8 | E5 | MAJOR | fixed | `tests/test_suite_hygiene.py` `_step_run` and `test_r_tst_222_fan_in_has_one_shell_step_without_checkout_or_tests` |
| F-9 | E5 | MAJOR | fixed | `tests/test_suite_hygiene.py` `_job_steps` and `test_r_tst_222_fan_in_has_one_shell_step_without_checkout_or_tests` |
| F-10 | E5 | MINOR | fixed | `tests/test_suite_hygiene.py` `_strip_yaml_comment`, `_job_field`, `_job_needs` |
| F-11 | E5 | MINOR | fixed | `tests/test_b103_inc9b_w.py` `test_r_pe_bench_95_1_a_decode_that_ends_inside_the_grace_never_paints_the_cue`; `01-requirements.md`; `graph.md` |
| F-12 | E5 | MAJOR | fixed | `tests/test_suite_hygiene.py` `_job_steps` and `test_r_tst_222_fan_in_has_one_shell_step_without_checkout_or_tests`; `graph.md` |

## E3 finding notes

- **F-1 (MAJOR, design-gap):** Exhaustive 28-pair outcome matrix (5x5 Cartesian product of `success`, `failure`, `cancelled`, `skipped`, `""` plus 3 unset-env pairs) replaces the 7/9-pair subset so PR-failure pairs such as `(failure, skipped)` kill bash `&&`/`||` precedence bugs.
- **F-2 (MAJOR, design-gap):** Added `runs-on: ubuntu-latest`, `timeout-minutes: 5`, job/step `continue-on-error` absent, step `if` absent, step `shell` absent or `bash`, and step `env` bindings with zero `${{` in `run` to `R-TST.222` and `graph.md`.
- **F-3 (MAJOR, impl):** Hardened `_step_run` (chomping headers `|-`/`|+`/`>-`/`>+`), `_step_env` (skip `#` comment lines), and `_workflow_jobs` (skip 2-space `#` comments ending in `:`), plus a `run: |-` planted-injection check in `test_suite_hygiene.py`.
- **F-4 (MINOR, design-gap):** Execute the fan-in bash step under `bash --noprofile --norc -eo pipefail -c` with a scrubbed minimal environment matching GitHub Actions `ubuntu-latest`.
- **F-5 (MINOR, design-gap):** Added least-privilege `permissions: {}` on `tui-ci-done` and asserted it in `R-TST.222`.
- **F-6 (MINOR, design-gap):** Added `CLAUDE.md` CI paragraph to `01-requirements.md` Slice and `graph.md`.
- **F-7 (MINOR, impl):** `_job_needs` also parses scalar `needs: <job>` (with quote and comment stripping), exercised in `T-10`/`T-13`.

## E5 finding notes

- **F-8 (MAJOR, impl):** Hardened `_step_run` to strip inline `#` comments on block scalar headers (`run: | # note`), compute body indent dynamically from the `run:` column (`indent > run_indent`), and fold consecutive base-indented lines for YAML folded scalars (`>`, `>-`, `>+`), with planted assertions covering all three cases.
- **F-9 (MAJOR, impl):** Hardened `_job_steps` to skip 6-space-indented `#` comment lines inside `steps:` while still terminating on `< 6`-space lines before the next job, with a planted 2-step-with-comment check.
- **F-10 (MINOR, impl):** Made `_strip_yaml_comment` quote-aware, tightened `_job_needs` indent check (`5`-space exclusion) and commented block-list handling (`needs: # upstream`), and made `_job_field` and `_job_needs` fail closed on duplicate 4-space job keys.
- **F-11 (MINOR, impl):** Moved `Stamps(...)` construction after `gc.collect()` alongside `gate.hold.add(MAP)` in `test_r_pe_bench_95_1` and synchronized `01-requirements.md` and `graph.md` to document the `pick(DISPLAY)` + `gc.collect()` + `pick(MAP)` sequence.
- **F-12 (MAJOR, impl):** In `_job_steps`, moved the 8-space step-body branch ahead of the 6-space inter-step `#`-comment skip so `#` lines inside `run: |` (including shell-comment `${{ ... }}` template injections) and inside `env:` remain intact for `_script_injections` and `_step_env`, with a planted `# PR: ${{ github.head_ref }}` regression check.
