# CI fan-in and 95/1 release, increment 1 graph

The prototype is this graph only, written as the differences from `main` (`bca4d2fde`). No `s19_app/` product module changes; shared interfaces: none.

## Nodes

tui_ci_done_job
req: R-TST.222, R-TST.223
in: str shards_result; str heavy_result
out: int exit_code
func: new fan-in job `tui-ci-done` in `.github/workflows/tui-ci.yml` after `tui-ci-heavy`; display name `tui-ci done`, `if: always()`, `needs: [tui-ci, tui-ci-heavy]`, `runs-on: ubuntu-latest`, `timeout-minutes: 5`, no checkout and no pytest invocation; one shell step binds `SHARDS_RESULT: ${{ needs.tui-ci.result }}` and `HEAVY_RESULT: ${{ needs.tui-ci-heavy.result }}` in step `env` (no `${{` in `run`) and exits 0 only when `SHARDS_RESULT == success` and `HEAVY_RESULT` is `success` or `skipped`
examples: (T-1) shards `success`, heavy `success` -> exit_code `0`
examples: (T-2) shards `success`, heavy `skipped` (pull request) -> exit_code `0`
examples: (T-3) shards `failure`, heavy `success` -> exit_code `1`
examples: (T-4) shards `cancelled`, heavy `success` -> exit_code `1`
examples: (T-5) shards `skipped`, heavy `success` -> exit_code `1`
examples: (T-6) shards `success`, heavy `failure` -> exit_code `1`
examples: (T-7) shards `success`, heavy `cancelled` -> exit_code `1`
examples: (T-8) shards ``, heavy `success` -> exit_code `1`; shards `success`, heavy `` -> exit_code `1`
module: .github/workflows/tui-ci.yml

_job_field
req: R-TST.222
in: list[str] job_lines; str field
out: str | None value
func: reads a 4-space-indented job-level YAML `field:` value from `job_lines`, or returns `None` when absent
examples: (T-9) job lines containing `    name: tui-ci done`, field `name` -> `tui-ci done`; missing field -> `None`
module: tests/test_suite_hygiene.py

_job_needs
req: R-TST.222
in: list[str] job_lines
out: list[str] needs
func: reads the job ids listed by a job's `needs:` field from either a YAML flow list `[a, b]` or a block sequence
examples: (T-10) `    needs: [tui-ci, tui-ci-heavy]` -> `['tui-ci', 'tui-ci-heavy']`
module: tests/test_suite_hygiene.py

_fan_in_job
req: R-TST.222, R-TST.223
in: None
out: list[str] job_lines
func: parses `.github/workflows/tui-ci.yml` via `_workflow_jobs` and returns the `tui-ci-done` job lines, failing with an assertion when `tui-ci-done` is absent
examples: (T-11) workflow with `tui-ci-done` -> non-empty list of job lines; workflow on `bca4d2fde` without `tui-ci-done` -> AssertionError
module: tests/test_suite_hygiene.py

test_r_tst_222_fan_in_job_displays_the_one_required_check
req: R-TST.222
in: str workflow
out: None
func: asserts `_job_field(_fan_in_job(), "name") == "tui-ci done"`
examples: (T-12) workflow with `name: tui-ci done` -> passes; mutant renaming display name -> fails
module: tests/test_suite_hygiene.py

test_r_tst_222_fan_in_needs_the_shards_and_the_heavy_job
req: R-TST.222
in: str workflow
out: None
func: asserts `_job_needs(_fan_in_job()) == ["tui-ci", "tui-ci-heavy"]`
examples: (T-13) `needs: [tui-ci, tui-ci-heavy]` -> passes; mutant dropping `tui-ci-heavy` -> fails
module: tests/test_suite_hygiene.py

test_r_tst_222_fan_in_runs_always
req: R-TST.222
in: str workflow
out: None
func: asserts `_job_field(_fan_in_job(), "if") == "always()"`
examples: (T-14) `if: always()` -> passes; mutant removing `if: always()` -> fails
module: tests/test_suite_hygiene.py

test_r_tst_222_fan_in_has_one_shell_step_without_checkout_or_tests
req: R-TST.222
in: str workflow
out: None
func: asserts `_fan_in_job()` has exactly 1 step, no `uses:` action (no checkout), a non-empty `run:` script matching no `_PYTEST_RUN` and containing no `${{` template interpolation, and step `env` binding `SHARDS_RESULT` to `${{ needs.tui-ci.result }}` and `HEAVY_RESULT` to `${{ needs.tui-ci-heavy.result }}`
examples: (T-15) single bash step with `env` bindings and no `uses:` or `pytest` -> passes; mutant adding checkout or `${{` in `run` -> fails
module: tests/test_suite_hygiene.py

test_r_tst_223_fan_in_gate_refuses_a_non_green_shard_and_accepts_a_skipped_heavy
req: R-TST.223
in: str workflow
out: None
func: extracts the `tui-ci-done` step's `run:` script and executes it unmodified under `bash -c` with `SHARDS_RESULT` and `HEAVY_RESULT` passed via process `env`; asserts exit 0 for `(success, success)` and `(success, skipped)`, and non-zero for `(failure, success)`, `(cancelled, success)`, `(skipped, success)`, `(success, failure)`, `(success, cancelled)`, `("", success)`, and `(success, "")`
examples: (T-16) 2 green pairs exit 0 and 7 non-green pairs exit non-zero -> passes; mutant accepting `failure` in either variable -> fails
module: tests/test_suite_hygiene.py

test_r_pe_bench_95_1_a_decode_that_ends_inside_the_grace_never_paints_the_cue
req: R-PE-BENCH.95
in: Path tmp_path; Path defc_dir; MonkeyPatch monkeypatch
out: None
func: changes `threading.Timer(0.15, gate.release)` to `threading.Timer(0.12, gate.release)` and updates its docstring to state `0.12 s` (past the first `0.1 s` cue tick, leaving `80 ms` hand-off slack inside the `0.2 s` grace); keeps `@pytest.mark.serial_timing`, `report_margin(..., GRACE_S)`, and every paint assertion unchanged
examples: (T-17) 5 consecutive serial runs -> all 5 complete in `< 0.2 s` with 0 busy paints; negative control `BUSY_GRACE_S = 0` -> fails on `cue painted ... after the ask`
module: tests/test_b103_inc9b_w.py
