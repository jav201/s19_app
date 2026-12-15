# CI fan-in and 95/1 release, increment 1 graph

The prototype is this graph only, written as the differences from `main` (`bca4d2fde`), updated for E3 findings F-1 through F-7 and E5 findings F-8 through F-12. No `s19_app/` product module changes; shared interfaces: none.

## Nodes

tui_ci_done_job
req: R-TST.222, R-TST.223
in: str shards_result; str heavy_result
out: int exit_code
func: new fan-in job `tui-ci-done` in `.github/workflows/tui-ci.yml` placed directly after `tui-ci-heavy` (before `snapshot`, keeping `snapshot` unchanged for `R-TST.13`); sets `name: tui-ci done`, `permissions: {}`, `if: always()`, `needs: [tui-ci, tui-ci-heavy]`, `runs-on: ubuntu-latest`, `timeout-minutes: 5`, no job-level or step-level `continue-on-error`, no step-level `if`, no `uses:` checkout, no pytest invocation; single shell step binds `SHARDS_RESULT: ${{ needs.tui-ci.result }}` and `HEAVY_RESULT: ${{ needs.tui-ci-heavy.result }}` in `env` (no `${{` in `run`) and runs `set -euo pipefail` exiting 0 iff `SHARDS_RESULT == "success"` and `HEAVY_RESULT` is `"success"` or `"skipped"`
examples: (T-1) shards `success`, heavy `success` -> exit_code `0`
examples: (T-2) shards `success`, heavy `skipped` (pull request) -> exit_code `0`
examples: (T-3) shards `failure`, heavy `skipped` (failed PR) -> exit_code `1`
examples: (T-4) all 23 other non-green pairs in `{success, failure, cancelled, skipped, ""}^2` -> exit_code `1`
examples: (T-5) unset env pairs `(unset, success)`, `(success, unset)`, `(unset, skipped)` -> exit_code `1` (unbound variable under `set -u`)
module: .github/workflows/tui-ci.yml

_workflow_jobs
req: R-TST.222
in: str text
out: dict[str, list[str]] jobs
func: existing YAML job splitter hardened for E3 F-3 so 2-space-indented comment lines starting with `#` and ending with `:` are never parsed as job keys
examples: (T-6) workflow with `  # Fan-in gate:` comment before `  tui-ci-done:` -> keys exclude `# Fan-in gate` and include `tui-ci-done`
module: tests/test_suite_hygiene.py

_job_steps
req: R-TST.222
in: list[str] job_lines
out: list[list[str]] steps
func: existing step splitter hardened for E5 F-9 and F-12 to preserve 8+-space step body lines (including `#` lines inside `run:` and `env:`), skip 6-space `#` comment lines between steps, and break on `< 6`-space lines so 2-space comments before the next job terminate `steps:` cleanly
examples: (T-6b) job with `      # second step` between two steps and `# PR: ${{ github.head_ref }}` inside step 2's `run: |` -> returns both steps with shell comments intact so `_script_injections` catches step 2
module: tests/test_suite_hygiene.py

_step_run
req: R-TST.222
in: list[str] step
out: str | None script
func: existing step `run:` extractor hardened for E3 F-3 and E5 F-8 to strip inline `#` comments on block scalar headers (`|`, `|-`, `|+`, `>`, `>-`, `>+`), compute body indentation dynamically from the `run:` column (`indent > run_indent`), and fold consecutive base-indented lines for YAML folded scalars (`>`, `>-`, `>+`)
examples: (T-7) step with `run: |- # inline note` and 9-space body holding `${{ github.event.pull_request.title }}` -> returns body line so `_script_injections` catches it; folded `run: >` joins lines with spaces so broken shell syntax fails `R-TST.223`
module: tests/test_suite_hygiene.py

_step_env
req: R-TST.222
in: list[str] step
out: dict[str, str] env
func: existing step `env:` parser hardened for E3 F-3 to skip `#` comment lines inside an `env:` block
examples: (T-8) `env:` block containing `# note` plus `SHARDS_RESULT: ${{ needs.tui-ci.result }}` -> `{'SHARDS_RESULT': '${{ needs.tui-ci.result }}'}`
module: tests/test_suite_hygiene.py

_job_field
req: R-TST.222
in: list[str] job_lines; str field
out: str | None value
func: reads a 4-space-indented job-level YAML `field:` value from `job_lines` (stripping trailing inline `#` comment outside quotes via `_strip_yaml_comment`), returns `None` when absent, and fails closed with `AssertionError` on duplicate 4-space keys (E5 F-10)
examples: (T-9) `    name: tui-ci done` -> `'tui-ci done'`; `    permissions: {}` -> `'{}'`; duplicate `permissions:` -> AssertionError
module: tests/test_suite_hygiene.py

_job_needs
req: R-TST.222
in: list[str] job_lines
out: list[str] needs
func: reads job ids from a 4-space-indented `needs:` field supporting YAML flow list `[a, b]`, block sequence `- a` (including `needs: # comment`), and single scalar `needs: a` (stripping quotes and inline `#` comments outside quotes, refusing duplicate `needs:` keys; E5 F-10)
examples: (T-10) `    needs: [tui-ci, tui-ci-heavy]` -> `['tui-ci', 'tui-ci-heavy']`; scalar `    needs: tui-ci` -> `['tui-ci']`; `    needs: # upstream` + `- tui-ci` -> `['tui-ci']`
module: tests/test_suite_hygiene.py

_fan_in_job
req: R-TST.222, R-TST.223
in: None
out: list[str] job_lines
func: parses `.github/workflows/tui-ci.yml` via `_workflow_jobs` and returns the `tui-ci-done` job lines, failing with an assertion when absent
examples: (T-11) workflow with `tui-ci-done` -> job lines; base `bca4d2fde` without `tui-ci-done` -> AssertionError
module: tests/test_suite_hygiene.py

test_r_tst_222_fan_in_job_displays_the_one_required_check
req: R-TST.222
in: None
out: None
func: asserts `_job_field(_fan_in_job(), "name") == "tui-ci done"`, `permissions == "{}"`, `runs-on == "ubuntu-latest"`, `timeout-minutes == "5"`, and job-level `continue-on-error is None`
examples: (T-12) `tui-ci-done` job with all 5 fields -> passes; mutant renaming display name or adding `continue-on-error: true` -> fails
module: tests/test_suite_hygiene.py

test_r_tst_222_fan_in_needs_the_shards_and_the_heavy_job
req: R-TST.222
in: None
out: None
func: asserts `_job_needs(_fan_in_job()) == ["tui-ci", "tui-ci-heavy"]` and verifies `_job_needs` parses scalar `needs: tui-ci` and block-list forms
examples: (T-13) `needs: [tui-ci, tui-ci-heavy]` -> passes; mutant dropping `tui-ci-heavy` (scalar `needs: tui-ci`) -> fails
module: tests/test_suite_hygiene.py

test_r_tst_222_fan_in_runs_always
req: R-TST.222
in: None
out: None
func: asserts `_job_field(_fan_in_job(), "if") == "always()"`
examples: (T-14) `if: always()` -> passes; mutant removing `if: always()` -> fails
module: tests/test_suite_hygiene.py

test_r_tst_222_fan_in_has_one_shell_step_without_checkout_or_tests
req: R-TST.222
in: None
out: None
func: asserts `_fan_in_job()` has 1 step with `uses` None, `if` None, `continue-on-error` None, `shell` in `(None, "bash")`, `env` equal to `{"SHARDS_RESULT": "${{ needs.tui-ci.result }}", "HEAVY_RESULT": "${{ needs.tui-ci-heavy.result }}"}`, non-empty `run` matching no `_PYTEST_RUN` and containing no `${{`; also verifies `run: |-` planted injection is caught by `_script_injections` (E3 F-3)
examples: (T-15) compliant single bash step -> passes; mutant adding step `if: false`, step `continue-on-error: true`, checkout, pytest, or `${{` in `run` -> fails
module: tests/test_suite_hygiene.py

test_r_tst_223_fan_in_gate_refuses_a_non_green_shard_and_accepts_a_skipped_heavy
req: R-TST.223
in: None
out: None
func: extracts the `tui-ci-done` step `run:` script and executes it unmodified under `bash --noprofile --norc -eo pipefail -c` with a minimal scrubbed `env` (`PATH`, plus `SHARDS_RESULT`/`HEAVY_RESULT` when set, no `BASH_ENV`) over all 28 pairs (5x5 Cartesian product of `success`, `failure`, `cancelled`, `skipped`, `""` plus `(None, "success")`, `("success", None)`, `(None, "skipped")`); asserts exit 0 iff `(shards, heavy) in {("success", "success"), ("success", "skipped")}` and non-zero on all 26 other pairs
examples: (T-16) 2 green pairs exit 0 and 26 non-green pairs (including `(failure, skipped)`) exit non-zero -> passes; bash precedence mutant fails on `(failure, skipped)`
module: tests/test_suite_hygiene.py

test_r_pe_bench_95_1_a_decode_that_ends_inside_the_grace_never_paints_the_cue
req: R-PE-BENCH.95
in: Path tmp_path; Path defc_dir; MonkeyPatch monkeypatch
out: None
func: changes `threading.Timer(0.15, gate.release)` to `threading.Timer(0.12, gate.release)` and updates its docstring to state `0.12 s` (past the first `0.1 s` cue tick, leaving `80 ms` hand-off slack inside the `0.2 s` grace); walks away to `DISPLAY` and calls `gc.collect()` before arming `Stamps`, `gate.hold.add(MAP)`, and the `_compositor_refresh` hook and walking to `MAP` so cold-checkout Gen-2 GC pauses cannot land inside the `0.2 s` grace; keeps `@pytest.mark.serial_timing`, `report_margin(..., GRACE_S)`, and every paint assertion unchanged (E5 F-11)
examples: (T-17) 5 consecutive serial runs -> all 5 complete in `< 0.2 s` with 0 busy paints; negative control `BUSY_GRACE_S = 0` -> fails on `cue painted ... after the ask`
module: tests/test_b103_inc9b_w.py

claude_md_ci_paragraph
req: R-TST.222, R-TST.223
in: str ci_paragraph
out: str updated_ci_paragraph
func: extends the single CI paragraph in `CLAUDE.md` (line 46) with one sentence noting the `tui-ci done` fan-in job (`tui-ci-done`), keeping `main`, `main-tui`, `-m "not serial_timing"`, `-m serial_timing`, and zero `.py:<line>` / size claims (`test_b101_doc_hygiene.py`)
examples: (T-18) `CLAUDE.md` line 46 names `tui-ci done`, passes `test_b101_doc_hygiene.py` (`doc_dev_3_1`, `5_1`, `6_1`)
module: CLAUDE.md
