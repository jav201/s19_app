# Requirements, CI-green batch, increment 1 (CI gate)

## User stories

**US-1.** As an operator, I want every push to `main` to end with a CI verdict inside the time limits, so that a red run means a defect and not a timeout.

**US-2.** As an operator, I want CI to catch code that does not run on the supported Python before merge, and to give the same verdict on any machine, so that agent batches cannot merge a broken tree unnoticed.

## Scope

- In: the `tui-ci` job of `.github/workflows/tui-ci.yml` (shard matrix, lane limits, the Python 3.11 compile step), the `tui-ci-heavy` setup steps (kept equal to `tui-ci`'s), the test-shard selection read by the test session, the workflow guards in `tests/test_suite_hygiene.py`, the canon rows R-TST.10 to R-TST.18.
- In (no requirement, evidence only): regenerating the two stale snapshot cells `patch-comfortable-80x24` and `patch-comfortable-120x30` in the canonical snapshot-regen workflow; committing the rescued `.dev-flow/2026-11-18-a2l-load-performance/05-postmortem.md`.
- Out: any product source; the snapshot job's advisory status; branch protection on `main` (a repository setting, raised to the operator at batch end).

## Requirements

Amended rows keep their canon ids; the Before text is in `03-rulings.md`.

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TST.10 | When a pull request runs the CI workflow, the system shall run `pytest -v -rs -n auto -m "not slow and not serial_timing"` in each of the 4 shard jobs of `tui-ci` and `pytest -q -rs -m "serial_timing and not slow"` in shard job 0 only. [US-1] | 2/2 lane commands with their shard conditions | a mutant that drops the shard-0 condition from the pull-request serial lane |
| R-TST.11 | When a push runs the CI workflow, the system shall run `pytest -v -rs -n auto -m "not serial_timing"` in each of the 4 shard jobs of `tui-ci` and `pytest -q -rs -m "serial_timing and not slow"` in shard job 0 only. [US-1] | 2/2 lane commands with their shard conditions | a mutant that drops the shard-0 condition from the push serial lane |
| R-TST.12 | If lane 1 of shard job 0 fails or reaches its time limit, then the system shall still run the serial lane of that job and mark the job failed. [US-1] | 2/2 serial-lane conditions read `!cancelled()` and the install outcome | a mutant that gates the serial lane on lane 1 success |
| R-TST.17 — Withdrawn | Merged into R-TST.12. [US-1] | n/a | n/a |
| R-TST.15 | The system shall stop lane 1 of each `tui-ci` shard job after 120 minutes on a push and after 120 minutes on a pull request. [US-1] | 2/2 limits equal 120 | a mutant that sets the push limit back to 220 |
| R-TST.16 | The system shall stop each `tui-ci` shard job after 300 minutes. [US-1] | 1/1 job limit equals 300 and install plus lane 1 plus serial lane fits in it | a mutant that sets the job limit to 150 |
| R-TST.18 | The system shall install pytest-xdist 3.8.0 in each `tui-ci` shard job. [US-1] | 1/1 install line present | a mutant that removes the pin |
| R-TST.204 | The system shall run the `tui-ci` job as exactly 4 shard jobs, with shard indices 0, 1, 2 and 3, with fail-fast disabled. [US-1] | 2/2 settings: matrix [0, 1, 2, 3] and fail-fast false | a mutant that removes shard 3 from the matrix |
| R-TST.205 | While a test session runs with the shard setting `<index>/<count>`, the system shall run exactly the collected tests whose CRC-32 of the test id, modulo `<count>`, equals `<index>`. [US-1] | 2/2 properties over the real collection at count 4: the 4 selections are pairwise disjoint, and their union is the whole collection | a mutant that compares with `<=` instead of `==` |
| R-TST.206 | While a test session runs with no shard setting, the system shall run every collected test. [US-1] | 3/3 tests of a synthetic suite selected | a mutant that defaults the count to 2 |
| R-TST.207 | If the shard setting is not two decimal integers `<index>/<count>` with 0 <= index < count <= 64, is longer than 16 characters or holds a control character, then the system shall stop the session before any test runs with the text `S19_TEST_SHARD must be <index>/<count> with 0 <= index < count <= 64, got <value>`. [US-1] | 7/7 hostile values refused with the exact text (`4/4`, `-1/4`, `a/4`, `1/0`, `1/65`, a 17-character value, `1/4` followed by a newline) | a mutant that accepts an index equal to the count |
| R-TST.208 | When a `tui-ci` shard job or the `tui-ci-heavy` job has installed its dependencies, the system shall byte-compile every Python file under `s19_app` and `tests` with the job's Python 3.11 interpreter and fail the job on any syntax error before lane 1 starts. [US-2] | 3/3 checks: the compile step precedes lane 1 in `tui-ci`, precedes the heavy lane in `tui-ci-heavy`, and fails on a planted PEP 701 f-string under Python 3.11 | a mutant that removes the compile step from `tui-ci` |
| R-TST.209 | When a `tui-ci` shard job runs lane 1, the system shall give that lane the shard setting `<matrix index>/4` through the environment, never through the run line. [US-1, US-2] | 2/2 lane-1 steps carry `S19_TEST_SHARD` in `env` and no `${{` in `run` | a mutant that removes the env entry from the push lane 1 |

## Slice

| Function | File | Requirements |
|---|---|---|
| tui-ci job (matrix, lanes, limits, compile step) | .github/workflows/tui-ci.yml | R-TST.10, R-TST.11, R-TST.12, R-TST.15, R-TST.16, R-TST.18, R-TST.204, R-TST.208, R-TST.209 |
| tui-ci-heavy setup steps | .github/workflows/tui-ci.yml | R-TST.208 |
| pytest_collection_modifyitems shard hook | tests/conftest.py | R-TST.205, R-TST.206, R-TST.207 |
| parse_shard_setting, select_shard | tests/support/shard.py | R-TST.205, R-TST.206, R-TST.207 |
