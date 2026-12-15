# Requirements, CI-green batch, increment 1 (CI gate)

## User stories

**US-1.** As an operator, I want every push to `main` to end with a CI verdict inside the time limits, so that a red run means a defect and not a timeout.

**US-2.** As an operator, I want CI to catch code that does not run on the supported Python before merge, and to give the same verdict on any machine, so that agent batches cannot merge a broken tree unnoticed.

## Scope

- In: the `tui-ci` job of `.github/workflows/tui-ci.yml` (shard matrix, lane limits, the Python 3.11 compile step), the `tui-ci-heavy` setup steps (kept equal to `tui-ci`'s), the test-shard selection read by the test session, the workflow guards in `tests/test_suite_hygiene.py`, the canon rows R-TST.10 to R-TST.18.
- In (no requirement, evidence only): regenerating the two stale snapshot cells `patch-comfortable-80x24` and `patch-comfortable-120x30` in the canonical snapshot-regen workflow; committing the rescued `.dev-flow/2026-11-18-a2l-load-performance/05-postmortem.md`.
- In (E3 F-11): the CI paragraph of `CLAUDE.md`.
- Out: any product source; the snapshot job's advisory status; branch protection on `main` (a repository setting, raised to the operator at batch end).

## Requirements

Amended rows keep their canon ids; the Before text is in `03-rulings.md`.

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TST.10 | When a pull request runs the CI workflow, the system shall run `pytest -v -rs -n auto -m "not slow and not serial_timing"` and then `pytest -q -rs -m "serial_timing and not slow"` in each of the 4 shard jobs of `tui-ci`. [US-1] | 2/2 pull-request lane commands in order | a mutant that removes the pull-request serial lane |
| R-TST.11 | When a push runs the CI workflow, the system shall run `pytest -v -rs -n auto -m "not serial_timing"` and then `pytest -q -rs -m "serial_timing and not slow"` in each of the 4 shard jobs of `tui-ci`. [US-1] | 2/2 push lane commands in order | a mutant that removes the push serial lane |
| R-TST.12 | If lane 1 of a `tui-ci` shard job fails or reaches its time limit, then the system shall still run the serial lane of that shard job and mark the job failed. [US-1] | 2/2 serial-lane conditions read `!cancelled()` and the install outcome | a mutant that gates the serial lane on lane 1 success |
| R-TST.17 — Withdrawn | Merged into R-TST.12. [US-1] | n/a | n/a |
| R-TST.15 | The system shall stop lane 1 of each `tui-ci` shard job after 120 minutes on a push and after 120 minutes on a pull request. [US-1] | 2/2 limits equal 120 | a mutant that sets the push limit back to 220 |
| R-TST.211 | The system shall stop the serial lane of each `tui-ci` shard job after 45 minutes on a push and after 45 minutes on a pull request. [US-1] | 2/2 limits equal 45 | a mutant that sets the pull-request serial limit back to 30 |
| R-TST.16 | The system shall stop each `tui-ci` shard job after 300 minutes. [US-1] | 2/2 checks: the job limit equals 300, and install plus lane 1 plus the serial lane fits in it | a mutant that sets the job limit to 150 |
| R-TST.18 | The system shall install pytest-xdist 3.8.0 in each `tui-ci` shard job. [US-1] | 1/1 install line present | a mutant that removes the pin |
| R-TST.204 | The system shall run the `tui-ci` job as exactly 4 shard jobs, with shard indices 0, 1, 2 and 3 and fail-fast disabled. [US-1] | 2/2 settings: matrix [0, 1, 2, 3] and fail-fast false | a mutant that removes shard 3 from the matrix |
| R-TST.205 | While the repository's own test session runs with the shard setting `<index>/<count>`, the system shall run exactly the collected tests whose CRC-32 of the UTF-8 test id, modulo `<count>`, equals `<index>`. [US-1] | 2/2 properties: over the real collection at count 4 the 4 selections are pairwise disjoint and cover it, and two collections under different hash seeds give the same ids | a mutant that compares with `<=` instead of `==` |
| R-TST.206 | While a test session runs with no shard setting, the system shall run every collected test. [US-1] | 3/3 tests of a synthetic suite run | a mutant that defaults the count to 2 |
| R-TST.210 | While a test session whose root directory is not the repository root runs, the system shall run every collected test whatever valid shard setting it has. [US-1] | 2/2 tests of an inner session that loads the repository conftest run under the setting `0/4` | a mutant that removes the root check |
| R-TST.207 | If the shard setting is empty, longer than 16 characters, holds a control character, or is not two ASCII decimal integers `<index>/<count>` with 0 <= index < count <= 64, then the system shall stop the session before any test runs, with or without parallel workers, with the text `S19_TEST_SHARD must be <index>/<count> with 0 <= index < count <= 64, got <value>`, where `<value>` is the setting as a quoted, backslash-escaped Python string literal. [US-1] | 9/9 hostile values refused with the exact text under 2 workers: empty, `4/4`, `-1/4`, `a/4`, `1/0`, `1/65`, a 17-character value, `1/4` followed by a newline, an Arabic-Indic digit 1 before `/4` | a mutant that accepts an index equal to the count |
| R-TST.212 | While a test session runs with a valid shard setting, the system shall print the header line `S19_TEST_SHARD: <index>/<count>` before the first test result, with or without parallel workers. [US-1] | 2/2 runs show the header: serial and 2 workers | a mutant that removes the header line |
| R-TST.208 | When a `tui-ci` shard job or the `tui-ci-heavy` job has installed its dependencies, the system shall force-compile every Python file under `s19_app` and `tests` with the job's Python 3.11 interpreter and fail the job on any syntax error before its first test lane starts. [US-2] | 3/3 checks: the compile step precedes lane 1 in `tui-ci`, precedes the heavy lane in `tui-ci-heavy`, and on Python 3.11 fails on a planted PEP 701 f-string (reported as skipped on any other interpreter) | a mutant that removes the compile step from `tui-ci` |
| R-TST.209 | When a `tui-ci` shard job runs a test lane, the system shall give that lane the shard setting `<matrix index>/4` through the environment, never through the run line. [US-1, US-2] | 4/4 lane steps carry `S19_TEST_SHARD` in `env` and no `${{` in `run` | a mutant that removes the env entry from the push lane 1 |
| R-TST.213 | When pytest runs from the repository root with no path argument, the system shall collect tests only from the `tests` folder. [US-2] | 2/2 checks: a bare collect-only from the root exits 0 with a planted foreign `tests/conftest.py` under a gitignored folder, and every collected id starts with `tests/` | a mutant that removes the `testpaths` setting |

## Slice

| Function | File | Requirements |
|---|---|---|
| tui-ci job (matrix, lanes, limits, compile step) | .github/workflows/tui-ci.yml | R-TST.10, R-TST.11, R-TST.12, R-TST.15, R-TST.16, R-TST.18, R-TST.204, R-TST.208, R-TST.209, R-TST.211 |
| tui-ci-heavy setup steps | .github/workflows/tui-ci.yml | R-TST.208 |
| parse_shard_setting, select_shard | tests/support/shard.py | R-TST.205, R-TST.206, R-TST.207, R-TST.210 |
| pytest_configure, pytest_collection_modifyitems, pytest_report_header | tests/conftest.py | R-TST.205, R-TST.206, R-TST.207, R-TST.210, R-TST.212 |
| testpaths setting | pyproject.toml | R-TST.213 |
| CI paragraph (R-DOC-DEV.3, text only) | CLAUDE.md | R-TST.10, R-TST.11 |
