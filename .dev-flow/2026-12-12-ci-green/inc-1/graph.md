# CI-green inc-1 graph

## Nodes

parse_shard_setting
req: R-TST.206, R-TST.207
in: str | None raw
out: tuple[int, int] | None shard
func: reads the shard setting; gives None when it is absent or empty, the pair (index, count) when it is two decimal integers with 0 <= index < count <= 64 and at most 16 characters with no control character, and otherwise raises a usage error carrying the exact refusal text
examples: (T-1) raw `None` -> shard `None`; (T-2) raw `"2/4"` -> shard `(2, 4)`; (T-3) raw `"4/4"` -> raises UsageError "S19_TEST_SHARD must be <index>/<count> with 0 <= index < count <= 64, got 4/4"; (T-4) raw `"1/4\n"` -> raises UsageError with the value shown escaped
module: tests/support/shard.py

select_shard
req: R-TST.205, R-TST.206
in: list[str] nodeids; tuple[int, int] | None shard
out: list[bool] keep
func: keeps a test when there is no shard, or when CRC-32 of its UTF-8 test id modulo count equals index
examples: (T-5) nodeids `["a::t1", "a::t2", "b::t3"]`, shard `None` -> keep `[True, True, True]`; (T-6) every nodeid of the real collection with shard `(i, 4)` for i in 0..3 -> each nodeid kept by exactly one i
module: tests/support/shard.py

pytest_collection_modifyitems
req: R-TST.205, R-TST.206, R-TST.207
in: pytest.Config config; list[pytest.Item] items
out: None
func: reads S19_TEST_SHARD from the environment, keeps the selected items in place and reports the others through the deselected hook; a refused setting stops the session before any test runs
examples: (T-7) S19_TEST_SHARD `"0/2"` on a 4-test pytester suite -> the run reports exactly the tests whose CRC-32 is even as run and the rest as deselected; (T-8) S19_TEST_SHARD `"a/4"` -> exit code 4 (usage error) and the refusal text on stderr, 0 tests run
module: tests/conftest.py

tui_ci_job
req: R-TST.10, R-TST.11, R-TST.12, R-TST.15, R-TST.16, R-TST.18, R-TST.204, R-TST.208, R-TST.209
in: str event; int shard
out: list[str] steps
func: the tui-ci job as a matrix over shard 0..3 with fail-fast false and a 300-minute limit; after install it byte-compiles s19_app and tests on Python 3.11, then runs lane 1 with S19_TEST_SHARD shard/4 in env (120 min on both events) and, in shard 0 only, the serial lane with !cancelled() and the install outcome
examples: (T-9) event `push`, shard `0` -> steps `[install, compile, "pytest -v -rs -n auto -m \"not serial_timing\"", "pytest -q -rs -m \"serial_timing and not slow\""]`; (T-10) event `pull_request`, shard `3` -> steps `[install, compile, "pytest -v -rs -n auto -m \"not slow and not serial_timing\""]`
module: .github/workflows/tui-ci.yml

tui_ci_heavy_job
req: R-TST.208
in: str event
out: list[str] steps
func: the push-only heavy job; its setup steps, the compile step included, equal those of tui-ci, then it runs the slow timing arms
examples: (T-11) event `push` -> steps `[install, compile, "pytest -q -rs -m \"slow and serial_timing\""]`
module: .github/workflows/tui-ci.yml
