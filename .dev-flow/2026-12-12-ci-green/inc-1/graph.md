# CI-green inc-1 graph

## Nodes

parse_shard_setting
req: R-TST.206, R-TST.207
in: str | None raw
out: tuple[int, int] | None shard
func: reads the shard setting; gives None when the variable is absent; gives (index, count) when the value fully matches two ASCII decimal integers `[0-9]+/[0-9]+` with 0 <= index < count <= 64, is at most 16 characters and holds no control character; otherwise raises a usage error whose text ends with the setting as a quoted, escaped Python literal
examples: (T-1) raw `None` -> shard `None`; (T-2) raw `"2/4"` -> shard `(2, 4)`; (T-3) raw `"4/4"` -> raises UsageError "S19_TEST_SHARD must be <index>/<count> with 0 <= index < count <= 64, got '4/4'"; (T-4) raw `"1/4\n"` -> raises UsageError ending "got '1/4\\n'"; (T-4b) raw `""` -> raises UsageError ending "got ''"; (T-4c) raw `"١/4"` -> raises UsageError
module: tests/support/shard.py

select_shard
req: R-TST.205, R-TST.206, R-TST.210
in: list[str] nodeids; tuple[int, int] | None shard; bool own_session
out: list[bool] keep
func: keeps every test when there is no shard or the session is not the repository's own; otherwise keeps a test when CRC-32 of its UTF-8 test id modulo count equals index
examples: (T-5) nodeids `["a::t1", "a::t2", "b::t3"]`, shard `None`, own_session True -> keep `[True, True, True]`; (T-6) the real collection, shard `(i, 4)` for i in 0..3, own_session True -> each id kept by exactly one i, and the ids equal across two collections under PYTHONHASHSEED 1 and 2; (T-6b) nodeids `["x::a", "x::b"]`, shard `(0, 4)`, own_session False -> keep `[True, True]`
module: tests/support/shard.py

pytest_configure
req: R-TST.207, R-TST.210
in: pytest.Config config
out: None
func: in the controller and in each worker, parses S19_TEST_SHARD once and stores the shard and whether config.rootpath is the repository root on the config; a refused value raises the usage error before any worker starts
examples: (T-8) S19_TEST_SHARD `"a/4"` with `-n 2` -> exit code 4, the refusal text on stderr, no INTERNALERROR, 0 tests run
module: tests/conftest.py

pytest_collection_modifyitems
req: R-TST.205, R-TST.206, R-TST.210
in: pytest.Config config; list[pytest.Item] items
out: None
func: keeps the items select_shard keeps, in place, and reports the others through the deselected hook
examples: (T-7) S19_TEST_SHARD `"0/2"` on a 4-test pytester suite whose rootdir is the pytester directory -> all 4 run (not the repository's session); (T-7b) S19_TEST_SHARD `"1/4"` in a subprocess collect-only of the repository -> exactly the ids whose CRC-32 modulo 4 is 1
module: tests/conftest.py

pytest_report_header
req: R-TST.212
in: pytest.Config config
out: str | None header
func: gives the line `S19_TEST_SHARD: <index>/<count>` when a valid shard is set in the repository's own session, else None
examples: (T-12) shard `(2, 4)` -> header `"S19_TEST_SHARD: 2/4"`; (T-13) shard `None` -> header None
module: tests/conftest.py

tui_ci_job
req: R-TST.10, R-TST.11, R-TST.12, R-TST.15, R-TST.16, R-TST.18, R-TST.204, R-TST.208, R-TST.209, R-TST.211
in: str event; int shard
out: list[str] steps
func: the tui-ci job as a matrix over shard 0..3 with fail-fast false and a 300-minute limit; after install it runs `python -m compileall -q -f s19_app tests`, then lane 1 (120 min) and the serial lane (45 min, `!cancelled()` and install success), both with S19_TEST_SHARD `<shard>/4` in env
examples: (T-9) event `push`, shard `0` -> steps `[install, compile, "pytest -v -rs -n auto -m \"not serial_timing\"", "pytest -q -rs -m \"serial_timing and not slow\""]`; (T-10) event `pull_request`, shard `3` -> steps `[install, compile, "pytest -v -rs -n auto -m \"not slow and not serial_timing\"", "pytest -q -rs -m \"serial_timing and not slow\""]`
module: .github/workflows/tui-ci.yml

tui_ci_heavy_job
req: R-TST.208
in: str event
out: list[str] steps
func: the push-only heavy job; its setup steps, the compile step included, equal those of tui-ci, then it runs the slow timing arms unsharded
examples: (T-11) event `push` -> steps `[install, compile, "pytest -q -rs -m \"slow and serial_timing\""]`
module: .github/workflows/tui-ci.yml

pytest_testpaths
req: R-TST.213
in: str cwd
out: list[str] collected
func: the `testpaths = ["tests"]` setting of `[tool.pytest.ini_options]`; a bare pytest from the root collects only under tests/
examples: (T-14) cwd repo root, a gitignored `prototypes/x/tests/conftest.py` present -> collect-only exit 0 and every id starts with `tests/`
module: pyproject.toml
