# Code-Wire extractor report

- Marks found: 13
- Graph nodes parsed: 15
- Real calls between marked nodes: 0
- Findings: 18 (16 drift, 2 info)
- Ambiguous call resolutions (a name matched several defs): 61
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 2 |
| Parameter unannotated in code (cannot compare) | 8 |
| Output type mismatch | 3 |
| Return unannotated in code (cannot compare) | 3 |
| Info: graph names the bare container only (loose match) | 2 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|

## Graph node without mark (no code yet)

- `.github/workflows/tui-ci.yml` — `tui_ci_done_job`
- `CLAUDE.md` — `claude_md_ci_paragraph`

## Parameter unannotated in code (cannot compare)

- `tests/test_suite_hygiene.py:704` — `job_lines` has no annotation (graph: `list[str]`)
- `tests/test_suite_hygiene.py:738` — `step` has no annotation (graph: `list[str]`)
- `tests/test_suite_hygiene.py:878` — `step` has no annotation (graph: `list[str]`)
- `tests/test_suite_hygiene.py:1412` — `job_lines` has no annotation (graph: `list[str]`)
- `tests/test_suite_hygiene.py:1426` — `job_lines` has no annotation (graph: `list[str]`)
- `tests/test_b103_inc9b_w.py:322` — `tmp_path` has no annotation (graph: `Path`)
- `tests/test_b103_inc9b_w.py:322` — `defc_dir` has no annotation (graph: `Path`)
- `tests/test_b103_inc9b_w.py:322` — `monkeypatch` has no annotation (graph: `MonkeyPatch`)

## Output type mismatch

- `tests/test_suite_hygiene.py:704` — graph `list[list[str]]` vs code `list`
- `tests/test_suite_hygiene.py:1426` — graph `list[str]` vs code `list`
- `tests/test_suite_hygiene.py:1456` — graph `list[str]` vs code `list`

## Return unannotated in code (cannot compare)

- `tests/test_suite_hygiene.py:738` — graph `str | None`, no return annotation
- `tests/test_suite_hygiene.py:1412` — graph `str | None`, no return annotation
- `tests/test_b103_inc9b_w.py:322` — graph `None`, no return annotation

## Info: graph names the bare container only (loose match)

- `tests/test_suite_hygiene.py:684` — output: graph `dict[str, list[str]]` vs code `dict`
- `tests/test_suite_hygiene.py:878` — output: graph `dict[str, str]` vs code `dict`
