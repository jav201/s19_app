# Corrections, CI fan-in and 95/1 release batch end

No failures.

## E4 cold-checkout Gen-2 GC finding (resolved in increment 1)

- **Observation:** During E4 mutant baseline runs in a clean scratch copy without `tests/__pycache__/*pytest-*.pyc`, `test_r_pe_bench_95_1_a_decode_that_ends_inside_the_grace_never_paints_the_cue` took `0.215 s` to `0.252 s` (over the `0.200 s` grace) even at `0.12 s` timer release.
- **Cause:** `reselect(pilot, sheet, MAP, DISPLAY)` ran with `screen._compositor_refresh = hooked` already installed during the throwaway walk to `DISPLAY`. Each compositor refresh rendered strips twice, driving CPython's generation-2 GC counter to `9/10` right as `MAP`'s decode started; on a cold checkout where pytest AST rewriting left extra cyclic objects in generation 2, a `~90-95 ms` stop-the-world Gen-2 collection fired inside the `0.200 s` window.
- **Resolution (fixed before E4/E5 seal, tracked under E5 `F-11`):** In `tests/test_b103_inc9b_w.py`, walked to `DISPLAY` and called `gc.collect()` before arming `Stamps`, `gate.hold.add(MAP)`, and `_compositor_refresh = hooked` and walking to `MAP`. GC stays enabled during the decode, all paints from `asked` onward remain captured, 5/5 serial runs finish in `0.135 s` to `0.159 s / 0.200 s` (0 bounds under 20% margin), and the `BUSY_GRACE_S = 0.0` negative control is killed on the painted-cue assertion while finishing inside `0.200 s`.

## Canon fold

Two new rows folded into `REQUIREMENTS.md` S0.14b directly after `R-TST.221`:

- `R-TST.222` (Form `U`): `tui-ci` workflow fan-in job `tui-ci done` structure, permissions, timeout, unconditional execution, dependencies, and single ungated shell step with `env` bindings.
- `R-TST.223` (Form `If`): fail `tui-ci done` unless `tui-ci` concludes `success` and `tui-ci-heavy` concludes `success` or `skipped`.
- `R-PE-BENCH.95`: canonical text unchanged.

Verified with `tests/test_requirements_canon.py` (`11 passed`). Files: `REQUIREMENTS.md`.

## Batch extraction (`extract/diff-report.md`)

Code-Wire marking and extraction ran in a throwaway clone of `5567da5b3` against `inc-1/graph.md` (working tree never marked):

- Marks placed: `13` Python nodes (`0` missing defs); `15` graph nodes parsed; `0` parse failures.
- Findings: `18` (`16` drift, `2` info), all ruled accepted with no code change:
  - `2` non-Python modules (`.github/workflows/tui-ci.yml` `tui_ci_done_job`, `CLAUDE.md` `claude_md_ci_paragraph`) cannot carry Python `# node:` comments.
  - `8` unannotated parameters (`job_lines`, `step`, `tmp_path`, `defc_dir`, `monkeypatch`) and `3` unannotated returns match the existing style of `tests/test_suite_hygiene.py` and `tests/test_b103_inc9b_w.py`.
  - `3` bare `list` return annotations and `2` loose-match `dict` return annotations match existing helper signatures in `tests/test_suite_hygiene.py`.
