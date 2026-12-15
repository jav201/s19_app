# Validation, increment 4

## Verdict

PASS

All six requirements (`R-PE-V2.36` through `R-PE-V2.41`) and all six test cases in `02-test-cases-bench-ux.md` pass with zero gaps: pure C-7 `parse_2d_paste` and `apply_2d_paste` in `definition_bench.py` support rectangular TSV, CSV, spaced hex bytes, and `0x` logical words across `VAL_BLK`, `CURVE`, `ROW_DIR` and `COLUMN_DIR` `MAP`s with lossless canonical `a2l_definition` decoding (`LINEAR`, `RAT_FUNC`, `BIT_MASK`, `TAB_INTP`, `TAB_VERB`, bit-exact `FLOAT64_IEEE`) and single-step undo; fail-closed refusal covers empty, `>65535` char (strictly below `_CLIPBOARD_CAP_CHARS = 65536` across every paste ingress), `>4096` cell, ragged, selection-mismatch, grid-overflow, non-finite `FLOAT16`/`32`/`64`, unmatched `TAB_VERB`, non-ASCII, and control/surrogate inputs with zero cell mutations; direct spreadsheet typing (`0-9`, `-`, `.`, `+`) preserves the first digit, arrow/shift-arrow commit-and-step validates numeric input fail-closed, 1-key `i`/`m` executes over edited cells in one keypress, real-key `Pilot` `J-Bench` completes in 16 keys to stage and 17 keys to Apply (0 Tabs), and `CappedTextArea` `BenchPasteModal` fits unclipped with 0 overlap at `80x24` and `118x34`, 0 new raw hex literals, and 0 forbidden CSS tokens.

## Runs

- RED on base before implementation (6/6 failed): `evidence/red-inc4.txt`
- GREEN inc-4 four-base, workbench, and clipboard/import census suite after E5 fixes (56 passed): `evidence/green-inc4.txt`
- Full E4 `suite_runner.py` suite after E5 fixes (151 passed across 12 test modules including `test_patch_four_base.py`, `test_patch_v2_workbench.py`, `test_b103_inc9_w_keys.py`, `test_b103_inc9_b_tools.py`, `test_b103_inc9_w_stage.py`, `test_b103_clipboard_core.py`, `test_import_census.py`, `test_batch_d_inc2_hardening.py`, `test_b97_patch_editor.py`, and `test_b97_chips_help.py`): `stages/E4-inc-4.json`
- Clean post-E5-fix mutant battery (6/6 killed, 100 percent): `evidence/mutants.txt`
- Repository `compileall`, `tui_lint.py --strict` on all 4 touched files (`0 error(s), 0 warning(s)` PASS), `BenchPasteModal` visual compositor audit at `80x24` and `118x34` (0 OOB, 0 overlap), and full law-guard plus shipped bench regression battery (350 passed plus post-fix law-guard pass): `evidence/e5-guards.txt`

## Mutant score

6/6 killed (100 percent) across `R-PE-V2.36`, `R-PE-V2.37`, `R-PE-V2.38`, `R-PE-V2.39`, `R-PE-V2.40`, and `R-PE-V2.41`.

## Review verdicts

PASS, zero open findings.

- E3 independent design and security review: 11 findings (`F-1` through `F-11`: 5 BLOCKER, 4 MAJOR, 2 MINOR), all ruled `fixed` in `03-rulings.md` and folded into `01-requirements.md`, `graph.md`, and E4 implementation.
- E5 independent code and security review: 6 findings (`F-12` through `F-17`: 1 BLOCKER, 2 MAJOR, 3 MINOR), all ruled `fixed` in `03-rulings.md` and verified fixed with 56/56 `green-inc4` pass, 151/151 `suite_runner` pass, 6/6 clean mutant kills, `tui_lint --strict` 0 errors/0 warnings, and all 6 cases strengthened to full.

## Not run

- Unrelated full-repository test suites outside `suite.json` and the repository law-guard modules: deferred to batch end (`END`).
- Live desktop OS clipboard binaries (`wl-paste`, `xclip`, `xsel`, Win32) outside headless Textual 8.2.8 `Pilot`: headless environment only.
