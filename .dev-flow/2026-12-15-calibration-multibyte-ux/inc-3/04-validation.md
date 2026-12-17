# Validation, increment 3

## Verdict

PASS

All six requirements (`R-PE-V2.30` through `R-PE-V2.35`) and all six test cases in `02-test-cases-raw-packer.md` pass with zero gaps: pure C-7 `patch_raw_packer.py` encodes all 6 payload kinds (`raw`, `u8`, `u16`, `u32`, `f32`, `utf8`) in LE/BE with canonical `0x` addresses, word hex, and 16-byte aligned `WAS`/`NOW` slices; fail-closed refusal covers all 6 hostile classes including 32-bit span overflow, `f32` overflow/non-finite patterns, control/surrogate UTF-8, and 256-byte cap; Adaptive Top Target eliminates the 52.9 percent dead sheet on S19-only sessions, preserves focus across automatic switcher transitions, clears manual override on A2L attach or image unload, achieves real-key `J-Raw` in 22 keypresses and 1 Tab at both `118x34` and `80x24`, refuses ambiguous duplicate-address overwrites fail-closed, fits unclipped with 0 overlap at `80x24` and `118x34`, and preserves `test_b100_focus.py`, `test_at_b99_05`, `R-PE.114`, and `TC-B97-32`.

## Runs

- RED on base before implementation (6/6 failed): `evidence/red-inc3.txt`
- GREEN inc-3 four-base and workbench suite after E5 fixes (46 passed across `test_patch_four_base.py` and `test_patch_v2_workbench.py`): `evidence/green-inc3.txt`
- Full E4 `suite_runner.py` suite after E5 fixes (142 passed across 12 test modules including `test_patch_four_base.py`, `test_patch_v2_workbench.py`, `test_b100_focus.py`, `test_b99_staging.py::test_at_b99_05_save_project_after_same_name_save_back`, `test_tui_patch_card.py`, `test_tui_patch_layout.py`, `test_tui_patch_chips.py`, `test_b103_inc8_p_layout.py`, `test_batch_d_inc2_hardening.py`, `test_b97_patch_editor.py`, `test_b97_chips_help.py`, and `test_b97_width.py`): `stages/E4-inc-3.json`
- Clean post-E5-fix mutant battery (6/6 killed, 100 percent): `evidence/mutants.txt`
- Repository `compileall`, `tui_lint.py --strict` on all 4 touched files (`0 error(s), 0 warning(s)` PASS), Patch Editor visual compositor audit at `80x24` and `118x34` (0 OOB, 0 HScroll, 0 overlap), and full law-guard battery (365 passed plus post-fix law-guard pass): `evidence/e5-guards.txt`

## Mutant score

6/6 killed (100 percent) across `R-PE-V2.30`, `R-PE-V2.31`, `R-PE-V2.32`, `R-PE-V2.33`, `R-PE-V2.34`, and `R-PE-V2.35`.

## Review verdicts

PASS, zero open findings.

- E3 independent design and security review: 8 findings (`F-1` through `F-8`: 4 BLOCKER, 3 MAJOR, 1 MINOR), all ruled `fixed` in `03-rulings.md` and folded into `01-requirements.md`, `graph.md`, and E4 implementation.
- E5 independent code and security review: 5 findings (`F-9` through `F-13`: 0 BLOCKER, 2 MAJOR, 3 MINOR), all ruled `fixed` in `03-rulings.md` and verified fixed with 46/46 `green-inc3` pass, 142/142 `suite_runner` pass, 6/6 clean mutant kills aligned to stated negative controls, `tui_lint --strict` 0 errors/0 warnings, and all 6 cases strengthened to full.

## Not run

- Unrelated full-repository test suites outside `suite.json` and the repository law-guard modules: deferred to batch end (`END`).
- Live physical TTY session outside headless Textual 8.2.8 `Pilot`: headless environment only.
