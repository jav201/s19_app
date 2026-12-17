# Validation, increment 2

## Verdict

PASS

All seven requirements (`R-PE-V2.23` through `R-PE-V2.29`) and all seven test cases in `02-test-cases-pipeline.md` pass with zero gaps, direct focus landing on the active calibration target, verified real-key `J-Scalar` counts of 7 keys (0 Tabs) via Phys at both `118x34` and `80x24` and 10 keys (0 Tabs) via Hex at `118x34`, deterministic 4-stage lifecycle stepper with narrow non-colour-dependent glyphs, zero clipped or off-screen Commit Pipeline Bar controls at `80x24` and `118x34`, zero new raw hex literals, zero Textual purity violations, and zero open review findings.

## Runs

- RED on base before implementation (7/7 failed; 3 initial test-harness typos corrected and verified via the 7/7 mutation battery): `evidence/red-inc2.txt`
- GREEN inc-2 workbench and hardening suite after E5 fixes (26 passed across `test_patch_v2_workbench.py`, `test_batch_d_inc2_hardening.py`, `test_r_pe_114_allow_listed_patch_ids_have_one_builder`, and `test_tc_b97_04_no_unscoped_patch_rule_in_the_whole_stylesheet`): `evidence/green-inc2.txt`
- Full E4 `suite_runner.py` suite after E5 fixes (170 passed across 12 test modules including `test_tui_patch_card.py` C-7 AST purity, `test_b103_inc8_p_layout.py`, `test_b103_inc10_g1_panel.py`, `test_b103_inc10_g1_controls.py`, `test_tui_patch_layout.py`, `test_tui_patch_editor_b94.py`, `test_tui_patch_chips.py`, `test_batch_d_inc2_hardening.py`, `test_b97_patch_editor.py`, `test_b97_chips_help.py`, and `test_b97_width.py`): `stages/E4-inc-2.json`
- Clean post-E5-fix mutant battery (7/7 killed, 100 percent): `evidence/mutants.txt`
- Repository `compileall -q -f s19_app tests` (`rc=0`), `tui_lint.py` on all 4 touched files (`0 error(s), 0 warning(s)` PASS), Patch Editor runtime compositor audit at `118x34` and `80x24` (0 clipping, 0 dock overlap, post-Apply focus on `patch_saveback_confirm_button`), 404 repository law-guard tests passed plus 78 post-fix regression tests (`test_batch_d_inc2_hardening.py`, full `test_b97_patch_editor.py`, `test_no_private_tokens.py`, `test_engine_unchanged.py`, `test_id_registry.py`, `test_tui_patch_json.py`): `evidence/e5-guards.txt`

## Mutant score

7/7 killed (100 percent) across `R-PE-V2.23`, `R-PE-V2.24`, `R-PE-V2.25`, `R-PE-V2.26`, `R-PE-V2.27`, `R-PE-V2.28`, and `R-PE-V2.29`.

## Review verdicts

PASS, zero open findings.

- E3 independent design and security review: 10 findings (`F-1` through `F-10`: 4 BLOCKER, 3 MAJOR, 3 MINOR), all ruled `fixed` in `03-rulings.md` and folded into `01-requirements.md`, `graph.md`, and E4 implementation.
- E5 independent code and security review: 7 findings (`F-11` through `F-17`: 2 BLOCKER, 3 MAJOR, 2 MINOR), all ruled `fixed` in `03-rulings.md` and verified fixed with 170/170 `suite_runner` pass, 78/78 `test_b97_patch_editor` + `test_batch_d_inc2_hardening` + law-guard pass, 7/7 clean mutant kills, `tui_lint` 0 errors/0 warnings on all 4 files, and all 7 cases audited full.

## Not run

- Unrelated full-repository test suites outside `suite.json` and the 18 repository law-guard modules: deferred to batch end (`END`).
- Live physical TTY session outside headless Textual 8.2.8 `Pilot`: headless environment only.
