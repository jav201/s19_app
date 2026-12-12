# Validation Record — Batch E Inc 2 (`US-BE-2`)

- **Increment:** `2026-12-11-batch-e-field-usability-fixes/inc-2`
- **Base commit:** `e26965a82` (E1–E3 design commit on `feat/batch-e-field-usability-fixes`)
- **Runtime source files (`4/4`):** `s19_app/tui/patch_four_base.py`, `s19_app/tui/definition_bench.py`, `s19_app/tui/screens_directionb/patch_editor/sheet.py`, `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`
- **Test files:** `tests/test_batch_e_inc2_patch_multibyte.py` (new, 5 tests), `tests/test_b103_inc9_b_tools.py` & `tests/test_b103_inc9_w_stage.py` (named `R-E3-1` supersession of `P-054 F-2` cross-cell replace), `tests/test_id_registry.py` (`424 -> 425`)

## Evidence
- **RED (`evidence/red.txt`):** `4 failed, 1 passed in 1.40s` on base `e26965a82` (all 4 behavioral requirements `R-BE.6a`, `R-BE.6b`, `R-BE.7a`, `R-BE.7b` failed RED).
- **GREEN (`evidence/green.txt`):** `5 passed` on `test_batch_e_inc2_patch_multibyte.py` + `94 passed` targeted V2/bench/hardening/id_registry + `232 passed` across 14-suite full bench/layout/hygiene/hardening run (only 5 pre-existing Tier-2 V1-column failures unrelated to Inc 2).
- **Semantic Mutants (`evidence/mutants.txt`):** `10/10 KILLED, 0 SURVIVED`.
- **Static & Lint Gates:** `codewire_lint.py` `not read=0 nodes=4`; `tui_lint.py --strict s19_app/tui` `0 error(s), 0 warning(s)`; C-7 purity (`0` textual imports, `0` `#RRGGBB` in `patch_four_base.py`); single consistent EOL per file; Python 3.11 AST clean (`0` PEP 701 hazards); `trace_check.py --stage E5` `0 gap(s)`.
- **Independent E5 Review (`3f575893`):** Surfaced 1 MAJOR (`M-1`: non-finite `Phys` / `_pack_scalar` `math.isfinite` guard) + 4 minors (`m-1`..`m-4`) -> **ALL fixed and re-verified green** (`M-1` non-finite tests + `80×24` scroll + `job` clear on empty edit + `set_document`/`action_tool` dirty reset + `_v2_force_sync` on async decode completion).
