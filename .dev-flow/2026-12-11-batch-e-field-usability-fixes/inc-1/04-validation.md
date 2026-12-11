# Validation Record — Batch E Inc 1 (`US-BE-1`)

- **Increment:** `2026-12-11-batch-e-field-usability-fixes/inc-1`
- **Base commit:** `43ceaad80` (E1–E3 design commit on `feat/batch-e-field-usability-fixes`)
- **Runtime source files (`4/4`):** `s19_app/tui/screens.py`, `s19_app/tui/flow_screens.py`, `s19_app/tui/app/flow.py`, `s19_app/tui/styles.tcss` (append-only after line `5515`)
- **Test files:** `tests/test_batch_e_inc1_flow_usability.py` (new, 17 tests), `tests/test_batch_d_inc2_hardening.py` (named `R-E3-2` supersession), `tests/test_id_registry.py` (`423 -> 424`)

## Evidence
- **RED (`evidence/red.txt`):** `17 failed in 34.52s` on base `43ceaad80` (all 12 requirements `R-BE.1a`..`R-BE.5` failed RED).
- **GREEN (`evidence/green.txt`):** `17 passed in 66.17s` + `143 passed` across B102/F2/render/Batch-C/Batch-D/theme/deps/id_registry/engine_unchanged + `4 passed` across `test_b99_*` LoadFlowScreen click-then-OK tests + `2 passed` `test_no_private_tokens.py`.
- **Semantic Mutants (`evidence/mutants.txt`):** `12/12 KILLED, 0 SURVIVED`.
- **Static & Lint Gates:** `codewire_lint.py` `not read=0 nodes=6`; `tui_lint.py --strict s19_app/tui` `0 error(s), 0 warning(s)`; Python 3.11 AST clean (`0` PEP 701 hazards); `trace_check.py --stage E5` `0 gap(s)`.
- **Independent E5 Review (`3295769a`):** **PASS** (`0 BLOCKER`, `0 MAJOR`, `4 MINOR`, `10 PASS`; minors #1 and #3 folded before commit).
