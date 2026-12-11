# Inc 1 Validation Record — Bench Worker Definition Release, Zero-Read Missing-Length Guard & Cache Spy Isolation

- **Batch:** `2026-12-11-batch-d-tier1-hardening`
- **Increment:** `inc-1`
- **Branch / Base:** `feat/batch-d-tier1-hardening` (base `main @ 81eb6c201`)
- **Verdict:** **PASS** (`0` open BLOCKER/MAJOR; `8/8` semantic mutants KILLED; `trace_check` `0 gap(s)`; `tui_lint --strict` `0E/0W`)
- **Runtime Source Files Modified (`2/4`):** `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`, `s19_app/tui/patch_four_base.py` (`s19_app/tui/styles.tcss` byte-unchanged from `81eb6c201`)

## Verification Runs & Evidence

| Stage | Scope | Result | Evidence |
|---|---|---|---|
| E4 RED (on base `38836cf9b`) | `test_batch_d_inc1_hardening.py` (4) + `test_b103_picker_model.py::test_r005` (5) before edits | `8 failed, 1 passed` (`14.81s`; 0 import errors) | `evidence/e4-red.txt` |
| E4 GREEN + Cross-Module + Guards | `test_batch_d_inc1_hardening.py` (4), `test_b103_picker_model.py::test_r005` (5), `test_patch_four_base.py` (13), sequential `test_p279_i1_definition_context.py::test_r_a2l_def_169_control_corpus_has_names` (1) → `test_p279_i1f_bench.py` (26) → `test_p279_i1_load_stage.py::test_r_a2l_refresh_068_2` (2), `test_p279_i3_cache_load.py::test_r_a2l_cache_048` (8), `test_id_registry.py` (12), `codewire_lint`, `tui_lint --strict` | **`71 passed` (`2m31s`, `0` skipped), `codewire_lint: not read=0 nodes=2`, `tui_lint: 0 error(s), 0 warning(s)`** | `evidence/e4-green.txt` |
| E4 Mutant Battery | 8 semantic mutants (`M1a_direct_def_to_worker`, `M1b_skip_unmount_box_clear`, `M1b_null_active_job_on_unmount`, `M2a_missing_len_reads_lead_trail`, `M2b_drop_positive_lead_read`, `M3a_skip_corpus_cache_clear`, `M3b_weaken_fs_spy_rel_false`, `M4_inject_textual_import_c7`) in isolated `git clone --shared` copy with `python -B` / `PYTHONDONTWRITEBYTECODE=1` | **`8/8 KILLED, 0 SURVIVED`** (`52s`) | `evidence/e4-mutants.txt` |

## Independent Reviews
- **E3 Design & Security Review (`d322a355-9f1c-4a75-84fa-56a66ad0d09c`):** Initial `NO-GO (1 BLOCKER, 4 MAJOR, 4 MINOR, 6 PASS)` → all 9 findings folded (`R-E3-1`..`R-E3-9`) into `E3-rulings.md`, `01-requirements.md`, `02-test-cases.md`, and `graph.md`.
- **E5 Code & Security Review (`876b5278-ffe0-44a6-aa76-3b6245517304`):** **Verdict: `PASS (0 BLOCKER, 0 MAJOR, 4 MINOR, 12 PASS)`** — unused `asyncio` import removed, `test_id_registry.py` added to `INC1_TEST_FILES`, and `R-BD.2a` bench wording tightened.

## Trace Check (`trace_check.py`)

```text
trace_check: 2 US, 7 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)
```
