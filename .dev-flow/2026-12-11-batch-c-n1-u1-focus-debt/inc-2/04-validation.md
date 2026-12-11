# Inc 2 Validation Record — Reconcile Shipped Variant B, Patch V2 & Flow F2 Test Expectations

- **Batch:** `2026-12-11-batch-c-n1-u1-focus-debt`
- **Increment:** `inc-2`
- **Branch / Base:** `feat/batch-c-n1-u1-focus-debt` (base `inc-1 @ f56f9999d`)
- **Verdict:** **PASS** (`0` open BLOCKER/MAJOR/MINOR; `7/7` semantic mutants KILLED; `trace_check` `0 gap(s)`)
- **Runtime Source Files Modified (`0/4`):** None (`s19_app/` byte-identical to Inc 1 `f56f9999d`)
- **Test & Tooling Files Modified (`8`):** `tests/b97_fixtures.py`, `tests/test_b101_inc11_acceptance.py`, `tests/test_b103_a2l_list_view.py`, `tests/test_b103_inc8_at.py`, `tests/test_b97_flow_builder.py`, `tests/test_b97_flow_execution.py`, `tests/test_batch_c_focus_and_css.py`, `tools/mutation_harness.py`

## Verification Runs & Evidence

| Stage | Scope | Result | Evidence |
|---|---|---|---|
| E4 GREEN + Guards | All 15 reconciled tests (`test_at_i11_7`, 9× `test_b103_a2l_list_view`, `test_at_b103_i8_7`, `test_tc_b97_51`, `test_at_b97_07`, 4× `test_tc_b97_23`), `test_batch_c_focus_and_css.py` (7), `test_id_registry.py` (12) | **`36 passed` (`3m25s`, `0` skipped)** | `evidence/e4-green.txt` |
| E4/E5 Mutant Battery | 7 semantic mutants (`M6a_tiny_summary_hide`, `M6b_tight_title_hide`, `M7_v2_scalar_verdict_blank`, `M8a_fx_vertical_scroll_drop`, `M8b_drop_report_kind_chip`, `M9_mutation_harness_pep701`, plus `M8c_tc_b97_51_drop_report_chip` closing `E5-M1`) in isolated `git clone --shared` copy with `python -B` / `PYTHONDONTWRITEBYTECODE=1` | **`7/7 KILLED, 0 SURVIVED`** | `evidence/e4-mutants.txt` |
| E5 Corrective Recheck | `test_tc_b97_51_keyboard_order_keys_and_chip_states`, `test_at_b97_07_each_kind_its_inputs_and_an_ext_step_card`, `test_at_b103_i8_7_refused_formula_stages_nothing`, `test_r_bc_9_tools_and_inc2_tests_py311_clean` | **`4 passed` (`46.67s`, `0` skipped)** | `evidence/e5-recheck.txt` |

## Independent Reviews
- **E5 Code & Security Review (`8428c7d2-b1d3-4f64-a061-fdd953777a15`):** Initial `NO-GO (0 BLOCKER, 1 MAJOR, 3 MINOR, 7 PASS)` → closed `E5-M1` (pinned `len(KIND_CHIPS) == 8` and `len(keyed) == 16` in `test_tc_b97_51`, verified by `M8c` KILLED), `E5-m1` (`is_displayed(#v2_verdict)` guard in `test_at_b103_i8_7`), `E5-m2` (scope list in `01-requirements.md`), and `E5-m3` (3 stale docstrings) → **Final Verdict: `PASS (0 BLOCKER, 0 MAJOR, 0 MINOR)`**.

## Not Run in Inc 2
- Full 11,056-test regression suite (reserved for Batch C E6 closeout & GitHub Actions `tui-ci.yml`).
- GNOME VTE PNG captures (`0` runtime source or stylesheet edits in Inc 2).

## Trace Check (`trace_check.py`)

```text
# Inc 2 (--req inc-2/01-requirements.md --base f56f9999d)
trace_check: 1 US, 4 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)

# Full Batch C (--req inc-*/01-requirements.md --base main)
trace_check: 3 US, 10 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)

# Strict TUI Lint
tui_lint: 0 error(s), 0 warning(s)
```
