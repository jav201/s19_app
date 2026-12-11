# Inc 1 Validation Record — A2L Switch Landing Focus & Flow Builder CSS Isolation

- **Batch:** `2026-12-11-batch-c-n1-u1-focus-debt`
- **Increment:** `inc-1`
- **Branch / Base:** `feat/batch-c-n1-u1-focus-debt` (base `main @ ba22a9f6a`)
- **Verdict:** **PASS** (`0` open BLOCKER/MAJOR/MINOR; `12/12` semantic mutants KILLED; `trace_check` `0 gap(s)`)
- **Source Files Modified (`2/4`):** `s19_app/tui/app/core.py`, `s19_app/tui/app/navigation.py` (`s19_app/tui/styles.tcss` byte-unchanged from `ba22a9f6a`)

## Verification Runs & Evidence

| Stage | Scope | Result | Evidence |
|---|---|---|---|
| E4 RED (on base `c2a33d806`) | `tests/test_batch_c_focus_and_css.py` before source edits | `5 failed, 1 passed` (`14.30s`; 0 import errors) | `evidence/e4-red.txt` |
| E4 GREEN + Law Guards | `test_batch_c_focus_and_css.py` (6), unmodified `test_at_i11_5_curve_description_index_note_once` (1), `test_tc_b97_flow_css_shared_rules_byte_equal_and_section_scoped` (1), `test_b101_unload_focus.py` (6), `test_id_registry.py` (12), `test_u1_inc1_shell_chrome.py` (9), `test_u1_inc2_focus_chrome.py` (5), `test_u2_inc1_layout_contrast_map.py` (7), plus `tui_lint --strict s19_app/tui` | **`47 passed` (`6m26s`), `tui_lint: 0 error(s), 0 warning(s)`** | `evidence/e4-green.txt` |
| E5 Corrective Recheck | `test_batch_c_focus_and_css.py` (6), `test_tc_b97_flow_css_shared_rules_byte_equal_and_section_scoped` (1), `test_id_registry.py` (12), `codewire_lint.py` (`not read=0 nodes=2`), `tui_lint --strict s19_app/tui` | **`19 passed` (`22.59s`), `tui_lint: 0 error(s), 0 warning(s)`** | `evidence/e5-recheck.txt` |
| E4/E5 Mutant Battery | 12 semantic mutants (`M1a`, `M1b`, `M2`, `M3a`, `M3b`, `M4a`, `M4b`, `M4c_compound`, `M4c_prefix`, `M4c_hyphen`, `M5_py311`, `M5_self_attr`) in isolated `git clone --shared` copy with `python -B` / `PYTHONDONTWRITEBYTECODE=1` | **`12/12 KILLED, 0 SURVIVED`** (`30s`) | `evidence/e4-mutants.txt` |

## Independent Reviews
- **E3 Design & Security Review (`1187ee46-ad62-4352-8779-6369b1d98e04`):** Initial `NO-GO (1 BLOCKER, 4 MAJOR, 3 MINOR, 3 PASS)` → all 8 findings ruled and folded (`R-E3-1`..`R-E3-8`) into `E3-rulings.md`, `01-requirements.md`, `graph.md`, and `02-test-cases.md`.
- **E5 Code & Security Review (`da5c7419-8326-4292-a137-d5c6fd7e88ba`):** Initial `NO-GO (0 BLOCKER, 3 MAJOR, 5 MINOR)` → all 8 findings fixed and independently re-verified → **Final Verdict: `PASS (0 BLOCKER, 0 MAJOR, 0 MINOR)`**.

## Not Run in Inc 1
- Full 11,056-test regression suite (reserved for Batch C closeout after Inc 2 reconciles the remaining 15 Variant B / Patch V2 / Flow F2 test expectations).
- GNOME VTE PNG captures (Inc 1 makes zero visual theme/layout changes; only focus landing target and horizontal scroll-into-view on `#a2l_page_prev_button`).

## Trace Check (`trace_check.py`)

```text
trace_check: 2 US, 6 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)
```
