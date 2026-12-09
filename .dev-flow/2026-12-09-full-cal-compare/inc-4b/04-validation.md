# Inc 4b Validation — Reports Hub Live Snapshot, CDFX Post-Export Handoffs & Batch Closeout

- **Batch:** `2026-12-09-full-cal-compare`
- **Increment:** `inc-4b`
- **Branch:** `feat/full-cal-compare` (base `main @ 62661e616`)
- **Source file budget:** `4/4` (`s19_app/tui/app/reports.py`, `s19_app/tui/screens_directionb/cdfx_import.py`, `s19_app/tui/app/patch.py`, `s19_app/tui/screens_directionb/full_cal_compare.py` visual column/border-title polish)

## Requirement Coverage Matrix

| Req ID | Story | Test Function | Status | Negative Control |
| --- | --- | --- | --- | --- |
| `R-FULL-CMP.23` | `US-FULL-CMP-3` | `tests/test_full_cal_closeout_handoffs.py::test_r_full_cmp_23_live_reports_hub_snapshot_receives_full_cal_result` | PASS | `M23` KILLED |
| `R-FULL-CMP.24` | `US-FULL-CMP-4` | `tests/test_full_cal_closeout_handoffs.py::test_r_full_cmp_24_cdfx_handoff_chips_and_close_button_crumb_sync` | PASS | `M24` KILLED |

## Verification Summary
- **TDD RED -> GREEN:** `2 failed` -> `2 passed` (`4.93s`).
- **Negative-Control Mutants (`M23`..`M24`):** `2/2 KILLED` (**`24/24` batch total KILLED**).
- **Full-Batch & Cross-Suite Regressions:** `60 passed` (`63.54s`) across all 5 new batch test files + CDFX Import TUI + Reports Hub TUI/Service + Top Menu + N1 Cutover + `test_id_registry.py` (`408`) + Hue Census + Magenta Hue Distance + B99 Write-Primitive Census.
- **Static Lint:** `tui_lint: 0 error(s), 0 warning(s)`.
- **Canon Fold:** All `24` requirements (`R-FULL-CMP.1`..`R-FULL-CMP.24`) and `4` user stories (`US-FULL-CMP-1`..`US-FULL-CMP-4`) folded into `REQUIREMENTS.md` (`S15.10e`, `0` strict-EARS offenders).
- **Evidence:** `.dev-flow/2026-12-09-full-cal-compare/inc-4b/evidence/inc4b-verification.txt`
- **Full-Batch Canon Trace Check:** `trace_check: 4 US, 24 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, CANON, 0 gap(s)`
- **Batch Review & Real VTE Evidence:** `.dev-flow/2026-12-09-full-cal-compare/batch-review.html` (3 live `1362×1058` GNOME VTE PNGs + live Option `H2` HTML dossier)
