# Inc 3 Validation — Batch D Tier 1 Hardening (`B6` CI Portability + WinCI Timing + Workflow Concurrency)

- **Batch:** `2026-12-11-batch-d-tier1-hardening`
- **Increment:** `inc-3`
- **Branch:** `feat/batch-d-tier1-hardening`
- **Runtime Source Budget:** `0/4` (`git diff e0e7cc82f -- s19_app/` completely empty; `2` workflow files under `.github/workflows/` + `9` test files under `tests/`)
- **Independent E3 Review:** `ad98b903-a9a4-494a-98ff-51e25a7b029d` (`NO-GO: 2B/5M/4m/8P` -> all 11 rulings `R-E3-1`..`R-E3-11` folded prior to E4)
- **Independent E5 Review:** `48558e5c-9f5b-4b8f-a6bd-18494a4a06b1` (**`PASS`**: `0 BLOCKER`, `0 MAJOR`, `5 MINOR`, `12 PASS`; minor polish `m-1`..`m-4` folded and re-verified)

## Evidence Summary

| Gate | Command / Artifact | Result |
|---|---|---|
| E4 RED baseline | `.dev-flow/2026-12-11-batch-d-tier1-hardening/inc-3/evidence/e4-red.txt` | `4 failed, 12 passed` (`R-BD.9`, `R-BD.10`, `R-BD.11`, `test_tc607` `423 != 422`) |
| E4 GREEN suite | `.dev-flow/2026-12-11-batch-d-tier1-hardening/inc-3/evidence/e4-green.txt` + E5 independent runs | `273` + `24` (after `80×24` narrow-pane `#mac_records_list` `…` check adjustment) + `8/8` `test_suite_hygiene` workflow guards; E5 independent runs: `284` core/gate/privacy/registry + `33/33` U1/U2 + `8/8` simulated empty-`HOME` Linux CI + `85` `test_b103_clipboard_core` |
| Isolated Semantic Mutants | `.dev-flow/2026-12-11-batch-d-tier1-hardening/inc-3/evidence/e4-mutants.txt` | **`7/7 KILLED, 0 SURVIVED`** (`M9a`, `M9b`, `M10a`, `M10b`, `M11_tuici`, `M11_winci`, `M12`) |
| `codewire_lint.py` | `codewire_lint.py inc-3/graph.md` | `not read=0 nodes=2 entities=0 edges=0` |
| `tui_lint.py --strict` | `tui_lint.py --strict s19_app/tui` | `tui_lint: 0 error(s), 0 warning(s)` |
| WinCI Manifest Gate | `tests/support/b103_winci_gate.py --validate-manifest` | `WINCI_MANIFEST_OK tests=260 obligations=108 at_p1=14 at_p2=14` |
| Private-Token Scan | `tests/test_no_private_tokens.py` + direct `find_forbidden_tokens` over all 19 Inc 3 files | `0` hits (`2 passed`) |
| Python 3.11 AST + PEP 701 | Real CPython `3.11.18` `ast.parse` + `test_r_bd_12_inc3_static_hygiene_and_py311_ast` | `9/9` Inc 3 test files clean, `0` `yaml` imports, single consistent EOL on all 11 files |
| `trace_check.py` | Verbatim output appended below | `0 gap(s)` |

## Requirement-to-Test Trace Matrix

| Req ID | Test Node(s) | Negative Control | Status |
|---|---|---|---|
| `R-BD.9a` | `tests/test_batch_d_inc3_hardening.py::test_r_bd_9_u1_u2_ci_portability_without_local_tools_and_pure_lf`, `tests/test_u1_inc2_focus_chrome.py`, `tests/test_u2_inc3_patch_empty_hints.py`, `tests/test_no_private_tokens.py` | `M9a_cache_before_isfile` (`KILLED`) | PASS |
| `R-BD.9b` | `tests/test_batch_d_inc3_hardening.py::test_r_bd_9_u1_u2_ci_portability_without_local_tools_and_pure_lf`, `tests/test_u2_inc{2,3,4,5,6}*` | `M9b_allow_mixed_eol` (`KILLED`) | PASS |
| `R-BD.10a` | `tests/test_batch_d_inc3_hardening.py::test_r_bd_10_winci_held_clipboard_acquire_and_poll_contract`, `tests/test_b103_winci_gate.py`, `tests/test_b103_e5_safety.py` | `M10a_outer_hold_clipboard` (`KILLED`) | PASS |
| `R-BD.10b` | `tests/test_batch_d_inc3_hardening.py::test_r_bd_10_winci_held_clipboard_acquire_and_poll_contract` | `M10b_drop_warning_severity_filter` (`KILLED`) | PASS |
| `R-BD.11` | `tests/test_batch_d_inc3_hardening.py::test_r_bd_11_ci_workflow_concurrency_and_security_guards`, `tests/test_suite_hygiene.py` (`R-TST.10..18`), `tests/test_b101_doc_hygiene.py::test_r_doc_dev_3_1_ci_sentence_matches_the_workflow`, `tests/test_b103_clipboard_core.py::test_r_paste_20_1_windows_workflow_runs_os_clipboard_tests` | `M11_tuici_cancel_false` & `M11_winci_drop_concurrency` (`KILLED`) | PASS |
| `R-BD.12` | `tests/test_batch_d_inc3_hardening.py::test_r_bd_12_inc3_static_hygiene_and_py311_ast`, `tests/test_id_registry.py` (`423`) | `M12_mixed_eol_workflow` (`KILLED`) | PASS |

## Verbatim `trace_check.py` Output

```text
trace_check: 1 US, 6 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)
COUNTS {"links": 5, "gaps": 0}
trace_check: 4 US, 20 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)
COUNTS {"links": 5, "gaps": 0}
```
