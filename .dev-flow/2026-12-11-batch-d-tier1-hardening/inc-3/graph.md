# Code-Wire delta — Batch D Inc 3 CI Portability & Workflow Concurrency Hardening

Stage E2 (updated with E3 rulings `R-E3-1`..`R-E3-11`). Base `feat/batch-d-tier1-hardening @ e0e7cc82f`. Runtime source file budget: `0/4` (zero changes under `s19_app/`; `2` workflow YAML files under `.github/workflows/` + `9` test files under `tests/`).

**Shared CI, Workflow & Law-Guard contracts preserved:**
- Zero runtime Python or TCSS edits under `s19_app/` (`styles.tcss` preserves merged `main @ 81eb6c201` prefix + Inc 2 `#patch_editor_panel #patch_inspector.-expanded` rule with zero 6-hex or `light` tokens).
- All `tests/test_suite_hygiene.py` (`R-TST.10..19, 26`), `tests/test_b101_doc_hygiene.py` (`R-DOC-DEV.3`), `tests/test_b103_clipboard_core.py` (`R-PASTE.20/1`), `tests/test_b103_winci_gate.py` (`260` manifest cases), `tests/test_no_private_tokens.py`, and `tests/test_id_registry.py` (`423` files) guards stay strictly GREEN.
- Local runs keep executing 100% of `tui_audit.py` and `tui_lint.py` assertions; GitHub Actions Linux CI runs every live compositor, placeholder, `a2l`/`mac`/`patch` hint, and single-EOL assertion without failing on untracked local scripts or pure-LF git checkouts (`R-BD.9a`, `R-BD.9b`).
- Windows held-clipboard tests (`R-BD.10a`, `R-BD.10b`) acquire `_hold_clipboard(8.0)` inside `_drive()` with `try ... finally: _release_clipboard(...)`, poll with bounded deadlines, and match warning-severity notices while keeping all `260` `b103_winci_manifest.json` test names and param IDs untouched.

## Nodes

ci.tui_ci_concurrency
req: R-BD.11, R-BD.12
in: .github/workflows/tui-ci.yml (push / pull_request on main, main-tui)
out: Top-level multi-line concurrency block cancelling superseded in-progress runs per workflow+ref while keeping all R-TST.10..19, 26 lane commands, job names, permissions, and timeouts unchanged
func: Insert a top-level multi-line concurrency block (group: ${{ github.workflow }}-${{ github.ref }}, cancel-in-progress: true) after permissions: and before jobs: in .github/workflows/tui-ci.yml so back-to-back pushes to main cancel stale 3.5-hour runs without introducing script-injection vectors or altering any R-TST workflow contract.
module: .github/workflows/tui-ci.yml
examples: (R-BD.11/1) test_suite_hygiene.py::test_r_tst_010..018 + test_b101_doc_hygiene.py::test_r_doc_dev_3_1 + test_r_bd_11 all pass GREEN

ci.clipboard_windows_concurrency
req: R-BD.11, R-BD.12
in: .github/workflows/clipboard-windows.yml (push / pull_request / workflow_dispatch)
out: Top-level multi-line concurrency block cancelling superseded in-progress runs per workflow+ref while keeping all R-PASTE.20 constraints and artifact-safety upload ordering unchanged
func: Insert a top-level multi-line concurrency block (group: ${{ github.workflow }}-${{ github.ref }}, cancel-in-progress: true) after permissions: and before jobs: in .github/workflows/clipboard-windows.yml so rapid pushes cancel stale Windows clipboard runs while passing R-PASTE.20/1 and test_b103_winci_gate.py.
module: .github/workflows/clipboard-windows.yml
examples: (R-BD.11/1) test_b103_clipboard_core.py::test_r_paste_20_1 + test_b103_winci_gate.py + test_r_bd_11 all pass GREEN
