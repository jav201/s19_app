# Inc 3 Requirements — U1/U2 CI Portability, WinCI Clipboard Hold Timing & Workflow Concurrency Hardening

- **Batch:** `2026-12-11-batch-d-tier1-hardening`
- **Increment:** `inc-3`
- **User Story:** `US-BD-4`
- **US-BD-4:** As a maintainer running `s19_app`'s GitHub Actions Linux and Windows CI workflows, I want U1/U2 acceptance tests to remain portable when untracked local-only `tui_audit`/`tui_lint` scripts are absent and git checks out pure-LF blobs on Linux, Windows held-clipboard tests to acquire the clipboard hold after `S19TuiApp` boots and poll for async warnings/fallbacks, and CI workflows to cancel superseded in-progress runs on the same ref.
- **Target Workflow / CI Files (`2` files; `0/4` runtime Python source files under `s19_app/`):**
  - `.github/workflows/tui-ci.yml` (add top-level multi-line block `concurrency:` with `group: ${{ github.workflow }}-${{ github.ref }}` and `cancel-in-progress: true` after `permissions:` and before `jobs:`, preserving every `R-TST.10..19, 26` invariant)
  - `.github/workflows/clipboard-windows.yml` (add top-level multi-line block `concurrency:` with `group: ${{ github.workflow }}-${{ github.ref }}` and `cancel-in-progress: true` after `permissions:` and before `jobs:`, preserving every `R-PASTE.20` invariant)
- **Target Test Files (`9` files scanned by `R-BD.12`):**
  - `tests/test_batch_d_inc3_hardening.py` (new acceptance + negative-control + static-hygiene guard using Python stdlib only — zero `import yaml`, zero embedded local username, zero unregistered `AT-*`/`TC-*` tokens; bumps `EXPECTED_SCANNED_TEST_FILES` `422 -> 423` in `tests/test_id_registry.py`)
  - `tests/test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES: 422 -> 423`)
  - `tests/test_u1_inc2_focus_chrome.py` (replace hardcoded `/home/<user>/...` path with `Path.home() / ".agents" / "skills" / "tui-design" / "scripts"` and `_load_tui_audit() -> Any | None` checking `.is_file()` **before** any `sys.modules` lookup or import; run all direct compositor/focus/MAC/chip assertions unconditionally on CI and guard only `tui_audit.check_focus_and_tab(...)` calls on `if tui_audit is not None:`)
  - `tests/test_u2_inc3_patch_empty_hints.py` (`_load_tui_audit() -> Any | None` checking `if not TUI_AUDIT.is_file(): return None` **before** `sys.modules`; guard only `audit.check_painted_surface` / `audit.check_geometry` calls on `if audit is not None:` while running all placeholder/input/bench/hint assertions — including `mac_hint` `"No MAC loaded"` in `test_r_u2_17` — unconditionally on CI; replace `_has_pure_crlf` with `_has_single_consistent_eol`)
  - `tests/test_u2_inc2_linux_recents.py`, `tests/test_u2_inc4_static_gates_part1.py`, `tests/test_u2_inc5_static_gates_part2.py`, `tests/test_u2_inc6_static_gates_zero.py` (replace `_has_pure_crlf` with `_has_single_consistent_eol` rejecting mixed `\r\n` + bare `\n`, bare `\r`, and empty files while accepting pure CRLF on local disk and pure LF on Linux CI checkouts; keep `_has_pure_lf` strict on LF-only files when `sys.platform != "win32"` and fall back to `_has_single_consistent_eol` on `win32`)
  - `tests/test_b103_clipboard_windows.py` (across all 9 `S19TuiApp`-booting held-clipboard tests — `test_r_tui_043_10_2_1_2`, `test_r_tui_043_6_2`, `test_r_tui_043_12_2`, `test_r_paste_9_2`, `test_r_paste_13_1_2`, `test_r_paste_28_1_2`, `test_r_paste_32_1_2`, `test_r_tui_043_12_3`, `test_r_paste_10_2` — acquire `_held = _hold_clipboard(8.0)` inside `_drive()` immediately before the copy/paste trigger wrapped in `try ... finally: _release_clipboard(_held)`; add bounded polling to `test_r_paste_9_2` (`5.0 s` warning poll), `test_r_paste_10_2` (`5.0 s` WARNING log poll), and `test_r_tui_043_6_2` (`_wait_for_box`); filter notice severity `n[0] == "warning"` in `test_r_paste_13_1_2` and `test_r_paste_28_1_2`)
- **Shared Interfaces & Contracts Preserved:**
  - `s19_app/` runtime source tree is completely untouched in Inc 3 (`0/4` runtime source files; `s19_app/tui/styles.tcss` preserves merged `main @ 81eb6c201` as an append-only prefix with Inc 2's `#patch_editor_panel #patch_inspector.-expanded` rule and zero 6-hex / `light` tokens).
  - All `tests/test_suite_hygiene.py` (`R-TST.10..19, 26`), `tests/test_b101_doc_hygiene.py` (`R-DOC-DEV.3`), `tests/test_b103_clipboard_core.py` (`R-PASTE.20/1`), `tests/test_b103_winci_gate.py` (`260` manifest testcases), `tests/test_no_private_tokens.py`, and `tests/test_id_registry.py` (`423` files) guards remain 100% GREEN.
  - `trace_check.py` invocation: `--src .github/workflows` for Inc 3 (`--base e0e7cc82f`) and `--src s19_app .github/workflows` for batch-end E6 (`--base 81eb6c201`).

## EARS Requirements (Strict E1–E3)

### R-BD.9a — U1/U2 tests guard optional local-only `tui_audit.py` without skipping live TUI behavioral assertions
- **Story:** `US-BD-4`
- **Pass threshold:** `3/3`
- **Negative control (`M9a`):** Remove the file-existence guard before `sys.modules` / import in `_load_tui_audit` and monkeypatch `TUI_AUDIT` / `_TUI_AUDIT_DIR` to a nonexistent path; verify `tests/test_batch_d_inc3_hardening.py::test_r_bd_9_u1_u2_ci_portability_without_local_tools_and_pure_lf` fails RED.
- **Statement:** When optional untracked `tui_audit.py` is absent from `Path.home() / ".agents/skills/tui-design/scripts"` on a CI runner, the system shall return `None` from `_load_tui_audit` before any `sys.modules` lookup in `tests/test_u1_inc2_focus_chrome.py` and `tests/test_u2_inc3_patch_empty_hints.py` so every live compositor, placeholder, and empty-hint assertion (`a2l`, `mac`, `patch`) still executes without hardcoded user paths.

### R-BD.9b — U2 EOL guards reject mixed or bare-CR line endings while accepting pure CRLF and pure LF checkouts
- **Story:** `US-BD-4`
- **Pass threshold:** `3/3`
- **Negative control (`M9b`):** Feed mixed `\r\n` + bare `\n` bytes, bare `\r` bytes, and empty bytes into `_has_single_consistent_eol` across all 5 U2 test modules (`test_u2_inc2`..`test_u2_inc6`) and verify every helper returns `False`, while pure LF and pure CRLF both return `True`.
- **Statement:** While auditing line-ending hygiene in `tests/test_u2_inc2_linux_recents.py`, `tests/test_u2_inc3_patch_empty_hints.py`, `tests/test_u2_inc4_static_gates_part1.py`, `tests/test_u2_inc5_static_gates_part2.py`, and `tests/test_u2_inc6_static_gates_zero.py`, the system shall assert single consistent EOLs (`_has_single_consistent_eol`, keeping `_has_pure_lf` on LF-only files when `sys.platform != "win32"`) so pure-LF Linux CI checkouts pass without weakening mixed-EOL detection.

### R-BD.10a — Windows `S19TuiApp` held-clipboard tests acquire and release `_hold_clipboard(8.0)` inside `_drive()`
- **Story:** `US-BD-4`
- **Pass threshold:** `3/3`
- **Negative control (`M10a`):** Move `_hold_clipboard(8.0)` back outside `_drive()` before `S19TuiApp` boot in any of the 9 `S19TuiApp` held-clipboard tests and verify `tests/test_batch_d_inc3_hardening.py::test_r_bd_10_winci_held_clipboard_acquire_and_poll_contract` fails RED.
- **Statement:** When any of the 9 `S19TuiApp`-booting held-clipboard tests in `tests/test_b103_clipboard_windows.py` executes, the system shall acquire `_hold_clipboard(8.0)` inside `_drive()` immediately before the copy or paste trigger and release it in a `try ... finally: _release_clipboard(...)` block.

### R-BD.10b — Windows held-clipboard tests poll with bounded deadlines and filter warning notices strictly
- **Story:** `US-BD-4`
- **Pass threshold:** `3/3`
- **Negative control (`M10b`):** Remove bounded deadline polling from `test_r_paste_9_2_held_clipboard_write_warning` / `test_r_paste_10_2_win_right_click_copy_logs_warning` / `test_r_tui_043_6_2_held_clipboard_pastes_app_clipboard` or remove `n[0] == "warning"` filtering from `test_r_paste_13_1_2` / `test_r_paste_28_1_2` and verify `tests/test_batch_d_inc3_hardening.py::test_r_bd_10_winci_held_clipboard_acquire_and_poll_contract` fails RED.
- **Statement:** When awaiting async held-clipboard fallback outcomes in `tests/test_b103_clipboard_windows.py`, the system shall poll with a bounded deadline (`<= 5.0 s`) in `test_r_paste_9_2_held_clipboard_write_warning`, `test_r_paste_10_2_win_right_click_copy_logs_warning`, and `test_r_tui_043_6_2_held_clipboard_pastes_app_clipboard` and match `severity == "warning"` notices in `test_r_paste_13_1_2_held_clipboard_copy_ends_within_2_5` and `test_r_paste_28_1_2_held_right_click_copy_ends_within_2_5`.

### R-BD.11 — GitHub Actions CI workflows declare top-level ref-scoped concurrency cancellation
- **Story:** `US-BD-4`
- **Pass threshold:** `3/3`
- **Negative control (`M11`):** Remove the top-level `concurrency:` block (or set `cancel-in-progress: false`) from `.github/workflows/tui-ci.yml` or `.github/workflows/clipboard-windows.yml` and verify `tests/test_batch_d_inc3_hardening.py::test_r_bd_11_ci_workflow_concurrency_and_security_guards` fails RED.
- **Statement:** The system shall declare a top-level `concurrency` block keyed on `${{ github.workflow }}-${{ github.ref }}` with `cancel-in-progress: true` after `permissions:` and before `jobs:` in both `.github/workflows/tui-ci.yml` and `.github/workflows/clipboard-windows.yml`.

### R-BD.12 — Inc 3 static hygiene: stdlib-only parsing, Python 3.11 AST/PEP 701 cleanliness, single consistent EOLs, `styles.tcss` prefix, and ID registry `423`
- **Story:** `US-BD-4`
- **Pass threshold:** `3/3`
- **Negative control (`M12`):** Introduce a PEP 701 f-string syntax hazard or mixed EOL in an Inc 3 file, or import `yaml` in `test_batch_d_inc3_hardening.py`, and verify `tests/test_batch_d_inc3_hardening.py::test_r_bd_12_inc3_static_hygiene_and_py311_ast` fails RED.
- **Statement:** The system shall keep all 9 Inc 3 test files free of Python 3.11 AST, PEP 701, and `yaml`-import hazards, maintain single consistent EOLs across all 9 test files and both workflow YAML files, preserve `s19_app/tui/styles.tcss` lines `1..5510` from `main @ 81eb6c201` with zero raw 6-hex or `light` tokens in appended lines, maintain `tests/test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES = 423`), and pass `tui_lint.py --strict s19_app/tui` with `0` errors and `0` warnings locally.

## Slice of Functions / Declarations Changed

| # | Module / File | Symbol / Location | Requirements |
|---|---|---|---|
| 1 | `.github/workflows/tui-ci.yml` | Top-level `concurrency` block (`group`, `cancel-in-progress: true`) | `R-BD.11`, `R-BD.12` |
| 2 | `.github/workflows/clipboard-windows.yml` | Top-level `concurrency` block (`group`, `cancel-in-progress: true`) | `R-BD.11`, `R-BD.12` |
