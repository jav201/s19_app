# Inc 1 Validation Record — Hygiene & Pre-Existing Debt Cleanup

- **Batch:** `2026-12-10-hygiene-debt-cleanup`
- **Increment:** `inc-1` (`4/4` SOURCE files: `core.py`, `project_load.py`, `sheet.py`, `memory_map.py`)
- **E5 Reviewer:** Independent `research` subagent (`621ea0a4-00b9-4905-a27f-068da16e5f7e`)
- **E5 Verdict:** **`PASS WITH MINORS`** (`0 BLOCKER`, `0 MAJOR`, `4 MINOR` — all 4 minors `M-1`..`M-4` fixed and re-verified)

## E5 Findings Resolved
- **`M-1`:** Guarded `TUI_LINT` subprocess invocations in `tests/test_hygiene_debt_cleanup.py` with `if TUI_LINT.is_file():` for CI portability while keeping local `--strict` enforcement active.
- **`M-2`:** Tightened `test_r_hyg_6` to verify exact AST equality of `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, and `_FOCUS_TARGETS` against `c55c1b2e2` and both absolute/relative `ast.Import`/`ast.ImportFrom` C-7 checks on `sheet.py`.
- **`M-3`:** Indented `if row.region.area <= 0: self.call_after_refresh(...)` inside the `try:` block of `MemoryMapPanel._apply_auto_selection` (`s19_app/tui/screens_directionb/memory_map.py:1898-1907`) for self-contained `NoScreen` safety.
- **`M-4`:** Removed unused legacy `HEADER` constant from `tests/test_b97_check_editor.py`.

## Evidence Files
- `evidence/e4-red.txt` — `6/6` genuine `AssertionError` RED baseline before source edits.
- `evidence/e4-green.txt` — `6/6` GREEN acceptance run (`tests/test_hygiene_debt_cleanup.py`).
- `evidence/e4-mutants.txt` — `9/9` semantic negative-control mutants (`M1`, `M2a`, `M2b`, `M3`, `M4`, `M5a`, `M5b`, `M6a`, `M6b`) KILLED (`0` CRASH, `0` SURVIVED).
- `evidence/e5-regressions.txt` — Full targeted regression + canon sweep (`103/104` on Run 1 which reproduced the pre-fix map focus race; followed by `_reassert_row_focus_after_layout` fix + `10/10` map focus stress runs + `2/2` `test_b100_focus.py` map tests + independent E5 `61/61` verification).
- `evidence/e6-recheck.txt` — Post-`M-1..M-4` & post-canon-fold final verification run.
