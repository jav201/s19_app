# Batch Plan — Hygiene & Pre-Existing Debt Cleanup (`2026-12-10-hygiene-debt-cleanup`)

- **Branch:** `fix/hygiene-debt-cleanup` (from `main @ c55c1b2e2`)
- **Scope:** Close the 6 pre-existing repository hygiene, canon, clipboard-census, session-reset, lint, and focus-race items transparently disclosed at Batch U1 closeout (skipping SVG snapshot regen because optional dev plugin `pytest-textual-snapshot` is not installed in `deskenv`).

## User Story
- **US-HYG-1:** As a maintainer running repository canon, clipboard, session-reset, focus, and TUI lint gates on `main`, I want all pre-existing debt items (14 non-EARS prior-batch `REQUIREMENTS.md` rows, unclassified `_full_cal_compare_last_result` / `_n1_open_group` session attributes, 3 bare `Input` fields in Patch Editor V2, 2-cell `'✔'` glyph in `core.py:140`, `MemoryMapPanel` modal-overlay `set_focus` race, and 2 N1-drifted Check Editor test assertions) resolved cleanly so every gate is green with zero masked failures.

## Increment (`≤ 4` SOURCE files)
1. **Inc 1 — Canon, Session Reset, Patch V2 Clipboard, `core.py` Glyph & Map Focus Race (`R-HYG.1`..`R-HYG.6`):** `s19_app/tui/app/project_load.py`, `s19_app/tui/app/core.py`, `s19_app/tui/screens_directionb/patch_editor/sheet.py`, `s19_app/tui/screens_directionb/memory_map.py` (`4/4` SOURCE files) + `REQUIREMENTS.md` and test reconciliations.
