# INC 6b — Patch Window Help & Project Session Reset Invariant Sync: Requirements (E1)

Batch `2026-12-07-compare-cdfx-reports`, increment 6b. Canon module: **S10** (`REQUIREMENTS.md`). Plan: `../PLAN.md`.

## User Stories

### US-CMP-07 — Category & Feature Explorer CDFX Import workbench (C2)
As an operator using Patch Editor and Compare/CDFX workbenches across project switches, I want the Patch Editor window help to document the `Import CDFX` control and project session resets to clear cached MAC/A2L compare and CDFX import state cleanly so stale cross-project artifacts never leak into reports.

## Scope & Slice

- **Source files (2 / 4 max):**
  - `s19_app/tui/window_help.py` (`WINDOW_HELP_SECTIONS["patch"]` entry for `Import CDFX`)
  - `s19_app/tui/app/project_load.py` (`_SESSION_SNAPSHOT_NAMES` + `_reset_project_session()` clearing `_mac_diff_last_result`, `_a2l_diff_last_result`, `_cdfx_last_plan`)
- **Out of scope:** Frozen engine files; `BINDINGS` / `SCREEN_CONTAINER_IDS` / `WINDOW_KEYS`.

## Requirements

| Id | Form | Requirement | Numeric pass threshold | Negative control planned for E4 | US |
|---|---|---|---|---|---|
| R-CDFX.23 | While | While the Patch Editor window help is rendered, the system shall include an `Import CDFX` control explanation entry in `WINDOW_HELP_SECTIONS["patch"]` matching the `#patch_import_cdfx_button` label. | 1/1 (`TC-B97-31` in `tests/test_b97_chips_help.py` green) | Remove `"Import CDFX — ..."` from `WINDOW_HELP_SECTIONS["patch"]` → `TC-B97-31` fails → RED | US-CMP-07 |
| R-CDFX.24 | When | When the operator switches or resets the active project session, the system shall clear `_mac_diff_last_result`, `_a2l_diff_last_result`, and `_cdfx_last_plan` to `None` inside `_reset_project_session` and include all three attributes in `_SESSION_SNAPSHOT_NAMES`. | 1/1 (`TC-B100-09` and session-reset assertions in `tests/test_b100_session_reset.py` green) | Remove `"_cdfx_last_plan"` from `_SESSION_SNAPSHOT_NAMES` → `TC-B100-09` fails → RED | US-CMP-07 |
