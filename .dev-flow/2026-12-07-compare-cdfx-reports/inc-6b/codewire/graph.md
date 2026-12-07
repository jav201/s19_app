# Code-Wire Graph — INC 6b Window Help & Session Reset Invariant Sync

Batch `2026-12-07-compare-cdfx-reports`, increment 6b.

## Nodes

WINDOW_HELP_SECTIONS_patch
req: R-CDFX.23
in: None
out: Tuple[str, ...] steps
func: registers `"Import CDFX — open the CDFX calibration importer."` inside `WINDOW_HELP_SECTIONS["patch"]` so every visible button in `#screen_patch` is documented (`TC-B97-31`).
module: s19_app/tui/window_help.py
examples: (R-CDFX.23/1) `test_b97_chips_help.py` finds `Import CDFX —` in Patch help

_reset_project_session
req: R-CDFX.24
in: S19TuiApp self
out: None
func: registers `_a2l_diff_last_result`, `_cdfx_last_plan`, and `_mac_diff_last_result` in `_SESSION_SNAPSHOT_NAMES` and clears all three to `None` on project session reset (`TC-B100-09`).
module: s19_app/tui/app/project_load.py
examples: (R-CDFX.24/1) `test_b100_session_reset.py` census & cold-reset check pass with 0 unclassified attributes

## Edges

WINDOW_HELP_SECTIONS_patch ──▶ _reset_project_session
