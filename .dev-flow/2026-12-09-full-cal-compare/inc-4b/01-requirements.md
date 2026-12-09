# Inc 4b Requirements — Reports Hub Live Session Snapshot & CDFX Post-Export Handoffs

- **Batch:** `2026-12-09-full-cal-compare`
- **Increment:** `inc-4b`
- **User Stories:** `US-FULL-CMP-3`, `US-FULL-CMP-4`
- **US-FULL-CMP-3:** As an engineer auditing or releasing calibrations, I want the live Reports Hub session snapshot to expose my latest Full Calibration Set Compare result immediately as `READY` so I can batch-generate Markdown + Option `H2` HTML Release Dossiers from Reports Hub.
- **US-FULL-CMP-4:** As a TUI operator exporting Patch JSON from `Import CDFX`, I want 1-click post-export handoff chips (`Open Patch →` and `Copy Funnel → Flow`) and immediate breadcrumb sync when closing `Import CDFX` via its Close button.
- **Target Source Files (3/4):**
  - `s19_app/tui/app/reports.py`
  - `s19_app/tui/screens_directionb/cdfx_import.py`
  - `s19_app/tui/app/patch.py`

## EARS Requirements

### R-FULL-CMP.23 — Live Reports Hub session snapshot wiring for Full Calibration Set Compare
- **Story:** `US-FULL-CMP-3`
- **Pass threshold:** `3/3`
- **Negative control (`M23`):** Omit `full_cal_compare_result` from `_build_report_session_snapshot` in `s19_app/tui/app/reports.py` so Reports Hub keeps `"full_cal_compare"` stuck at `available=False` even after a live comparison completes.
- **Statement:** `ReportsMixin._build_report_session_snapshot` shall populate `ReportSessionSnapshot.full_cal_compare_result` from `getattr(self, "_full_cal_compare_last_result", None)` so completing a Full Calibration Set Compare in `S19TuiApp` automatically marks `"full_cal_compare"` as `available=True` (`READY`) in Reports Hub and enables batch MD + Option `H2` HTML dossier generation.

### R-FULL-CMP.24 — CDFX post-export handoff chips (`Open Patch →` / `Copy Funnel → Flow`) and Close-button breadcrumb sync
- **Story:** `US-FULL-CMP-4`
- **Pass threshold:** `3/3`
- **Negative control (`M24`):** Omit `_sync_top_menu()` in `_set_patch_cdfx_mode` so closing `#cdfx_import_panel` via `#cdfx_imp_close_button` leaves a stale `Import CDFX` breadcrumb, or omit `#cdfx_handoff_open_patch` / `#cdfx_handoff_copy_funnel` handoff wiring.
- **Statement:** `CdfxImportPanel` shall expose hidden-by-default `#cdfx_handoff_open_patch` (`Open Patch →`) and `#cdfx_handoff_copy_funnel` (`Copy Funnel → Flow`) chips revealed via `set_exported_patch(written_path, funnel_snippet)` on successful CDFX Patch JSON export while staying C-7 pure; pressing `#cdfx_handoff_open_patch` shall close CDFX Import and load the exported JSON into Patch Editor via `_patch_editor_load`; pressing `#cdfx_handoff_copy_funnel` shall copy the Funnel snippet to clipboard and open Flow Builder (`"flow"`); and `_set_patch_cdfx_mode` shall call `_sync_top_menu()` so opening or closing `#cdfx_import_panel` via any button keeps `#n1_crumb` synchronized.
