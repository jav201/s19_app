# Code-Wire Graph — INC 6 CDFX Import C2 TUI Surface

Batch `2026-12-07-compare-cdfx-reports`, increment 6.

## Nodes

CdfxImportPanel
req: R-CDFX.17, R-CDFX.18, R-CDFX.19, R-CDFX.20, R-CDFX.21, R-CDFX.22
in: CdfxImportPlan plan
out: Message LoadRequested; Message ApplyTargetRequested; Message ReportRequested; Message CopyRequested; Message CloseRequested
func: presentational C2 Category & Feature Explorer with `OsClipboardInput`, category filter chips (`all`/`VALUE`/`CURVE`/`MAP`/`VAL_BLK`/`ASCII`), left instance `DataTable`, right Visual Preview (limits ruler / sparkline / 2D map grid) + Provenance/Flags/History card, target buttons (`Patch`, `Check`, `Watchlist`), `Text(...)` border titles, `safe_text` escaping, narrow class below 85 cols; zero service imports (C-7).
module: s19_app/tui/screens_directionb/cdfx_import.py
examples: (R-CDFX.18/1) clicking `#cdfx_imp_cat_curve` narrows table to CURVE items
examples: (R-CDFX.22/1) hostile `@click=app.quit` filename renders with 0 `@click` spans

_compose_screen_patch
req: R-CDFX.17
in: S19TuiApp self
out: Container screen
func: mounts `#patch_import_cdfx_button` beside Patch Editor header and mounts `CdfxImportPanel` hidden inside `#screen_patch`.
module: s19_app/tui/app/compose_screens.py
examples: (R-CDFX.17/1) clicking `#patch_import_cdfx_button` opens C2 panel

action_open_cdfx_import
req: R-CDFX.17
in: S19TuiApp self
out: None
func: activates `#screen_patch` and toggles `#cdfx_import_panel` visible while hiding `#patch_editor_panel`.
module: s19_app/tui/app/patch.py
examples: (R-CDFX.17/1) palette entry `open_cdfx_import` shows `#cdfx_import_panel`

on_cdfx_import_panel_load_requested
req: R-CDFX.18, R-CDFX.21
in: CdfxImportPanel.LoadRequested event
out: None
func: calls `parse_cdfx_file` + `reconcile_cdfx_with_a2l` against active A2L and memory map; renders plan or surfaces refusal status.
module: s19_app/tui/app/patch.py
examples: (R-CDFX.21/1) missing A2L or XXE file sets refusal status

on_cdfx_import_panel_apply_target_requested
req: R-CDFX.19
in: CdfxImportPanel.ApplyTargetRequested event
out: None
func: routes selected non-blocked items to `build_patch_change_document`, `build_check_change_document`, or `build_watchlist_symbols` and loads/records the result into Patch Editor, Check Editor, or A2L Explorer watchlist.
module: s19_app/tui/app/patch.py
examples: (R-CDFX.19/1) `target="patch"` stages entries into Patch Editor

on_cdfx_import_panel_report_requested
req: R-CDFX.20
in: CdfxImportPanel.ReportRequested event
out: None
func: writes MD and HTML CDFX import reports via `artifact_diff_report_service` and logs metadata-only event via `_log_report_event(ok=...)`.
module: s19_app/tui/app/patch.py
examples: (R-CDFX.20/1) explicit directory receives `.md` and `.html` reports

## Edges

_compose_screen_patch ──▶ CdfxImportPanel
action_open_cdfx_import ──▶ CdfxImportPanel
CdfxImportPanel ──▶ on_cdfx_import_panel_load_requested
CdfxImportPanel ──▶ on_cdfx_import_panel_apply_target_requested
CdfxImportPanel ──▶ on_cdfx_import_panel_report_requested
