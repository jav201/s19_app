# INC 6 — CDFX Import C2 TUI Surface (Wave 3.3): Requirements (E1)

Batch `2026-12-07-compare-cdfx-reports`, increment 6. Canon module: **S10** (`REQUIREMENTS.md`). Plan: `../PLAN.md`. Interfaces: `../interfaces.md`.

## User Stories

### US-CMP-07 — Category & Feature Explorer CDFX Import workbench (C2)
As an operator launching CDFX import from Patch Editor or `Ctrl+K`, I want a Category & Feature Explorer with scalar/curve/map visual previews, provenance/flags/history metadata, conflict warnings, target selection, and MD/HTML import report export, so I can verify calibration values before staging patches or checks.

## Scope & Slice

- **Source files (4 / 4 max):**
  - `s19_app/tui/screens_directionb/cdfx_import.py` (`CdfxImportPanel`, C2 layout with `DEFAULT_CSS`, zero service imports)
  - `s19_app/tui/app/compose_screens.py` (`#patch_import_cdfx_button` + `CdfxImportPanel()` inside `#screen_patch`)
  - `s19_app/tui/app/core.py` (`EXTRA_PALETTE_ENTRIES` entry `("Import CDFX...", "open_cdfx_import")`, `#patch_import_cdfx_button` handler)
  - `s19_app/tui/app/patch.py` (`action_open_cdfx_import`, `_set_patch_cdfx_mode`, `on_cdfx_import_panel_load_requested`, `on_cdfx_import_panel_apply_target_requested`, `on_cdfx_import_panel_report_requested`, `on_cdfx_import_panel_copy_requested`, `on_cdfx_import_panel_close_requested`)
- **Out of scope:** CDFX export & CDF 2.1 `STRUCTURE`/`BLOB` (Phase 2); frozen engine files.

## Requirements

| Id | Form | Requirement | Numeric pass threshold | Negative control planned for E4 | US |
|---|---|---|---|---|---|
| R-CDFX.17 | When | When the operator clicks `#patch_import_cdfx_button` on `#screen_patch` or invokes `open_cdfx_import` from the `Ctrl+K` palette, the system shall show `#cdfx_import_panel` cleanly and restore `#patch_editor_panel` when closed. | 3/3 (button launch, palette action launch, close restores Patch Editor) | Keep `#cdfx_import_panel` hidden in `_set_patch_cdfx_mode(True)` → panel stays hidden → RED | US-CMP-07 |
| R-CDFX.18 | When | When the operator loads a valid `.cdfx` file against a loaded A2L, the system shall populate the C2 instance list, category filter chips (`ALL`/`VALUE`/`CURVE`/`MAP`/`VAL_BLK`/`ASCII`), and right-hand Visual Preview (scalar limits ruler, curve sparkline, or 2D map grid) plus Origin/Flags/History provenance card. | 4/4 (instance rows populated, category chip filters accurately, preview updates on row highlight, provenance shows origin/flags/history) | Ignore `self._category_filter` in `_filtered_items` → category chip fails to narrow rows → RED | US-CMP-07 |
| R-CDFX.19 | When | When the operator applies selected CDFX items to one of the three targets (`patch`, `check`, `watchlist`), the system shall stage the Patch `ChangeDocument` into Patch Editor, write/load the Check `.chk.json` document, or apply the Watchlist symbols to A2L Explorer and report the count in status. | 3/3 (patch target stages entries, check target writes/stages `kind="check"`, watchlist target sets watchlist symbols) | Skip `apply_target` handler for `"watchlist"` → watchlist stays empty → RED | US-CMP-07 |
| R-CDFX.20 | When | When the operator triggers CDFX import report export or copies a highlighted item row, the system shall write Markdown and HTML import reports via `artifact_diff_report_service` and route tab-separated fields through the OS clipboard seam. | 3/3 (1 `.md` + 1 `.html` written, status confirms paths, clipboard seam receives `\t` payload) | Drop `self.post_message(self.CopyRequested(payload))` → clipboard spy stays empty → RED | US-CMP-07 |
| R-CDFX.21 | If | If no A2L is loaded or the `.cdfx` file is refused (missing/XXE/malformed), then the system shall surface the refusal diagnostic in `#cdfx_imp_status` without crashing or clearing a prior valid plan. | 2/2 (no-A2L refusal + XXE refusal reported in status) | Skip `panel.set_status` on refusal → status stays stale → RED | US-CMP-07 |
| R-CDFX.22 | When | When hostile Rich markup appears in CDFX filenames, feature refs, or history remarks and when the terminal is sized at `80x24` or `120x34`, the system shall render brackets literally (`C-17`, `Text(...)` border titles), keep non-zero geometry at both widths, import zero service modules (`C-7`), and use only `OsClipboardInput`. | 4/4 (literal markup + zero `@click` spans, non-zero geometry at `80x24` & `120x34`, 0 service imports, 0 stock `Input()`) | Assign plain `str` to `border_title` → `@click` span injects → RED | US-CMP-07 |
