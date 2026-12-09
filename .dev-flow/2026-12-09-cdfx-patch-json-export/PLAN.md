# Batch Plan — vCDM CDFX Calibration-Consistent Export to Patch Editor JSON & Funnel A2L Guard (`2026-12-09-cdfx-patch-json-export`)

- **Branch:** `feat/cdfx-patch-json-export` (from `main @ 7461db7fa`)
- **Operator Decisions:**
  - UI Layout: **Option `E2`** (Dedicated 2-Column Export Modal `CdfxExportPatchScreen` over `CdfxImportPanel`, backed by real GNOME VTE `136×48` prototypes in `prototypes/cdfx_export_proto/cdfx_export_decision.html`).
  - Critical Safety Requirement: Funnel-parameterized `${VAR}` values MUST still be verified against **all A2L calibration rules** (datatype, COMPU_METHOD, limits, enum, shape) AND **cross-symbol memory overlaps** — both at export time AND at Flow Execution runtime when Funnel substitutes new values across variants/files.

## User Stories
- **US-CDFX-EXP-1:** As a calibration engineer importing vCDM `.cdfx` deltas, I export strictly A2L-consistent calibration changes directly to a reusable `s19app-changeset` v2.0 `.json` file in `patches/` (filtering out unchanged baseline values and holding warnings/blocked items by default) so Patch Editor and Flow Builder can consume them immediately.
- **US-CDFX-EXP-2:** As an engineer running multi-variant Flows with Funnel variables (`${VAR}`), I can parameterize selected exported calibration entries with Funnel variables while the system enforces A2L calibration limits, datatype/enum validity, and zero cross-symbol memory overlap both at export time and during Flow Execution substitution.
- **US-CDFX-EXP-3:** As an engineer working inside `CdfxImportPanel`, I use the dedicated 2-column Export Patch JSON modal (`E2`) to inspect the A2L gate, toggle `Changed only` / `Strict A2L` / `Symbol + Address` vs `Address only`, assign `${VAR}` Funnel names, preview the round-trip-verified JSON + companion Funnel snippet, and write atomically into `patches/` with immediate dropdown refresh.

## Increments (`≤ 4` SOURCE files each)
1. **Inc 1 — Headless A2L-Consistent CDFX Patch JSON Export & A2L/Overlap Validator (`R-CDFX-EXP.1`..`R-CDFX-EXP.8`):** `s19_app/tui/services/cdfx_import_service.py` (`1/4` SOURCE files, C-7 pure).
2. **Inc 2 — Flow Execution Runtime Funnel A2L & Cross-Symbol Overlap Guard (`R-CDFX-EXP.9`..`R-CDFX-EXP.12`):** `s19_app/tui/services/flow_execution_service.py`, `s19_app/tui/services/cdfx_import_service.py` (`2/4` SOURCE files, C-7 pure).
3. **Inc 3 — Option `E2` 2-Column Export Modal, App Wiring, Help, Canon & Real GNOME VTE Closeout (`R-CDFX-EXP.13`..`R-CDFX-EXP.18`):** `s19_app/tui/screens_directionb/cdfx_export_modal.py` (new), `s19_app/tui/screens_directionb/cdfx_import.py`, `s19_app/tui/app/patch.py`, `s19_app/tui/styles.tcss` (`4/4` SOURCE files) + `REQUIREMENTS.md` canon fold + `trace_check.py` `0 gap(s)` + `batch-review.html`.
