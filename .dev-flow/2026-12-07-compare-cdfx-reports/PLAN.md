# Batch Plan (E0) — Cross-Platform Compare, CDFX Import & Unified Reports Hub

- **Batch id:** `2026-12-07-compare-cdfx-reports`
- **Branch:** `feat/compare-and-cdfx`
- **Product base commit:** `b5ebdb0dbe5cacaee324c62f8387a90d4da3a2e9`
- **Code-Wire version:** `b6cd30d62bf46abbe2f9375e8c04b296f1eeaf05` (v3.2)
- **Test interpreter:** `/home/javiergranados/miniforge3/envs/deskenv/bin/python`
- **Frozen engine paths (never modified):** `s19_app/core.py`, `s19_app/hexfile.py`, `s19_app/range_index.py`, `s19_app/validation/`, `s19_app/tui/a2l.py`, `s19_app/tui/mac.py`, `s19_app/tui/color_policy.py`

## Commission & UI Prototype Verdicts

Operator commissioned:
1. Cross-platform Windows + Linux OS clipboard parity across all TUI copy/paste surfaces.
2. **MAC Compare** (`.mac` tag-to-address diff + detailed Markdown/HTML report) — operator prototype verdict **M3** (Synced Side-by-Side Tables), hosted inside Rail #7 (`#screen_diff`) Compare Hub (`Images | A2L | MAC`) on the existing 1-row header budget.
3. **A2L Compare** (`.a2l` symbol, attribute, limits, address-shift, and section diff + detailed Markdown/HTML report) — operator prototype verdict **A3** (Address-Space Map + Dual Mirror), hosted in Compare Hub `A2L` tab.
4. **CDFX Import** (ASAM CDF 2.0/2.1 public spec XML reader, A2L reconciliation, 3 import targets — Patch Staging Sheet, Check Spec `.chk.json`, A2L Explorer Watchlist — + detailed Markdown/HTML report; Phase 1 import-only, CDFX export & CDF 2.1 `STRUCTURE`/`BLOB` deferred to Phase 2) — operator prototype verdict **C2** (Category & Feature Explorer), launched from `Patch Editor` ("Import CDFX…") and `Ctrl+K` command palette.
5. **Unified Reports Page / Report Hub** — single session catalog to export any or all available reports (Project Summary, Before/After Patch, A2B Image Diff, MAC Compare, A2L Compare, CDFX Import, Flow Run) in Markdown, HTML, or Both. Gets a `/tui-design` prototype round before `inc-7a` E1.

## User Stories

- **US-CMP-01 — Cross-platform OS clipboard copy and paste:** As an operator switching between Windows and Linux desktops (Wayland or X11), I want OS clipboard copy and paste in every TUI input and view to work reliably without hanging on headless terminals or losing markup safety, so I can copy addresses, paths, and diff rows on either OS.
- **US-CMP-02 — Headless MAC file comparison & detailed reporting:** As an ECU calibration engineer, I want to compare two `.mac` symbol-address files for moved, added, removed, alias-changed, and malformed entries and export detailed Markdown and self-contained HTML reports, so I can audit symbol layout changes between builds.
- **US-CMP-03 — Side-by-side MAC Compare workbench (M3):** As an operator in `#screen_diff`, I want a zero-extra-row Compare Hub (`Images | A2L | MAC`) with lockstep-synchronized MAC A / MAC B tables, offset delta column, filter chips, row copy, and report export, so I can inspect symbol shifts without shrinking the existing A2B Image Diff screen.
- **US-CMP-04 — Headless A2L file comparison & detailed reporting:** As a calibration engineer, I want to compare two `.a2l` files across symbol attributes (address, data type, deposit, conversion, limits, unit, byte order, bit mask, matrix/axes) and supporting blocks (`COMPU_METHOD`, `RECORD_LAYOUT`, `COMPU_TAB`, `MEMORY_SEGMENT`) grouped by risk tier and export detailed Markdown and HTML reports, so breaking calibration layout changes are caught before flashing.
- **US-CMP-05 — Address-space map & dual-mirror A2L Compare workbench (A3):** As an operator in Compare Hub `A2L` mode, I want a visual ECU address-space shift map, risk-tier filter bar, symbol picker, and side-by-side Baseline A vs Candidate B attribute mirror with row copy and report export, so I can triage A2L revisions quickly.
- **US-CMP-06 — Security-hardened CDFX reader, A2L reconciler & import reporting:** As a calibration engineer importing Vector CANape/vCDM ASAM CDF 2.0/2.1 `.cdfx` datasets, I want a hardened stdlib XML reader (rejecting XXE/DOCTYPE, depth/size bombs) that reconciles values, axes, units, provenance, feature refs, flags, and change history against the loaded A2L into Patch, Check `.chk.json`, or Watchlist targets and writes a detailed MD/HTML import report.
- **US-CMP-07 — Category & Feature Explorer CDFX Import workbench (C2):** As an operator launching CDFX import from Patch Editor or `Ctrl+K`, I want a Category & Feature Explorer with scalar/curve/map visual previews, provenance/flags/history metadata, conflict warnings, target selection, and MD/HTML import report export, so I can verify calibration values before staging patches or checks.
- **US-CMP-08 — Unified Reports Hub:** As an operator finishing an analysis session, I want a dedicated Reports Hub page showing every report available from live session state (available vs unavailable with clear reason), format selection (`MD`, `HTML`, `Both`), destination folder, batch generation of any/all selected reports, and a recent-reports history list, so I can deliver a complete evidence pack in one action.

## Increment List & Source Budgets (max 4 source files per increment)

| Inc | Scope | Source files (<=4) | Stories | Canon Module / IDs |
|---|---|---|---|---|
| `inc-1` | Linux Wayland/X11 + Windows OS clipboard parity & `markup=False` notify | `s19_app/tui/os_clipboard_input.py` (1) | `US-CMP-01` | S7 · `R-CLIP-LNX.1..8` |
| `inc-2a` | MAC Compare pure service + detailed MD/HTML report engine | `s19_app/tui/services/mac_compare_service.py`, `s19_app/tui/services/artifact_diff_report_service.py` (2) | `US-CMP-02` | S14 · `R-MAC-CMP.1..8` |
| `inc-2b` | Compare Hub (`Images\|A2L\|MAC`) + M3 MAC Compare panel | `s19_app/tui/screens_directionb/mac_compare.py`, `s19_app/tui/app/compose_screens.py`, `s19_app/tui/app/checks_diff.py`, `s19_app/tui/styles.tcss` (4) | `US-CMP-03` | S14 · `R-MAC-CMP.9..14` |
| `inc-3` | A2L Compare pure service + MD/HTML report writers | `s19_app/tui/services/a2l_compare_service.py`, `s19_app/tui/services/artifact_diff_report_service.py` (2) | `US-CMP-04` | S14 · `R-A2L-CMP.1..11` |
| `inc-4` | A2L Compare A3 TUI panel wired into Compare Hub `A2L` tab | `s19_app/tui/screens_directionb/a2l_compare.py`, `s19_app/tui/app/compose_screens.py`, `s19_app/tui/app/checks_diff.py`, `s19_app/tui/styles.tcss` (4) | `US-CMP-05` | S14 · `R-A2L-CMP.12..18` |
| `inc-5` | Security-hardened CDFX XML reader, A2L reconciler, 3 target adapters & MD/HTML import report | `s19_app/tui/services/cdfx_reader.py`, `s19_app/tui/services/cdfx_import_service.py`, `s19_app/tui/services/artifact_diff_report_service.py` (3) | `US-CMP-06` | S10 · `R-CDFX.1..16` |
| `inc-6` | CDFX Import C2 TUI panel launched from Patch Editor + `Ctrl+K` | `s19_app/tui/screens_directionb/cdfx_import.py`, `s19_app/tui/app/compose_screens.py`, `s19_app/tui/app/patch.py`, `s19_app/tui/styles.tcss` (4) | `US-CMP-07` | S10 · `R-CDFX.17..22` |
| `inc-7a` | Wave 4 `/tui-design` prototype round + `report_hub_service.py` (catalog & batch generator) | `s19_app/tui/services/report_hub_service.py` (1) | `US-CMP-08` | S12 · `R-RPT-HUB.1..7` |
| `inc-7b` | Unified Reports Hub TUI panel wired into `ReportsMixin` + `Ctrl+K` | `s19_app/tui/screens_directionb/report_hub.py`, `s19_app/tui/app/compose_screens.py`, `s19_app/tui/app/reports.py`, `s19_app/tui/styles.tcss` (4) | `US-CMP-08` | S12 · `R-RPT-HUB.8..13` |

## Repository Law Guards (verified at E5 and batch close)

- `tests/test_engine_unchanged.py` + `tests/test_tui_directionb.py -k tc031` (frozen engines untouched)
- `tests/test_deps_seam_law.py` (seam purity + service purity)
- `tests/test_universal_paste.py` (zero stock `Input()` in `s19_app/tui/`)
- `tests/test_import_census.py` (`MEASURED_SAFE_TEXT_CONSUMERS` synced per new view module)
- `tests/test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES` synced honestly per new test module)
- `tests/test_requirements_canon.py` (`REQUIREMENTS.md` EARS canon laws R-DOC-CANON.1..11)
- `tests/test_filename_markup_safety.py`, `tests/test_report_markup_safety.py`, `tests/test_docs_canon.py`
- `tui_lint.py --strict` and `tui_audit.py --sizes 80x24,120x34 --strict` on every new/changed TUI surface
- `trace_check.py` (0 US/CASE/TEST/SLICE/EVID/CANON gaps)
