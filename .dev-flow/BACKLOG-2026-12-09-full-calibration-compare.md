# Backlog Item — Full Calibration Set Compare (`S19/HEX + A2L [+ MAC]` Set A vs Set B)

- **Logged:** 2026-12-09 (operator request — queued after `2026-12-09-cdfx-patch-json-export`)
- **Status:** Logged / Architecture-grounded proposal (ready for `/tui-design` prototype round + `/dev-flow` batch scoping)
- **Existing foundation already in repo:**
  - `s19_app/tui/services/compare_service.py` (byte-level S19/HEX A2B memory map diff)
  - `s19_app/tui/services/a2l_compare_service.py` (A2L vs A2L 19-attribute & risk-tier diff)
  - `s19_app/tui/services/mac_compare_service.py` (MAC vs MAC tag movement/alias diff)
  - `s19_app/tui/a2l_definition.py` (`describe_definitions`, `decode_definition`, `decode_values` for scalars, enums, ASCII, `VAL_BLK`, `CURVE`, `MAP`)
  - `s19_app/tui/patch_four_base.py` (synchronized 4-base `Physical / Raw Dec / Raw Hex / UTF-8` formatting)
  - `s19_app/tui/services/cdfx_import_service.py` (`validate_patch_document_against_a2l`, `CHG-A2L-RULE`, `CHG-A2L-OVERLAP`, validated Patch JSON + Funnel export)
  - `s19_app/tui/services/artifact_diff_report_service.py` & `report_hub_service.py` (Markdown + HTML diff reports & Reports Hub)

## Operator Goal
Compare two complete ECU calibration artifact sets side by side — either **Set A (`S19/HEX + A2L`) vs Set B (`S19/HEX + A2L`)** or **Set A (`S19/HEX + A2L + MAC`) vs Set B (`S19/HEX + A2L + MAC`)** — to perform a true **Full Calibration Compare** across firmware builds, variants, or calibration releases, even when linker/ECU addresses shifted between Set A and Set B.

## User Stories

1. **Story 1 — Artifact-Set Assembly (`S19/HEX + A2L` or `S19/HEX + A2L + MAC`):**
   As a calibration engineer, I can load two independent calibration sets — **Set A (Baseline)** and **Set B (Target)**, each pairing a firmware image (`S19` or Intel `HEX`) with its own `.a2l` description and an optional `.mac` address map (either from disk/project files or seeded from the currently loaded workspace) — so each image is decoded strictly against its own matching A2L/MAC metadata without assuming identical memory addresses.

2. **Story 2 — Relocation-Aware Symbol Calibration Value Diff (Scalars, Enums, ASCII, Arrays, Curves, Maps):**
   As a calibration engineer comparing two firmware releases where symbol addresses moved, I want the system to match calibration symbols by A2L name across Set A and Set B, decode each symbol's value from its own firmware image using its own A2L definition (`COMPU_METHOD`, datatype, byte order, limits, axes), and classify every symbol into clear buckets — **Value Changed**, **Relocated Only (same calibrated value, different address)**, **Definition Changed** (limits/conversion/datatype/shape changed), **Added in B / Removed in A**, and **Unchanged** — showing synchronized `Physical / Raw Dec / Raw Hex / UTF-8` Before→After deltas (and cell/axis deltas for `VAL_BLK` / `CURVE` / `MAP`).

3. **Story 3 — Full 3-Layer MAC + A2L + Firmware Reconciliation & Unattributed Byte Coverage:**
   As a calibration/integration engineer comparing two full `S19/HEX + A2L + MAC` sets, I want MAC tag diffs (moved, alias-changed, added, removed, parse errors) reconciled against A2L symbol movement and firmware memory ranges — surfacing any **MAC ↔ A2L address drift**, MAC-only calibrated regions, and **unattributed raw S19/HEX byte diffs** outside every A2L/MAC symbol (code, CRC, headers, gaps) so zero binary differences go unexplained.

4. **Story 4 — Filterable TUI Full Calibration Compare Workbench (Preceded by `/tui-design` Real-VTE Prototypes):**
   As an engineer working in the TUI, I want a dedicated Full Calibration Compare workbench (prototyped first in real GNOME VTE via `/tui-design` with an HTML decision board) with triage filter chips (`All` / `Value Changed` / `Relocated Only` / `Def Changed` / `Added/Removed` / `MAC Drift` / `Unattributed`), live symbol search, a synchronized 4-base & curve/map delta inspector, and clear A2L limit/overlap health badges.

5. **Story 5 — Port Deltas to Validated Patch JSON (+ Funnel) & Full Compare Reports:**
   As a calibration engineer migrating calibrations from Set A to Set B (or auditing a release), I want to:
   - Export selected calibration deltas (A → B or B → A) directly into a reusable `s19app-changeset` v2.0 `.json` patch file (with optional Funnel `${VAR}` parameterization and strict A2L rule + cross-symbol overlap validation against the target set's A2L), and
   - Generate a standalone **Full Calibration Compare Report (Markdown + HTML)** registered in the **Reports Hub** (and eligible for Flow / chain-set review), with full `C-17` literal escaping and deterministic ordering.

6. **Story 6 — Calibration & Compare Navigation Reconciliation (`Calibrate ▾` / `Inspect ▾` / `Flows ▾`):**
   As an engineer switching between `Patch Editor`, `CDFX Import`, `Full Calibration Compare`, and `Flow Builder`, I want the N1 top menubar and breadcrumb to accurately show the active sub-view (e.g., `Calibrate ▾ | ✎ Patch Editor › CDFX Import` rather than leaving `✎ Patch Editor` while Patch Editor is hidden), expose `CDFX Import` directly under `Calibrate ▾` and `Full Calibration Compare` cleanly alongside `A2B Diff`, and provide a clear post-export handoff (`Open in Patch Editor` / `Copy Funnel & Go to Flow Builder`) so moving between CDFX/Compare exports, Patch Editor, and Flows feels cohesive.

## Key Gaps vs Current Separate Diff Tools
1. **No paired `(Image_A, A2L_A, MAC_A)` vs `(Image_B, A2L_B, MAC_B)` model:** Today `compare_service.py` compares `mem_map_A` vs `mem_map_B` strictly by raw address (producing massive noise whenever linker addresses shift between builds), while `a2l_compare_service.py` and `mac_compare_service.py` diff metadata alone without decoding firmware values.
2. **No relocation-aware value equivalence filter:** Engineers cannot separate genuine calibration changes from harmless linker relocations (`addr_A != addr_B` with identical decoded physical value).
3. **No unified 3-way attribution (A2L + MAC + raw unattributed S19 bytes):** MAC drift against A2L and unattributed firmware byte spans outside A2L/MAC are not reconciled in one view/report.
4. **No cross-release calibration delta export:** Cannot export A→B calibration differences directly into a target-A2L-validated `s19app-changeset` v2.0 Patch JSON (with optional Funnel `${VAR}` bindings).

## Proposed Approach (Future `/dev-flow` Batch)
- **Step 0 (UI Design Gate):** Build 3 runnable `/tui-design` TUI layout variants in real GNOME VTE (`136×48`) + HTML decision board (and optional audio walkthrough) before any UI code.
- **Inc 1 (Headless Engine, C-7 pure):** `full_calibration_compare_service.py` — `CalibrationSetInput(image, a2l, mac=None)`, relocation-aware symbol value decoding + classification (`value_changed`, `relocated_only`, `def_changed`, `added`, `removed`, `unchanged`, `decode_error`), MAC ↔ A2L cross-check, and unattributed raw-byte span census.
- **Inc 2 (Delta Patch Export & Reports, C-7 pure):** Export selected compare deltas to target-A2L-validated Patch JSON (+ Funnel `${VAR}`, reusing `validate_patch_document_against_a2l`) + Markdown & HTML Full Calibration Compare reports wired into `report_hub_service.py`.
- **Inc 3 (TUI Workbench & App Wiring):** Approved `/tui-design` Full Calibration Compare panel/modal, `styles.tcss` Calm Dark rules, `REQUIREMENTS.md` canon fold, `trace_check.py` `0 gap(s)`, and real GNOME VTE `batch-review.html` closeout.
