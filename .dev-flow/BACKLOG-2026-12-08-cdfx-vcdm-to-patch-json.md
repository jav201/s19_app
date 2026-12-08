# Backlog Item — vCDM CDFX Calibration-Consistent Export to Patch Editor JSON (+ Funnel Parameterization)

- **Logged:** 2026-12-07 (operator request — queued after F2 Flow Report Block & Patch Editor Revamp)
- **Status:** Logged / Architecture-grounded proposal
- **Existing foundation already in repo:**
  - `s19_app/tui/services/cdfx_reader.py` (XXE-hardened ASAM CDF 2.0/2.1 reader)
  - `s19_app/tui/services/cdfx_import_service.py` (`reconcile_cdfx_with_a2l`, `build_patch_change_document`)
  - `s19_app/tui/changes/io.py` (`serialize_change_document`, `write_change_document`)
  - `s19_app/tui/services/flow_model.py` (`substitute_funnel`, `${VAR}` placeholder grammar)

## Operator Goal
Read a `.cdfx` file exported from **Vector vCDM** (or other ASAM CDF 2.0/2.1 tooling) containing calibration changes, verify that every candidate change is **strictly consistent with the loaded A2L calibration rules** (symbol existence, `CHARACTERISTIC` kind/category, datatype, `COMPU_METHOD` conversion & precision, hard/soft A2L lower/upper limits, shape/dimensions, axis constraints, alignment/overlap), and **export the validated changes directly into a reusable Patch Editor `.json` (`s19app-changeset` v2.0) file** so that:
1. vCDM calibration deltas can be saved straight into `patches/` (or a chosen project path) and reused in the Patch Editor or Flow Builder (`▣ PATCH` block).
2. Selected calibration values/symbols can optionally be parameterized with **Funnel placeholders** (`${VAR_NAME}`) during export so one exported patch JSON can drive multiple ECU variants or firmware releases via Flow Builder's Funnel block and Flow Execution lanes.

## Key Gaps vs Current Inc 5/6 CDFX Import (`C2`)
1. **Direct validated JSON export action:** Current `Stage Patch` loads an in-memory change-set into Patch Editor (`ChangeService.load_text`); there is no 1-click **"Validate A2L Rules & Export Patch `.json`"** file export with a strict A2L consistency gate (blocking export — or forcing explicit operator acknowledgment — on limit violations, unit mismatches, locked flags, or blocked items) and provenance metadata (vCDM origin `<SYMBOLIC-FILE>`, `<DATA-FILE>`, CDFX source label, timestamp).
2. **Delta-only / changed-values filtering:** When importing a vCDM `.cdfx` against a loaded S19/HEX baseline image, provide a default **"Changed values only (`ready` != `unchanged`)"** export filter so full-dataset vCDM dumps export only the actual calibration changes rather than thousands of unchanged baseline values.
3. **Funnel `${VAR}` parameterization on export:** Allow marking chosen exported entries to emit `${VAR_NAME}` placeholders (validated against `FUNNEL_NAME_RE`) alongside a companion default Funnel variable table snippet (`NAME=value`) so the exported `.json` plugs directly into Flow Builder's Funnel + `▣ PATCH` blocks across variants/files.
4. **Symbol-addressed vs address-addressed export mode:** Allow choosing whether exported JSON entries resolve by A2L `symbol` (portable across firmware versions where addresses shifted — critical for multi-variant Flow Execution!) or fixed `address` + `bytes`, with full round-trip verification via `parse_change_document(..., a2l_context=a2l_data)`.

## Proposed Scope (Future `/dev-flow` Batch)
- **Inc 1 (Service):** `export_cdfx_to_patch_json(...)` in `cdfx_import_service.py` with strict A2L consistency gate (`strict_limits`, `changed_only`, `addressing="symbol"|"address"`, optional `funnel_bindings`), writing atomically via `changes.io.write_change_document` into `patches/` + emitting a companion verification summary.
- **Inc 2 (TUI + Flow integration):** Add `Export Patch JSON…` action (and `Changed only` / `Symbol-addressed` / `Funnel vars` toggles) to `CdfxImportPanel` (`C2`) plus refresh of Patch Editor & Flow Builder `patches/` dropdowns immediately after export.
