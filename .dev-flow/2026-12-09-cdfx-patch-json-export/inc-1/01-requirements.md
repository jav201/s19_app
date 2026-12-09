# Inc 1 Requirements — Headless A2L-Consistent CDFX Patch JSON Export & A2L/Overlap Validator

- **Batch:** `2026-12-09-cdfx-patch-json-export`
- **Increment:** `inc-1`
- **User Stories:** `US-CDFX-EXP-1`, `US-CDFX-EXP-2`
- **US-CDFX-EXP-1:** As a calibration engineer importing vCDM `.cdfx` deltas, I export strictly A2L-consistent calibration changes directly to a reusable `s19app-changeset` v2.0 `.json` file in `patches/` (filtering out unchanged baseline values and holding warnings/blocked items by default) so Patch Editor and Flow Builder can consume them immediately.
- **US-CDFX-EXP-2:** As an engineer running multi-variant Flows with Funnel variables (`${VAR}`), I can parameterize selected exported calibration entries with Funnel variables while the system enforces A2L calibration limits, datatype/enum validity, and zero cross-symbol memory overlap both at export time and during Flow Execution substitution.
- **Target Source Files (1/4):**
  - `s19_app/tui/services/cdfx_import_service.py` *(headless pure service — zero UI imports)*

## EARS Requirements

### R-CDFX-EXP.1 — Delta-only and strict A2L consistency gate filtering
- **Story:** `US-CDFX-EXP-1`
- **Pass threshold:** `3/3`
- **Negative control (`M1`):** Include `unchanged` or `warning` items when `changed_only=True` and `strict_a2l=True`.
- **Statement:** When `plan_cdfx_patch_export(plan, a2l_data, config)` evaluates a reconciled `CdfxImportPlan`, the system shall exclude every `blocked` item unconditionally, exclude `unchanged` items when `config.changed_only` is `True`, hold `warning` items (soft-limit breaches, unit mismatches, `LOCKED` flags) when `config.strict_a2l` is `True`, and report exact `exported_count`, `held_warning_count`, `skipped_unchanged_count`, and `blocked_count`.

### R-CDFX-EXP.2 — Addressing mode (`symbol` vs `address`) and v2.0 JSON emission
- **Story:** `US-CDFX-EXP-1`
- **Pass threshold:** `3/3`
- **Negative control (`M2`):** Stamp `"symbol"` even when `config.addressing == "address"` or omit `"symbol"` when `config.addressing == "symbol"`.
- **Statement:** When `config.addressing == "symbol"`, the system shall emit canonical v2.0 `s19app-changeset` (`kind="change"`) JSON entries carrying both `"address"` and `"symbol"` for every symbol-eligible item, and when `config.addressing == "address"`, the system shall emit fixed `"address"` + `"bytes"` entries without `"symbol"`.

### R-CDFX-EXP.3 — Validated Funnel `${VAR}` parameterization and companion snippet
- **Story:** `US-CDFX-EXP-2`
- **Pass threshold:** `3/3`
- **Negative control (`M3`):** Accept an invalid Funnel name (e.g. `"bad-var!"`) or duplicate variable name across two symbols without refusing.
- **Statement:** When `config.funnel_bindings` maps selected symbol names to Funnel variable names, the system shall validate every variable name against `FUNNEL_NAME_RE` (`^[A-Z0-9_]{1,32}$`) with zero duplicates, emit `"bytes": "${<VAR>}"` in the JSON payload, and return deterministic companion `(var_name, default_hex)` defaults plus formatted `NAME=value` text.

### R-CDFX-EXP.4 — Export-time round-trip verification via `substitute_funnel` + `parse_change_document`
- **Story:** `US-CDFX-EXP-2`
- **Pass threshold:** `3/3`
- **Negative control (`M4`):** Skip round-trip substitution/parse verification before declaring a plan ready to export.
- **Statement:** When `plan_cdfx_patch_export` produces candidate JSON text, the system shall substitute `funnel_defaults` through `flow_model.substitute_funnel`, parse the substituted JSON through `changes.io.parse_change_document(..., a2l_context=a2l_data)` with zero ERROR issues, and run `validate_patch_document_against_a2l` before allowing export.

### R-CDFX-EXP.5 — Reusable A2L calibration rule validator (`CHG-A2L-RULE`)
- **Story:** `US-CDFX-EXP-2`
- **Pass threshold:** `3/3`
- **Negative control (`M5`):** Skip limit checking in `validate_patch_document_against_a2l` so out-of-range Funnel-substituted bytes pass with zero errors.
- **Statement:** When `validate_patch_document_against_a2l(document, a2l_data, strict_limits=True)` inspects a `ChangeDocument`, the system shall decode every symbol-stamped entry's candidate bytes via `a2l_definition` (`decode_definition` for scalars/enums/text, `decode_values` for arrays/curves/maps) and emit a `CHG-A2L-RULE` ERROR whenever decoded values are non-finite, violate A2L lower/upper limits (or extended limits when `strict_limits=False`), fail enum-table membership, fail UTF-8 decoding, or drift from the A2L definition's address/length.

### R-CDFX-EXP.6 — Cross-symbol A2L memory overlap detection (`CHG-A2L-OVERLAP`)
- **Story:** `US-CDFX-EXP-2`
- **Pass threshold:** `3/3`
- **Negative control (`M6`):** Skip checking entry byte spans against sibling A2L tags so an overlapping write passes without `CHG-A2L-OVERLAP`.
- **Statement:** When `validate_patch_document_against_a2l(document, a2l_data)` inspects any entry (symbol-addressed or address-only), the system shall compare `[entry.address, entry.address + len(entry.encoded_bytes))` against every tag in `a2l_data` and emit a `CHG-A2L-OVERLAP` ERROR whenever the span overlaps any different A2L symbol or a `shared_with` aliased symbol.

### R-CDFX-EXP.7 — Containment-checked atomic export into `patches/` (`export_cdfx_to_patch_json`)
- **Story:** `US-CDFX-EXP-1`
- **Pass threshold:** `3/3`
- **Negative control (`M7`):** Write a file to disk even when `plan_cdfx_patch_export` refused the export (e.g. 0 eligible items or invalid Funnel variable name).
- **Statement:** When `export_cdfx_to_patch_json(plan, a2l_data, base_dir, config, dest_dir=None)` executes on a valid export plan, the system shall atomically write the UTF-8 LF JSON file into `dest_dir` (or workarea `patches/` by default) through workarea containment staging with `.json` normalization and collision deduplication, and shall write zero files whenever the export plan is refused.

### R-CDFX-EXP.8 — Headless C-7 purity and zero UI imports
- **Story:** `US-CDFX-EXP-2`
- **Pass threshold:** `3/3`
- **Negative control (`M8`):** Add a `textual` or `rich` import to `s19_app/tui/services/cdfx_import_service.py`.
- **Statement:** The system shall keep `s19_app/tui/services/cdfx_import_service.py` free of `textual`, `rich`, and `insight_style` imports (`C-7`).
