# Inc 1 Requirements — Headless Full Calibration Set Compare Engine & Validated Delta Export

- **Batch:** `2026-12-09-full-cal-compare`
- **Increment:** `inc-1`
- **User Stories:** `US-FULL-CMP-1`, `US-FULL-CMP-2`
- **US-FULL-CMP-1:** As a calibration engineer, I can load two independent calibration sets — Set A (`S19/HEX + A2L [+ MAC]`) vs Set B (`S19/HEX + A2L [+ MAC]`) — and compare every calibration symbol (scalars, enums, ASCII, `VAL_BLK`, `CURVE`, `MAP`) relocation-aware across `Physical / Raw Dec / Raw Hex / UTF-8`, separating genuine value changes from harmless relocated-only symbols and A2L definition changes.
- **US-FULL-CMP-2:** As an integration engineer comparing two `S19/HEX + A2L + MAC` sets, I want MAC tag movement reconciled against A2L symbol movement (`MAC ↔ A2L drift`) plus an unattributed raw firmware byte coverage census so 100% of changed binary bytes are accounted for, and I want to export selected A↔B calibration deltas into target-A2L-validated `s19app-changeset` v2.0 Patch JSON (+ optional Funnel `${VAR}`).
- **Target Source Files (1/4):**
  - `s19_app/tui/services/full_calibration_compare_service.py` *(new headless pure service — zero UI imports)*

## EARS Requirements

### R-FULL-CMP.1 — Paired artifact-set assembly (`S19/HEX + A2L [+ MAC]`) and fail-closed refusals
- **Story:** `US-FULL-CMP-1`
- **Pass threshold:** `3/3`
- **Negative control (`M1`):** Accept a missing firmware image or unreadable A2L without returning `refused=True`, or refuse comparing two distinct S19 images that share the same A2L file.
- **Statement:** When `compare_full_calibration_sets(set_a, set_b, *, base_dir=None)` evaluates two `CalibrationSetSpec` inputs (`image_path`, `a2l_path`, optional `mac_path`), the system shall load both S19 and Intel HEX firmware images, parse both A2L files (allowing Set A and Set B to share the same A2L/MAC file when comparing calibration dumps on one release), compute SHA-256 provenance digests on each loaded artifact, and return `refused=True` with clear diagnostics whenever either image or A2L is missing, unreadable, or fails to parse.

### R-FULL-CMP.2 — Relocation-aware scalar, enum, and ASCII calibration value comparison
- **Story:** `US-FULL-CMP-1`
- **Pass threshold:** `3/3`
- **Negative control (`M2`):** Classify a relocated symbol with an identical decoded value as `val_changed` instead of `relocated_only`, or fail to populate 4-base (`phys`, `dec`, `hex`, `utf`) and `addr_offset` fields.
- **Statement:** When comparing shared A2L `CHARACTERISTIC` symbols (`VALUE`, `ENUM`, `ASCII`) across Set A and Set B, the system shall decode Set A bytes strictly via `A2L_A` at `addr_a` and Set B bytes strictly via `A2L_B` at `addr_b`, populate synchronized 4-base strings (`phys_a`/`phys_b`, `dec_a`/`dec_b`, `hex_a`/`hex_b`, `utf_a`/`utf_b`, signed `addr_offset`, numeric `delta_value`, and Set B limit compliance `in_limits_b`), classify identical decoded values at moved addresses as `relocated_only` (not `val_changed`), identical values at identical addresses as `unchanged`, changed values as `val_changed`, and symbols present on only one side as `added` or `removed`.

### R-FULL-CMP.3 — Multi-element `VAL_BLK`, `CURVE`, and `MAP` cell/axis delta comparison
- **Story:** `US-FULL-CMP-1`
- **Pass threshold:** `3/3`
- **Negative control (`M3`):** Report `changed_cells == 0` for a 2D `MAP` or 1D `CURVE` whose elements changed across Set A and Set B, or omit structured curve/map series payloads.
- **Statement:** When comparing `VAL_BLK`, `CURVE`, or `MAP` characteristics across Set A and Set B, the system shall decode both element sequences and axis points via `decode_values`, compute exact `changed_cells`, `total_cells`, `max_abs_delta`, and preserve structured `MultiElementDelta` payloads (`shape`, `x_axis_a`/`x_axis_b`, `y_axis_a`/`y_axis_b`, `values_a`, `values_b`, `deltas`) for TUI heatmap and H2 HTML SVG rendering.

### R-FULL-CMP.4 — A2L schema/definition delta reconciliation (`def_changed`)
- **Story:** `US-FULL-CMP-1`
- **Pass threshold:** `3/3`
- **Negative control (`M4`):** Ignore A2L limit or breaking datatype/layout changes from `compare_a2l_files` so a symbol with tightened limits or changed datatype is misclassified without `def_changed` / `a2l_risk`.
- **Statement:** When `A2L_A` and `A2L_B` differ on a shared symbol's A2L definition (`limits`, `breaking`, or `meta` attributes reported by `compare_a2l_files`), the system shall attach `a2l_risk` and changed attribute names to the row, classify limit or breaking schema changes as `def_changed` (while retaining decoded Set A and Set B values when decodable), and never report a breaking schema change as `unchanged` or `relocated_only`.

### R-FULL-CMP.5 — 3-Layer MAC ↔ A2L address-shift reconciliation (`mac_drift`)
- **Story:** `US-FULL-CMP-2`
- **Pass threshold:** `3/3`
- **Negative control (`M5`):** Skip checking `mac_offset != a2l_offset` so a MAC tag drifting from its A2L symbol reports `"synced"` instead of `"drift"` (`mac_drift`).
- **Statement:** When both `set_a.mac_path` and `set_b.mac_path` are provided, the system shall run `compare_mac_files(..., allow_same_file=True)` and cross-check every shared symbol's MAC address shift against its A2L address shift (and exact Set B MAC vs A2L address), recording `mac_status="synced"` when aligned, emitting `mac_status="drift"` with signed `mac_drift_bytes` and a `mac_drift` triage record whenever MAC and A2L disagree, and surfacing MAC-only moved/added/removed tags.

### R-FULL-CMP.6 — Unattributed raw firmware byte census and proportional coverage metrics
- **Story:** `US-FULL-CMP-2`
- **Pass threshold:** `3/3`
- **Negative control (`M6`):** Omit changed firmware bytes outside all A2L/MAC spans from `unattributed_spans` or compute coverage bytes that do not account for `total_changed_bytes`.
- **Statement:** When comparing `mem_map_a` and `mem_map_b`, the system shall identify every changed firmware byte outside all known A2L and MAC spans on both sets, coalesce contiguous unattributed addresses into deterministic sorted `UnattributedSpan` records (`start`, `end`, `length`, `bytes_a`, `bytes_b`), and compute `BinaryCoverageSummary` (`a2l_changed_bytes`, `mac_only_changed_bytes`, `unattributed_changed_bytes`, `total_changed_bytes`, and percentage breakdown summing to `100.0%` whenever `total_changed_bytes > 0`).

### R-FULL-CMP.7 — Deterministic triage ordering and bidirectional target-A2L-validated delta Patch JSON export
- **Story:** `US-FULL-CMP-2`
- **Pass threshold:** `3/3`
- **Negative control (`M7`):** Skip `validate_patch_document_against_a2l` during `export_compare_deltas_to_patch_json` so an out-of-limits target calibration delta exports cleanly without refusal.
- **Statement:** The system shall order `FullCalCompareResult.rows` deterministically by triage severity (`val_changed`, `def_changed`, `mac_drift`, `added`, `removed`, `relocated_only`, `unchanged`) then symbol name, and `export_compare_deltas_to_patch_json(result, *, direction="a_to_b"|"b_to_a", selected_symbols=None, addressing="symbol"|"address", funnel_bindings=None, file_name="", base_dir=None, dest_dir=None)` shall re-encode selected deltas against the **target set's A2L**, validate every emitted entry via `validate_patch_document_against_a2l` (`CHG-A2L-RULE` and `CHG-A2L-OVERLAP`), support Funnel `${VAR}` bindings with companion defaults, and write atomically into `patches/` while writing `0` files on any refusal.

### R-FULL-CMP.8 — Headless C-7 purity and zero frozen-engine modifications
- **Story:** `US-FULL-CMP-1`
- **Pass threshold:** `3/3`
- **Negative control (`M8`):** Import `textual`, `rich`, or `insight_style` inside `s19_app/tui/services/full_calibration_compare_service.py`.
- **Statement:** `s19_app/tui/services/full_calibration_compare_service.py` shall contain zero imports from `textual`, `rich`, or `insight_style` (`C-7`), and Inc 1 shall modify zero frozen engine modules.
