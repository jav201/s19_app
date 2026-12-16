# Increment plan, CDFX round-to-nearest and limit classification

Batch `.dev-flow/2026-12-15-cdfx-round-and-limits` off `main` (`98167f438`). Approved operator rulings (`2026-12-15`): Q0=A (CDFX import opt-in `round_to_nearest`, Patch Editor strict refusals preserved, float64 round-trip ULP tolerance everywhere), Q1=A (reuse frozen `s19_app/tui/a2l.py` `_invert_physical_to_raw`, zero math duplication, frozen module untouched), Q2=A (round to nearest raw integer + display-precision warning + `TAB_INTP` `_flag` propagation, never silent), Q3=A (`rel_tol=1e-12` float64 limit tolerance + CDFX post-encode declared-limit overrun stays soft warning), Q4=A (`EXTENDED_LIMITS` hard blocked, declared limits soft warning, plus `COM_AXIS` dropped-points warning), Q5=A (import-only batch, export gate untouched).

## User stories

- **US-1.** As a calibration engineer importing a vCDM `.cdfx`, when a physical value converts to a non-integral raw value for an integer datatype, I want the importer to write the nearest representable raw integer and attach an explicit warning instead of blocking the item.
- **US-2.** As a calibration engineer, when a physical value sits exactly at its A2L lower or upper limit and float64 round-trip error produces a hair-over decoded value, I want the encoder and importer to accept it without a false `A2L-DEF-LIMITS` refusal.
- **US-3.** As a calibration engineer, I want a CDFX value outside `EXTENDED_LIMITS` to be classified as `blocked` with zero encoded bytes while a value inside extended limits but outside declared limits stays a `warning`.
- **US-4.** As a calibration engineer importing a `CURVE` or `MAP`, I want a partially supplied axis to be refused with an exact point-count diagnostic and never mis-read or truncated.
- **US-5.** As a calibration engineer, I want every rounding decision (integer raw, display precision, `TAB_INTP` off-grid) and any ignored `COM_AXIS` points to surface as an explicit warning on the import item even when a soft declared-limit warning is also present.

## Increments

| Increment | Stories | Scope | Order | Shared interfaces |
|---|---|---|---|---|
| inc-1 | US-1, US-2, US-3, US-5 | `s19_app/tui/a2l_definition.py`: add scale-aware `rel_tol=1e-12` float64/converted limit tolerance in `_limit_less`/`_limit_greater` and unconditional `extended_limits` / non-finite enforcement in `_check_limits`; add opt-in `round_to_nearest: bool = False` on `encode_definition` and `encode_values` reusing frozen `_invert_physical_to_raw`, guarding enums and exact `A_UINT64`/`A_INT64` integers, catching `RAT_FUNC` `OverflowError`, converting non-integral integer raw and display-precision mismatches into bounded sanitized notices, propagating `TAB_INTP` notices, and bounding multi-element notices | 1 | `s19_app/tui/a2l.py` read-only frozen contract (`_invert_physical_to_raw`, `encode_physical_to_raw_bytes`) |
| inc-2 | US-1, US-3, US-4, US-5 | `s19_app/tui/services/cdfx_import_service.py`: pass `round_to_nearest=True` for scalar and multi-element CDFX encoding; preserve `encoded.notices` alongside soft declared-limit warnings; enforce `EXTENDED_LIMITS` as hard `blocked` while relaxing only declared limits for soft-limit warnings; verify partial-axis refusal and warn on ignored `COM_AXIS` points | 2 | `encode_definition`, `encode_values` (`inc-1`) |
