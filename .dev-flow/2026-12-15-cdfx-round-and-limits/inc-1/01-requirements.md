# Requirements, CDFX round-to-nearest and limits, increment 1

## User stories

**US-1.** As a calibration engineer importing a vCDM `.cdfx`, when a physical value converts to a non-integral raw value for an integer datatype, I want the importer to write the nearest representable raw integer and attach an explicit warning instead of blocking the item.

**US-2.** As a calibration engineer, when a physical value sits exactly at its A2L lower or upper limit and float64 round-trip error produces a hair-over decoded value, I want the encoder and importer to accept it without a false `A2L-DEF-LIMITS` refusal.

**US-5.** As a calibration engineer, I want every rounding decision (integer raw, display precision, `TAB_INTP` off-grid) and any ignored `COM_AXIS` points to surface as an explicit warning on the import item even when a soft declared-limit warning is also present.

## Scope

- In (`s19_app/tui/a2l_definition.py`):
  - Add a `rel_tol=1e-12` float round-trip tolerance in `_limit_less` and `_limit_greater` when comparing `FLOAT64_IEEE` values or non-identity converted physical values, while keeping exact comparison for `IDENTICAL` / `NO_COMPU_METHOD` integer datatypes and existing float32 packing for `FLOAT32_IEEE`.
  - In `_check_limits`, enforce `extended_limits` even when regular declared `limits` are cleared (`None..None`), so CDFX soft-limit relaxation can drop declared limits without bypassing `EXTENDED_LIMITS`.
  - Add keyword-only `round_to_nearest: bool = False` to `encode_definition` and `encode_values` (default `False` preserves all existing Patch Editor refusal rules `R-A2L-DEF.41`, `.42`, `.54`, `.55` unchanged).
  - When `round_to_nearest=True`: reuse frozen `_invert_physical_to_raw` from `s19_app/tui/a2l.py` (do NOT edit `a2l.py`) to compute fractional raw for integer datatypes, round finite in-range non-integral raw to `round(raw)` before packing through frozen `encode_physical_to_raw_bytes` (still refusing out-of-datatype-range overflow and non-invertible conversions), convert `A2L-DEF-PRECISION` into an explicit rounding notice naming the stored physical value, and propagate `TAB_INTP` off-grid `_flag` notices into `Encoded.notices`.
- Out: `s19_app/tui/a2l.py` stays engine-frozen and unmodified; `cdfx_import_service.py` wiring lands in `inc-2`; no UI changes.

## Definitions

```text
round-to-nearest   Opt-in encode mode (`round_to_nearest=True`) on
                   `encode_definition` and `encode_values` that rounds a finite,
                   datatype-in-range non-integral integer raw value to the
                   nearest integer and reports the stored physical value in
                   `Encoded.notices` instead of refusing.
ULP tolerance      Relative tolerance `1e-12` (`abs_tol=0.0`) applied to limit
                   comparisons for `FLOAT64_IEEE` and converted physical values
                   to absorb IEEE 754 float64 inverse/forward round-trip error.
```

## Requirements

New rows take ids after `R-A2L-DEF.174`, the last `R-A2L-DEF` row in `REQUIREMENTS.md`.

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-A2L-DEF.175 | When the system checks a physical limit for a `FLOAT64_IEEE` definition or a definition with a non-identity conversion method, the system shall treat a value within relative tolerance `1e-12` of the bound as inside the limit. [US-2] | 4/4 boundary pairs: `FLOAT64_IEEE` `LINEAR 6.483416969014915` at `1000.0` and `UWORD` `LINEAR 0.1` at `0.3` pass, while `1000.001` and `IDENTICAL` `A_UINT64` `limit + 1` still refuse | a mutant that removes the `rel_tol=1e-12` tolerance so `FLOAT64_IEEE` at `1000.0` refuses `A2L-DEF-LIMITS` |
| R-A2L-DEF.176 | When the system encodes a scalar or multi-element definition with round-to-nearest enabled for an integer datatype with a finite in-range non-integral raw value, the system shall write the nearest integer raw value and emit a rounding notice naming the stored physical value. [US-1] | 5/5 checks: `LINEAR 3.0` UWORD `5000` writes raw `1667` with notice naming `5001`, `RAT_FUNC` rounds to nearest raw with notice, multi-element `CURVE`/`VAL_BLK` rounds and propagates notices, out-of-datatype-range still refuses `A2L-DEF-ENCODE`, and default mode still refuses `not integral` | a mutant that drops the raw rounding limb so `LINEAR 3.0` `5000` returns `A2L-DEF-ENCODE` |
| R-A2L-DEF.177 | When the system encodes a number definition with round-to-nearest enabled for a display-precision mismatch or an off-grid interpolated table value, the system shall accept the bytes and emit a rounding notice naming the stored physical value. [US-5] | 4/4 checks: `TAB_INTP` off-grid `2.1` writes raw for `2.2` with notice naming `2.2`, `FLOAT32`/display-precision mismatch writes bytes with notice naming stored text, `TAB_NOINTP` off-grid still refuses, and default mode still refuses `A2L-DEF-PRECISION` | a mutant that omits the rounding notice so `Encoded.notices` is empty |
| R-A2L-DEF.178 | If a definition declares extended limits with empty regular limits and receives a value outside those extended limits, then the system shall give the refusal `A2L-DEF-EXTENDED`. [US-1] | 2/2 checks: value above upper extended limit and value below lower extended limit refuse `A2L-DEF-EXTENDED`, while an in-extended value passes | a mutant that returns early on empty regular limits so an out-of-extended value passes |

## Slice

| Function | File | Requirements |
|---|---|---|
| _limit_less, _limit_greater, _check_limits, _encode_number, encode_definition, encode_values | s19_app/tui/a2l_definition.py | R-A2L-DEF.175, R-A2L-DEF.176, R-A2L-DEF.177, R-A2L-DEF.178 |
