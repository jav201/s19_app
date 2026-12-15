# Requirements, CDFX round-to-nearest and limits, increment 1

## User stories

**US-1.** As a calibration engineer importing a vCDM `.cdfx`, when a physical value converts to a non-integral raw value for an integer datatype, I want the importer to write the nearest representable raw integer and attach an explicit warning instead of blocking the item.

**US-2.** As a calibration engineer, when a physical value sits exactly at its A2L lower or upper limit and float64 round-trip error produces a hair-over decoded value, I want the encoder and importer to accept it without a false `A2L-DEF-LIMITS` refusal.

**US-3.** As a calibration engineer, I want a CDFX value outside `EXTENDED_LIMITS` to be classified as `blocked` with zero encoded bytes while a value inside extended limits but outside declared limits stays a `warning`.

**US-5.** As a calibration engineer, I want every rounding decision (integer raw, display precision, `TAB_INTP` off-grid) and any ignored `COM_AXIS` points to surface as an explicit warning on the import item even when a soft declared-limit warning is also present.

## Scope

- In (`s19_app/tui/a2l_definition.py`):
  - Add `rel_tol=1e-12` plus conversion-offset zero-bound `abs_tol` (computed strictly from `LINEAR` offset `b` or `RAT_FUNC` constant term `c` at physical `0.0`, never from opposite-side limits or `EXTENDED_LIMITS`) in `_limit_less` and `_limit_greater` gated strictly on `float_tol=True` (leaving 3-arg external callers such as `validate_patch_document_against_a2l` untouched per Q5=A). `_check_limits` enables `float_tol` for numeric `FLOAT64_IEEE` and non-`FLOAT32_IEEE` non-identity conversions (excluding `enum`/`TAB_VERB` and keeping float32 packing for `FLOAT32_IEEE` and strict comparison for `IDENTICAL` integers). Fail closed on non-finite values (`NaN`, `inf`, `-inf`).
  - In `_check_limits`, enforce `extended_limits` unconditionally whenever declared (including empty, one-sided, or narrower regular limits), returning `Refusal("A2L-DEF-EXTENDED", ...)` when outside extended bounds and `None` (zero notices) when inside extended bounds and regular limits are satisfied.
  - Add keyword-only `round_to_nearest: bool = False` to `encode_definition` and `encode_values`. Default mode (`round_to_nearest=False`) preserves all existing Patch Editor refusal rules (`R-A2L-DEF.41`, `.42`, `.54`, `.55`, `.131`) unchanged; `R-A2L-DEF.176` and `.177` govern only the opt-in `round_to_nearest=True` mode.
  - When `round_to_nearest=True`: gate integer raw rounding strictly to `definition.kind == "number"` and `definition.datatype in _COUNT_DATATYPES`; reuse frozen `_invert_physical_to_raw` from `s19_app/tui/a2l.py` (do NOT edit `a2l.py`) catching `OverflowError` as `A2L-DEF-ENCODE`; round finite non-integral raw via Python `round()` (half-to-even) and pack via frozen `encode_physical_to_raw_bytes` with `IDENTICAL` (enforcing `lo <= round(raw) <= hi` and length checks); keep exact-integer `A_UINT64`/`A_INT64` precision loss (`> 2^53`) and non-finite decoded physical values refused as `A2L-DEF-PRECISION`; convert display-precision mismatch and off-grid `TAB_INTP` table writes (from `_reverse_table_form`, `_invert_physical_to_raw`, or `encode_physical_to_raw_bytes`) into sanitized (`_operator_echo`, `_bounded_message`) rounding notices without clobbering `R-A2L-DEF.44` extended-limit notices; bound multi-element rounding notices in `encode_values` to the first 10 entries plus 1 folded summary notice.
- Out: `s19_app/tui/a2l.py` stays engine-frozen and unmodified; `cdfx_import_service.py` wiring lands in `inc-2`; `plan_cdfx_patch_export` / `validate_patch_document_against_a2l` stay untouched per Q5=A (export-gate tolerance logged as follow-up in `03-rulings.md` F-9); no UI changes.

## Definitions

```text
round-to-nearest   Opt-in encode mode (`round_to_nearest=True`) on
                   `encode_definition` and `encode_values` for numeric
                   definitions that rounds a finite, datatype-in-range
                   non-integral integer raw value via round-half-to-even and
                   reports the stored physical value in `Encoded.notices`
                   instead of refusing.
ULP tolerance      Relative tolerance `1e-12` (with zero-bound `abs_tol`
                   derived strictly from the conversion offset at physical 0.0,
                   never from opposite-side limits) applied when `float_tol`
                   is enabled for numeric `FLOAT64_IEEE` and non-`FLOAT32_IEEE`
                   non-identity conversions (excluding `enum`/`TAB_VERB`) to
                   absorb IEEE 754 float64 round-trip error.
```

## Requirements

New rows take ids after `R-A2L-DEF.174`, the last `R-A2L-DEF` row in `REQUIREMENTS.md`.

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-A2L-DEF.175 | When the system checks a physical limit for a numeric `FLOAT64_IEEE` definition or a numeric non-`FLOAT32_IEEE` definition with a non-identity conversion method, the system shall treat a finite value within relative tolerance `1e-12` of a non-zero bound or within `1e-12` times the conversion offset scale of a zero bound as inside the limit and refuse non-finite values. [US-2] | 10/10 checks: `FLOAT64_IEEE` `LINEAR 6.483416969014915` at `1000.0` and `-1000.0`, `UWORD` `LINEAR 0.1` at `0.3`, `UWORD` `LINEAR -0.1 + 0.3` at `0.0`, `FLOAT64_IEEE` `LINEAR 0.3 + 100.0` at `0.0`, and `FLOAT32_IEEE` packing pass; `0..DBL_MAX` and `0..FLT_MAX` (`EXTENDED_LIMITS`) reject `-1000000`, `TAB_VERB` `0..1e308` rejects `-1`, `1000.001` and `IDENTICAL` `A_UINT64` `10**13 + 1` refuse, and `NaN`/`inf`/`-inf` fail closed | a mutant that removes the `rel_tol=1e-12` or conversion-offset zero-bound `abs_tol` tolerance so `1000.0` or `0.0` refuses `A2L-DEF-LIMITS` |
| R-A2L-DEF.176 | When the system encodes a numeric scalar or multi-element definition with round-to-nearest enabled for an integer datatype whose finite converted raw value rounds half-to-even inside the datatype range, the system shall write that rounded integer raw value and emit a bounded sanitized rounding notice naming the stored physical value, capping multi-element rounding notices at 10 entries plus 1 summary notice. [US-1] | 9/9 checks: `LINEAR 3.0` UWORD `5000` writes raw `1667` with notice naming `5001`, `RAT_FUNC` rounds with notice and `1e200` refuses `A2L-DEF-ENCODE` without raising, `BIT_MASK` rounds in-mask and refuses overflow, `enum` (`TAB_VERB`) is not rounded or broken, out-of-datatype-range refuses `A2L-DEF-ENCODE`, `FORMAT %.0` sub-unit rounding displays `0.999` rather than `1 to 1`, 25-element rounded `VAL_BLK` emits 11 rounding notices (10 + 1 summary), long numeric input is echo-sanitized and bounded, and default mode still refuses `not integral` | a mutant that drops the raw rounding limb so `LINEAR 3.0` `5000` returns `A2L-DEF-ENCODE`, or drops the 10-notice cap |
| R-A2L-DEF.177 | When the system encodes a number definition with round-to-nearest enabled for a finite decoded value that differs at display precision or comes from an off-grid interpolated table entry, the system shall accept the bytes and emit a bounded sanitized rounding notice naming the stored physical value without suppressing extended-limit notices, and still refuse exact 64-bit integer precision loss and non-finite decoded values. [US-5] | 7/7 checks: `TAB_INTP` off-grid `2.1` (both `_table_form` and hand-built `_table_form=None`) writes raw for `2.2` with notice naming `2.2`, display-precision mismatch writes bytes with notice naming stored text, post-rounding extended-limit notice is preserved alongside rounding notice, exact `A_UINT64` `9007199254740993` and `18446744073709550000` still refuse `A2L-DEF-PRECISION`, `UBYTE` `LINEAR 1e308` decoded `inf` refuses `A2L-DEF-PRECISION`, `TAB_NOINTP` off-grid still refuses, and default mode still refuses `A2L-DEF-PRECISION` | a mutant that omits the rounding notice, suppresses the `R-A2L-DEF.44` notice, or accepts exact `A_UINT64` `9007199254740993` |
| R-A2L-DEF.178 | If a definition declares extended limits and receives a value outside those extended limits regardless of whether regular limits are empty, one-sided, or wider, then the system shall give the refusal `A2L-DEF-EXTENDED`. [US-3] | 5/5 checks: out-of-extended with empty regular limits (above and below), one-sided regular limits (`0..None`), and narrower extended limits (`10..90` inside `0..100`) all refuse `A2L-DEF-EXTENDED` with the `R-A2L-DEF.45` message, while an in-extended value with empty regular limits returns zero notices | a mutant that returns early on regular limits before checking `extended_limits` so an out-of-extended value passes |

## Slice

| Function | File | Requirements |
|---|---|---|
| _limit_less, _limit_greater, _limit_zero_abs_tol, _check_limits, _encode_number_with_meta, _encode_number, encode_definition, encode_values | s19_app/tui/a2l_definition.py | R-A2L-DEF.175, R-A2L-DEF.176, R-A2L-DEF.177, R-A2L-DEF.178 |
