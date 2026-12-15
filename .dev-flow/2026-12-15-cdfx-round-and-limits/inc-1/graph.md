# CDFX round-to-nearest and limits, increment 1 graph

Prototype graph for `inc-1`, written as differences from `main` (`98167f438`), updated for E3 findings F-1 through F-10 and E5 findings F-11 through F-17. Single edited source module: `s19_app/tui/a2l_definition.py`. Frozen read-only contract: `s19_app/tui/a2l.py` (`_invert_physical_to_raw`, `encode_physical_to_raw_bytes`).

## Nodes

_limit_zero_abs_tol
req: R-A2L-DEF.175
in: Definition definition
out: float abs_tol
func: computes the zero-bound float round-trip `abs_tol` strictly from the conversion's offset at physical `0.0` (`_LIMIT_REL_TOL * abs(b)` for `LINEAR` with finite non-zero `b`, or `_LIMIT_REL_TOL * scale` from `RAT_FUNC` constant term `c`; `0.0` for `NO_COMPU_METHOD`, `IDENTICAL`, `TAB_VERB`, `TAB_INTP`, or `LINEAR` with `b == 0.0`); never uses opposite-side `limits` or `extended_limits` bounds so `0..FLT_MAX` and `0..DBL_MAX` never blow up `abs_tol` (E5 F-11)
examples: (T-0) `LINEAR (0.3, 100.0)` -> `1e-10`; `LINEAR (6.48, 0.0)` with `0..DBL_MAX` -> `0.0`
module: s19_app/tui/a2l_definition.py

_limit_less
req: R-A2L-DEF.175
in: float value; float limit; Optional[str] datatype; bool float_tol = False; float abs_tol = 0.0
out: bool is_below
func: returns `True` if `not math.isfinite(value)` (fail closed, E3 F-5); uses float32 packing for `FLOAT32_IEEE`; only when `float_tol` is True (keeping 3-arg external callers strictly unchanged per Q5=A, E5 F-16), returns `False` if `math.isclose(value, limit, rel_tol=1e-12, abs_tol=abs_tol if limit == 0.0 else 0.0)`; stays strict for `IDENTICAL` integer datatypes (E3 F-1, F-9)
examples: (T-1) `FLOAT64_IEEE` `float_tol=True` value `-1000.0000000000001`, limit `-1000.0` -> `False`; `UWORD` `float_tol=True`, `abs_tol=3e-13`, value `-5.55e-17`, limit `0.0` -> `False`; `NaN`/`-inf` -> `True`; `A_UINT64` `float_tol=False` `10**13 - 1` vs `10**13` -> `True`
module: s19_app/tui/a2l_definition.py

_limit_greater
req: R-A2L-DEF.175
in: float value; float limit; Optional[str] datatype; bool float_tol = False; float abs_tol = 0.0
out: bool is_above
func: returns `True` if `not math.isfinite(value)` (fail closed, E3 F-5); uses float32 packing for `FLOAT32_IEEE`; only when `float_tol` is True (keeping 3-arg external callers strictly unchanged per Q5=A, E5 F-16), returns `False` if `math.isclose(value, limit, rel_tol=1e-12, abs_tol=abs_tol if limit == 0.0 else 0.0)`; stays strict for `IDENTICAL` integer datatypes (E3 F-1, F-9)
examples: (T-2) `FLOAT64_IEEE` `float_tol=True` value `1000.0000000000001`, limit `1000.0` -> `False`; `UWORD` `float_tol=True` value `0.30000000000000004`, limit `0.3` -> `False`; `NaN`/`inf` -> `True`; `A_UINT64` `float_tol=False` `10**13 + 1` vs `10**13` -> `True`
module: s19_app/tui/a2l_definition.py

_check_limits
req: R-A2L-DEF.175, R-A2L-DEF.178
in: Definition definition; float limit_value; str text
out: Refusal | str | None outcome
func: computes `float_tol = (definition.kind != "enum" and definition.conversion_type != "TAB_VERB" and definition.datatype != "FLOAT32_IEEE" and (definition.datatype == "FLOAT64_IEEE" or definition.conversion_type not in (None, "IDENTICAL")))` (E5 F-11) and `abs_tol = _limit_zero_abs_tol(definition)` when `float_tol`; fails closed immediately on `not math.isfinite(limit_value)` so empty hand-built `extended_limits` never emit an inside-extended notice (E5 F-13); unconditionally checks `definition.extended_limits` FIRST whenever declared (handling empty, one-sided, and narrower regular limits, E3 F-7), returning `Refusal("A2L-DEF-EXTENDED", ...)` when outside extended bounds; then checks regular `definition.limits`, returning `None` when inside, `Refusal("A2L-DEF-LIMITS", ...)` when outside without extended limits, or the `R-A2L-DEF.44` notice string when outside regular limits and inside extended limits
examples: (T-3) `FLOAT64_IEEE` `LINEAR 6.483416969014915`, limits `0..1000`, `1000.0000000000001` -> `None`; `0..DBL_MAX` `-1000000` -> `Refusal("A2L-DEF-LIMITS", ...)`; `TAB_VERB` `0..1e308` `-1` -> `Refusal("A2L-DEF-LIMITS", ...)`; `UWORD` `LINEAR -0.1 + 0.3`, limits `0..0.3`, `-5.55e-17` -> `None`; empty/one-sided/wider regular limits with `extended_limits=(-10, 50)` and `100.0` -> `Refusal("A2L-DEF-EXTENDED", ...)`; empty regular limits with `extended_limits=(-10, 50)` and `25.0` -> `None`; `NaN` with empty `extended_limits` -> `Refusal("A2L-DEF-LIMITS", ...)`
module: s19_app/tui/a2l_definition.py

_encode_number_with_meta
req: R-A2L-DEF.176, R-A2L-DEF.177
in: Definition definition; dict a2l_data; float value; bool round_to_nearest = False
out: tuple[bytes, bool, tuple[str, ...]] | Refusal encoded_raw
func: encodes `value` via `_reverse_table_form` (capturing sanitized `_flag` when `round_to_nearest=True`) and frozen `s19_app/tui/a2l.py`; when `round_to_nearest and definition.kind == "number" and definition.datatype in _COUNT_DATATYPES` (strictly excluding `enum`/`TAB_VERB` and `None`/unknown datatypes, E3 F-3, F-8), looks up `method = method_table.get(method_name)` and calls frozen `_invert_physical_to_raw` wrapped in `except OverflowError:` (E3 F-8), returning `Refusal("A2L-DEF-ENCODE", ...)` on conversion error or non-finite raw, rounding non-integral raw via `round()` (half-to-even) with `was_raw_rounded=True`, and packing via frozen `encode_physical_to_raw_bytes` with `IDENTICAL` (preserving `lo <= round(raw) <= hi` range and length gates); also wraps `encode_physical_to_raw_bytes` in `except OverflowError:` and collects any conversion flags returned when `round_to_nearest=True` (handling hand-built `_table_form=None` `TAB_INTP`, E3 F-8); returns `(bytes, was_raw_rounded, encode_notices)`
examples: (T-4) UWORD `LINEAR 3.0` `5000.0`, `round_to_nearest=True` -> `(b'\x83\x06', True, ())`; `round_to_nearest=False` -> `Refusal("A2L-DEF-ENCODE", ...)`
examples: (T-5) UWORD `LINEAR 3.0` `300000.0`, `round_to_nearest=True` -> `Refusal("A2L-DEF-ENCODE", "... outside the UWORD range")`; `RAT_FUNC` `1e200` -> `Refusal("A2L-DEF-ENCODE", "... not finite")`
examples: (T-6) `TAB_INTP` off-grid `2.1` (both `_table_form` and `_table_form=None`), `round_to_nearest=True` -> `(raw_bytes_for_2_2, False, ("C_TAB: the value 2.1 is not a table value - the write proceeds as 2.2",))`; `enum` (`TAB_VERB`) with `round_to_nearest=True` -> unchanged enum encoding
module: s19_app/tui/a2l_definition.py

_encode_number
req: R-A2L-DEF.176
in: Definition definition; dict a2l_data; float value
out: bytes | Refusal raw_bytes
func: backward-compatible wrapper delegating to `_encode_number_with_meta(definition, a2l_data, value, round_to_nearest=False)` and returning bytes or `Refusal`
examples: (T-7) UWORD `LINEAR 3.0` `5000.0` -> `Refusal("A2L-DEF-ENCODE", ...)`
module: s19_app/tui/a2l_definition.py

encode_definition
req: R-A2L-DEF.175, R-A2L-DEF.176, R-A2L-DEF.177, R-A2L-DEF.178
in: Definition definition; dict a2l_data; str text; Mapping[int, int] image; bool round_to_nearest = False
out: Encoded | Refusal encoded
func: adds keyword-only `round_to_nearest: bool = False`; calls `_encode_number_with_meta`; tracks `limit_notices` separately from `round_notices` so post-rounding `R-A2L-DEF.44` extended-limit notices are never clobbered (E3 F-6); always refuses `A2L-DEF-PRECISION` when `not math.isfinite(p)` (E3 F-5) or when `definition.datatype in _COUNT_DATATYPES` with `conversion_type in (None, "IDENTICAL")` and `_exact_decimal(trimmed)` differs from `Decimal(int(p))` either as an exact integer or by `> 0.5` (protecting `A_UINT64`/`A_INT64 > 2^53` for both exact and fractional inputs, E3 F-2, E5 F-15); when `round_to_nearest=True`, converts display-precision mismatch and `was_raw_rounded` into a `_bounded_message` notice using `_operator_echo(trimmed)` and `stored_text` (or `f"{p:.15g}"` if `stored_text == trimmed` or `display_text(definition, limit_value) == stored_text` on coarse formats like `%.0`, E3 F-10, E5 F-14), deduplicated against any `TAB_INTP` notice; preserves all refusals unchanged when `round_to_nearest=False`
examples: (T-8) UWORD `LINEAR 3.0` empty limits `"5000"`, `round_to_nearest=True` -> `Encoded` with raw `1667` and notice `"C_U16_X3: 5000 rounded to nearest stored value 5001"`; limits `0..5000` + `EXTENDED_LIMITS 0..5010` emits BOTH rounding notice and `R-A2L-DEF.44` notice
examples: (T-9) `TAB_INTP` `"2.1"`, `round_to_nearest=True` -> `Encoded` with notice naming `2.2`; `A_UINT64` `"9007199254740993"` with `round_to_nearest=True` -> `Refusal("A2L-DEF-PRECISION", ...)`; `UBYTE` `LINEAR 1e308` `"1.6e308"` (`p=inf`) -> `Refusal("A2L-DEF-PRECISION", ...)`
examples: (T-10) `FLOAT64_IEEE` `LINEAR 6.483416969014915` limits `0.0..1000.0` `"1000.0"`, `round_to_nearest=False` -> `Encoded` with zero notices
module: s19_app/tui/a2l_definition.py

encode_values
req: R-A2L-DEF.176, R-A2L-DEF.177
in: Definition definition; dict a2l_data; Mapping[object, str] edit; Mapping[int, int] image; bool round_to_nearest = False
out: Encoded | Refusal encoded
func: adds keyword-only `round_to_nearest: bool = False` and forwards it to `encode_definition` on both the scalar fast path and the multi-element / `STD_AXIS` loop; bounds rounding notices (`_MAX_ROUNDING_NOTICES = 10`) by retaining the first 10 individual rounding notices plus 1 folded summary notice `<name>: <total> value(s) rounded to nearest stored value (showing first 10)` when more than 10 elements round (E3 F-4), while preserving axis monotony and span checks unchanged
examples: (T-11) `VAL_BLK` UWORD `LINEAR 3.0` 25 non-integral elements, `round_to_nearest=True` -> `Encoded` writing all 25 nearest raws with 11 notices (first 10 individual + 1 summary naming 25)
module: s19_app/tui/a2l_definition.py
