# CDFX round-to-nearest and limits, increment 1 graph

Prototype graph for `inc-1`, written as differences from `main` (`98167f438`). Single edited source module: `s19_app/tui/a2l_definition.py`. Frozen read-only contract: `s19_app/tui/a2l.py` (`_invert_physical_to_raw`, `encode_physical_to_raw_bytes`).

## Nodes

_limit_less
req: R-A2L-DEF.175
in: float value; float limit; Optional[str] datatype; bool float_tol = False
out: bool is_below
func: compares `value < limit` using float32 packing for `FLOAT32_IEEE`; for `FLOAT64_IEEE` or when `float_tol` is True, returns `False` if `math.isclose(value, limit, rel_tol=1e-12, abs_tol=0.0)` so float64 round-trip error never triggers a false lower-limit refusal; stays strict for `IDENTICAL` integer datatypes
examples: (T-1) `FLOAT64_IEEE` value `-1000.0000000000001`, limit `-1000.0` -> `False`; `value=-1000.001` -> `True`; `A_UINT64` `float_tol=False` `limit - 1` -> `True`
module: s19_app/tui/a2l_definition.py

_limit_greater
req: R-A2L-DEF.175
in: float value; float limit; Optional[str] datatype; bool float_tol = False
out: bool is_above
func: compares `value > limit` using float32 packing for `FLOAT32_IEEE`; for `FLOAT64_IEEE` or when `float_tol` is True, returns `False` if `math.isclose(value, limit, rel_tol=1e-12, abs_tol=0.0)` so float64 round-trip error never triggers a false upper-limit refusal; stays strict for `IDENTICAL` integer datatypes
examples: (T-2) `FLOAT64_IEEE` value `1000.0000000000001`, limit `1000.0` -> `False`; `UWORD` `float_tol=True` value `0.30000000000000004`, limit `0.3` -> `False`; `A_UINT64` `float_tol=False` `limit + 1` -> `True`
module: s19_app/tui/a2l_definition.py

_check_limits
req: R-A2L-DEF.175, R-A2L-DEF.178
in: Definition definition; float limit_value; str text
out: Refusal | str | None outcome
func: checks `definition.extended_limits` even when regular `definition.limits` has `lower=None, upper=None`, returning `Refusal("A2L-DEF-EXTENDED", ...)` when outside extended bounds; passes `float_tol=(definition.datatype == "FLOAT64_IEEE" or definition.conversion_type not in (None, "IDENTICAL"))` to `_limit_less`/`_limit_greater`; preserves `A2L-DEF-LIMITS` refusal and inside-extended notice order unchanged when regular limits are present
examples: (T-3) `FLOAT64_IEEE` `LINEAR 6.483416969014915`, limits `0..1000`, `1000.0000000000001` -> `None`; empty regular limits with `extended_limits=(-10, 5010)` and `6000.0` -> `Refusal("A2L-DEF-EXTENDED", ...)`
module: s19_app/tui/a2l_definition.py

_encode_number_with_meta
req: R-A2L-DEF.176, R-A2L-DEF.177
in: Definition definition; dict a2l_data; float value; bool round_to_nearest = False
out: tuple[bytes, bool, tuple[str, ...]] | Refusal encoded_raw
func: encodes `value` using `_reverse_table_form` (capturing `_flag` when `round_to_nearest=True`) and frozen `s19_app/tui/a2l.py`; when `round_to_nearest=True` on an integer datatype (`datatype not in _FLOAT_DATATYPES`), calls frozen `_invert_physical_to_raw` first, refuses on conversion error or non-finite raw, rounds non-integral finite raw (`not math.isclose(raw, round(raw), rel_tol=0.0, abs_tol=1e-6)`) to `float(round(raw))` setting `was_raw_rounded=True`, and packs through frozen `encode_physical_to_raw_bytes` with `IDENTICAL` so datatype range `[lo, hi]` and length checks stay identical; returns `(bytes, was_raw_rounded, encode_notices)`
examples: (T-4) UWORD `LINEAR 3.0` `5000.0`, `round_to_nearest=True` -> `(b'\x83\x06', True, ())`; `round_to_nearest=False` -> `Refusal("A2L-DEF-ENCODE", ...)`
examples: (T-5) UWORD `LINEAR 3.0` `300000.0`, `round_to_nearest=True` -> `Refusal("A2L-DEF-ENCODE", "... outside the UWORD range")`
examples: (T-6) `TAB_INTP` off-grid `2.1`, `round_to_nearest=True` -> `(raw_bytes_for_2_2, False, ("C_TAB: the value 2.1 is not a table value - the write proceeds as 2.2",))`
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
func: adds keyword-only `round_to_nearest: bool = False`; calls `_encode_number_with_meta`; when `round_to_nearest=True`, never refuses `A2L-DEF-PRECISION` for representable decoded values and instead appends any table notice plus a bounded rounding notice (`<name>: <text> rounded to nearest stored value <stored>`) whenever `was_raw_rounded` or precision mismatch occurred (without duplicating an existing table notice); still runs `_check_limits` on the written value and preserves all refusals when `round_to_nearest=False`
examples: (T-8) UWORD `LINEAR 3.0` limits `None..None` `"5000"`, `round_to_nearest=True` -> `Encoded` with bytes for `1667` and notice `"C_U16_X3: 5000 rounded to nearest stored value 5001"`
examples: (T-9) `TAB_INTP` `"2.1"`, `round_to_nearest=True` -> `Encoded` with notice naming `2.2`; `round_to_nearest=False` -> `Refusal("A2L-DEF-PRECISION", ...)`
examples: (T-10) `FLOAT64_IEEE` `LINEAR 6.483416969014915` limits `0.0..1000.0` `"1000.0"`, `round_to_nearest=False` -> `Encoded` with zero notices
module: s19_app/tui/a2l_definition.py

encode_values
req: R-A2L-DEF.176, R-A2L-DEF.177
in: Definition definition; dict a2l_data; Mapping[object, str] edit; Mapping[int, int] image; bool round_to_nearest = False
out: Encoded | Refusal encoded
func: adds keyword-only `round_to_nearest: bool = False` and forwards it to `encode_definition` on both the scalar fast path and the multi-element / `STD_AXIS` loop, collecting every rounding notice into `Encoded.notices` while preserving axis monotony and span checks unchanged
examples: (T-11) `VAL_BLK` UWORD `LINEAR 3.0` `{(0,): "5000", (1,): "3000"}`, `round_to_nearest=True` -> `Encoded` writing raw `[1667, 1000]` with rounding notice for element 0
module: s19_app/tui/a2l_definition.py
