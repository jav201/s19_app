# CDFX round-to-nearest and limits, increment 2 graph

Prototype graph for `inc-2`, written as differences from `inc-1` (`7a564c35c`) and updated for E3 findings F-1 through F-8 and E5 findings F-9 through F-13. Two edited source modules (within <= 4 budget): `s19_app/tui/a2l_definition.py` (parse `AXIS_DESCR` `EXTENDED_LIMITS`, E3 F-2, E5 F-11, F-12) and `s19_app/tui/services/cdfx_import_service.py`.

## Nodes

_axis_extended_limits
req: R-CDFX.26
in: tuple[str, ...] header
out: Optional[Limits] extended_limits
func: scans `header[6:]` (tokens after the 6-word `AXIS_DESCR` header) for the first `EXTENDED_LIMITS` keyword followed by two finite numbers parsed via `_read_limits`, mirroring `_object_record` and skipping single-argument `AXIS_DESCR` keyword operands (`FORMAT`, `PHYS_UNIT`, `UNIT`, `AXIS_PTS_REF`, `CURVE_AXIS_REF`, `MONOTONY`, `DEPOSIT`, `MAX_GRAD`, `BYTE_ORDER`, `STEP_SIZE`) so a quoted format operand like `FORMAT "EXTENDED_LIMITS" 0 8000` is never misread; returns `None` when absent or malformed (E3 F-2, E5 F-11)
examples: (T-0) `("STD_AXIS", "NO_INPUT_QUANTITY", "CM_X3", "4", "0", "5000", "EXTENDED_LIMITS", "0", "8000")` -> `Limits(0.0, 8000.0, "0", "8000")`; `("STD_AXIS", ..., "FORMAT", "EXTENDED_LIMITS", "0", "8000")` -> `None`; `("STD_AXIS", ..., "EXTENDED_LIMITS", "a", "b")` -> `None`
module: s19_app/tui/a2l_definition.py

_read_axis
req: R-CDFX.26
in: str name; str name_echo; str byte_order; str letter; dict axis_section; Optional[Mapping] layout; dict a2l_data; dict maps
out: AxisDefinition | Refusal axis_def
func: populates `AxisDefinition.points.extended_limits=_axis_extended_limits(header)` instead of hardcoding `None`, enabling end-to-end A2L `AXIS_DESCR` `EXTENDED_LIMITS` enforcement during `encode_values` and CDFX reconciliation (E3 F-2, E5 F-12)
examples: (T-0b) `CHARACTERISTIC CURVE` with `/begin AXIS_DESCR STD_AXIS ... 0 5000 EXTENDED_LIMITS 0 8000 /end AXIS_DESCR` -> `axis.points.extended_limits == Limits(0.0, 8000.0, "0", "8000")`
module: s19_app/tui/a2l_definition.py

_limit_tolerance_for
req: R-CDFX.26
in: Definition definition
out: Tuple[bool, float] tolerance
func: returns `(float_tol, abs_tol)` matching `a2l_definition._check_limits` (`float_tol = definition.kind != "enum" and definition.conversion_type != "TAB_VERB" and definition.datatype != "FLOAT32_IEEE" and (definition.datatype == "FLOAT64_IEEE" or definition.conversion_type not in (None, "IDENTICAL"))`; `abs_tol = _limit_zero_abs_tol(definition) if float_tol else 0.0`)
examples: (T-1) `FLOAT64_IEEE` `LINEAR (6.48, 0.0)` -> `(True, 0.0)`; `UWORD` `LINEAR (-0.1, 0.3)` -> `(True, 3e-13)`; `A_UINT64` `IDENTICAL` -> `(False, 0.0)`; `TAB_VERB` -> `(False, 0.0)`
module: s19_app/tui/services/cdfx_import_service.py

_relax_definition_limits
req: R-CDFX.25, R-CDFX.26
in: Definition definition
out: Definition relaxed
func: returns a copy of `definition` (and its axes) clearing ONLY regular declared `limits` when `definition.kind in ("number", "array", "curve", "map") and definition.conversion_type != "TAB_VERB"`, and clearing `axis.points.limits` when `axis.points.kind == "number" and axis.points.conversion_type != "TAB_VERB"` (E3 F-4), while preserving `extended_limits` unconditionally on both `definition` and every `axis.points` so `encode_definition` and `encode_values` always enforce `EXTENDED_LIMITS` as hard `A2L-DEF-EXTENDED` refusals
examples: (T-2) `Definition(kind="number"|"array"|"curve"|"map")` with `limits=(0, 5000)` and `extended_limits=(0, 5010)` -> `limits=(None, None)` and `extended_limits=(0, 5010)` preserved; `CURVE` `STD_AXIS` with `axis.points.extended_limits=(0, 8000)` -> `axis.points.limits=(None, None)` and `axis.points.extended_limits=(0, 8000)` preserved; `TAB_VERB` -> `limits` untouched
module: s19_app/tui/services/cdfx_import_service.py

_check_scalar_limits
req: R-CDFX.26
in: Definition definition; str value_text; List[str] warnings
out: Tuple[bool, bool] warned_sides
func: checks one finite numeric scalar against `definition.limits` using `_limit_tolerance_for(definition)` passed into `_limit_less` and `_limit_greater` (`float_tol`, `abs_tol`); skips non-finite parsed inputs (`not math.isfinite(parsed)`, letting the encoder fail closed cleanly, E3 F-7); sanitizes echoed value and limit text with `_operator_echo` and caps each appended warning via `_bounded_message` (E3 F-5); returns `(below_warned, above_warned)` (E3 F-3)
examples: (T-3) `FLOAT64_IEEE` `LINEAR 6.483416969014915` `0..1000` with `"1000.0"` -> `(False, False)` (0 warnings); `UWORD` `0..5000` with `"5005"` -> `(False, True)` (bounded warning appended); `"1e400"` -> `(False, False)`; `"0"*500000 + "5001"` -> warning length `<= 1024`
module: s19_app/tui/services/cdfx_import_service.py

_check_series_limits
req: R-CDFX.26
in: Definition target_def; Sequence[str] values; str label; List[str] warnings
out: Tuple[bool, bool] warned_sides
func: checks a sequence of finite numeric value strings against `target_def.limits` using `_limit_tolerance_for(target_def)` passed into `_limit_less` and `_limit_greater` (`float_tol`, `abs_tol`); skips non-finite parsed inputs (`not math.isfinite(parsed)`, E3 F-7); sanitizes extreme value and limit text with `_operator_echo` and caps each summary warning via `_bounded_message` (E3 F-5); returns `(below_warned, above_warned)` (E3 F-3)
examples: (T-4) `VAL_BLK` `FLOAT64_IEEE` `0..1000` with `["0.0", "1000.0"]` -> `(False, False)`; `VAL_BLK` `UWORD` `0..5000` with `["5005", "5010"]` -> `(False, True)` (`"2 element value(s) exceed A2L upper limit 5000 (max 5010)"`)
module: s19_app/tui/services/cdfx_import_service.py

_check_post_encode_scalar_limits
req: R-CDFX.25, R-CDFX.26
in: Definition definition; dict a2l_data; Mapping[int, int] working_image; Encoded encoded; Tuple[bool, bool] warned_sides; List[str] warnings
out: None
func: when `definition.kind == "number"` and either unwarned side has a bound (`(not warned_sides[0] and limits.lower is not None) or (not warned_sides[1] and limits.upper is not None)`), overlays `encoded.data` onto a shallow copy `dict(working_image)` (E3 F-1), decodes via `decode_definition`, checks physical `decoded.value` (guarded against `Refusal`, `bool`, non-numeric, non-finite; never raw `decoded.stored`, E3 F-1) against unwarned bounds with `_limit_tolerance_for(definition)`, and appends a `_bounded_message` warning using `decoded.text` or `f"{phys:.15g}"` when `decoded.text == bound_text`, `display_text(definition, bound) == decoded.text`, or `_parse_number_text(decoded.text) == bound` (handling coarse `FORMAT` and signed-zero `-0.00` vs `0.0`, E3 F-6, E5 F-10)
examples: (T-5) UWORD `LINEAR 3.0` limits `0..5000` no extended limits, `"5000"` -> `decoded.value == 5001.0` -> appends `"Rounded stored value 5001 exceeds A2L upper limit 5000"`; `UWORD LINEAR 1e8` `"99999999.9"` (`notices=()`) -> `decoded.value == 100000000.0` -> appends upper warning; `TAB_INTP` `FORMAT %.2` `1.0000000005` vs `1.0` -> appends `"1.0000000005"` rather than `"1.00"`
module: s19_app/tui/services/cdfx_import_service.py

_check_post_encode_multi_limits
req: R-CDFX.25, R-CDFX.26
in: Definition definition; dict a2l_data; Mapping[int, int] working_image; Encoded encoded; Tuple[bool, bool] elem_warned; Sequence[Tuple[AxisDefinition, bool, bool]] axis_checks; List[str] warnings
out: None
func: determines whether elements or any CDFX-supplied `STD_AXIS` in `axis_checks` still have an unwarned declared bound; if none, returns early; otherwise overlays `encoded.data` onto a shallow copy `dict(working_image)` (E3 F-1), decodes once via `decode_values`, checks physical `cell.value` (guarded against `Refusal`, `bool`, non-numeric, non-finite; never raw `cell.stored`, E3 F-1) against unwarned bounds using `_limit_tolerance_for(...)`, and appends `_bounded_message` summary warnings using `cell.text` or `f"{phys:.15g}"` when `cell.text == bound_text or display_text(target_def, bound) == cell.text` (E3 F-6)
examples: (T-6) `VAL_BLK` UWORD `LINEAR 3.0` limits `0..5000`, `["5000", "5000"]` -> `"2 rounded element value(s) exceed A2L upper limit 5000 (max 5001)"`; mixed-side `["-3", "5000"]` (lower pre-warned, upper unwarned) -> appends post-encode upper warning too
module: s19_app/tui/services/cdfx_import_service.py

_build_multi_element_edit
req: R-CDFX.27, R-CDFX.28
in: CdfxInstance inst; Definition definition; List[str] warnings
out: Tuple[Optional[Dict[tuple, str]], List[str], List[Tuple[AxisDefinition, List[str]]], Optional[str]] built
func: validates element count, 2D `<VG>` shape, and every supplied axis point count (`len(cdfx_axis.points) != a2l_axis.point_count` returns a block reason naming both CDFX and A2L counts without truncating); writes edits for `STD_AXIS` with `has_points`; appends a `_bounded_message` warning with `_echo(a2l_axis.axis_object)` (E3 F-5) when inline CDFX points are supplied for a `COM_AXIS` or other non-stored axis (`FIX_AXIS` / `not has_points`), and emits zero warnings when `cdfx_axis.points` is empty (reference-only `COM_AXIS`)
examples: (T-7) `CURVE` `STD_AXIS` expecting 4 points given 2 points -> `(None, [], [], "Axis X point count mismatch: CDFX has 2, A2L expects 4")`
examples: (T-8) `CURVE` `COM_AXIS` (`AXIS_COMMON_RPM`, 4 pts) given 4 inline points -> valid `edit` for curve values + bounded sanitized warning naming `COM_AXIS` and `AXIS_COMMON_RPM`; given 0 inline points (`<SW-INSTANCE-REF>` only) -> valid `edit` + 0 warnings
module: s19_app/tui/services/cdfx_import_service.py

_encode_scalar_instance
req: R-CDFX.25, R-CDFX.26, R-CDFX.28
in: CdfxInstance inst; Definition definition; dict a2l_data; Mapping[int, int] working_image; List[str] warnings
out: Tuple[Optional[Encoded], Optional[str]] result
func: encodes `ASCII` unchanged; for `VALUE`/`BOOLEAN`, runs `warned_sides = _check_scalar_limits(...)`, relaxes ONLY regular numeric limits via `_relax_definition_limits` (keeping `extended_limits` enforced and `enum` limits intact), calls `encode_definition(encode_def, a2l_data, val_text, working_image, round_to_nearest=True)`, returns `(None, "[code] msg")` on any `Refusal` (including `A2L-DEF-EXTENDED`), always preserves `encoded.notices` into `warnings` with $O(N)$ `seen = set(warnings)` deduplication (E3 F-7), and calls `_check_post_encode_scalar_limits` unconditionally for any unwarned declared bound side (E3 F-3)
examples: (T-9) UWORD `LINEAR 3.0` limits `0..5000`, `EXTENDED_LIMITS 0..5010`, `"5005"` -> `Encoded` raw `1668` with BOTH `"Value 5005 exceeds A2L upper limit 5000"` AND `"C_EXT: 5005 rounded to nearest stored value 5004"`; `"5020"` -> `(None, "[A2L-DEF-EXTENDED] ...")`
examples: (T-10) UWORD `LINEAR 3.0` limits `0..5000`, `EXTENDED_LIMITS 0..5000`, `"5000"` -> `(None, "[A2L-DEF-EXTENDED] ...")` (post-rounding block); same without `EXTENDED_LIMITS` -> `Encoded` raw `1667` with BOTH rounding notice AND post-encode declared-limit warning
module: s19_app/tui/services/cdfx_import_service.py

_encode_multi_element_instance
req: R-CDFX.25, R-CDFX.26, R-CDFX.27, R-CDFX.28
in: CdfxInstance inst; Definition definition; dict a2l_data; Mapping[int, int] working_image; List[str] warnings
out: Tuple[Optional[Encoded], Optional[str]] result
func: calls `_build_multi_element_edit(inst, definition, warnings)` (failing closed on count/shape/axis mismatches and warning on ignored `COM_AXIS`/non-stored inline points), checks element and each `STD_AXIS` declared limits separately via `_check_series_limits` tracking `(below_warned, above_warned)` per series/axis (E3 F-3), relaxes ONLY regular numeric limits via `_relax_definition_limits` (keeping `extended_limits` enforced on elements and axes, E3 F-4), calls `encode_values(encode_def, a2l_data, edit, working_image, round_to_nearest=True)`, returns `(None, "[code] msg")` on any `Refusal` (including `A2L-DEF-EXTENDED` and `A2L-DEF-MONOTONY`), always preserves `encoded.notices` into `warnings` with $O(N)$ `seen = set(warnings)` deduplication (E3 F-7), and calls `_check_post_encode_multi_limits` unconditionally for any unwarned element or `STD_AXIS` declared bound side (E3 F-3)
examples: (T-11) `VAL_BLK` 25 elements `LINEAR 3.0` `"5000"` with limits `0..6000` -> `Encoded` (25 raws of `1667`) + 11 bounded rounding notices; `VAL_BLK` with element outside `EXTENDED_LIMITS` -> `(None, "[A2L-DEF-EXTENDED] ...")`; end-to-end A2L `CURVE` `STD_AXIS` (`AXIS_DESCR EXTENDED_LIMITS`) outside `EXTENDED_LIMITS` -> `(None, "[A2L-DEF-EXTENDED] ...")`
module: s19_app/tui/services/cdfx_import_service.py
