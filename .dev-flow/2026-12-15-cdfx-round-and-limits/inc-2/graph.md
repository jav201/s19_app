# CDFX round-to-nearest and limits, increment 2 graph

Prototype graph for `inc-2`, written as differences from `inc-1` (`7a564c35c`). Single edited source module: `s19_app/tui/services/cdfx_import_service.py`. Consumes `inc-1` `s19_app/tui/a2l_definition.py` (`encode_definition`, `encode_values`, `decode_definition`, `decode_values`, `_limit_less`, `_limit_greater`, `_limit_zero_abs_tol`).

## Nodes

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
func: returns a copy of `definition` (and its axes) with ONLY regular declared `limits` cleared on numeric definitions and numeric `axis.points` (leaving `enum`/`TAB_VERB` limits untouched), while preserving `extended_limits` unconditionally on both `definition` and every `axis.points` so `encode_definition` and `encode_values` always enforce `EXTENDED_LIMITS` as hard `A2L-DEF-EXTENDED` refusals
examples: (T-2) `Definition` with `limits=(0, 5000)` and `extended_limits=(0, 5010)` -> `limits=(None, None)` and `extended_limits=(0, 5010)` preserved; `CURVE` `STD_AXIS` with `axis.points.extended_limits=(0, 8000)` -> `axis.points.limits=(None, None)` and `axis.points.extended_limits=(0, 8000)` preserved
module: s19_app/tui/services/cdfx_import_service.py

_check_scalar_limits
req: R-CDFX.26
in: Definition definition; str value_text; List[str] warnings
out: bool violated
func: checks one numeric scalar against `definition.limits` using `_limit_tolerance_for(definition)` passed into `_limit_less` and `_limit_greater` (`float_tol`, `abs_tol`), appending declared-limit warnings on real violations and emitting zero warnings on float64/converted values within ULP tolerance
examples: (T-3) `FLOAT64_IEEE` `LINEAR 6.483416969014915` `0..1000` with `"1000.0"` -> `False` (0 warnings); `UWORD` `0..5000` with `"5005"` -> `True` (warning appended); `A_UINT64` `IDENTICAL` `0..10**13` with `"10000000000001"` -> `True`
module: s19_app/tui/services/cdfx_import_service.py

_check_series_limits
req: R-CDFX.26
in: Definition target_def; Sequence[str] values; str label; List[str] warnings
out: bool violated
func: checks a sequence of numeric value strings against `target_def.limits` using `_limit_tolerance_for(target_def)` passed into `_limit_less` and `_limit_greater` (`float_tol`, `abs_tol`), summarizing lower/upper violations with count and extreme text and emitting zero false warnings on float64/converted boundary values
examples: (T-4) `VAL_BLK` `FLOAT64_IEEE` `0..1000` with `["0.0", "1000.0"]` -> `False`; `VAL_BLK` `UWORD` `0..5000` with `["5005", "5010"]` -> `True` (`"2 element value(s) exceed A2L upper limit 5000 (max 5010)"`)
module: s19_app/tui/services/cdfx_import_service.py

_check_post_encode_scalar_limits
req: R-CDFX.25, R-CDFX.26
in: Definition definition; dict a2l_data; Mapping[int, int] working_image; Encoded encoded; List[str] warnings
out: None
func: when `definition.kind == "number"` and `definition.limits` has a lower or upper bound, overlays `encoded.data` onto `working_image`, decodes via `decode_definition`, and checks `decoded.stored` against `definition.limits` with `_limit_tolerance_for(definition)`; appends a soft declared-limit warning naming `decoded.text` (or `f"{decoded.stored:.15g}"` if `decoded.text` equals the bound text on coarse `FORMAT`) when rounding pushed the stored value past a declared limit
examples: (T-5) UWORD `LINEAR 3.0` limits `0..5000` no extended limits, input `"5000"` rounded to raw `1667` (`stored=5001`) -> appends `"Rounded stored value 5001 exceeds A2L upper limit 5000"`
module: s19_app/tui/services/cdfx_import_service.py

_check_post_encode_multi_limits
req: R-CDFX.25, R-CDFX.26
in: Definition definition; dict a2l_data; Mapping[int, int] working_image; Encoded encoded; bool check_elements; Sequence[AxisDefinition] check_axes; List[str] warnings
out: None
func: overlays `encoded.data` onto `working_image`, decodes once via `decode_values`, and checks decoded element `.stored` values (when `check_elements`) and decoded `STD_AXIS` point `.stored` values (for each axis in `check_axes`) against their declared `limits` using `_limit_tolerance_for`, appending summarized soft declared-limit warnings on post-rounding overruns
examples: (T-6) `VAL_BLK` UWORD `LINEAR 3.0` limits `0..5000` no extended limits, input `["5000", "5000"]` rounded to `5001` -> appends `"2 rounded element value(s) exceed A2L upper limit 5000 (max 5001)"`
module: s19_app/tui/services/cdfx_import_service.py

_build_multi_element_edit
req: R-CDFX.27, R-CDFX.28
in: CdfxInstance inst; Definition definition; List[str] warnings
out: Tuple[Optional[Dict[tuple, str]], List[str], List[Tuple[AxisDefinition, List[str]]], Optional[str]] built
func: validates element count, 2D `<VG>` shape, and every supplied axis point count (`len(cdfx_axis.points) != a2l_axis.point_count` returns a block reason naming both CDFX and A2L counts without truncating); writes edits for `STD_AXIS` with `has_points`; appends an explicit ignored-points warning to `warnings` when inline CDFX points are supplied for a `COM_AXIS` (naming `axis_object` when set) or other non-stored axis (`FIX_AXIS` / `not has_points`), and emits zero warnings when `cdfx_axis.points` is empty (reference-only `COM_AXIS`)
examples: (T-7) `CURVE` `STD_AXIS` expecting 4 points given 2 points -> `(None, [], [], "Axis X point count mismatch: CDFX has 2, A2L expects 4")`
examples: (T-8) `CURVE` `COM_AXIS` (`AXIS_COMMON_RPM`, 4 pts) given 4 inline points -> valid `edit` for curve values + warning naming `COM_AXIS` and `AXIS_COMMON_RPM`; given 0 inline points (`<SW-INSTANCE-REF>` only) -> valid `edit` + 0 warnings
module: s19_app/tui/services/cdfx_import_service.py

_encode_scalar_instance
req: R-CDFX.25, R-CDFX.26, R-CDFX.28
in: CdfxInstance inst; Definition definition; dict a2l_data; Mapping[int, int] working_image; List[str] warnings
out: Tuple[Optional[Encoded], Optional[str]] result
func: encodes `ASCII` unchanged; for `VALUE`/`BOOLEAN`, runs `_check_scalar_limits`, always relaxes ONLY regular numeric limits via `_relax_definition_limits` (keeping `extended_limits` enforced and `enum` limits intact), calls `encode_definition(encode_def, a2l_data, val_text, working_image, round_to_nearest=True)`, returns `(None, "[code] msg")` on any `Refusal` (including `A2L-DEF-EXTENDED`), always preserves deduplicated `encoded.notices` into `warnings` even when `limit_violated` is `True`, and calls `_check_post_encode_scalar_limits` when `not limit_violated` and `encoded.notices` is non-empty
examples: (T-9) UWORD `LINEAR 3.0` limits `0..5000`, `EXTENDED_LIMITS 0..5010`, `"5005"` -> `Encoded` raw `1668` with BOTH `"Value 5005 exceeds A2L upper limit 5000"` AND `"C_EXT: 5005 rounded to nearest stored value 5004"`; `"5020"` -> `(None, "[A2L-DEF-EXTENDED] ...")`
examples: (T-10) UWORD `LINEAR 3.0` limits `0..5000`, `EXTENDED_LIMITS 0..5000`, `"5000"` -> `(None, "[A2L-DEF-EXTENDED] ...")` (post-rounding block); same without `EXTENDED_LIMITS` -> `Encoded` raw `1667` with BOTH rounding notice AND post-encode declared-limit warning
module: s19_app/tui/services/cdfx_import_service.py

_encode_multi_element_instance
req: R-CDFX.25, R-CDFX.26, R-CDFX.27, R-CDFX.28
in: CdfxInstance inst; Definition definition; dict a2l_data; Mapping[int, int] working_image; List[str] warnings
out: Tuple[Optional[Encoded], Optional[str]] result
func: calls `_build_multi_element_edit(inst, definition, warnings)` (failing closed on count/shape/axis mismatches and warning on ignored `COM_AXIS`/non-stored inline points), checks element and each `STD_AXIS` declared limits separately via `_check_series_limits`, relaxes ONLY regular numeric limits via `_relax_definition_limits` (keeping `extended_limits` enforced on elements and axes), calls `encode_values(encode_def, a2l_data, edit, working_image, round_to_nearest=True)`, returns `(None, "[code] msg")` on any `Refusal` (including `A2L-DEF-EXTENDED` and `A2L-DEF-MONOTONY`), always preserves deduplicated `encoded.notices` into `warnings` even when declared limits were violated, and calls `_check_post_encode_multi_limits` when `encoded.notices` is non-empty for any series/axis not already pre-warned
examples: (T-11) `VAL_BLK` 25 elements `LINEAR 3.0` `"5000"` with limits `0..6000` -> `Encoded` (25 raws of `1667`) + 11 bounded rounding notices; `VAL_BLK` with element outside `EXTENDED_LIMITS` -> `(None, "[A2L-DEF-EXTENDED] ...")`; `CURVE` `STD_AXIS` outside `EXTENDED_LIMITS` -> `(None, "[A2L-DEF-EXTENDED] ...")`
module: s19_app/tui/services/cdfx_import_service.py
