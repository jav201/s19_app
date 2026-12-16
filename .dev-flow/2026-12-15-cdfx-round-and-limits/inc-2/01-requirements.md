# Requirements, CDFX round-to-nearest and limits, increment 2

## User stories

**US-1.** As a calibration engineer importing a vCDM `.cdfx`, when a physical value converts to a non-integral raw value for an integer datatype, I want the importer to write the nearest representable raw integer and attach an explicit warning instead of blocking the item.

**US-3.** As a calibration engineer, I want a CDFX value outside `EXTENDED_LIMITS` to be classified as `blocked` with zero encoded bytes while a value inside extended limits but outside declared limits stays a `warning`.

**US-4.** As a calibration engineer importing a `CURVE` or `MAP`, I want a partially supplied axis to be refused with an exact point-count diagnostic and never mis-read or truncated.

**US-5.** As a calibration engineer, I want every rounding decision (integer raw, display precision, `TAB_INTP` off-grid) and any ignored `COM_AXIS` points to surface as an explicit warning on the import item even when a soft declared-limit warning is also present.

## Scope

- In (`s19_app/tui/a2l_definition.py`, `s19_app/tui/services/cdfx_import_service.py` — 2 source files total, within the <= 4 budget):
  - In `s19_app/tui/a2l_definition.py`: add `_axis_extended_limits(header)` (mirroring `_object_record` and skipping single-argument `AXIS_DESCR` keyword operands) and wire it in `_read_axis` so `/begin AXIS_DESCR ... EXTENDED_LIMITS lo hi ... /end AXIS_DESCR` populates `AxisDefinition.points.extended_limits` end-to-end from real A2L files (E3 F-2, E5 F-11, F-12).
  - In `s19_app/tui/services/cdfx_import_service.py`:
    - Pass `round_to_nearest=True` to `encode_definition` and `encode_values` for numeric scalar and multi-element CDFX instances (leaving `ASCII` and Patch Editor default mode untouched).
    - In `_relax_definition_limits`, clear ONLY regular declared `limits` when `definition.kind in ("number", "array", "curve", "map") and definition.conversion_type != "TAB_VERB"` (and on `axis.points` when `axis.points.kind == "number" and axis.points.conversion_type != "TAB_VERB"`), preserving `extended_limits` unconditionally on both definitions and axes (E3 F-4) so `EXTENDED_LIMITS` violations before or after rounding return `A2L-DEF-EXTENDED` and classify as `blocked` with zero encoded bytes.
    - Reuse `_limit_zero_abs_tol`, `_limit_less`, `_limit_greater`, `display_text`, `_echo`, `_operator_echo`, and `_bounded_message` from `a2l_definition`: match `float_tol` and `abs_tol` in `_check_scalar_limits` and `_check_series_limits`, return per-side `(below_warned, above_warned)` booleans (skipping non-finite parsed inputs like `1e400` so the encoder fails closed cleanly, E3 F-3/F-7), and sanitize/bound every emitted warning with `_operator_echo`/`_echo` + `_bounded_message` (1024-char cap, E3 F-5).
    - Add unconditional per-side post-encode declared-limit checks (`_check_post_encode_scalar_limits`, `_check_post_encode_multi_limits`) overlaying `encoded.data` onto a shallow copy `dict(working_image)`, inspecting physical `Decoded.value` (never raw `Decoded.stored`, E3 F-1) with coarse-format `display_text` fallback (`f"{phys:.15g}"`, E3 F-6), so rounded stored values that overrun any unwarned declared bound — including empty-notices rounding and mixed-side lower/upper overruns — stay `warning` with encoded bytes and emit a bounded declared-limit warning.
    - Preserve all `encoded.notices` alongside declared-limit warnings using $O(N)$ `set`-based deduplication (`seen = set(warnings)`, E3 F-7).
    - Keep partial-axis point count mismatches (`len(cdfx_axis.points) != a2l_axis.point_count`) strictly `blocked` with both counts reported, and emit a sanitized bounded warning when inline CDFX points are supplied for a `COM_AXIS` or other non-stored axis while leaving reference-only `COM_AXIS` containers unwarned.
- Out: `s19_app/tui/a2l.py` (engine-frozen), `plan_cdfx_patch_export` / `validate_patch_document_against_a2l` (untouched per Q5=A; export-gate ULP follow-up logged in `inc-1/03-rulings.md` F-9/F-16), `cdfx_reader.py`, and TUI modal widgets.

## Definitions

```text
soft declared limit   A2L regular LOWER_LIMIT / UPPER_LIMIT on numeric CDFX
                      values: outside declared limits (and inside any
                      EXTENDED_LIMITS) produces status "warning" with valid
                      encoded bytes rather than blocking.
hard extended limit   A2L EXTENDED_LIMITS on a characteristic or AXIS_DESCR
                      STD_AXIS: outside extended limits before or after
                      rounding produces status "blocked" with zero encoded
                      bytes.
partial axis          A CDFX <SW-AXIS-CONT> whose inline point count differs
                      from the A2L axis point_count (fewer or more points).
```

## Requirements

New rows take ids after `R-CDFX.24`, the last `R-CDFX` row in `REQUIREMENTS.md`. Note: `R-CDFX.26` refines `R-CDFX.7` by elevating `EXTENDED_LIMITS` violations from soft `warning` to hard `blocked` while keeping regular declared-limit violations as soft `warning`.

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-CDFX.25 | When the system reconciles a numeric scalar or multi-element CDFX instance whose physical value requires nearest-integer raw rounding, display-precision rounding, or off-grid interpolated table rounding, the system shall encode the nearest valid raw bytes with round-to-nearest enabled, classify the item as `warning` with every rounding notice preserved, and append a bounded post-encode declared-limit warning on any rounded physical value outside an unwarned declared limit inside extended limits. [US-1] | 11/11 checks: scalar `LINEAR 3.0` UWORD `5000` (limits `0..6000`) writes raw `1667` as `warning` with notice naming `5001`, scalar `LINEAR 3.0` `5000` (limits `0..5000`, no extended) writes raw `1667` as `warning` with both rounding notice and post-encode declared-limit warning, scalar `UWORD LINEAR 1e8` `99999999.9` (`notices=()`) and `TAB_INTP` near-table overrun (`FORMAT %.2` `"1.00"` vs `"1.0"`) emit post-encode declared-limit warnings naming distinct physical values, `TAB_INTP` off-grid `2.1` writes raw for `2.2` as `warning`, `VAL_BLK` 25 non-integral elements writes 25 rounded raws as `warning` with 11 bounded notices, `VAL_BLK` post-encode declared-limit overrun (including mixed-side lower pre-warn + upper post-encode overrun) emits both lower and upper warnings, `CURVE` `STD_AXIS` rounds both axis points and values (and warns on axis post-encode overrun and blocks on monotony violation), rounded bytes matching `mem_map` stay `warning` rather than `unchanged`, and out-of-datatype-range or exact `A_UINT64 > 2^53` stays `blocked` with zero bytes | a mutant that omits round-to-nearest on scalar or multi-element encoding, checks raw stored counts instead of physical values post-encode, or skips post-encode declared-limit checks when `notices` is empty or the opposite bound was pre-warned |
| R-CDFX.26 | When the system parses axis extended limits and checks A2L limits during CDFX reconciliation, the system shall block with zero encoded bytes any numeric scalar, element, or standard-axis value outside `EXTENDED_LIMITS` before or after rounding, classify values outside declared limits inside extended limits as `warning` with encoded bytes, and accept values within the encoder's float64 and converted ULP tolerance of declared limits without a false limit warning. [US-3] | 10/10 checks: scalar above/below `EXTENDED_LIMITS` (including post-rounding `5000 -> 5001` vs `EXTENDED_LIMITS 0..5000`), `VAL_BLK` element outside `EXTENDED_LIMITS`, and end-to-end A2L-parsed `CURVE` `STD_AXIS` (`AXIS_DESCR` `EXTENDED_LIMITS`) point outside `EXTENDED_LIMITS` (plus malformed `AXIS_DESCR EXTENDED_LIMITS a b` ignored) all classify as `blocked` with zero bytes and `A2L-DEF-EXTENDED`; scalar and `VAL_BLK` values outside declared limits (`0..5000`) inside `EXTENDED_LIMITS` (`0..5010`) classify as `warning` with encoded bytes; `FLOAT64_IEEE` `LINEAR 6.483416969014915` at `1000.0`, `UWORD` `LINEAR 0.1` at `0.3`, and zero-bound offset `LINEAR -0.1 + 0.3` at `0.0` (scalar and array) classify as `ready` with zero warnings; `0..DBL_MAX` at `-1000000`, `IDENTICAL` `A_UINT64` `10**13 + 1`, and 500 KB zero-padded numeric input emit bounded sanitized limit warnings (<= 1024 chars), and `1e400` blocks cleanly without contradictory warnings | a mutant that drops `AXIS_DESCR` `EXTENDED_LIMITS` parsing, clears `extended_limits` when relaxing declared limits, fails to relax multi-element regular limits, or omits `float_tol` so `FLOAT64_IEEE` `1000.0` emits a false warning |
| R-CDFX.27 | If a CDFX curve or map supplies an axis with a point count that differs from the A2L axis point count, then the system shall block the item with zero encoded bytes and report both the CDFX and A2L point counts without truncating or misreading the axis. [US-4] | 4/4 checks: `CURVE` `STD_AXIS` with 2 of 4 points (with and without `mem_map`), `CURVE` `STD_AXIS` with 5 of 4 points, `MAP` Y-axis with 1 of 3 points, and `CURVE` `COM_AXIS` with 2 of 4 inline points all classify as `blocked` with zero encoded bytes and a block reason naming both the CDFX count and the A2L expected count | a mutant that relaxes the axis point-count mismatch guard so a 2-of-4 partial axis is accepted or truncated |
| R-CDFX.28 | When a reconciled CDFX item emits rounding notices alongside declared-limit warnings or supplies inline axis points for a common or non-stored A2L axis, the system shall keep every rounding notice deduplicated alongside the limit warnings, append a bounded sanitized warning naming the ignored axis points, and leave reference-only common axes without inline points unwarned. [US-5] | 6/6 checks: scalar and `VAL_BLK` outside declared limits (inside extended limits) with non-integral raw emit BOTH declared-limit warnings and deduplicated rounding notices, `CURVE` `COM_AXIS` with 4 inline points imports its curve values as `warning` with a bounded sanitized warning naming `COM_AXIS` and the shared axis ref (control chars and long names sanitized), `CURVE` `FIX_AXIS` with inline points imports its curve values as `warning` naming `FIX_AXIS`, and reference-only `CURVE` `COM_AXIS` with no inline points stays `ready` with zero warnings | a mutant that gates notice preservation on `not limit_violated` so rounding notices are dropped beside limit warnings, or drops the `COM_AXIS` ignored-points warning |

## Slice

| Function | File | Requirements |
|---|---|---|
| _axis_extended_limits, _read_axis | s19_app/tui/a2l_definition.py | R-CDFX.26 |
| _limit_tolerance_for, _relax_definition_limits, _check_scalar_limits, _check_series_limits, _check_post_encode_scalar_limits, _check_post_encode_multi_limits, _build_multi_element_edit, _encode_scalar_instance, _encode_multi_element_instance | s19_app/tui/services/cdfx_import_service.py | R-CDFX.25, R-CDFX.26, R-CDFX.27, R-CDFX.28 |
