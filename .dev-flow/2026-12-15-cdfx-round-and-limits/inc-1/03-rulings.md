# Rulings, increment 1

E3 independent design and security review findings (`2026-12-15`), all 10 ruled `fixed` and folded into `00-increments.md`, `01-requirements.md`, and `graph.md` before E4 build.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `01-requirements.md` `R-A2L-DEF.175`; `graph.md` `_limit_scale`, `_limit_less`, `_limit_greater`, `_check_limits` |
| F-2 | E3 | BLOCKER | fixed | `01-requirements.md` `R-A2L-DEF.177`; `graph.md` `encode_definition` |
| F-3 | E3 | BLOCKER | fixed | `01-requirements.md` `R-A2L-DEF.176`; `graph.md` `_encode_number_with_meta`, `encode_definition` |
| F-4 | E3 | MAJOR | fixed | `01-requirements.md` `R-A2L-DEF.176`; `graph.md` `encode_values` |
| F-5 | E3 | MAJOR | fixed | `01-requirements.md` `R-A2L-DEF.175`, `R-A2L-DEF.177`; `graph.md` `_limit_less`, `_limit_greater`, `_check_limits`, `encode_definition` |
| F-6 | E3 | MAJOR | fixed | `01-requirements.md` `R-A2L-DEF.176`, `R-A2L-DEF.177`; `graph.md` `_encode_number_with_meta`, `encode_definition` |
| F-7 | E3 | MAJOR | fixed | `00-increments.md`; `01-requirements.md` `R-A2L-DEF.178`; `graph.md` `_check_limits` |
| F-8 | E3 | MAJOR | fixed | `01-requirements.md` `R-A2L-DEF.176`, `R-A2L-DEF.177`; `graph.md` `_encode_number_with_meta` |
| F-9 | E3 | MAJOR | fixed | `01-requirements.md` `R-A2L-DEF.175` and Scope; `graph.md` `_limit_less`, `_limit_greater`, `_check_limits` |
| F-10 | E3 | MINOR | fixed | `01-requirements.md` `R-A2L-DEF.175`, `R-A2L-DEF.176`, `R-A2L-DEF.177`; `graph.md` `encode_definition` |

## E3 finding notes

- **F-1 (BLOCKER, design-gap):** Added `_limit_scale` and zero-bound proportional `abs_tol = 1e-12 * scale` so `limit == 0.0` absorbs float64 round-trip error from non-zero offsets without weakening small-range bounds.
- **F-2 (BLOCKER, design-gap):** Preserved `Refusal("A2L-DEF-PRECISION")` for exact `A_UINT64`/`A_INT64` integers above `2^53` even under `round_to_nearest=True`, preventing silent 64-bit integer corruption.
- **F-3 (BLOCKER, design-gap):** Gated integer raw rounding strictly on `round_to_nearest and definition.kind == "number" and definition.datatype in _COUNT_DATATYPES` and resolved `method = method_table.get(method_name)`, leaving `enum` (`TAB_VERB`) untouched.
- **F-4 (MAJOR, design-gap):** Bounded multi-element rounding notices in `encode_values` to the first 10 individual notices plus 1 folded summary notice (and `inc-2` will switch `cdfx_import_service.py` notice dedup from list scan to a `set`).
- **F-5 (MAJOR, design-gap):** Failed closed on non-finite values (`NaN`, `inf`) in `_limit_less`, `_limit_greater`, `_check_limits`, and post-encode `encode_definition` even under `round_to_nearest=True`.
- **F-6 (MAJOR, design-gap):** Separated limit notices from rounding notices in `encode_definition` so post-rounding `R-A2L-DEF.44` extended-limit notices are never clobbered, and required `_operator_echo(trimmed)` plus `_bounded_message(...)` on every rounding and table notice.
- **F-7 (MAJOR, design-gap):** Checked `extended_limits` unconditionally first in `_check_limits` (covering empty, one-sided, and narrower regular limits), confirmed zero notices when inside extended limits with empty regular limits, and tagged `R-A2L-DEF.178` with `[US-3]`.
- **F-8 (MAJOR, design-gap):** Restricted integer rounding to `_COUNT_DATATYPES`, wrapped frozen `_invert_physical_to_raw` and `encode_physical_to_raw_bytes` in `except OverflowError:` returning `A2L-DEF-ENCODE`, and propagated conversion flags even when `_table_form is None`.
- **F-9 (MAJOR, design-gap):** Excluded `FLOAT32_IEEE` explicitly in `R-A2L-DEF.175` (retains float32 packing). In `inc-2`, `_check_scalar_limits` and `_check_series_limits` will pass `float_tol` and `abs_tol`; per operator ruling Q5=A, the shipped export gate `_value_violates_limits` in `validate_patch_document_against_a2l` stays untouched in this batch and is logged as a follow-up carry for any future export-gate batch.
- **F-10 (MINOR, design-gap):** Updated `R-A2L-DEF.175` pass threshold to use `10**13 + 1` against `10**13`, documented round-half-to-even and `lo <= round(raw) <= hi` in `R-A2L-DEF.176`, noted the opt-in carve-out relative to default-mode `R-A2L-DEF.55`/`.131`, and specified `f"{p:.15g}"` fallback when coarse formats render `stored_text == trimmed` on a rounded value.
