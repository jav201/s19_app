# Corrections, CDFX round-to-nearest and limits batch end

No failures.

## E3 and E5 findings resolved in-increment

- **inc-1 (`s19_app/tui/a2l_definition.py`):** 10 E3 findings (`F-1`..`F-10`) and 7 E5 findings (`F-11`..`F-17`), all fixed and verified with independent E5 `PASS` (10/10 mutants killed, 5/5 `full` cases, 465 suite tests + 365 law guards). Key fixes: zero-bound `abs_tol` derived strictly from conversion offset at `0.0` (`_limit_zero_abs_tol`, never opposite-side limits or `EXTENDED_LIMITS`); `enum`/`TAB_VERB` excluded from `float_tol`; 3-arg `_limit_less`/`_limit_greater` kept strict for untouched external callers (Q5=A); explicit non-finite fail-closed guard in `_check_limits`; exact & fractional `A_UINT64`/`A_INT64 > 2^53` precision loss refused; generalized coarse-format fallback (`display_text(definition, limit_value) == stored_text`).
- **inc-2 (`s19_app/tui/a2l_definition.py`, `s19_app/tui/services/cdfx_import_service.py`):** 8 E3 findings (`F-1`..`F-8`) and 5 E5 findings (`F-9`..`F-13`), all fixed and verified with independent E5 `PASS` (14/14 mutants killed, 5/5 `full` cases, 400 suite tests + 438 law guards). Key fixes: post-encode checks inspect physical `Decoded.value` (never raw `Decoded.stored`) on a shallow `dict(working_image)` copy; end-to-end `AXIS_DESCR EXTENDED_LIMITS` parsing via `_axis_extended_limits` (skipping single-arg `AXIS_DESCR` keywords) wired in `_read_axis`; per-side `(below_warned, above_warned)` tracking + unconditional post-encode declared-limit checks (catching empty-notices rounding and mixed-side overruns); exact multi-element `TAB_VERB` non-relaxation guard; `_operator_echo`/`_echo` + `_bounded_message` sanitization on all emitted warnings; signed-zero `-0.00` coarse-format fallback; $O(N)$ `set`-based notice deduplication.

## Canon fold

Eight new rows folded into `REQUIREMENTS.md`:

- After `R-A2L-DEF.174`: `R-A2L-DEF.175` (When), `R-A2L-DEF.176` (When), `R-A2L-DEF.177` (When), `R-A2L-DEF.178` (If).
- After `R-CDFX.24`: `R-CDFX.25` (When), `R-CDFX.26` (When, refining `R-CDFX.7` for hard `EXTENDED_LIMITS`), `R-CDFX.27` (If), `R-CDFX.28` (When).

Verified with `tests/test_requirements_canon.py` (`11 passed`). Files: `REQUIREMENTS.md`.

## Batch extraction (`extract/diff-report.md`)

Code-Wire layered marking and extraction ran in a throwaway clone of `45576228a` against `inc-1/graph.md` and `inc-2/graph.md` (`--layered`; working tree never marked):

- Marks placed: `19` Python nodes (`0` missing defs); `19` graph nodes parsed; `30` calls traced; `0` parse failures.
- Findings: `1` (`input_type_mismatch` on `s19_app/tui/a2l_definition.py` `encode_values` parameter `edit`: graph `Mapping[object, str]` vs existing code signature `Mapping`), accepted with no signature change to preserve backward compatibility with existing callers; `0` findings across all 11 `inc-2` nodes.

## Follow-up carry (per operator ruling Q5=A)

- Export-gate validation (`validate_patch_document_against_a2l` / `_value_violates_limits` in `s19_app/tui/services/cdfx_import_service.py`) was intentionally left untouched per operator ruling `Q5=A`. Aligning `_value_violates_limits` with `float_tol` / `_limit_zero_abs_tol` so `FLOAT64_IEEE` at-limit values pass strict Patch JSON export without `CHG-A2L-RULE` stays a separate follow-up batch.
