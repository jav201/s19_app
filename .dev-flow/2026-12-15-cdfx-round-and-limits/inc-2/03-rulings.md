# Rulings, increment 2

E3 independent design and security review findings (`2026-12-15`), all 8 ruled `fixed` and folded into `01-requirements.md` and `graph.md` before E4 build.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `01-requirements.md` Scope, `R-CDFX.25`; `graph.md` `_check_post_encode_scalar_limits`, `_check_post_encode_multi_limits` |
| F-2 | E3 | BLOCKER | fixed | `01-requirements.md` Scope, Slice, `R-CDFX.26`; `graph.md` `_axis_extended_limits`, `_describe_axis`, `_encode_multi_element_instance` |
| F-3 | E3 | MAJOR | fixed | `01-requirements.md` Scope, `R-CDFX.25`; `graph.md` `_check_scalar_limits`, `_check_series_limits`, `_check_post_encode_scalar_limits`, `_check_post_encode_multi_limits`, `_encode_scalar_instance`, `_encode_multi_element_instance` |
| F-4 | E3 | MAJOR | fixed | `01-requirements.md` Scope; `graph.md` `_relax_definition_limits` |
| F-5 | E3 | MAJOR | fixed | `01-requirements.md` Scope, `R-CDFX.26`, `R-CDFX.28`; `graph.md` `_check_scalar_limits`, `_check_series_limits`, `_check_post_encode_scalar_limits`, `_check_post_encode_multi_limits`, `_build_multi_element_edit` |
| F-6 | E3 | MINOR | fixed | `01-requirements.md` Scope, `R-CDFX.25`; `graph.md` `_check_post_encode_scalar_limits`, `_check_post_encode_multi_limits` |
| F-7 | E3 | MINOR | fixed | `01-requirements.md` Scope, `R-CDFX.26`; `graph.md` `_check_scalar_limits`, `_check_series_limits`, `_encode_scalar_instance`, `_encode_multi_element_instance` |
| F-8 | E3 | MINOR | fixed | `01-requirements.md` `R-CDFX.25`, `R-CDFX.26` |

## E3 finding notes

- **F-1 (BLOCKER, design-gap):** Fixed post-encode declared-limit checks to inspect physical `Decoded.value` (guarded against `Refusal`, `bool`, non-numeric, non-finite) instead of raw unconverted `Decoded.stored`, and to overlay `encoded.data` onto a shallow copy `dict(working_image)`.
- **F-2 (BLOCKER, design-gap):** Brought `s19_app/tui/a2l_definition.py` (`_axis_extended_limits` + `_describe_axis`) into `inc-2` Scope/Slice/Graph (2 source files total, within <= 4 budget) so A2L `/begin AXIS_DESCR ... EXTENDED_LIMITS lo hi ... /end AXIS_DESCR` parses end-to-end into `AxisDefinition.points.extended_limits`.
- **F-3 (MAJOR, design-gap):** Changed `_check_scalar_limits` and `_check_series_limits` to return per-side `(below_warned, above_warned)` tuples and removed the `encoded.notices`-non-empty gate on post-encode declared-limit checks so empty-notices rounding overruns (`UWORD LINEAR 1e8`, `TAB_INTP` near-table) and mixed-side lower/upper overruns are always caught.
- **F-4 (MAJOR, design-gap):** Pinned the exact multi-element predicate in `_relax_definition_limits`: clear `definition.limits` iff `definition.kind in ("number", "array", "curve", "map") and definition.conversion_type != "TAB_VERB"`, and `axis.points.limits` iff `axis.points.kind == "number" and axis.points.conversion_type != "TAB_VERB"`, preserving `extended_limits` unconditionally.
- **F-5 (MAJOR, design-gap):** Required `_operator_echo`/`_echo` sanitization on all untrusted XML values, A2L limit text, and `axis_object` names, plus `_bounded_message` (1024-char cap) on every warning emitted by the `inc-2` slice.
- **F-6 (MINOR, design-gap):** Mirrored `inc-1` F-14 coarse-format fallback (`decoded.text == bound_text or display_text(target_def, bound) == decoded.text` -> `f"{phys:.15g}"`) in both `_check_post_encode_scalar_limits` and `_check_post_encode_multi_limits`.
- **F-7 (MINOR, design-gap):** Switched notice deduplication in `_encode_scalar_instance` and `_encode_multi_element_instance` to $O(N)$ `seen = set(warnings)` (fulfilling `inc-1` F-4) and skipped non-finite parsed inputs (`not math.isfinite(parsed)`, e.g. `1e400`) in pre-encode limit checks so the encoder fails closed without contradictory lower+upper warnings.
- **F-8 (MINOR, design-gap):** Expanded `R-CDFX.25` pass threshold and negative control to cover multi-element `VAL_BLK` + `STD_AXIS` post-encode overruns, empty-notices rounding, and mixed-side overruns, and documented `R-CDFX.26`'s refinement of `R-CDFX.7` (`EXTENDED_LIMITS` elevated to hard `blocked`).
