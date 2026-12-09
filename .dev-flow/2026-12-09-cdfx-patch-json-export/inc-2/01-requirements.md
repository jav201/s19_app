# Inc 2 Requirements — Flow Execution Runtime Funnel A2L & Cross-Symbol Overlap Guard

- **Batch:** `2026-12-09-cdfx-patch-json-export`
- **Increment:** `inc-2`
- **User Stories:** `US-CDFX-EXP-2`
- **US-CDFX-EXP-2:** As an engineer running multi-variant Flows with Funnel variables (`${VAR}`), I can parameterize selected exported calibration entries with Funnel variables while the system enforces A2L calibration limits, datatype/enum validity, and zero cross-symbol memory overlap both at export time and during Flow Execution substitution.
- **Target Source Files (2/4):**
  - `s19_app/tui/services/flow_execution_service.py` *(headless pure service — zero UI imports)*
  - `s19_app/tui/services/cdfx_import_service.py` *(headless pure service — exact-span address-only A2L rule lookup)*

## EARS Requirements

### R-CDFX-EXP.9 — Runtime Funnel A2L calibration rule guard (symbol and exact-span address-only)
- **Story:** `US-CDFX-EXP-2`
- **Pass threshold:** `3/3`
- **Negative control (`M9a`, `M9b`):** Disable exact-span address-only A2L lookup or relax `strict_limits=False` during runtime Funnel execution.
- **Statement:** When `run_flow` executes a `PatchBlock` with a non-empty `flow.funnel` and a declared A2L context (`PatchBlock.a2l_ref` override or inherited `SourceBlock.a2l_ref`), the system shall validate every Funnel-substituted entry (including both symbol-addressed entries and address-only entries matching a single A2L tag's exact byte span) via `validate_patch_document_against_a2l(..., strict_limits=True)` before `apply_change_document` mutates `mem_map`; any out-of-limits physical value, invalid `COMPU_METHOD` enum, or non-finite float shall record an `ERROR`-severity `FlowRefusal` with code `CHG-A2L-RULE`, block the entire change document (`0` bytes written, every entry `blocked`), mark the `PatchBlock` `error` with `[CHG-A2L-RULE]` in its final diagnostic, abort the flow (`FLOW_STATUS_ERROR`), and skip any downstream `WriteOutBlock` (`0` output files written).

### R-CDFX-EXP.10 — Runtime Funnel cross-symbol memory overlap guard and collision deduplication
- **Story:** `US-CDFX-EXP-2`
- **Pass threshold:** `3/3`
- **Negative control (`M10`):** Disable issue deduplication so intra-document `CHG-COLLISION` refusals are duplicated across parse and A2L validation.
- **Statement:** When `run_flow` executes a `PatchBlock` with a non-empty `flow.funnel` and a declared A2L context, any Funnel-substituted entry overlapping another A2L symbol (spanning two or more A2L tags, partially/misaligned overwriting an A2L tag, or referencing an A2L symbol whose definition reports `shared_with`) shall record an `ERROR`-severity `FlowRefusal` with code `CHG-A2L-OVERLAP`, block the document fail-closed (`0` bytes written, `BLOCK_STATUS_ERROR`, `FLOW_STATUS_ERROR`, downstream `WriteOutBlock` skipped with `0` files written), and deduplicate against issues already on `document.issues` so intra-document `CHG-COLLISION` refusals are never emitted twice.

### R-CDFX-EXP.11 — Multi-variant Funnel pass/refusal parity and `PatchBlock.a2l_ref` override
- **Story:** `US-CDFX-EXP-2`
- **Pass threshold:** `3/3`
- **Negative control (`M11`):** Bypass `validate_patch_document_against_a2l` inside `_read_change_doc_with_funnel` so out-of-limits variant substitutions write output `.s19` files.
- **Statement:** When an exported CDFX Funnel Patch JSON executes across multiple ECU variants (via `run_flow` or `run_chain_set`), an in-limits, non-overlapping Funnel substitution shall apply cleanly (`BLOCK_STATUS_OK`, `FLOW_STATUS_OK`, output `.s19` written with exact substituted bytes verified independently), whereas a variant whose Funnel substitution violates either the inherited `SourceBlock.a2l_ref` or a `PatchBlock.a2l_ref` override (e.g., tighter per-variant A2L calibration limits) shall fail closed with `CHG-A2L-RULE` and write `0` output files for that variant.

### R-CDFX-EXP.12 — Non-funnel and no-A2L regression preservation plus C-7 purity
- **Story:** `US-CDFX-EXP-2`
- **Pass threshold:** `3/3`
- **Negative control (`M12`):** Add a `textual` import to `s19_app/tui/services/flow_execution_service.py`.
- **Statement:** When `flow.funnel` is empty or no A2L context is declared for a `PatchBlock`, `run_flow` shall preserve pre-existing non-funnel and funnel-without-A2L execution semantics unchanged (including undeclared `${MISSING}` notice behavior), and `s19_app/tui/services/flow_execution_service.py` shall remain C-7 pure with zero `textual` imports.
