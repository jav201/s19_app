# Prototype Decision — Patch Editor UX & Funnel (`s19_app`)

- **Date:** 2026-12-19
- **Selected variant:** **Variant C — Swiss Architectural Ledger (Round 2)**
- **Operator verdict:** *"Decision: C — I think I like better the variant C."*
- **Reference prototype:** `prototypes/prototype_patch_ux.py` (Round 2, gitignored)
- **Visual board:** `/home/javiergranados/.gemini/antigravity-cli/brain/242d030e-8a09-4943-8fdf-43a7440a9c97/patch_ux_decision.html`
- **Verification baseline:** `tui_lint --strict` 0 errors / 0 warnings; `tui_audit --sizes 80x24,120x34 --strict` 12/12 PASS; 18/18 geometry-verified SVGs visually inspected via GdkPixbuf PNG previews.

## Locked Structural Architecture (Variant C)
1. **2-row Architectural Header Band (`$bg-panel`):**
   - Row 1: `P A T C H   E D I T O R` title (left) + live KPI readout (`N A2L · M STAGED · F FUNNEL · ✓ VALID`) (right).
   - Row 2: Flat underline navigation tabs (`Parameters`, `Whole Bytes`, `Live JSON`, `Funnel (F)`), separated from workspace by a 1-cell hairline `Rule`.
2. **Parameters View (`inc-1`):**
   - Full-width A2L `PARAMETERS` table (`Symbol`, `Address`, `Type`, `Image`, `Staged` + `${VAR}` badge) with inline search input and segmented `All N | ● Staged M` filter (`Alt+G`).
   - Hairline-separated pinned `S T A G E D   L E D G E R` below showing all staged entries (`Symbol`, `Address`, `Image`, `Staged`, `Funnel`) with inline `Whole Bytes`, `Funnel`, and `Unstage` actions — continuously visible regardless of where the operator scrolls in the A2L catalog.
3. **Whole Bytes View (`inc-3`):**
   - Borderless full-width Type-Over hardware instrument prefilled from the selected A2L symbol (address, datatype, span, endianness, original `IMG`).
   - Segmented overwrite datatype (`ASCII | UTF-8 | Hex | Int | Bool`), `Start offset`, `New data`, `Stage Overwrite`, zero forced padding, preserved untouched leading/trailing bytes, aligned 4-row Byte Map (`OFF / IMG / NOW / CHR`), and live 5-format table (`Hex bytes`, `Int (dec)`, `Bool / Bin`, `ASCII`, `UTF-8`) fitting above the fold at `120x34`.
4. **Live JSON View (`inc-2`):**
   - 62%/38% hairline-separated split: live serialized `s19app-changeset v2.0` JSON on the left; `Validate & Refresh`, live verdict + 4-point checklist, resolved `FUNNEL DEFAULTS`, and explicit secondary `Edit Raw` / `Import Paste` actions on the right.
5. **Funnel View (`inc-4`):**
   - 44%/56% hairline-separated 3-step contract studio: Step 1 `STAGED ENTRIES` picker (left) -> Step 2 `FUNNEL CONTRACT` (var name + `Auto`, `Text (value)` vs `Hex (bytes)`, 4 live guards, `Bind Variable` / `Clear`) + Step 3 `EMIT & FLOW SYNC` (JSON emit preview + Flow Builder default + `Send to Flow Builder`) (right).

## Design Tokens & Guardrails
- Strict `s19_app` Calm Dark tokens (`$bg-base: #0a0e1b`, `$bg-panel: #0f1525`, `$odd-row: #131a2c`, `$rule: #1b233a`, `$fg-base: #e9e9e9`, `$muted: #969aad`, single accent `$accent-calm: #91abec`; semantic verdicts `$verdict-ok`, `$verdict-warn`, `$verdict-err`; role accents `$role-addr`, `$role-kind`).
- Zero nested rounded boxes; separate panes via surface elevation and 1-cell hairlines.
- Preserve existing `s19_app` N1 `TopMenuBar`, zero-diff on frozen `_ENGINE_PATHS`, and full compatibility with CDFX import and existing `.json` changeset load paths.
