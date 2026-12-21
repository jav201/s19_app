# Batch 2 Corrections & Extractor Notes

No product or test failures remained at Batch END (`inc-1` through `inc-6` all sealed `E5 PASS` with 0 open review findings and 100% mutant kill rates: `5/5`, `5/5`, `7/7`, `7/7`, `8/8`, `10/10` = `42/42` batch mutants killed, plus every independent E5 adversarial mutant killed).

## Cross-Increment Notes & Standing Reconciliations

1. **Import census sync (Inc 3 → Inc 5):** Inc 3 imported `safe_text` into `s19_app/tui/app/issues_checks.py` for C-17 filtered-empty sanitization. `tests/test_import_census.py::MEASURED_SAFE_TEXT_CONSUMERS` was updated in Inc 5 to register `"s19_app.tui.app.issues_checks"` and now passes cleanly.
2. **Memory Map `"high/rnd ↵"` glyph spacing (Inc 5, Rule #7):** Adding the structural space before `↵` inside fixed 40/35-column `RegionRow` cells changed the rendered label token from `"high/rand↵"` to `"high/rnd ↵"`. Nine standing assertion sites across three non-frozen test files (`tests/test_map_click_chain.py`, `tests/test_tui_directionb.py`, `tests/test_tui_map_big.py`) were reconciled to the updated token under `R-TB2.15`.
3. **CI Snapshot Lane Carry-Over (Inc 5 `F-12`):** Two existing SVG baselines (`tests/__snapshots__/test_tui_snapshot/test_tc016s_density_layout_snapshot[map-comfortable-80x24].svg` and `test_tc016s_density_layout_snapshot[map-comfortable-120x30].svg`) still hold pre-Inc-5 frames because repository policy forbids regenerating SVG snapshots locally; refresh on the CI snapshot lane when Batch 2 merges.
4. **Whole-Batch Code-Wire Extractor (`extract/extract.json`):** `70` cumulative graph nodes across `inc-1..inc-6` with `0` parse failures. Because `s19_app` does not embed inline `# code-wire:` marks in production source files, `extract.json` lists the expected `70` `graph_node_without_mark` informational findings.
5. **Textual 8.2.8 Layout Invariants Locked by Batch 2:**
   - Sibling `dock: bottom` bars overlay on the same row unless separated with explicit `margin-bottom: 1` (applied on `#a2l_list_buttons` and `#a2l_curve_desc_buttons` above `.modal-keybar`).
   - `.modal-confirm` App CSS overrides default `Button:focus` when `compact=True`; explicit `:focus` contrast rules (`$fg-base` on `$bg-base` / `$bg-base` on `$fg-base`, 15.85:1) are locked on Batch 2 primary modal buttons and active filter pills.
   - `MessagePump._message_handler` dispatches handlers on `type(self)` rather than instance attributes; `_EmptySpyApp(S19TuiApp)` subclasses `S19TuiApp` with an explicit absolute `CSS_PATH` to test bubbling isolation.
6. **Merge with `origin/main` #220..#228 via `feat/tui-b1-shell-tokens` (2026-12-20):**
   - `REQUIREMENTS.md`: #227 added `S2.11` and `S3.5`. Batch 2 sections renumbered to `S2.12` (MAC View), `S2.13` (A2L Explorer) and `S3.6` (Issues Report). Requirement ids `R-TB2.*` and `US-TB2-*` unchanged.
   - `tests/test_id_registry.py`: `EXPECTED_SCANNED_TEST_FILES` 446 + 1 = 447.
   - `tests/test_tui_b2_core_inspection.py::test_r_tb2_5_live_tables_and_fixed_columns_wcag_aa`: #227 (`R-VH-021`, `A2L_DUPLICATE_SYMBOL`) matches A2L duplicate names case-sensitively per module. The fixture duplicate changed from `CAL_DUP` / `cal_dup` to an exact `CAL_DUP` / `CAL_DUP` pair, so the red duplicate-tag oracle of `R-TB2.5` still holds. No source change.
