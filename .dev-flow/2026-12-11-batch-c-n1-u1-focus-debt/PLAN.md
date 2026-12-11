# Batch C Plan — N1/U1 Focus Defect, Flow CSS Scoping & Pre-Existing Test Reconciliation

- **Batch:** `2026-12-11-batch-c-n1-u1-focus-debt`
- **Branch:** `feat/batch-c-n1-u1-focus-debt` (base `main @ ba22a9f6a`)
- **Commission:** Resolve the 21 pre-existing test failures surfaced across 6 suites after Variant B (Batch U1), Patch Editor V2, and Flow F2 (`REPORT` block chip), fixing real product regressions without weakening any repository law guard.

## User Stories

- **US-BC-1 (A2L Explorer switch focus & `PgDn` paging):** As an operator switching to A2L Explorer (`2`), I want keyboard focus to land visibly on `#a2l_page_prev_button` (mirroring MAC View's `#mac_page_prev_button`, scrolled into view even in narrow `80×24` `-short` viewports) rather than retired hidden `#window_help_a2l`, so `PgDn` immediately pages the A2L tag table instead of being shadowed by `DataTable`, and 2 `Tab` presses reach `#a2l_tags_list`.
- **US-BC-2 (Flow Builder CSS isolation law & `FlowBlockEditScreen` Report modal):** As a maintainer guarding `s19_app/tui/styles.tcss`, I want the Flow Builder CSS isolation guard (`test_tc_b97_flow_css_shared_rules_byte_equal_and_section_scoped`) to stay strict for every Flow Builder screen `#flow_*` selector while recognizing `FlowBlockEditScreen`'s own modal `#flow_edit_rpt_*` IDs (verified by AST against `FlowBlockEditScreen.compose()` in `s19_app/tui/screens.py`) without breaking the three append-only `styles.tcss` prefix guards or breaking `#block_edit_dialog` modal styling.
- **US-BC-3 (Variant B / Patch V2 / Flow F2 test suite accuracy):** As a maintainer running the regression suite, I want acceptance tests to verify real shipped Variant B responsive geometry, Patch V2's `#v2_verdict` refusal indicator, the 8-chip Flow Builder palette, and vertical Flow Execution scrolling rather than retired 22-col rail or pre-V2 assumptions.

## Increment Split

| Increment | Stories | Source Files (`<= 4`) | Scope |
|---|---|---|---|
| `inc-1` | `US-BC-1`, `US-BC-2` | `2/4` (`s19_app/tui/app/core.py`, `s19_app/tui/app/navigation.py`) | Fix `_SWITCH_LANDING_TARGETS["a2l"]` (`window_help_a2l` → `a2l_page_prev_button`), scroll landed focus target into view inside `_land_focus` (`R-E3-1`) so `80×24` `-short` paints `13/13` cells visibly, verify `test_at_i11_5_curve_description_index_note_once` passes unmodified, reconcile `test_b101_unload_focus.py` (4 tests) and `test_b97_flow_builder.py::test_tc_b97_flow_css_shared_rules_byte_equal_and_section_scoped` (strict AST-verified `FlowBlockEditScreen` modal carve-out per `R-E3-3`), add `tests/test_batch_c_focus_and_css.py` + mutants. |
| `inc-2` | `US-BC-3` | `0/4` runtime source (`5` test files + optional 1-line `tools/mutation_harness.py`) | Reconcile remaining 15 test expectations across `test_b101_inc11_acceptance.py` (1), `test_b103_a2l_list_view.py` (9), `test_b103_inc8_at.py` (1), `test_b97_flow_builder.py` (2), and `test_b97_flow_execution.py` (2). |

## E1 & E3 Architectural Rulings (`R-E1-1`, `R-E3-1`..`R-E3-8`)

- **`R-E1-1` (`styles.tcss` prefix & `FlowBlockEditScreen` DOM):** All `#flow_edit_rpt_*` widgets are composed inside `FlowBlockEditScreen.compose()` (`s19_app/tui/screens.py:1959, 2063, 2146`, root `#block_edit_dialog`), NOT inside `#flow_panel`, and lines `1..5379` of `s19_app/tui/styles.tcss` are byte-frozen by three append-only prefix guards (`aa0c4537b`, `648d4f1d6`, `a2188388c`). Therefore `styles.tcss` stays byte-unchanged (`0` edits) and the isolation guard enforces a strict AST-verified modal allowlist grammar (`R-E3-3`).
- **`R-E3-1` (`80×24` horizontal visibility):** At `80×24`..`100×30`, `#a2l_filter_row_secondary` scrolls horizontally (`overflow-x: auto`) and `Screen.set_focus` leaves `#a2l_page_prev_button` clipped `0/13` cells off-screen; `_land_focus` in `s19_app/tui/app/navigation.py` calls `target.scroll_visible(animate=False)` right after `set_focus` so `13/13` cells are visibly painted inside `row2.content_region` (and stays a `0.0` no-op at `>= 120×36`).
