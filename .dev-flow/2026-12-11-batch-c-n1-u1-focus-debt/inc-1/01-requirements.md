# Inc 1 Requirements — A2L Switch Landing Focus & Flow Builder CSS Isolation Scope

- **Batch:** `2026-12-11-batch-c-n1-u1-focus-debt`
- **Increment:** `inc-1`
- **User Stories:** `US-BC-1`, `US-BC-2`
- **US-BC-1:** As an operator switching to A2L Explorer (`2`), I want keyboard focus to land visibly on `#a2l_page_prev_button` (mirroring MAC View's `#mac_page_prev_button`, scrolled into view even at `80×24`) rather than retired hidden `#window_help_a2l`, so `PgDn` immediately pages the A2L tag table instead of being shadowed by `DataTable`, and 2 `Tab` presses reach `#a2l_tags_list`.
- **US-BC-2:** As a maintainer guarding `s19_app/tui/styles.tcss`, I want Flow Builder CSS isolation checks to remain strict against unscoped `#flow_*` screen rules while recognizing `FlowBlockEditScreen`'s own modal `#flow_edit_rpt_*` IDs (verified via AST on `s19_app/tui/screens.py`) without mutating the byte-frozen `styles.tcss` prefix.
- **Target Source Files (`2/4`, E3 ruling `R-E3-1`):**
  - `s19_app/tui/app/core.py`
  - `s19_app/tui/app/navigation.py`
- **Shared Interfaces & Contracts Preserved:**
  - `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `_FOCUS_TARGETS`, `ENABLE_COMMAND_PALETTE = True`, `TC-B100-09` session attribute census (`0` new `self.*` attributes on `S19TuiApp`), and `s19_app/tui/styles.tcss` byte-unchanged from `main @ ba22a9f6a` (preserving all three append-only prefix guards and `tui_lint.py --strict` `0E/0W`).
  - `_SWITCH_LANDING_TARGETS["mac"]` remains `"mac_page_prev_button"`.
  - Registered test reconciliations:
    1. `tests/test_b101_unload_focus.py`: update the 3 A2L switch-landing expectations (`window_help_a2l` → `a2l_page_prev_button`, preserving `test_r_shell_focus_2_1_key_2_lands_on_the_a2l_window_help_chip` node name per `R-E3-8` and updating the docstring at line 1255) and update `test_r_shell_focus_4_2_unload_all_keeps_a_rail_items_focus` to assert Variant B's visible empty-state re-home (`#empty_state_panel`, area > 0, outside `#screen_split_join`) when `#rail_item_workspace` has `area == 0`.
    2. `tests/test_b97_flow_builder.py::test_tc_b97_flow_css_shared_rules_byte_equal_and_section_scoped`: preserve all shared-head byte-equal checks, `/* batch-97 flow_builder */` scoping, and stray `#flow_*` rejection while admitting only selectors whose leading `#flow_edit_rpt_*` token and every `#flow_*` token inside the selector match widget IDs extracted via AST from `FlowBlockEditScreen.compose()` in `s19_app/tui/screens.py` (`R-E3-3`).
    3. `tests/test_id_registry.py`: bump `EXPECTED_SCANNED_TEST_FILES` (`419 -> 420`) for `tests/test_batch_c_focus_and_css.py`.

## EARS Requirements

### R-BC.1 — A2L Explorer switch lands focus visibly on `#a2l_page_prev_button` across wide and narrow viewports
- **Story:** `US-BC-1`
- **Pass threshold:** `3/3`
- **Negative control (`M1a` / `M1b`):** (`M1a`) Revert `S19TuiApp._SWITCH_LANDING_TARGETS["a2l"]` back to `"window_help_a2l"` so switching to A2L Explorer falls through to `#a2l_tags_list` (`A2LTagTable`); (`M1b`) omit `target.scroll_visible(animate=False)` in `_land_focus` so at `80×24` (`-short`), `#a2l_page_prev_button` sits `0/13` cells visible outside `#a2l_filter_row_secondary.content_region`.
- **Statement:** When the operator switches to the A2L Explorer window (`2`) with a loaded firmware image and A2L file at `120×36` or `80×24`, the system shall land keyboard focus on `#a2l_page_prev_button` (inside `#screen_a2l`, never on `#a2l_tags_list`) and scroll `#a2l_page_prev_button` visibly into `#a2l_filter_row_secondary.content_region` so `prev.region.intersection(row2.content_region).area == prev.region.area` and `prev.region.area > 0`.

### R-BC.2 — Immediate `PgDn`/`PgUp` paging and `Tab` traversal on A2L Explorer after switching
- **Story:** `US-BC-1`
- **Pass threshold:** `3/3`
- **Negative control (`M2`):** Point `_SWITCH_LANDING_TARGETS["a2l"]` to `"a2l_tags_list"` (or remove `"a2l"` from `_SWITCH_LANDING_TARGETS`) so `DataTable`'s own `PgDn` binding shadows app-level `action_page_down_context` and `PgDn` fails to advance the A2L Explorer page.
- **Statement:** When the operator switches to A2L Explorer (`2`) on a multi-page A2L file (`> 200` tags, the default page size) and presses `PgDn`, the system shall advance the A2L Explorer table to the next page (changing row 0's tag key and summary page indicator) without requiring prior focus changes, return to page 1 on `PgUp`, and reach `#a2l_tags_list` via `Tab` (2 presses).

### R-BC.3a — Unload-and-switch burst preserves A2L switch landing on `#a2l_page_prev_button`
- **Story:** `US-BC-1`
- **Pass threshold:** `3/3`
- **Negative control (`M3a`):** Revert `_SWITCH_LANDING_TARGETS["a2l"]` to `"window_help_a2l"` so an unload-MAC + `action_show_screen("a2l")` burst lands focus on `#a2l_tags_list` instead of `#a2l_page_prev_button`.
- **Statement:** When an artefact unload (`_apply_unload("mac")`) and a switch to A2L Explorer (`action_show_screen("a2l")`) execute in one burst without awaiting between them, the system shall settle keyboard focus on `#a2l_page_prev_button`.

### R-BC.3b — Unload All re-homes zero-area retired rail focus onto visible `#empty_state_panel`
- **Story:** `US-BC-1`
- **Pass threshold:** `3/3`
- **Negative control (`M3b`):** Remove the `widget.region.area <= 0` re-home condition in `S19TuiApp._focus_needs_rehome` (`s19_app/tui/app/navigation.py:921`) so Unload All (`U`) leaves keyboard focus stranded on zero-area hidden `#rail_item_workspace` instead of re-homing to visible `#empty_state_panel`.
- **Statement:** When Unload All (`U`) executes on Workspace while retired hidden `#rail_item_workspace` (`region.area == 0`) holds focus, the system shall re-home keyboard focus onto visible `#empty_state_panel` (`region.area > 0`, outside `#screen_split_join`).

### R-BC.4 — Byte-frozen `styles.tcss` and strict AST-verified `FlowBlockEditScreen` CSS isolation
- **Story:** `US-BC-2`
- **Pass threshold:** `3/3`
- **Negative control (`M4a` / `M4b` / `M4c`):** (`M4a`) Inject unscoped `#flow_result { color: red; }` to verify non-modal `#flow_*` selectors fail RED; (`M4b`) inject invented `#flow_edit_rpt_fake { height: 1; }` not composed in `FlowBlockEditScreen.compose()` to verify unverified `#flow_edit_rpt_*` IDs fail RED; (`M4c`) inject compound `#flow_edit_rpt_zones #flow_result { color: red; }` and prefix-collision `#flow_edit_rpt_zones_extra { height: 1; }` to verify smuggling attempts fail RED.
- **Statement:** The system shall keep `s19_app/tui/styles.tcss` byte-identical to `main @ ba22a9f6a` (failing loud if `git show` fails, never skipping) and enforce that every `#flow_*` selector outside `#flow_panel`/`#screen_flow` begins with `^#(flow_edit_rpt_[A-Za-z0-9_]+)(?=$|[\s.:>#~+\[])` matching an ID extracted via AST from `FlowBlockEditScreen.compose()` in `s19_app/tui/screens.py` (`>= 9` IDs) with every `#(flow_[A-Za-z0-9_]+)` token in that selector belonging to the same allowlist.

### R-BC.5 — Python 3.11 AST, session attribute census, and strict `tui_lint` cleanliness
- **Story:** `US-BC-1`
- **Pass threshold:** `3/3`
- **Negative control (`M5`):** Introduce a PEP 701 backslash-in-f-string or a new `self._bc_leak = None` assignment in `s19_app/tui/app/core.py` or `navigation.py` so the Python 3.11 AST / `TC-B100-09` guard fails RED.
- **Statement:** The system shall keep `s19_app/tui/app/core.py` and `s19_app/tui/app/navigation.py` valid under `ast.parse(..., feature_version=(3, 11))`, add zero new `self.*` attributes on `S19TuiApp` (`TC-B100-09`), preserve frozen `BINDINGS`/`SCREEN_CONTAINER_IDS`/`WINDOW_KEYS`/`_FOCUS_TARGETS`, and pass `tui_lint.py --strict s19_app/tui` with `0` errors and `0` warnings.

## Slice of Functions / Declarations Changed

| # | Module | Symbol / Location | Requirements |
|---|---|---|---|
| 1 | `s19_app/tui/app/core.py` | `S19TuiApp._SWITCH_LANDING_TARGETS` (`"a2l"`, + docstring L900–901) | `R-BC.1`, `R-BC.2`, `R-BC.3a`, `R-BC.5` |
| 2 | `s19_app/tui/app/navigation.py` | `S19TuiApp._land_focus` (`scroll_visible`, + docstring L1402) | `R-BC.1`, `R-BC.3b`, `R-BC.5` |
