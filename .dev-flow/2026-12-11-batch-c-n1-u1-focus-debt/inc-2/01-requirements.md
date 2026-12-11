# Inc 2 Requirements — Reconcile Shipped Variant B, Patch V2 & Flow F2 Test Expectations

- **Batch:** `2026-12-11-batch-c-n1-u1-focus-debt`
- **Increment:** `inc-2`
- **User Story:** `US-BC-3`
- **US-BC-3:** As a maintainer running the regression suite on Variant B, Patch Editor V2, and Flow Builder/Execution, I want acceptance tests to assert real shipped geometry, `#v2_verdict` refusal rendering, the 8-chip `REPORT` palette, and vertical Flow Execution scrolling rather than retired 22-col rail or pre-V2 assumptions, and I want `tools/mutation_harness.py` clean under Python 3.11 syntax.
- **Target Runtime Source Files (`0/4`):** Zero edits under `s19_app/`.
- **Target Test & Tooling Files:**
  - `tests/test_b101_inc11_acceptance.py` (`1` test: `test_at_i11_7_split_join_lists_software_a_segments`)
  - `tests/test_b103_a2l_list_view.py` (`9` tests: `test_r_tui_037_1_1..3`, `test_r_tui_037_2_1..3`, `test_r_a2l_list_083_2`, `test_r_a2l_list_093_1`, `test_r_a2l_list_090_1`)
  - `tests/test_b103_inc8_at.py` (`1` test: `test_at_b103_i8_7_refused_formula_stages_nothing`)
  - `tests/test_b97_flow_builder.py` (`2` tests: `test_tc_b97_51_keyboard_order_keys_and_chip_states`, `test_at_b97_07_each_kind_its_inputs_and_an_ext_step_card`)
  - `tests/b97_fixtures.py` + `tests/test_b97_flow_execution.py` (`2` parametrized tests: `test_tc_b97_23_waiting_card_past_the_viewport_is_brought_into_view[deep-size0/1]`)
  - `tests/test_batch_c_focus_and_css.py` (`1` test: `test_r_bc_9_tools_and_inc2_tests_py311_clean`)
  - `tools/mutation_harness.py` (`1` line: PEP 701 backslash-in-f-string cleanup at line 187)
- **Shared Interfaces & Contracts Preserved:**
  - Zero production source edits (`s19_app/` unchanged from Inc 1 `f56f9999d`).
  - Zero test deletions and zero weakened behavioral guards: every responsive CSS regime (`-short`, `-tight`, `-tiny`, stacked), Patch V2 refusal badge (`#v2_verdict`), Flow keyboard chain completeness (`missing == []`), and Flow Execution vertical scroll-into-view remains actively enforced.

## EARS Requirements

### R-BC.6 — Split/Join segment table and A2L Explorer responsive geometry tests match rail-free Variant B layout
- **Story:** `US-BC-3`
- **Pass threshold:** `3/3`
- **Negative control (`M6`):** Break `#a2l_panes.-tiny.-list #a2l_tags_summary { display: none; }` or `#a2l_panes.-tight #a2l_tags_title { display: none; }` in a throwaway copy and verify `test_r_a2l_list_093_1` / `test_r_a2l_list_090_1` still fail RED at Variant B's real `-tiny` (`80×13`) and `-tight` (`80×18`) terminal heights.
- **Statement:** While running the Variant B rail-free shell, the acceptance tests for Split / Join (`test_at_i11_7_split_join_lists_software_a_segments`) and A2L Explorer layout (`test_r_tui_037_1_1..3`, `test_r_tui_037_2_1..3`, `test_r_a2l_list_083_2`, `test_r_a2l_list_093_1`, `test_r_a2l_list_090_1`) shall assert the unclipped `120×36` segment names, the rail-free `4:3` `-short` splits (`45`/`35` at `80×24`, `68`/`52` at `120×30`, `91`/`69` at `160×30`), `>= 10` visible rows in `160×40` stacked mode, and the `-tiny` (`80×13` vs `80×14`) and `-tight` (`80×18` vs `120×30`) responsive rules.

### R-BC.7 — Patch Editor V2 refusal acceptance test verifies painted `#v2_verdict` refusal indicator
- **Story:** `US-BC-3`
- **Pass threshold:** `3/3`
- **Negative control (`M7`):** Suppress `verdict_text` refusal formatting in `patch_four_base.py` in a throwaway copy and verify `test_at_b103_i8_7_refused_formula_stages_nothing` fails RED.
- **Statement:** When an out-of-range or invalid physical value is previewed in Patch Editor V2 (`test_at_b103_i8_7_refused_formula_stages_nothing`), the acceptance test shall assert zero staged entries, unchanged dirty state, status bar refusal text, and both `"✗"` and `"refused"` painted in the live `#v2_verdict` inspector widget.

### R-BC.8 — Flow Builder 8-chip palette, focus-chain order, and Flow Execution vertical scroll tests match shipped Flow F2 & Variant B
- **Story:** `US-BC-3`
- **Pass threshold:** `3/3`
- **Negative control (`M8`):** Remove the scroll-into-view step on Flow Execution waiting cards or drop a kind chip from `#flow_palette` in a throwaway copy and verify `test_tc_b97_23_waiting_card_past_the_viewport_is_brought_into_view[deep-size0]` / `test_at_b97_07` fail RED.
- **Statement:** While Flow F2 exposes 8 block kinds (`#flow_palette` including `REPORT`) and Variant B retires hidden `.db-screen-header` buttons and enlarges vertical viewport height, the Flow Builder and Flow Execution acceptance tests (`test_tc_b97_51_keyboard_order_keys_and_chip_states`, `test_at_b97_07_each_kind_its_inputs_and_an_ext_step_card`, `test_tc_b97_23_waiting_card_past_the_viewport_is_brought_into_view[deep-size0/1]`) shall assert all 8 palette buttons (`16` key activations), full visible Tab-chain completeness (`missing == []`), and vertical scroll-into-view on a 6-lane `DEEP` flow set starting past the bottom viewport edge.

### R-BC.9 — Python 3.11 PEP 701 cleanliness in `tools/mutation_harness.py` and all Inc 2 modified test files
- **Story:** `US-BC-3`
- **Pass threshold:** `3/3`
- **Negative control (`M9`):** Restore `{'CRLF' if b'\r\n' in source else 'LF'}` inside the f-string in `tools/mutation_harness.py:187` and verify the PEP 701 tokenizer scan fails RED.
- **Statement:** The system shall pre-bind the line-ending label outside the f-string in `tools/mutation_harness.py` so `tools/mutation_harness.py` and all modified Inc 2 test files parse cleanly under `ast.parse(..., feature_version=(3, 11))` with `0` PEP 701 f-string syntax hazards.
