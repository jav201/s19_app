# INC 1 — E1 Function Slice

Total source files: **4** (within `≤4` source file budget). Total planned code nodes: **11** (split cleanly by file ownership for E2/E4).

| Group | Owner File | Function / Symbol | Change Kind | Requirements Covered |
|---|---|---|---|---|
| **G1-flow** | `s19_app/tui/flow_screens.py` | `_make_flow_block` | changed (add optional `a2l_ref: Optional[str] = None`) | `R-FB-A2L.3`, `R-FB-A2L.4` |
| **G1-flow** | `s19_app/tui/flow_screens.py` | `nul_add_refusal` + `_ADD_PATH_INPUTS` + `_BROWSE_INPUTS` | changed (add `#flow_a2l_ref` with role label; add `flow_a2l_browse`) | `R-FB-A2L.6`, `R-FB-A2L.7` |
| **G1-flow** | `s19_app/tui/flow_screens.py` | `_nearest_upstream_source_a2l` | new pure helper (nearest upstream `SourceBlock` A2L lookup) | `R-FB-A2L.10`, `R-FB-A2L.16` |
| **G1-flow** | `s19_app/tui/flow_screens.py` | `_card_styled_rows` / `_card_annotations` / `_card_lines` / `pipeline_text` | changed (styled A2L rows + stacked per-ref origin lines + `✗ missing a2l:` bold RED) | `R-FB-A2L.8`, `R-FB-A2L.9`, `R-FB-A2L.10`, `R-FB-A2L.11`, `R-FB-A2L.12`, `R-FB-A2L.17` |
| **G1-flow** | `s19_app/tui/flow_screens.py` | `FlowBuilderPanel.compose` + `_sync_kind_dependent_visibility` + `on_button_pressed` (`flow_add`) | changed (mount `#flow_a2l_row`, toggle visibility + role color/label, read/clear `#flow_a2l_ref`, validate NUL) | `R-FB-ADD.17`, `R-FB-A2L.1`, `R-FB-A2L.2`, `R-FB-A2L.3`, `R-FB-A2L.4`, `R-FB-A2L.5`, `R-FB-A2L.6`, `R-FB-A2L.7` |
| **G1-flow** | `s19_app/tui/flow_screens.py` | `FlowExecutionPanel._lane_height` + `_card_widget` | changed (read-only colored `a2l` line for default/override/inherit + height +1) | `R-FB-A2L.16`, `R-FB-A2L.17` |
| **G2-modal** | `s19_app/tui/screens.py` | `FlowBlockEditScreen.compose` + `_ref_row` (optional role class/hint) | changed (add `#flow_edit_a2l_ref`, `#flow_edit_a2l_browse`, role label & clear hint for `SourceBlock`/`PatchBlock`) | `R-FB-A2L.7`, `R-FB-A2L.13`, `R-FB-A2L.17`, `R-FB-A2L.18` |
| **G2-modal** | `s19_app/tui/screens.py` | `FlowBlockEditScreen._candidate_wire` + `on_button_pressed` | changed (browse routing for `flow_edit_a2l_browse`, NUL guard on `#flow_edit_a2l_ref`, set trimmed or `pop("a2l_ref", None)`) | `R-FB-A2L.7`, `R-FB-A2L.13`, `R-FB-A2L.14`, `R-FB-A2L.15` |
| **G3-css-help** | `s19_app/tui/styles.tcss` | Appended `#flow_panel` A2L row/role rules + `#block_edit_dialog` 1-row input & A2L class rules | changed (append-only at EOF; zero `#flow_` outside `#flow_panel`) | `R-FB-A2L.1`, `R-FB-A2L.2`, `R-FB-A2L.13`, `R-FB-A2L.18` |
| **G3-css-help** | `s19_app/tui/window_help.py` | `WINDOW_HELP_SECTIONS["flow"]` | changed (add `A2L default` and `A2L override` help lines) | `R-FB-A2L.18` |
