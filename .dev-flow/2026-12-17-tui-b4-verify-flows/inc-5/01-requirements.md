# Requirements, TUI Design 0.8.0 Batch 4, increment 5

## User stories

**US-TB4-5.** As a release engineer building multi-step flows in Flow Builder (`8`), I want compact cards that keep Add/Edit/Run visible at `80x24`, full keyboard navigation on the pipeline canvas, clear non-verdict block role colors, and a polished `FlowBlockEditScreen` with `Alt+S` save and unclipped Report controls, so that flows can be edited end-to-end by keyboard at any window size.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB4.17 | When Flow Builder renders across 80x24, 104x30, 120x34, and 200x44 viewports, the system shall switch pipeline cards to compact 6-to-7-row density below 36 terminal rows preserving primary in-slot and out-slot rows and collapse section margins below 28 terminal rows so ribbon, pipeline, 1-row unclipped 8-chip palette, add row, clip strip, and run row stay visible at scroll zero at 80x24, preserve full desktop card density and named separators at 118x54 and 220x60, expand visible result space at 104x30 and 120x34, and cap the single-reference entry width at 64 cells at 200x44. [US-TB4-5] | 6/6 compact card height <= 7 rows below 36 terminal rows, 80x24 scroll-zero visibility of palette/add/clip/run with 1-row unclipped 8-chip palette (`max_scroll_x == 0`), 104x30 and 120x34 expanded result viewport, 200x44 single-reference cap <= 64 cells, unchanged 118x54/220x60 full cards, and strict lint checks pass | a mutant that leaves cards at 12-14 rows pushing Run off-screen at 80x24, leaves narrow palette scrolling horizontally at 80x24, or drops the 200x44 single-reference width cap |
| R-TB4.18 | When the Flow Builder pipeline canvas has keyboard focus and the chain holds at least one block, the system shall accept left and right arrow keys (plus home and end) to step card selection clamped to chain bounds, sync the block picker and clip status without marking the chain dirty, scroll the selected card into view without jumping scroll on card click, open the block editor on enter and the remove confirmation on delete only for an active selection, and ignore keys on an empty, hidden, or modal-covered canvas. [US-TB4-5] | 7/7 canvas focusability with `:focus-within` cue, left/right/home/end card selection and picker sync without dirtying, auto-scroll of off-screen selected card and non-jumping scrolled click, enter opening block edit modal and delete opening remove confirm on selection only, empty-chain no-op, and hidden/modal safety checks pass | a mutant that disables canvas focus, drops left/right selection or picker sync, dirties the flow on keyboard navigation, fires delete with no selection, or omits hidden/modal guards |
| R-TB4.19 | When Flow Builder paints pipeline block cards and palette badges, the system shall assign non-verdict role hues to Check (cyan) and Write-Out (light blue) off verdict green, paint unresolved missing-origin annotations in alert red, highlight only typed upstream flow-output `#N` bindings in light blue without spoofing literal names, clamp every card row to exact card width, and keep every pipeline cell outside 20 degrees of the waiting-human hue. [US-TB4-5] | 6/6 Check cyan and Write-Out light-blue non-verdict hues, missing-origin alert-red styling, typed-only `#N` flow-binding light-blue styling (with literal `#1.s19` negative check), exact `card_w` cell clamping, CRC/pipeline separation >= 20 degrees from waiting-human, and hostile-ref literal rendering checks pass | a mutant that keeps Check or Write-Out on verdict green, paints missing annotations in dim grey, highlights a literal filename starting with `#`, or introduces waiting-human hue on pipeline cards |
| R-TB4.20 | When the block edit dialog opens for any of the eight block kinds across 80x24 through 200x44 viewports, the system shall render the block kind glyph and role color in the dialog title without markup-span regressions, bind priority `alt+s` to validate and save the edit in place on the active top dialog, omit the read-target Browse button on Write-Out blocks, reflow Report block zones vertically below 112 terminal columns so all preset buttons, the facet matrix, title, contract summary, and Save/Cancel remain painted and unclipped at 80x24 and 104x30, preserve 3-column layout at 120x30+, and render hostile markup or control bytes literally without mutating the chain on refusal. [US-TB4-5] | 6/6 glyph and role-colored title across 8/8 kinds with zero markup-span regression, priority `alt+s` save from focused entry and matrix, absence of Browse on Write-Out edit dialog, 80x24 and 104x30 unclipped Report dialog presets/matrix/title/contract/Save/Cancel plus 120x30+ 3-zone preservation, and hostile literal refusal checks pass | a mutant that omits the role glyph/color in the edit title, drops priority `alt+s` save binding, keeps Browse on Write-Out blocks, or leaves Report zones or presets clipped at 80x24 |

## Slice

| Function | File | Requirements |
|---|---|---|
| `_KIND_LOOK` | `s19_app/tui/flow_screens.py` | R-TB4.19 |
| `flow_kind_look` | `s19_app/tui/flow_screens.py` | R-TB4.19, R-TB4.20 |
| `_S_MISSING` | `s19_app/tui/flow_screens.py` | R-TB4.19 |
| `_card_lines` | `s19_app/tui/flow_screens.py` | R-TB4.17, R-TB4.19 |
| `pipeline_text` | `s19_app/tui/flow_screens.py` | R-TB4.17, R-TB4.19 |
| `pipeline_card_x_span` | `s19_app/tui/flow_screens.py` | R-TB4.18 |
| `KindChip.set_narrow` | `s19_app/tui/flow_screens.py` | R-TB4.17 |
| `KindChip.get_content_width` | `s19_app/tui/flow_screens.py` | R-TB4.17 |
| `FlowPipelineCanvas` | `s19_app/tui/flow_screens.py` | R-TB4.18 |
| `FlowPipelineCanvas._is_interactive` | `s19_app/tui/flow_screens.py` | R-TB4.18 |
| `FlowPipelineCanvas.on_click` | `s19_app/tui/flow_screens.py` | R-TB4.18 |
| `FlowPipelineCanvas.on_key` | `s19_app/tui/flow_screens.py` | R-TB4.18 |
| `FlowBuilderPanel.compose` | `s19_app/tui/flow_screens.py` | R-TB4.17, R-TB4.18 |
| `FlowBuilderPanel._is_compact_cards` | `s19_app/tui/flow_screens.py` | R-TB4.17 |
| `FlowBuilderPanel._refresh_blocks` | `s19_app/tui/flow_screens.py` | R-TB4.17, R-TB4.18 |
| `FlowBuilderPanel._select_block_index` | `s19_app/tui/flow_screens.py` | R-TB4.18 |
| `FlowBuilderPanel.on_flow_pipeline_canvas_card_clicked` | `s19_app/tui/flow_screens.py` | R-TB4.18 |
| `FlowBuilderPanel.on_flow_pipeline_canvas_key_action` | `s19_app/tui/flow_screens.py` | R-TB4.18 |
| `FlowBuilderPanel._apply_layout` | `s19_app/tui/flow_screens.py` | R-TB4.17 |
| `FlowBlockEditScreen.BINDINGS` | `s19_app/tui/screens.py` | R-TB4.20 |
| `FlowBlockEditScreen.compose` | `s19_app/tui/screens.py` | R-TB4.20 |
| `FlowBlockEditScreen.on_mount` | `s19_app/tui/screens.py` | R-TB4.20 |
| `FlowBlockEditScreen.on_resize` | `s19_app/tui/screens.py` | R-TB4.20 |
| `FlowBlockEditScreen.action_save` | `s19_app/tui/screens.py` | R-TB4.20 |
| `b4_flow_builder_modal_css` | `s19_app/tui/styles.tcss` | R-TB4.17, R-TB4.18, R-TB4.20 |
