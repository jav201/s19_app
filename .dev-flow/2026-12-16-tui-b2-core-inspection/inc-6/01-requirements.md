# Requirements, TUI Design 0.8.0 Batch 2, increment 6

## User stories

**US-TB2-6.** As a calibration engineer browsing large A2L files, I want unclipped compact A2L filter controls, a quiet single-row idle filter summary, an uncollided responsive Label List Paste modal, and a scrollable Curve Description modal with clear keyboard hints, so that A2L filtering and inspection work cleanly at both `80x24` and `120x34`.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB2.19 | When A2L Explorer renders its two-row filter bar across 80x24, 120x34, and 136x48 viewports, the system shall compact filter button and input spacing so the filter bar stays at most two rows high, all seven secondary-row controls fit unclipped at 120x34 and 136x48 with distinct active and focus styling, and narrow 80x24 sub-rows keep horizontal scrollability with full documented labels intact. [US-TB2-6] | 6/6 compact A2L filter bar geometry, contrast, and label checks pass | a mutant that restores wide button padding and margins clipping secondary-row controls at 120x34 |
| R-TB2.20 | When A2L Explorer updates its filter ribbon or resizes its body, the system shall fold the unfiltered All-mode text summary to a single quiet line, retain the mode status line under active text filters, non-All filter modes, or LIST mode, and synchronize adaptive 8-byte or 16-byte A2L hex stride across body regime transitions. [US-TB2-6] | 5/5 idle single-row ribbon, active-filter expansion, and resize hex stride checks pass | a mutant that unconditionally appends the redundant All-mode line in idle unfiltered text mode |
| R-TB2.21 | When the operator opens the Label List Paste modal at 80x24 or 120x34, the system shall size the dialog within the viewport with non-colliding preview columns above 100 columns, stack the paste and preview columns vertically below 100 columns, render compact focusable action buttons, and display a one-row keyboard hint bar. [US-TB2-6] | 6/6 Label List Paste modal responsive stacking, zero border collision, and keybar checks pass | a mutant that omits vertical stacking below 100 columns or omits the modal keyboard hint bar |
| R-TB2.22 | When the operator opens the Curve Description modal at 80x24 or 120x34, the system shall cap the dialog height inside the viewport, render the parameter description inside a vertically scrollable container reachable by Up, Down, PageUp, and PageDown keys, provide a compact focusable Close button, and display a one-row keyboard hint bar. [US-TB2-6] | 6/6 Curve Description scrollable body, keyboard scroll, dialog containment, and keybar checks pass | a mutant that mounts the description outside a scrollable container causing 80x24 dialog overflow |

## Slice

| Function | File | Requirements |
|---|---|---|
| `A2lViewMixin._a2l_text_chips` | `s19_app/tui/app/a2l_view.py` | R-TB2.20 |
| `A2LExplorerBody.on_resize` | `s19_app/tui/a2l_label_list.py` | R-TB2.20 |
| `LabelListPasteModal.compose` | `s19_app/tui/a2l_label_list.py` | R-TB2.21 |
| `LabelListPasteModal.on_mount` | `s19_app/tui/a2l_label_list.py` | R-TB2.21 |
| `LabelListPasteModal.on_resize` | `s19_app/tui/a2l_label_list.py` | R-TB2.21 |
| `LabelListPasteModal._apply_modal_width_regime` | `s19_app/tui/a2l_label_list.py` | R-TB2.21 |
| `CurveDescriptionScreen.compose` | `s19_app/tui/a2l_describe.py` | R-TB2.22 |
| `CurveDescriptionScreen.action_scroll_up` | `s19_app/tui/a2l_describe.py` | R-TB2.22 |
| `CurveDescriptionScreen.action_scroll_down` | `s19_app/tui/a2l_describe.py` | R-TB2.22 |
| `CurveDescriptionScreen.action_scroll_page_up` | `s19_app/tui/a2l_describe.py` | R-TB2.22 |
| `CurveDescriptionScreen.action_scroll_page_down` | `s19_app/tui/a2l_describe.py` | R-TB2.22 |
| `a2l_filter_and_modals_css` | `s19_app/tui/styles.tcss` | R-TB2.19, R-TB2.21, R-TB2.22 |
