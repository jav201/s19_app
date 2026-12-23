# Requirements, TUI Design 0.8.0 Batch 3, increment 2

## User stories

**US-TB3-2.** As an automotive calibration engineer comparing firmware images and full calibration sets across `80x24`, `104x30`, `120x34`, and `200x44` terminals, I want A2B Diff selects, run lists, and differing-byte highlights plus Full Cal Compare's `Export Delta JSON` button, all 7 live filter chip counts, no-project H2 export path, and async workers to render unclipped and responsive at every supported size without blocking the UI.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB3.4 | When A2B Diff displays image selection rows and comparison results across 80x24, 104x30, 120x34, and 200x44 terminals, the system shall allocate readable non-zero width to both variant dropdowns, keep path and destination inputs unclipped within their rows and capped at desktop width, widen the run list without clipping run labels at 152 columns or wider using a non-regime class, and preserve the three existing size-regime boundaries verbatim. [US-TB3-2] | 8/8 A2B Diff control geometry, input cap, extra-wide run list, and regime-boundary checks pass | a mutant that omits explicit Select widths or omits the extra-wide run list class leaving dropdowns crushed or run labels clipped at 200x44 |
| R-TB3.5 | When A2B Diff renders Image A and Image B hex windows for a selected differing run, the system shall highlight every differing byte pair and its matching ASCII character within the run span using the run classification color and keep emitted row text and 79-cell line width unchanged. [US-TB3-2] | 4/4 A2B Diff differing-byte hex/ASCII highlight span and 79-cell text parity checks pass | a mutant that renders plain unstyled hex text into A2B Diff windows with zero highlight spans |
| R-TB3.6 | When Full Cal Compare renders a comparison across 80x24, 104x30, 120x34, and 200x44 viewports, the system shall render every filter chip live count on a single unwrapped line, keep the Export Delta JSON button inside its visible card with zero focus-visibility errors at 120x34 and 200x44, wrap the audit and inspector bodies in focusable scrollable containers, adapt the binary diff coverage ribbon to fit narrow widths without dropping summary fields, and cap desktop input widths. [US-TB3-2] | 8/8 Full Cal live chip count, Export button visibility, scrollable deck, coverage ribbon, and wide input cap checks pass | a mutant that omits layout refresh on filter chip counts or omits scroll wrapping around the audit card hiding the Export button at 120x34 |
| R-TB3.7 | When the operator triggers A2B Diff compare, Full Cal Compare, or Full Cal H2 report generation, the system shall provide a no-project H2 report destination input on Full Cal Compare wired into report export and run compare and report computations off the Textual event loop on worker threads so the UI remains responsive. [US-TB3-2] | 4/4 no-project H2 report destination and off-thread async compare/report execution checks pass | a mutant that ignores the no-project H2 destination input or runs Full Cal compare synchronously on the event-loop thread |

## Slice

| Function | File | Requirements |
|---|---|---|
| `_highlight_diff_hex_text` | `s19_app/tui/screens_directionb/ab_diff.py` | R-TB3.5 |
| `AbDiffPanel.apply_regime` | `s19_app/tui/screens_directionb/ab_diff.py` | R-TB3.4 |
| `AbDiffPanel.invalidate_comparison` | `s19_app/tui/screens_directionb/ab_diff.py` | R-TB3.7 |
| `AbDiffPanel._render_run_windows` | `s19_app/tui/screens_directionb/ab_diff.py` | R-TB3.5 |
| `FullCalComparePanel.compose` | `s19_app/tui/screens_directionb/full_cal_compare.py` | R-TB3.6, R-TB3.7 |
| `FullCalComparePanel.on_resize` | `s19_app/tui/screens_directionb/full_cal_compare.py` | R-TB3.6 |
| `FullCalComparePanel._render_coverage_ribbon` | `s19_app/tui/screens_directionb/full_cal_compare.py` | R-TB3.6 |
| `FullCalComparePanel._update_filter_chip_labels` | `s19_app/tui/screens_directionb/full_cal_compare.py` | R-TB3.6 |
| `FullCalComparePanel.on_button_pressed` | `s19_app/tui/screens_directionb/full_cal_compare.py` | R-TB3.7 |
| `ChecksDiffMixin._apply_compare_request` | `s19_app/tui/app/checks_diff.py` | R-TB3.7 |
| `ChecksDiffMixin.on_full_cal_compare_panel_compare_requested` | `s19_app/tui/app/checks_diff.py` | R-TB3.7 |
| `ChecksDiffMixin.on_full_cal_compare_panel_report_requested` | `s19_app/tui/app/checks_diff.py` | R-TB3.7 |
| `b3_ab_diff_and_full_cal_css` | `s19_app/tui/styles.tcss` | R-TB3.4, R-TB3.6, R-TB3.7 |
