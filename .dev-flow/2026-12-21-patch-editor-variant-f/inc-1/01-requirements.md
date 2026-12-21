# Requirements, Patch Editor Variant F, increment 1

## User stories

**US-PF1.** As a calibration engineer, I want the Staging Sheet right pane to display complete, untruncated original and pending values across all four bases in an aligned INCA diff matrix with full-width inputs, docked actions, and non-wrapping table rows from `80x24` to `200x44`, so that I never guess truncated baseline values or lose action buttons below the fold.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PF1-001 | The system shall render an aligned four-base comparison matrix covering physical, decimal, hexadecimal, and UTF-8 rows without truncating scalar original values up to 48 characters. [US-PF1] | 4/4 bases complete | a mutant that clips original values at 12 characters with an ellipsis |
| R-PF1-002 | When the right calibration pane width is at least 44 cells, the system shall render the comparison matrix in wide three-column format with header `BASE    ORIGINAL (IMAGE)    PENDING` and aligned original and pending columns. [US-PF1] | 3/3 wide widths | a mutant that always emits the compact header at wide widths |
| R-PF1-003 | When the right calibration pane width is below 44 cells, the system shall render the comparison matrix in compact format with header `BASE  ORIGINAL  NEW` preserving all four complete original values without ellipsis truncation. [US-PF1] | 4/4 original values intact | a mutant that drops the UTF-8 row or truncates decimal hex suffix below 44 cells |
| R-PF1-004 | When a base pending value differs from its original image value or a decode refusal is active, the system shall mark changed rows with `→`, mark refused physical rows with `✗`, and mark unchanged rows with `=`. [US-PF1] | 3/3 marker states verified | a mutant that always renders `=` even when values differ or are refused |
| R-PF1-005 | The system shall mount the four-base comparison matrix widget `#v2_diff_matrix` above the four base inputs inside the right calibration pane, hide the `.v2-was` side widgets from display, and render `#patch_sheet_input` in compact mode. [US-PF1] | 3/3 widget layout invariants hold | a mutant that leaves `.v2-was` displayed or omits `compact=True` on `#patch_sheet_input` |
| R-PF1-006 | The system shall size the right calibration pane to 46 percent width capped at 68 cells with a 1-cell vertical scrollbar and dock the `#v2_btns` action bar at the bottom of the pane with zero right-clipped or below-fold buttons across `80x24`, `104x30`, `120x34`, and `200x44` viewports. [US-PF1] | 4/4 viewports zero clip | a mutant that removes `dock: bottom` on `#v2_btns` or resets scrollbar size to zero |
| R-PF1-007 | When the viewport height is below 30 rows, the system shall render the right-pane parameter header on 1 line and apply the compact matrix class so the matrix, base inputs, and docked action bar fit without clipping. [US-PF1] | 2/2 compact-height invariants | a mutant that keeps the multi-line header at height 24 |
| R-PF1-008 | When the left parameter table width is below 48 cells, the system shall drop the `Kind` and `Limits` columns so every header, rule, and parameter row fits within the available width without wrapping, and keep all 6 columns at 48 cells and wider. [US-PF1] | 6/6 widths fit | a mutant that keeps the 48-cell floor `max(40, view_width - 8)` below 48 cells |
| R-PF1-009 | If any base input or display text contains control characters, ANSI escape sequences, or text longer than 128 characters, then the system shall strip control and escape sequences and bound each rendered matrix value to at most 128 characters without raising an exception. [US-PF1] | 3/3 hostile inputs sanitized and bounded <= 128 | a mutant that passes raw ESC/control bytes or unbounded strings into the matrix |

## Slice

| Function | File | Requirements |
|---|---|---|
| render_diff_matrix | s19_app/tui/patch_four_base.py | R-PF1-001, R-PF1-002, R-PF1-003, R-PF1-004, R-PF1-009 |
| fit_v2_widths | s19_app/tui/patch_four_base.py | R-PF1-008 |
| _v2_columns | s19_app/tui/patch_four_base.py | R-PF1-008 |
| v2_row_line | s19_app/tui/patch_four_base.py | R-PF1-008 |
| StagingSheet.compose | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PF1-005, R-PF1-006 |
| StagingSheet._paint_right_pane | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PF1-001, R-PF1-004, R-PF1-005, R-PF1-006, R-PF1-007 |
| StagingSheet._sync_action_buttons | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PF1-006 |
