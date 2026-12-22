# Requirements, Patch Editor Variant F, increment 1

## User stories

**US-PF1.** As a calibration engineer, I want the Staging Sheet right pane to display complete, untruncated original and pending values across all four bases in an aligned INCA diff matrix with full-width inputs, docked actions, and non-wrapping table rows from `80x24` to `200x44`, so that I never guess truncated baseline values or lose action buttons below the fold.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PF1-001 | The system shall render a four-base comparison matrix covering physical, decimal, hexadecimal, and UTF-8 representations using `pair.phys_before` as the physical original and preserving complete scalar original values up to 48 cells without ellipsis truncation, wrapping to an indented continuation line on any row exceeding the pane width. [US-PF1] | 4/4 bases complete without ellipsis | a mutant that clips original values at 12 cells with an ellipsis |
| R-PF1-002 | When the right calibration pane width is at least 44 cells, the system shall render the comparison matrix in wide three-column format with header `BASE    ORIGINAL (IMAGE)    PENDING`, a label column of at least 8 cells, and `cell_len`-aligned original and pending columns. [US-PF1] | 3/3 wide widths aligned | a mutant that always emits the compact header or uses `len()` instead of `cell_len` |
| R-PF1-003 | When the right calibration pane width is below 44 cells, the system shall render the comparison matrix in compact format with header `BASE   ORIGINAL  NEW`, a label column of at least 7 cells, and all four complete original values without ellipsis truncation. [US-PF1] | 4/4 original values intact | a mutant that uses a 6-cell label column or truncates original values below 44 cells |
| R-PF1-004 | When rendering each base row of the comparison matrix, the system shall mark rows with missing image values (`--` or `-`) using the middle-dot glyph (U+00B7), mark physically refused rows (`pair.is_refused`) or the specific base carrying `base_error` using the arrow glyph (U+2192) with the cross glyph (U+2717), mark changed rows (`before != after`) using the arrow glyph (U+2192), and mark unchanged rows using `=`. [US-PF1] | 4/4 marker states verified | a mutant that renders `=` on refused or missing rows or misattributes `base_error` |
| R-PF1-005 | The system shall mount the comparison matrix widget `#v2_diff_matrix` above the four base inputs inside the right calibration pane, initialize and keep all `.v2-was` side widgets hidden from display (`display=False`) and preserve their rendered text for read-only callers, and render `#patch_sheet_input` in compact mode. [US-PF1] | 3/3 widget invariants hold | a mutant that leaves `.v2-was` displayed or omits `compact=True` on `#patch_sheet_input` |
| R-PF1-006 | The system shall size the left column to `1fr`, size the right calibration pane to 46 percent width capped at 68 cells with a 1-cell vertical scrollbar, reserve bottom clearance above the docked `#v2_btns` bar, and repaint on resize so zero buttons clip right or sit below the fold across `80x24`, `104x30`, `120x34`, and `200x44` viewports. [US-PF1] | 4/4 viewports zero clip | a mutant that hardcodes `54%` left width, removes `dock: bottom` on `#v2_btns`, or sets scrollbar size to zero |
| R-PF1-007 | When the attached application viewport height is below 30 rows, the system shall render `#v2_hdr` on 1 line and toggle `-compact-matrix` on `#v2_diff_matrix` to remove matrix top/bottom borders and padding so the matrix, base inputs, and docked action bar fit without vertical clipping. [US-PF1] | 2/2 compact-height invariants | a mutant that keeps the multi-line header or full matrix borders at height 24 |
| R-PF1-008 | When the left parameter table width is between 30 and 47 cells inclusive, the system shall drop the `Kind` and `Limits` columns so the header, header rule, scalar rows, and bench rows share identical `cell_len` at most `view_width`, and keep all 6 columns at 48 cells and wider. [US-PF1] | 9/9 widths `30..120` aligned | a mutant that keeps the 48-cell floor `max(40, view_width - 8)` or emits zero-width columns |
| R-PF1-009 | If any base input, label, or error text contains control characters, ANSI escape sequences, Unicode bidi overrides, zero-width or line-separator characters, or text longer than 128 cells, then the system shall strip those sequences before bounding the rendered cell to at most 128 cells without raising an exception. [US-PF1] | 5/5 hostile inputs sanitized and bounded <= 128 | a mutant that skips CSI/OSC or bidi stripping or bounds before stripping |

## Slice

| Function | File | Requirements |
|---|---|---|
| _matrix_scrub | s19_app/tui/patch_four_base.py | R-PF1-009 |
| render_diff_matrix | s19_app/tui/patch_four_base.py | R-PF1-001, R-PF1-002, R-PF1-003, R-PF1-004, R-PF1-009 |
| fit_v2_widths | s19_app/tui/patch_four_base.py | R-PF1-008 |
| _v2_columns | s19_app/tui/patch_four_base.py | R-PF1-008 |
| v2_row_line | s19_app/tui/patch_four_base.py | R-PF1-008 |
| StagingSheet.compose | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PF1-005, R-PF1-006 |
| StagingSheet.on_resize | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PF1-006, R-PF1-007 |
| StagingSheet._paint_v2_pane | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PF1-001, R-PF1-004, R-PF1-005, R-PF1-006, R-PF1-007 |
| StagingSheet._sync_action_buttons | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PF1-006 |
| Variant F StagingSheet rules | s19_app/tui/styles.tcss | R-PF1-005, R-PF1-006, R-PF1-007 |
