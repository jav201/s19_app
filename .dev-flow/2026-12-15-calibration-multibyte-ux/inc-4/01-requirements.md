# Requirements, calibration multibyte UX, increment 4

## User stories

**US-7.** As a calibration engineer tuning curves, maps, and `VAL_BLK` tables, I want direct spreadsheet typing, arrow commit-and-step, and 1-key `i` (Interpolate) and `m` (Smooth), so that multi-cell edits complete in at most 17 keystrokes to stage and 18 to Apply.

**US-8.** As a calibration engineer pasting tables from Excel, INCA, or vCDM, I want `Alt+B` and multi-line `Ctrl+V` to open a 2D Bulk Paste preview modal supporting TSV, CSV, and spaced hex with fail-closed bounds checks and single-step undo, so that whole calibration slices land accurately without cell-by-cell typing.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PE-V2.36 | When the 2D bench paste parser receives rectangular TSV, CSV, or spaced hex bytes and words for a curve, map, or value block, the system shall map parsed values onto the active multi-cell selection or expand right and down from the cursor across row-major and column-major layouts, decode hex cells losslessly through canonical A2L definitions, compute exact dimensions and maximum finite delta, apply edits atomically with single-step undo, and import zero Textual modules or raw hex colour literals. [US-8] | 3/3 paste formats | a mutant that transposes row and column indices on a 2D map paste |
| R-PE-V2.37 | If the 2D bench paste parser receives empty or oversized input above 65535 characters or 4096 cells, ragged rows, shape mismatch against a multi-cell selection or grid bounds overflow from the cursor, malformed or non-finite or non-ASCII tokens, unmatched enum hex codes, or control or surrogate characters, then the system shall refuse fail-closed with a scrubbed literal error and mutate zero bench cells. [US-8] | 5/5 hostile classes | a mutant that truncates an overflowing 2D paste silently instead of refusing |
| R-PE-V2.38 | While bench grid focus is active on a decoded numeric bench row, the system shall start inline cell editing immediately upon typing a digit, sign, or decimal point preserving the first typed character, validate numeric text fail-closed before committing and stepping or extending the cursor on arrow and shift-arrow keys or committing back to the bench body on Enter, cancel cleanly on Escape, reset inline state on blur or navigation, and preserve explicit Enter op-input semantics plus window-switch digits off bench focus. [US-7] | 4/4 inline flows | a mutant that ignores direct digit typing in bench focus requiring a second Enter |
| R-PE-V2.39 | When the operator presses `i` or `m` on an active decoded bench selection meeting the tool's minimum column span, the system shall execute Interpolate or Smooth immediately in one keypress over edited cell values with single-step undo, report an honest status refusal on undersized or decoding selections preserving tool selection, and block all app-level binding fall-through. [US-7] | 2/2 tools | a mutant that only selects the interpolate tool without applying it on a multi-column selection |
| R-PE-V2.40 | When the operator edits two endpoints of a 4-element value block, interpolates the interior cells, stages the record, and applies loaded changes from Workspace using real keyboard events, the system shall stage the exact interpolated values in at most 17 keypresses with 0 Tabs and apply to RAM in at most 18 keypresses with 0 Tabs. [US-7] | <= 17 keys / <= 18 Apply | a mutant that requires Enter and Escape around every cell edit exceeding the 17-key budget |
| R-PE-V2.41 | When the operator presses `Alt+B`, triggers multi-line `Ctrl+V`, or sends bracketed multi-line or tabbed paste on a decoded bench row, the system shall open a capped 2D bulk paste preview modal displaying parsed dimensions, target selection match, maximum delta, and literal refusal text without clipping at `80x24` or `118x34`, refuse oversized pastes above 65535 characters without silent truncation across all paste ingresses, reject stale dismissals after context changes, apply valid plans atomically on `Alt+I` with single-key `u` undo, cancel with zero mutations on `Escape`, and add zero raw hex literals or forbidden stylesheet tokens. [US-8] | <= 0 clipped controls | a mutant that mutates bench cells even after dismissing the paste modal with Escape |

## Slice

| Function | File | Requirements |
|---|---|---|
| _parse_paste_matrix | s19_app/tui/definition_bench.py | R-PE-V2.36, R-PE-V2.37 |
| _scalar_paste_def | s19_app/tui/definition_bench.py | R-PE-V2.36, R-PE-V2.37 |
| _decode_hex_paste_cell | s19_app/tui/definition_bench.py | R-PE-V2.36, R-PE-V2.37 |
| parse_2d_paste | s19_app/tui/definition_bench.py | R-PE-V2.36, R-PE-V2.37 |
| apply_2d_paste | s19_app/tui/definition_bench.py | R-PE-V2.36, R-PE-V2.37 |
| BenchPasteModal.compose | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py | R-PE-V2.41 |
| BenchPasteModal.on_mount | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py | R-PE-V2.41 |
| BenchPasteModal._refresh_plan | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py | R-PE-V2.41 |
| BenchPasteModal.on_text_area_changed | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py | R-PE-V2.41 |
| BenchPasteModal.action_toggle_base | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py | R-PE-V2.41 |
| BenchPasteModal.action_confirm_paste | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py | R-PE-V2.41 |
| BenchPasteModal.action_cancel_paste | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py | R-PE-V2.41 |
| BenchPasteModal.on_button_pressed | s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py | R-PE-V2.41 |
| ArrayBenchSheet.on_mount | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.41 |
| ArrayBenchSheet._make_input_paste_hook | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.41 |
| ArrayBenchSheet.check_action | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.39, R-PE-V2.41 |
| ArrayBenchSheet._end_inline_edit | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.38 |
| ArrayBenchSheet.on_descendant_blur | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.38 |
| ArrayBenchSheet.action_edit | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.38 |
| ArrayBenchSheet.on_key | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.38, R-PE-V2.40 |
| ArrayBenchSheet._start_inline_edit | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.38, R-PE-V2.40 |
| ArrayBenchSheet._commit_inline_step | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.38, R-PE-V2.40 |
| ArrayBenchSheet._on_formula_escape | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.38 |
| ArrayBenchSheet.action_tool | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.39, R-PE-V2.40 |
| ArrayBenchSheet.on_array_bench_sheet_bench_apply_requested | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.38, R-PE-V2.40 |
| ArrayBenchSheet.action_open_bulk_paste | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.41 |
| ArrayBenchSheet.action_paste_clipboard | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.41 |
| ArrayBenchSheet.on_paste | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.41 |
| ArrayBenchSheet._open_paste_modal | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.41 |
| ArrayBenchSheet._on_bulk_paste_dismissed | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.41 |
| bench_paste_modal_styles | s19_app/tui/styles.tcss | R-PE-V2.41 |
