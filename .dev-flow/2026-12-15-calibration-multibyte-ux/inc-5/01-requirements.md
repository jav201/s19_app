# Requirements, calibration multibyte UX, increment 5

## User stories

**US-9.** As a calibration engineer tuning `STD_AXIS` curves and maps, I want pressing `a` in the bench to edit inline axis breakpoints and stage axis and value changes atomically with monotony validation, so that I do not have to calculate raw byte offsets by hand.

**US-10.** As a calibration engineer, I want the Patch Editor help modal (`?`) and legend to document every live panel-local binding with zero phantom keys, so that every shortcut is discoverable in the terminal.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PE-V2.42 | When the bench view renders a curve or map whose definition carries an editable standard axis with stored points, the system shall return the editable standard axes restricted to curve X or map X and Y, surface axis edit counts with correct singular or plural grammar and refusal status in the sheet row cells and mark glyph, append `a  Axis` to the tool row reversed during axis focus, display the focused axis index, scrubbed axis unit, and preview verdict in the op line, overlay edited or staged breakpoints with bold emphasis, `*`, and focus cursor triangle in the grid headers and in a bounded width-windowed 1-row `X axis` chart strip scrubbed literally, preserve non-standard axis renders byte-identically, import zero Textual modules, and add zero new raw hex colour literals. [US-9] | 4/4 view surfaces | a mutant that omits the editable standard axis header overlay and `a  Axis` hint |
| R-PE-V2.43 | While bench grid focus is active on a decoded standard-axis curve or map, the system shall upgrade any plain bench state safely, cycle axis cursor focus across editable standard axes on `a` clamped to valid point and grid bounds and scrolled into view, step the focused breakpoint index clamped on `left`/`right` for X and `up`/`down` for Y swallowing orthogonal arrows, accept direct ASCII numeric typing with arrow commit-and-step and explicit `Enter` commit into axis edits with bounded 32-step undo rejecting non-ASCII, control, non-numeric, or multi-token inputs fail-closed, update the right-pane label and placeholder for the focused axis, exit axis focus to value cells on the first `Escape` and leave bench focus on the second `Escape`, undo axis edits on `u` without crossing stacks, and refuse non-applicable tools, secondary base jumps or edits, precision snap, and 2D bulk paste with an explicit status message during axis focus. [US-9] | 5/5 axis flows | a mutant that drops the `a` axis toggle leaving axis cursor permanently `None` |
| R-PE-V2.44 | When a bench row holds pending axis breakpoint edits alone or combined with value cell edits, the system shall flush any dirty inline axis input on stage triggers, merge value and axis edits across preview queueing, staleness checks, and record staging through the canonical A2L record encoder without altering the A2L definition engine, preserve `NO_AXIS_PTS` counts and write exact encoded axis and value bytes atomically on `Alt+S` or Stage, clear both value and axis edits on matching staged confirmation or Revert, and populate, highlight, and invalidate `staged_axes` across document updates and large-row eviction. [US-9] | 3/3 byte offsets exact | a mutant that drops axis edits from the merged payload leaving axis bytes unchanged on disk |
| R-PE-V2.45 | If the operator triggers `a` on a bench row carrying only fixed, common, or absent axes, a decoded refusal such as partial axis points, or still decoding, or enters a standard-axis breakpoint edit violating axis monotony or axis limits, then the system shall keep axis focus inactive with an explicit scrubbed status reason for non-editable, refused, or decoding rows, display a live preview refusal for monotony or limit violations, and stage 0 bytes upon triggering record stage. [US-9] | 3/3 refusal classes | a mutant that ignores monotony refusal and stages out-of-order axis breakpoints |
| R-PE-V2.46 | The system shall reconcile the Patch Editor help section to document every live panel-local binding across the panel, raw target packer, staging sheet, array bench, and 2D paste modal together with the 4-stage lifecycle stepper using zero phantom keys, zero backticked non-app tokens, zero unquoted italic marks or stale layout phrases, exact pinned step count 57, all existing control label lines and layout wording guards preserved, 0 clipped widgets at `80x24` and `118x34`, and 0 strict stylesheet lint findings. [US-10] | <= 0 phantoms | a mutant that removes live panel-local shortcuts or backticks a non-app binding token |

## Slice

| Function | File | Requirements |
|---|---|---|
| editable_std_axes | s19_app/tui/definition_bench_view.py | R-PE-V2.42, R-PE-V2.45 |
| _shown_axis_point | s19_app/tui/definition_bench_view.py | R-PE-V2.42, R-PE-V2.44 |
| axis_bench_cells | s19_app/tui/definition_bench_view.py | R-PE-V2.42, R-PE-V2.45 |
| axis_bench_mark | s19_app/tui/definition_bench_view.py | R-PE-V2.42 |
| grid_canvas | s19_app/tui/definition_bench_view.py | R-PE-V2.42 |
| chart_canvas | s19_app/tui/definition_bench_view.py | R-PE-V2.42 |
| tool_row | s19_app/tui/definition_bench_view.py | R-PE-V2.42 |
| op_line | s19_app/tui/definition_bench_view.py | R-PE-V2.42 |
| bench_detail | s19_app/tui/definition_bench_view.py | R-PE-V2.42 |
| ArrayBenchSheet._as_axis_state | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet._state_for | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.42, R-PE-V2.43 |
| ArrayBenchSheet._combined_edit | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44 |
| ArrayBenchSheet._paint | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet._start_next | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44 |
| ArrayBenchSheet._run_job | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44 |
| ArrayBenchSheet._staged_pair | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44 |
| ArrayBenchSheet._job_done | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44 |
| ArrayBenchSheet._assign_result | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44 |
| ArrayBenchSheet.check_action | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet.action_edit | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet.action_toggle_axis | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43, R-PE-V2.45 |
| ArrayBenchSheet._step_axis | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet._apply_axis_input | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43, R-PE-V2.44, R-PE-V2.45 |
| ArrayBenchSheet._undo_axis | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet._commit_inline_step | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet.on_key | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet.action_move | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet.action_choose | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet.action_cursor | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet.action_page | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet.action_leave_bench | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet._live_bench_draft | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet._focus_base | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet._on_secondary_base_input | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet.action_snap_precision | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet._on_formula_escape | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet._revert_button_pressed | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44 |
| ArrayBenchSheet._stage_button_pressed | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44, R-PE-V2.45 |
| ArrayBenchSheet.action_tool | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet._edit_changed | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44, R-PE-V2.45 |
| ArrayBenchSheet.on_array_bench_sheet_bench_apply_requested | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43, R-PE-V2.45 |
| ArrayBenchSheet._open_paste_modal | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet.action_stage_record | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44, R-PE-V2.45 |
| ArrayBenchSheet.record_staged | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44 |
| ArrayBenchSheet.on_staging_sheet_selection_changed | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44 |
| ArrayBenchSheet.show_page | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.43 |
| ArrayBenchSheet.set_document | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44 |
| ArrayBenchSheet._staged_differs | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.44 |
| register_bench_kinds | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.42 |
| section_body_text | s19_app/tui/window_help.py | R-PE-V2.46 |
