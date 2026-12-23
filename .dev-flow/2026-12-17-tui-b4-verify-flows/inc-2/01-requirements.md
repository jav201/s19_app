# Requirements, TUI Design 0.8.0 Batch 4, increment 2

## User stories

**US-TB4-2.** As a calibration engineer authoring check specifications in Check Editor (`=`), I want zero clipped controls or focus-visibility errors at `80x24` and `104x30`, AA contrast on the NO-APPLY ghost, capped desktop inputs, isolated publishing of Validate and Report outcomes for Checks (`9`) with zero Patch Editor or Reports Hub leakage, and a 1-key `g` jump to Workspace hex, so that authoring and verifying checks is one uninterrupted loop.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB4.5 | When Check Editor lays out across 80x24, 104x30, 120x34, and 200x44 viewports, the system shall apply compact picker control labels below 108 columns, stack the parameter ledger and report card vertically below 92 columns within the 20-row narrow body budget, preserve all 35 canonical widget ids and NO-APPLY doctrine, and keep every displayed focusable control including Add list and the docked action bar unclipped inside its column and viewport at scroll zero. [US-TB4-2] | 6/6 compact-104c, stacked-80c, column-containment zero-clipping, all-35-ids, dock-in-viewport at scroll zero, and desktop-label preservation checks pass | a mutant that leaves the two columns side-by-side at 80x24, keeps full-width picker buttons below 108 columns clipping Add list, or leaves stacked right column narrow |
| R-TB4.6 | When Check Editor renders the NO-APPLY ghost, redundant apply hint, and form fields across 80x24 through 200x44 viewports, the system shall drop dim styling from the struck NO-APPLY ghost so its resolved foreground-to-background luminance ratio meets at least 4.5 to 1 WCAG AA contrast, hide the duplicate apply hint below 110 columns, cap wide filter and spec-location fields at 72 columns and spec-name and memory fields at 48 columns, and pass repo-wide strict TUI lint with zero errors and zero warnings. [US-TB4-2] | 6/6 computed AA luminance contrast, strike preservation, exact 109-vs-110 hint threshold with verified panel width, desktop hint visibility, wide field width caps, and strict lint checks pass | a mutant that restores dim styling or lowers foreground contrast on the NO-APPLY ghost, shifts the hint hide threshold off 110 columns, or drops wide field width caps |
| R-TB4.7 | When the operator runs Validate or Report inside Check Editor, the system shall publish the resulting check outcome into a dedicated source-validated external slot on the shared change service stamped to the live image generation and exposed through dedicated checks-view accessors without mutating Patch Editor check state or leaking into Patch Editor glyphs, strip counts, check rows, status lines, undo history, or Reports Hub snapshots, invalidating automatically on a new image install or check-run reset. [US-TB4-2] | 8/8 Validate publish, Report publish, invalid-source rejection, checks-view accessor parity, zero Patch Editor glyph/row/strip/status contamination, zero Reports Hub contamination, Patch undo preservation, and image-generation/end-run invalidation checks pass | a mutant that omits publishing Validate or Report outcomes, writes into Patch Editor check state contaminating Patch strip or Reports Hub, accepts blank or patch source tokens, or clears Check Editor results on Patch undo |
| R-TB4.8 | When focus rests inside the visible Check Editor outside text widgets with an addressed parameter or memory row active and the operator presses g, the system shall emit a presentational jump request carrying the active row address, record check_editor as the Workspace Back origin, switch to Workspace focused on that address, return cleanly via the Back breadcrumb, and ignore g on hidden screens, under active modals, inside text widgets, or with no active firmware image. [US-TB4-2] | 8/8 parameter-table g jump, memory-table g jump over concurrent parameter highlight, non-table button fallback jump, Back-breadcrumb round-trip, text-widget typing preservation, hidden-and-modal guard, invalid-address/no-image refusal, and blurred-g notice parity checks pass | a mutant that fails to jump to Workspace hex on g, ignores memory-table focus, omits recording check_editor Back origin, or intercepts g inside a text widget or hidden screen |

## Slice

| Function | File | Requirements |
|---|---|---|
| `ChangeService._format_check_message` | `s19_app/tui/services/change_service.py` | R-TB4.7 |
| `ChangeService._display_rows_for_result` | `s19_app/tui/services/change_service.py` | R-TB4.7 |
| `ChangeService.run_checks` | `s19_app/tui/services/change_service.py` | R-TB4.7 |
| `ChangeService.publish_external_check_result` | `s19_app/tui/services/change_service.py` | R-TB4.7 |
| `ChangeService.checks_view_is_current` | `s19_app/tui/services/change_service.py` | R-TB4.7 |
| `ChangeService.checks_view_display_rows` | `s19_app/tui/services/change_service.py` | R-TB4.7 |
| `ChangeService.checks_view_aggregates` | `s19_app/tui/services/change_service.py` | R-TB4.7 |
| `ChangeService.check_display_rows` | `s19_app/tui/services/change_service.py` | R-TB4.7 |
| `ChangeService.end_check_run` | `s19_app/tui/services/change_service.py` | R-TB4.7 |
| `ChangeService.undo` | `s19_app/tui/services/change_service.py` | R-TB4.7 |
| `ChangeService.redo` | `s19_app/tui/services/change_service.py` | R-TB4.7 |
| `CheckEditorPanel.JumpToAddressRequested` | `s19_app/tui/screens_directionb/check_editor.py` | R-TB4.8 |
| `CheckEditorPanel.action_jump_to_hex` | `s19_app/tui/screens_directionb/check_editor.py` | R-TB4.8 |
| `CheckEditorPanel._sync_responsive_regime` | `s19_app/tui/screens_directionb/check_editor.py` | R-TB4.5, R-TB4.6 |
| `CheckEditorPanel._apply_layout` | `s19_app/tui/screens_directionb/check_editor.py` | R-TB4.5, R-TB4.6 |
| `CheckEditorPanel.compose` | `s19_app/tui/screens_directionb/check_editor.py` | R-TB4.6 |
| `ChecksDiffMixin.on_check_editor_panel_action_requested` | `s19_app/tui/app/checks_diff.py` | R-TB4.7 |
| `ChecksDiffMixin.on_check_editor_panel_jump_to_address_requested` | `s19_app/tui/app/checks_diff.py` | R-TB4.8 |
| `b4_check_editor_responsive_css` | `s19_app/tui/styles.tcss` | R-TB4.5, R-TB4.6 |
