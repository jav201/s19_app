# Requirements, TUI Design 0.8.0 Batch 3, increment 6

## User stories

**US-TB3-6.** As an operator resizing terminal panes, I want an app-wide Minimum Terminal Size Guard (80x24 floor) that clearly tells me how many columns or rows to expand whenever the window shrinks below 80x24 and immediately restores my session with zero state loss once expanded (welcoming arbitrarily large windows), alongside wired Reports Hub help, clean Full Cal landing focus, and reusable 3-part empty-state cards.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB3.20 | When the terminal viewport shrinks below 80 columns or 24 rows, the system shall activate a non-focusable minimum terminal size guard overlay on a dedicated screen layer reporting live dimensions, the 80x24 minimum, exact missing columns or rows to expand, and that larger windows are always welcome without emitting raw terminal resize escape sequences or unmounting underlying session widgets. [US-TB3-6] | 6/6 sub-minimum activation, non-focusable guard layer, live size, exact expand delta, welcome copy, and zero resize-escape checks pass | a mutant that omits the minimum size guard activation below 80x24 or computes wrong expand deltas |
| R-TB3.21 | When the terminal viewport expands to at least 80 columns and 24 rows across standard and arbitrarily large desktop sizes, the system shall deactivate and hide the minimum terminal size guard immediately with zero session state loss, zero upper dimension cap, zero new application instance attributes, and zero interference with standing compact layout probes. [US-TB3-6] | 6/6 boundary deactivation, arbitrarily large viewport pass-through, session preservation, zero new app attributes, and standing probe checks pass | a mutant that leaves the minimum size guard active at 80x24 or imposes an upper terminal dimension cap |
| R-TB3.22 | When the operator opens help inside Reports Hub via the menu bar or question mark key or switches Compare Hub into Full Cal Set mode, the system shall open the authored Reports Hub help section preserving legacy Reports modal help and land Full Cal Compare focus on the results table or primary Compare trigger rather than the swap button. [US-TB3-6] | 6/6 Reports Hub menubar help, question mark help, legacy Reports modal preservation, and Full Cal landing focus checks pass | a mutant that still routes Reports Hub help to legacy reports or lands Full Cal focus on the swap button |
| R-TB3.23 | When a Batch 3 or rail surface constructs a framed three-part empty-state card, the system shall support contextual titles, guidance prompts, and action button dispatch with markup-safe plain rendering preserving zero-argument default compatibility and introducing zero new raw hex color literals across the touched modules and stylesheet. [US-TB3-6] | 6/6 contextual empty-state construction, action message dispatch, default compatibility, markup-safe control scrubbing, and zero-new-hex checks pass | a mutant that breaks zero-argument empty-state defaults, omits action dispatch, or injects a raw hex literal |

## Slice

| Function | File | Requirements |
|---|---|---|
| `MIN_TERMINAL_WIDTH` | `s19_app/tui/screens_directionb/shared.py` | R-TB3.20, R-TB3.21 |
| `MIN_TERMINAL_HEIGHT` | `s19_app/tui/screens_directionb/shared.py` | R-TB3.20, R-TB3.21 |
| `MinSizeGuard.compose` | `s19_app/tui/screens_directionb/shared.py` | R-TB3.20 |
| `MinSizeGuard.update_dimensions` | `s19_app/tui/screens_directionb/shared.py` | R-TB3.20, R-TB3.21 |
| `EmptyStatePanel.compose` | `s19_app/tui/screens_directionb/shared.py` | R-TB3.23 |
| `EmptyStatePanel.for_context` | `s19_app/tui/screens_directionb/shared.py` | R-TB3.23 |
| `EmptyStatePanel.on_button_pressed` | `s19_app/tui/screens_directionb/shared.py` | R-TB3.23 |
| `S19TuiApp.compose` | `s19_app/tui/app/core.py` | R-TB3.20, R-TB3.22 |
| `S19TuiApp.on_mount` | `s19_app/tui/app/core.py` | R-TB3.20, R-TB3.21 |
| `S19TuiApp.on_diff_hub_header_mode_selected` | `s19_app/tui/app/core.py` | R-TB3.22 |
| `NavigationMixin._sync_min_size_guard` | `s19_app/tui/app/navigation.py` | R-TB3.20, R-TB3.21 |
| `NavigationMixin.on_resize` | `s19_app/tui/app/navigation.py` | R-TB3.20, R-TB3.21 |
| `NavigationMixin._active_window_help_key` | `s19_app/tui/app/navigation.py` | R-TB3.22 |
| `NavigationMixin._open_compare_hub_mode` | `s19_app/tui/app/navigation.py` | R-TB3.22 |
| `NavigationMixin._resolve_subview_focus_target` | `s19_app/tui/app/navigation.py` | R-TB3.22 |
| `b3_min_size_guard_and_empty_css` | `s19_app/tui/styles.tcss` | R-TB3.20, R-TB3.21, R-TB3.23 |
