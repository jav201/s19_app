# Requirements, TUI Design 0.8.0 Batch 2, increment 3

## User stories

**US-TB2-2.** As an engineer triaging validation findings in the Issues Report, I want filtered-empty views to explain hidden findings with a 1-click reset, keyboard Up/Down/j/k travel across issue rows, compact narrow cards, non-wrapping 8-byte hex peeks, and honest non-zero microbars, so that no warning is ever mistaken for a clean image.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB2.7 | When a severity filter hides every issue on the Issues Report, the system shall show live counts with active-filter styling on the filter bar and render a markup-safe filtered-empty message naming the active filter and total hidden count beside a focusable Show All reset button that restores all issues. [US-TB2-2] | 6/6 filtered-empty truth and filter bar checks pass | a mutant that prints No validation issues when an active filter hides existing warnings |
| R-TB2.8 | When navigating grouped validation rows by keyboard or inspecting the severity distribution strip, the system shall move focus between sibling issue rows on Up and Down keys leaving global j and k bindings unobstructed and paint at least one filled microbar cell for every non-zero severity count with zero counts remaining strictly empty. [US-TB2-2] | 5/5 keyboard row travel and microbar floor checks pass | a mutant that ignores Down key presses on issue rows or omits the non-zero microbar floor |
| R-TB2.9 | While the terminal width is below 104 columns on the Issues Report, the system shall stack the issue list above the hex peek pane and stack each issue card vertically so code chips and details read cleanly without nine-line wrapping and the grouped list retains at least 8 interior rows at 80x24. [US-TB2-2] | 4/4 narrow Issues layout and stacked card checks pass | a mutant that leaves Issues columns and issue rows horizontal below 104 columns causing narrow column crushing |
| R-TB2.10 | When an addressed issue row is selected on the Issues Report, the system shall render its hex peek inside a scrollable container using compact 8-byte 49-cell rows with an active focus marker scrolled into view and zero line wrapping across both 80x24 and 120x34 viewports. [US-TB2-2] | 4/4 scrollable 8-byte hex peek checks pass | a mutant that renders 16-byte 81-cell lines into a non-scrollable hex peek causing wrapped bytes |

## Slice

| Function | File | Requirements |
|---|---|---|
| `build_issues_severity_strip` | `s19_app/tui/issues_view.py` | R-TB2.8 |
| `IssueRow.on_key` | `s19_app/tui/issues_view.py` | R-TB2.8 |
| `GroupedIssuesPanel.render_groups` | `s19_app/tui/issues_view.py` | R-TB2.7 |
| `GroupedIssuesPanel.on_button_pressed` | `s19_app/tui/issues_view.py` | R-TB2.7 |
| `IssuesChecksMixin._update_issues_filter_buttons` | `s19_app/tui/app/issues_checks.py` | R-TB2.7 |
| `IssuesChecksMixin.update_validation_issues_view` | `s19_app/tui/app/issues_checks.py` | R-TB2.7 |
| `IssuesChecksMixin._render_validation_issues_groups` | `s19_app/tui/app/issues_checks.py` | R-TB2.7 |
| `IssuesChecksMixin.on_grouped_issues_panel_reset_filter_requested` | `s19_app/tui/app/issues_checks.py` | R-TB2.7 |
| `IssuesChecksMixin._update_issues_hex_pane` | `s19_app/tui/app/issues_checks.py` | R-TB2.10 |
| `ComposeScreensMixin._compose_screen_issues` | `s19_app/tui/app/compose_screens.py` | R-TB2.10 |
| `issues_narrow_and_scroll_css` | `s19_app/tui/styles.tcss` | R-TB2.7, R-TB2.9, R-TB2.10 |
