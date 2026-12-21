# Requirements, TUI Design 0.8.0 Batch 1, increment 2

## User stories

**US-TB1-3.** As a keyboard-first operator, I want `Ctrl+K` / `Ctrl+P` to open a compact floating Command Palette overlay that keeps the top menubar in place and shows each command's shortcut key and group without listing itself, so that I can find and invoke any action cleanly even at `80x24`.

**US-TB1-4.** As an operator navigating 14 workbench views, I want `TopMenuDropdown` rows aligned cleanly with left-justified labels, right-aligned shortcut hints (including `]` on Flow Execution), and the true live Reports Hub count (`9 reports`), so that menu navigation is accurate and scannable at a glance.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB1.8 | When the operator opens the command palette, the system shall render the palette on an overlay layer below the top menubar with zero vertical reflow of the menubar or workspace body and fit completely above the bottom key bar at both 80x24 and 120x34 viewports. [US-TB1-3] | 2/2 viewports zero reflow and above key bar | a mutant that removes the overlay layer so opening the palette shifts the menubar downward |
| R-TB1.9 | While the command palette is open, the system shall present a single-row compact filter input, exclude the self-referential open-palette entry from the command list, display each row with its label, group, and right-aligned shortcut key, preserve plain labels for filtering, and support replacing the command list dynamically. [US-TB1-3] | 5/5 palette presentation checks pass | a mutant that keeps the self-referential palette entry or omits the compact input |
| R-TB1.10 | While a top-menu dropdown is open, the system shall align every screen and action row flush-left with its shortcut key or hint right-aligned within the dropdown width without centered raggedness. [US-TB1-4] | 4/4 menu groups left-aligned with right-aligned keys | a mutant that removes left alignment or drops right-column padding on dropdown rows |
| R-TB1.11 | When the Flows menu dropdown is displayed, the system shall show the Flow Execution shortcut `]` and the live canonical Reports Hub count derived from the report catalog (`9 reports`), keeping the menu widget free of service imports. [US-TB1-4] | 2/2 Flows metadata items match live sources | a mutant that leaves Flow Execution shortcut blank or reverts Reports Hub hint to 7 reports |
| R-TB1.12 | If the operator opens a competing top-level overlay or untrusted text containing ANSI escapes or Rich markup reaches palette or dropdown labels, then the system shall close the prior overlay cleanly and render all untrusted text literally without markup execution or overflow. [US-TB1-3, US-TB1-4] | 3/3 overlay exclusion and markup-safety probes pass | two mutants: one leaving competing overlays open simultaneously and one skipping ANSI scrubbing or Rich literal rendering |

## Slice

| Function | File | Requirements |
|---|---|---|
| `format_palette_row` | `s19_app/tui/command_bar.py` | R-TB1.9, R-TB1.12 |
| `CommandBar.set_entries` | `s19_app/tui/command_bar.py` | R-TB1.9 |
| `NavigationMixin._build_palette_entries` | `s19_app/tui/app/navigation.py` | R-TB1.9, R-TB1.12 |
| `NavigationMixin._sync_top_menu` | `s19_app/tui/app/navigation.py` | R-TB1.11, R-TB1.12 |
| `format_dropdown_screen_row` | `s19_app/tui/top_menu.py` | R-TB1.10, R-TB1.11, R-TB1.12 |
| `format_dropdown_action_row` | `s19_app/tui/top_menu.py` | R-TB1.10, R-TB1.11, R-TB1.12 |
| `TopDropdown.sync_group` | `s19_app/tui/top_menu.py` | R-TB1.10, R-TB1.11, R-TB1.12 |
| `overlay_palette_and_dropdown_css` | `s19_app/tui/styles.tcss` | R-TB1.8, R-TB1.10 |
