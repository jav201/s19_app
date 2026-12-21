# Requirements, TUI Design 0.8.0 Batch 1, increment 3

## User stories

**US-TB1-5.** As an operator launching the app at `80x24` or `120x34`, I want `LoadedArtifactsPanel` to render immediately with zero `0x0` layout flashes (verified by an in-repo runtime zero-area guard), label Intel HEX files as `HEX` instead of `S19`, and keep all four artifact slots (`PROJ`, `S19`/`HEX`, `MAC`, `A2L`) visible at `80x24`, so that loaded context is never hidden or misleading.

**US-TB1-6.** As an operator pressing `?` on any screen, I want the help modal to render clean styled key badges instead of raw backticks, fit comfortably inside `80x24`, and provide a 1-key path to the full live keymap, so that every screen action and global shortcut is discoverable without cluttering the footer.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB1.13 | When the application mounts at 80x24 or 120x34, the system shall compose the initial loaded artifacts panel rows synchronously so that every displayed startup widget has positive layout area with zero zero-area startup defects verified by an in-repo runtime startup geometry guard. [US-TB1-5] | 2/2 viewports zero displayed zero-area startup widgets | a mutant that leaves the loaded slots container empty during composition and mounts rows asynchronously on mount |
| R-TB1.14 | When an Intel HEX image is loaded into the primary artifact slot, the system shall display the primary slot kind label as HEX instead of S19, preserve S19 for S19 images and empty sessions, and keep exactly three positional artifact detail cells and direct row children under the slots container. [US-TB1-5] | 3/3 primary kind label and slot structure checks pass | a mutant that hardcodes S19 for the primary slot even when an Intel HEX image is loaded |
| R-TB1.15 | While the workspace body operates in the narrow width regime at 80x24, the system shall lay out the loaded artifact slots as a two-column grid within the two-row height budget so that all four slots (PROJ, S19 or HEX, MAC, and A2L) remain simultaneously visible without clipping the workspace panes below. [US-TB1-5] | 4/4 artifact slots painted simultaneously inside 2 narrow rows | a mutant that restores the single-column vertical narrow slots layout hiding MAC and A2L below the fold |
| R-TB1.16 | When a per-window help modal is opened for any authored section, the system shall render inline backtick-delimited key and code tokens as styled theme-aware badges with zero literal inline backtick characters, keep plain markup parsing disabled, preserve fenced code examples and plain-text section body helpers intact, and strip untrusted ANSI or Rich markup safely. [US-TB1-6] | 15/15 authored sections rendered with styled badges and zero raw backticks | two mutants: one rendering raw unformatted backtick text directly in the modal body and one skipping ANSI or Rich-markup safety scrubbing |
| R-TB1.17 | When a per-window help modal is displayed, the system shall render a compact single-row action bar with an All keys F1 control beside Close esc, preserve Close esc initial focus and dismissal, and dismiss the window help modal into the full application keymap help panel on F1 or button press without clipping at 80x24 or 120x34. [US-TB1-6] | 2/2 viewports compact action bar and full keymap F1 toggle pass | a mutant that removes the F1 all-keys toggle action or restores non-compact 3-row action buttons |

## Slice

| Function | File | Requirements |
|---|---|---|
| `LoadedArtifactsPanel.compose` | `s19_app/tui/screens_directionb/loaded_artifacts.py` | R-TB1.13 |
| `LoadedArtifactsPanel.on_mount` | `s19_app/tui/screens_directionb/loaded_artifacts.py` | R-TB1.13 |
| `LoadedArtifactsPanel._slot_kind` | `s19_app/tui/screens_directionb/loaded_artifacts.py` | R-TB1.14 |
| `LoadedArtifactsPanel.render_slots` | `s19_app/tui/screens_directionb/loaded_artifacts.py` | R-TB1.13, R-TB1.14 |
| `narrow_loaded_slots_grid_css` | `s19_app/tui/styles.tcss` | R-TB1.15 |
| `format_help_markdown_text` | `s19_app/tui/window_help.py` | R-TB1.16 |
| `format_window_help_body` | `s19_app/tui/window_help.py` | R-TB1.16 |
| `format_window_keys_text` | `s19_app/tui/window_help.py` | R-TB1.16 |
| `WindowHelpScreen.compose` | `s19_app/tui/window_help.py` | R-TB1.16, R-TB1.17 |
| `WindowHelpScreen.action_open_all_keys` | `s19_app/tui/window_help.py` | R-TB1.17 |
| `WindowHelpScreen.on_button_pressed` | `s19_app/tui/window_help.py` | R-TB1.17 |
| `WindowSection.action_show_window_usage_help` | `s19_app/tui/window_help.py` | R-TB1.17 |
