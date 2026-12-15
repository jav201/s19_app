# Requirements, CI-green batch, increment 3 (shell, navigation and layout fallout)

## User stories

**US-3.** As an operator, I want every test failing on `main` resolved as a product fix or a test updated to an approved requirement, so that the suite is a trustworthy gate for the CDFX and curve-editor batches that follow.

**US-5.** As an operator, I want the top menu's folder and help entries to do what the window-header chips did, and the panel focus cue to leave the cards where they are, so that the top-menu design loses no chip, help or focus behaviour.

## Scope

- In, product (rule a): the A2B Diff run-list overlay paints above the hex windows (RC3); one shared focus-column rule for the Patch Editor, Check Editor, Flow Builder and Flow Execution panels (RC5, prototype verdict R5 = A); the Flow Builder help line for `block #` (RC9); the folder entry of the top menu with the chip states, the no-project toast and the palette command `Open project folder` (RC2, prototype verdict R7 = A plus toast); no folder or help chip mounted inside a main window (RC2, the product half the inc-4 shown-widget laws need); the Reports dialog title row shown again (found at E1, flagged: nothing superseded it).
- In, tests updated to an approved requirement (rule b), each test citing the row named here, every value re-measured on the new shell and never hand-counted: RC1 widths (tag table 5_1 to 5_9, A2L detail at069c, map_big golden and regime arms, Flow b94) cite R-NAV-N1.7.2; RC2 chip and help tests (at_b97_12, tc_b97_31 x3, at_b97_14 x4) drive the menu entries and cite R-NAV-N1.10, R-WHELP.4.1, R-CHIP-001.3 and R-CHIP-001.15; RC4 Patch landing pane 9 to 6 rows (tc_b97_37 patch x6, tc_b97_34 patch) cites the canon row R-BD.5b; RC6 map overflow precondition (tc657) cites R-U1.1; RC7 palette Escape (tc_b78_51) cites R-U1.13; RC8 legend hashes (tc681 x2) cite R-U2.29.
- In, test independence (rule c): RC13, the Flow Builder ribbon read before its re-cut under parallel workers (tc_b97_37 builder x2) waits for the ribbon to end with the project name (canon R-FB-RIB.2, unchanged).
- In, ripple of RC2 (rule b, flagged): 44 test functions in 18 files read the header chips by id (`tests/test_b97_chips_help.py` 13, `tests/test_window_usage_help.py` 8, `tests/test_open_folder_chips.py` 5, `tests/test_b97_flow_execution.py` 3, 14 files with 1 or 2); they move to the menu entries or to the Reports dialog chip. The help entry takes no focus (canon R-U1.8.1), so the `enter` half of at_b97_14 becomes a click only.
- In, canon context definitions amended to the top-menu design (no requirement row; Before and After in `03-rulings.md`): CTX-PE (S10.1), CTX-CHECKS-SCREEN, CTX-CHECK-EDITOR, CTX-DESIGNER, CTX-BUILDER, CTX-FXSCREEN, CTX-WORKSPACE, the A2L Explorer focus target of CTX-SHELL, and the help chip term of CTX-HELP. CTX-RPT-DIALOG stays true once R-NAV-N1.13 shows the dialog's title row again.
- Shared file `s19_app/tui/window_help.py`: inc-3 edits only the Flow Builder `block #` line (RC9); inc-2 owns the Patch Editor section, its Home/End help lines included.
- Confirmed, text unchanged: R-TUI-042a.3, R-TUI-042a.5, R-TUI-042a.7.1, R-TUI-061.4 to R-TUI-061.6, R-TUI-073.2, R-TUI-103B.1 to R-TUI-103B.5 (RC1); R-BD.5b (RC4); R-U1.1 (RC6); R-U1.13 (RC7); R-U2.29 (RC8); R-FB-RIB.2 (RC13); R-WHELP.12 (RC9); R-U2.5 (the Memory Map keeps its outline cue, already geometry-neutral); R-NAV-N1.4 (the dropdown stays on the screen's top layer; RC3 is fixed without a new screen layer); R-U1.8.2 (compact entry labels).
- In, E5 review fixes (F-12, F-13): an existence check that raises a file-system error leaves the entry dimmed instead of ending the app (R-CHIP-001.23, R-CHIP-001.24); chip toasts remove control characters as the status line does (R-CHIP-001.25). The safe-text import census gains `s19_app/tui/open_folder_chip.py`, owned by inc-4 R-HYG.7.
- Out, changed by inc-2 on the same branch and not edited here: `s19_app/tui/patch_four_base.py`, `s19_app/tui/screens_directionb/patch_editor/sheet.py`, `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`.
- Out: RC10, RC11, RC12 and the shown-widget laws (inc-4); the Patch Editor sheet (inc-2); every test of inc-2, inc-4 and inc-5.

## Definitions

```text
main window     A window opened from the top menu: Workspace, A2L Explorer,
                MAC View, Memory Map, Issues, Patch Editor, Check Editor,
                A2B Diff, Flow Builder, Flow Execution, Checks, CRC Designer,
                Split / Join / Export (13).
chip window     A main window that has a folder entry: Patch Editor, Check
                Editor, Checks, CRC Designer, Flow Builder, Flow Execution (6).
folder entry    The button at the right end of the top menu bar that opens
                the chip target of the active chip window.
help entry      The button of the top menu bar labelled ? Help (? below
                100 columns).
chip            (CTX-CHIPS, amended) The folder entry while a chip window is
                active, or the folder button in the title row of the Reports
                dialog. Chip target, chip folder and chip root: CTX-CHIPS,
                unchanged.
entry name      Open <chip folder>/ ; Open session for Flow Execution.
label           (the status of R-CHIP-001.5) The folder glyph U+1F4C2, one
                space, then the entry name.
chip toast      The toast of R-CHIP-001.9, R-CHIP-001.10, R-CHIP-001.16
                or R-CHIP-001.18; its text is never cut to the terminal width.
focus column    The left border column of a panel.
```

## Requirements

Amended rows keep their canon ids; the Before text is in `03-rulings.md`. Rows marked confirmed keep their canon text and now apply to the folder entry.

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-DIFF-SCR.21 | The system shall let a mouse click reach every shown run and no header line of the run list. [US-3] | 40/40 runs of a 40-run compare at 132 × 44 selected by a click, at least 1 of them outside the list viewport before scrolling | a mutant that puts the run list on a layer the screen does not define |
| R-DIFF-SCR.24 | While the run-list overlay is open, the system shall paint every run row inside the list viewport above both hex windows. [US-3] | 20/20 visible run rows are the topmost widget at their second cell at 132 × 44 | a mutant that puts the run list on the base layer of the screen |
| R-WHELP.27 | The system shall give the Flow Builder's help section one `label — effect` line for the label `block #`. [US-3] | 2/2 checks: 1 line starts `block # — ` and 0 lines start `copy block #` | a mutant that restores the help line `copy block # — ` |
| R-WHELP.2 | The system shall show the help entry on the top menu bar on every main window. [US-5] | 13/13 main windows show the help entry with a painted width of at least 1 | a mutant that hides the help entry on the Flow Builder |
| R-WHELP.3 — Withdrawn | Merged into R-WHELP.2: the MAC View, the Issues Report and the A2B Diff are main windows. [US-5] | n/a | n/a |
| R-WHELP.4 — Withdrawn | Split into R-WHELP.4.1 and R-WHELP.4.2. [US-5] | n/a | n/a |
| R-WHELP.4.1 | When the operator clicks the help entry of the top menu bar, the system shall open the help window of the active main window. [US-5] | 4/4 windows (Patch Editor, Check Editor, Flow Builder, Flow Execution) open their own help window on a click | a mutant that opens the global help panel for every main window |
| R-WHELP.4.2 | When the operator presses the help chip of the Reports dialog, the system shall open the Reports help window. [US-5] | 1/1 click opens the help window titled with the Reports section | a mutant that drops the help chip from the Reports dialog title row |
| R-NAV-N1.7 — Withdrawn | Split into R-NAV-N1.7.1 to R-NAV-N1.7.4; its dropdown clause stays in R-NAV-N1.4 and its unchanged-ids clause in R-NAV-N1.1 and R-NAV-N1.12, and its unchanged screen container ids intent in R-FULL-CMP.18 and R-U1.23. [US-3] | n/a | n/a |
| R-NAV-N1.7.1 | When the app starts, the system shall show the top menu bar one row high at the top of the screen. [US-3] | 2/2 sizes 80 × 24 and 136 × 48: bar height 1 and top row 0 | a mutant that sets the top menu bar height to 2 |
| R-NAV-N1.7.2 | When the app starts, the system shall give the window body a width of at least the terminal width minus 4 columns. [US-3] | 3/3 sizes 80 × 24, 120 × 34 and 136 × 48 | a mutant that gives the window body a left margin of 24 columns |
| R-NAV-N1.7.3 | The system shall show no title row in a main window. [US-3] | 13/13 main windows paint no title row | a mutant that removes the rule hiding the title rows |
| R-NAV-N1.7.4 | The system shall show no activity rail. [US-3] | 2/2 sizes 80 × 24 and 136 × 48: the rail is not displayed | a mutant that removes the rule hiding the rail |
| R-NAV-N1.13 | The system shall show the title row of the Reports dialog with its title, its help chip and its folder chip. [US-5] | 3/3 parts painted with a nonzero region at 120 × 34 | a mutant that hides the Reports dialog title row with the main windows |
| R-NAV-N1.14 | The system shall place no folder chip and no help chip inside a main window. [US-5] | 13/13 main windows hold 0 folder chips and 0 help chips | a mutant that seats the Flow Builder folder chip in its title row again |
| R-NAV-N1.10 | While a chip window is the active window, the system shall show the folder entry on the top menu bar. [US-5] | 12/12 windows: 6/6 chip windows show it and 0/6 other main windows (Workspace, A2L Explorer, MAC View, Memory Map, Issues, A2B Diff) show it | a mutant that shows the folder entry on the Workspace |
| R-CHIP-001.1 | While the terminal is at least 100 columns wide, the system shall label the folder entry of each chip window other than Flow Execution `Open <chip folder>/`. [US-5] | 5/5 chip windows at 120 × 34 in a project with every folder present | a mutant that labels the folder entry with the window name |
| R-CHIP-001.2 | While the terminal is at least 100 columns wide, the system shall label the folder entry of Flow Execution `Open session`. [US-5] | 1/1 at 120 × 34 | a mutant that labels the Flow Execution entry `Open flows/` |
| R-CHIP-001.3 | When the operator presses a chip that has a chip target, the system shall open its chip target in the system file manager. [US-5] | 6/6 chip windows in a project: one open call with the target of the CTX-CHIPS table | a mutant that opens the project folder for every chip |
| R-CHIP-001.15 | When the operator clicks the folder entry of a chip window that has a chip target, the system shall start the system file manager exactly once. [US-5] | 6/6 chip windows: exactly 1 open call per click | a mutant that opens the target in the menu handler and again through a chip press |
| R-CHIP-001.4 | While a chip has no chip target, the system shall show the chip dimmed. [US-5] | 2/2 entries with no project (Flow Builder, Flow Execution) carry the dimmed style with a painted text contrast of at least 4.5:1 against the menu bar at 120 × 34 | a mutant that clears the dimmed style of an entry with no target |
| R-CHIP-001.14 | While a chip has no chip target, the system shall show the tooltip `Load or save a project to open its folder` on the chip. [US-5] | 2/2 entries with no project carry the tooltip, and it paints on hover at 80 × 24 | a mutant that restores the tooltip `no project — files are in the common folders` |
| R-CHIP-001.16 | If the operator presses a chip that has no chip target, then the system shall show the warning toast `<entry name>: no active project — load a project first (p).` as plain text. [US-5] | 2/2 toasts equal `Open flows/: no active project — load a project first (p).` and `Open session: no active project — load a project first (p).`, each posted with markup off, with 0 open calls | a mutant that posts the toast with markup on |
| R-CHIP-001.19 | When the system shows a chip toast, the system shall show the same text on the status line. [US-5] | 5/5 toasts (Flow Builder and Flow Execution with no project, the palette with no project, a refusal, an open) start the status line written with them | a mutant that shows the toast without the status line |
| R-CHIP-001.5 | When a project is closed, the system shall show the status `<label>: no active project — load a project first.` for the Flow Builder chip and for the Flow Execution chip. [US-5] | 2/2 statuses after the project is closed, and 0 such statuses at a start with no project | a mutant that announces nothing on closing a project |
| R-CHIP-001.6 | While a project is open and the target of a chip other than the Flow Execution chip does not exist, the system shall show the chip dimmed with the tooltip `folder does not exist yet`. [US-5] | 1/1 Patch Editor entry in a project with no `patches` folder: dimmed with that tooltip | a mutant that shows a missing project folder as present |
| R-CHIP-001.12 | While no project is open and a chip's target does not exist, the system shall show the chip dimmed with the tooltip `no project — files are in the common folders`. [US-5] | 1/1 Checks entry with no project and no common `patches` folder: dimmed with that tooltip | a mutant that gives the no-project missing target the tooltip `folder does not exist yet` |
| R-CHIP-001.13 | While the Flow Execution chip's target does not exist, the system shall show the chip dimmed with the tooltip `project folder is missing`. [US-5] | 1/1 Flow Execution entry after the project folder is removed: dimmed with that tooltip | a mutant that gives the missing project folder no tooltip |
| R-CHIP-001.7 | When the operator presses a chip other than the Flow Execution chip whose chip target does not exist, the system shall create the chip target before opening it. [US-5] | 1/1 Flow Builder entry with no `flows` folder: the folder exists after the click and 1 open call names it | a mutant that opens a missing target without creating it |
| R-CHIP-001.8 | If the system cannot create a chip target, then the system shall show the status `Failed to create folder: <reason>`. [US-5] | 1/1 refused folder creation shows the status with its reason | a mutant that drops the creation failure status |
| R-CHIP-001.9 | If a chip target is not a folder, has a link on its path, or resolves outside the chip root, then the system shall refuse to open it with the warning toast `Refused to open <target>: not a real folder inside <chip root name>/` as plain text. [US-5] | 3/3 cases (a file, a link out of the project, a link inside the project) refused with 0 open calls, each toast text read whole and equal to the format, with a target folder named `[b]x[/]` shown literally at 80 × 24 | a mutant that drops the link-on-path clause of the real-folder check |
| R-CHIP-001.10 | When the system opens a chip target, the system shall show the toast `Opened folder: <path>` as plain text. [US-5] | 6/6 chip windows: the toast text read whole equals the format with the resolved target path, a path of 100 characters or more at 80 × 24 included, and a project folder named `[b]x[/]` shown literally | a mutant that shows no toast after an open |
| R-CHIP-001.11 | If the system file manager cannot be started, then the system shall show the status `Failed to open folder: <reason>`. [US-5] | 1/1 failing file manager shows the status and no traceback | a mutant that lets the launch error propagate |
| R-CHIP-001.21 | When the system starts the system file manager, the system shall start it with its input, output and error streams detached from the terminal. [US-5] | 2/2 checks: the 3 streams of the started process are the null device, and 0 bytes reach the app's error stream from a stand-in file manager that writes to its own | a mutant that lets the file manager inherit the terminal's streams |
| R-CHIP-001.22 | When the system starts the system file manager for a chip target, the system shall give it the resolved path that the real-folder check accepted. [US-5] | 1/1 open call whose one argument equals the resolved path of the checked target, for an app base folder reached through a link above the parent of the chip root, which the check allows | a mutant that passes the unresolved target to the file manager |
| R-CHIP-001.23 | If the existence check of a chip target raises a file-system error, then the system shall show the folder entry dimmed. [US-5] | 2/2 errors (permission denied, input/output) raised by the existence check of the Flow Builder target on a window switch: the app keeps running, the Flow Builder window is active and the entry carries the dimmed style | a mutant that lets the error of the existence check propagate |
| R-CHIP-001.24 | If the operator presses a folder entry whose chip target cannot be checked, then the system shall show `Failed to create folder: <reason>` on the status line. [US-5] | 1/1 click on the Flow Builder entry with the existence check raising permission denied: the app keeps running, the status line starts `Failed to create folder:` and 0 open calls | a mutant that lets the error of the existence check propagate from the press path |
| R-CHIP-001.25 | If the text of a chip toast holds a control character, then the system shall remove each control character from the toast and from its status line. [US-5] | 1/1 refusal of a `flows` link to a folder whose name holds ESC, BEL and an OSC 52 sequence: the posted toast and the status line hold 0 control characters, equal the R-CHIP-001.9 format with the control characters removed, and 0 ESC bytes reach the painted strips at 120 × 34 | a mutant that posts the toast text without removing control characters |
| R-CHIP-001.17 | When the operator runs the palette command `Open project folder` in an open project, the system shall open the Flow Execution chip target in the system file manager. [US-5] | 1/1 open call with the project folder | a mutant that opens the active window's chip target instead |
| R-CHIP-001.18 | If the operator runs the palette command `Open project folder` and no project is open, then the system shall show the warning toast `Open project folder: no active project — load a project first (p).` as plain text. [US-5] | 1/1 toast with that text, posted with markup off, and 0 open calls | a mutant that opens the common work area folder with no project |
| R-CRC-TEMPLATE-001.17 | When the operator presses the folder entry of the CRC Designer, the system shall open the template home in the system's file manager. [US-5] | 1/1 click on the CRC Designer folder entry in a project with `templates`: one open call with the template home | a mutant that maps the CRC Designer entry to the patches folder |
| R-CHIP-001.20 | The system shall list the command `Open project folder` in the command palette. [US-5] | 1/1 palette filtered by `folder` lists the command | a mutant that removes the palette entry |
| R-U1.24 | The system shall keep the focus column of the Patch Editor, Check Editor, Flow Builder and Flow Execution panels in both focus states. [US-5] | 8/8 panel and size pairs (4 panels at 80 × 24 and 120 × 34): the first child's left edge is the same focused and unfocused | a mutant that draws the left border only while the panel has focus |
| R-U1.25 | While the Patch Editor, Check Editor, Flow Builder or Flow Execution panel has focus, the system shall paint its focus column in the accent colour `#91abec`. [US-5] | 4/4 focused panels paint the accent colour in the focus column | a mutant that paints the focused column in the rule colour |
| R-U1.26 | While the Patch Editor, Check Editor, Flow Builder or Flow Execution panel does not have focus, the system shall paint its focus column in the rule colour `#1b233a`. [US-5] | 4/4 unfocused panels paint the rule colour in the focus column | a mutant that paints the unfocused column in the accent colour |

## Slice

| Function | File | Requirements |
|---|---|---|
| run-list layer rule (appended) | s19_app/tui/styles.tcss | R-DIFF-SCR.21, R-DIFF-SCR.24 |
| Reports dialog title-row rule (appended) | s19_app/tui/styles.tcss | R-NAV-N1.13, R-WHELP.4.2 |
| panel focus-column rule (appended) | s19_app/tui/styles.tcss | R-U1.24, R-U1.25, R-U1.26 |
| folder entry dimmed rule (appended) | s19_app/tui/styles.tcss | R-CHIP-001.4, R-CHIP-001.6, R-CHIP-001.12, R-CHIP-001.13 |
| rail and title-row rules (unchanged, re-measured) | s19_app/tui/styles.tcss | R-NAV-N1.7.1, R-NAV-N1.7.2, R-NAV-N1.7.3, R-NAV-N1.7.4 |
| folder_entry_state, open_chip_target, OpenFolderChip.refresh_target, OpenFolderChip._open_target | s19_app/tui/open_folder_chip.py | R-CHIP-001.1, R-CHIP-001.2, R-CHIP-001.3, R-CHIP-001.4, R-CHIP-001.6, R-CHIP-001.7, R-CHIP-001.8, R-CHIP-001.9, R-CHIP-001.10, R-CHIP-001.11, R-CHIP-001.12, R-CHIP-001.13, R-CHIP-001.14, R-CHIP-001.22, R-CHIP-001.23, R-CHIP-001.24, R-CHIP-001.25 |
| TopMenuBar.set_folder_state, TopMenuBar.note_folder_targets | s19_app/tui/top_menu.py | R-CHIP-001.4, R-CHIP-001.5, R-CHIP-001.14 |
| NavigationMixin._n1_folder_state, _sync_top_menu, _refresh_folder_entry, on_top_menu_bar_folder_requested, action_open_project_folder | s19_app/tui/app/navigation.py | R-NAV-N1.10, R-CRC-TEMPLATE-001.17, R-CHIP-001.5, R-CHIP-001.15, R-CHIP-001.16, R-CHIP-001.17, R-CHIP-001.18, R-CHIP-001.19 |
| NavigationMixin.on_top_menu_bar_help_requested, TopMenuBar help entry (unchanged, now the only help route of a main window) | s19_app/tui/app/navigation.py | R-WHELP.2, R-WHELP.4.1 |
| S19TuiApp.EXTRA_PALETTE_ENTRIES | s19_app/tui/app/core.py | R-CHIP-001.20 |
| nine main-window compose functions | s19_app/tui/app/compose_screens.py | R-NAV-N1.14 |
| SplitJoinWindow.compose | s19_app/tui/segment_split_view.py | R-NAV-N1.14 |
| WorkspaceViewMixin.update_project_labels | s19_app/tui/app/workspace_view.py | R-CHIP-001.5 |
| open_folder_in_file_manager | s19_app/tui/services/folder_open_service.py | R-CHIP-001.21 |
| the flow help section, the one `block #` line only (inc-2 owns the patch section and the Home/End lines of R-PE-DEF.85) | s19_app/tui/window_help.py | R-WHELP.27 |
