# CI-green inc-3 graph

The prototype is this graph only. Measured facts it cites: the run-list layer probe and the Reports dialog probe of E1 (scratch, not committed; recorded in `03-rulings.md`), and the prototype round captures `prototypes/ci_green_round/captures/R5_geometry.json` and `R7_facts.json` (gitignored, read-only).

Worker groups by file ownership (each at most 4 source files):
- G1 folder and help entries: `s19_app/tui/open_folder_chip.py`, `s19_app/tui/top_menu.py`, `s19_app/tui/app/navigation.py`, `s19_app/tui/app/core.py`.
- G2 compose, project refresh, help text: `s19_app/tui/app/compose_screens.py`, `s19_app/tui/segment_split_view.py`, `s19_app/tui/app/workspace_view.py`, `s19_app/tui/window_help.py`.
- G3 stylesheet and file manager launch: `s19_app/tui/styles.tcss`, `s19_app/tui/services/folder_open_service.py` (E3 F-2).

Shared interfaces, pinned before the groups start (G1 owns them; G2 calls them; a change goes through the conductor):
- `FolderEntryState(name: str, target: Optional[Path], dimmed: bool, tooltip: Optional[str])`, a NamedTuple in `open_folder_chip.py`.
- `folder_entry_state(app, family) -> FolderEntryState`, `open_chip_target(app, family) -> int`, `announce_no_target(app, name) -> None`, constant `TOOLTIP_NO_TARGET = "Load or save a project to open its folder"`, all in `open_folder_chip.py`.
- `NavigationMixin._refresh_folder_entry() -> None`, called by `WorkspaceViewMixin.update_project_labels`.
- `TopMenuBar.set_folder_state(dimmed, tooltip)` and `TopMenuBar.note_folder_targets(has_target)`; `TopMenuBar.sync` keeps its signature (R-NAV-N1.2 unchanged) and imports no service (C-7).
- No new instance attribute on the app (TC-B100-09): the last seen targets live on the `TopMenuBar` widget.

`s19_app/tui/styles.tcss` is shared with inc-2, which owns only the `#patch_sheet_body:focus` scoping. inc-3 owns exactly four blocks, all appended after the last rule present when G3 starts (after inc-2's block when inc-2 has merged), and edits no existing byte: the append-only prefix guards of batch C (`ba22a9f6a`), batch D (`81eb6c201`), U1, U2 (`a2188388c`, lines 1 to 5379) and batch E (lines 1 to 5515), and the `b514b07` guard, all stay green. The four blocks: `diff_run_list_layer_rule`, `reports_title_row_rule`, `panel_focus_column_rule`, `folder_entry_dimmed_rule`. The rules `n1_shell_rules` reads are not edited.

`s19_app/tui/window_help.py` is shared with inc-2 as well: inc-2 owns the `patch` section (its node `patch_help_steps`), the Home/End help lines of R-PE-DEF.85 included; inc-3 owns only the Flow Builder `block #` line (RC9, `flow_help_section`) and nothing else in the file.

## Nodes

diff_run_list_layer_rule
req: R-DIFF-SCR.21, R-DIFF-SCR.24
in: str regime
out: str layer
func: appended rule `#ab_diff_panel.diff-fallback #diff_range_list { layer: overlay; }`; the screen keeps `layers: base overlay`, so the run list resolves to index 1 above the hex windows at index 0; the shipped `#diff_columns { layers: base runs; }` stays inert (a widget's layers come from its outermost ancestor that declares them, the screen)
examples: (T-1) regime `diff-fallback`, 132 x 44, a 20-run compare, overlay open -> layer `overlay`, 20 of 20 visible run rows are the topmost widget at their second cell (the same probe on base: 0 of 20)
examples: (T-2) regime `diff-fallback`, 132 x 44, a 40-run compare -> 40 of 40 runs selected by a click, at least 1 outside the 28-row list viewport before scrolling
module: s19_app/tui/styles.tcss

reports_title_row_rule
req: R-NAV-N1.13, R-WHELP.4.2
in: str screen
out: bool shown
func: appended rule `ReportViewerScreen .db-screen-header { display: block; }`; it outranks the shipped `.db-screen-header { display: none; }`, which keeps hiding the title rows of the main windows
examples: (T-3) the Reports dialog of project `demo` at 120 x 34 -> the title, `#window_help_reports` and `#open_folder_reports` each paint a nonzero region (base: `0` by `0` each)
examples: (T-4) a click on `#window_help_reports` -> the help window of section `reports` opens
module: s19_app/tui/styles.tcss

panel_focus_column_rule
req: R-U1.24, R-U1.25, R-U1.26
in: str panel; bool focused
out: str column_colour
func: appended rule `#patch_editor_panel, #check_editor_panel, #flow_panel, #fx_panel { border-left: thick $rule; }`; the shipped `:focus` rule of the same four ids paints `thick $accent-calm` and wins by specificity, so the column exists in both states and only its colour changes; `#memory_map_panel` keeps its outline cue (R-U2.5)
examples: (T-5) panel `#flow_panel` at 80 x 24, focused -> first child x `1`, column colour `#91abec`; unfocused -> first child x `1`, column colour `#1b233a` (base unfocused: x `0`, R5_geometry.json C arm)
examples: (T-6) panel `#fx_panel` at 120 x 34 -> first child x `1` focused and unfocused (R5_geometry.json A arm)
examples: (T-7) panels `#patch_editor_panel` and `#check_editor_panel` at 80 x 24 and 120 x 34 -> first child x equal focused and unfocused; not in the prototype round, measured at E4
module: s19_app/tui/styles.tcss

folder_entry_dimmed_rule
req: R-CHIP-001.4, R-CHIP-001.6, R-CHIP-001.12, R-CHIP-001.13
in: bool dimmed
out: float text_opacity
func: appended rule `#n1_menubar #n1_folder.-dimmed { text-opacity: 0.75; }`, the dimmed idiom of the shipped `.open-folder-chip.-dimmed` at a higher opacity so the painted contrast stays at or above 4.5:1 (E3 F-3: 0.6 paints below it, 0.75 measured 4.87:1); no new colour
examples: (T-8) `#n1_folder` with class `-dimmed` -> text opacity `0.75`, painted contrast against the menu bar `4.87:1`; without it -> `1.0`
module: s19_app/tui/styles.tcss

n1_shell_rules
req: R-NAV-N1.7.1, R-NAV-N1.7.2, R-NAV-N1.7.3, R-NAV-N1.7.4
in: tuple[int, int] size
out: tuple(int menubar_y, int body_width) shell
func: unchanged rules `#rail_slot { display: none; }`, `.db-screen-header { display: none; }` and the one-row `TopMenuBar`; the RC1 tests re-pin every width they read from this shell, measured at E4
examples: (T-9) size 80 x 24 -> menu bar height `1` at y `0`, `#rail_slot` not displayed, body width at least `76`
examples: (T-10) size 136 x 48 -> body width at least `132`; 13 main windows paint no title row
module: s19_app/tui/styles.tcss

FolderEntryState
req: R-CHIP-001.1, R-CHIP-001.2
in: str name; Path? target; bool dimmed; str? tooltip
out: FolderEntryState state
func: the NamedTuple the folder entry and the Reports chip read; name is the entry name, without the folder glyph
examples: (T-11) name `Open flows/`, target `None`, dimmed `True`, tooltip `Load or save a project to open its folder` -> state with those four fields
module: s19_app/tui/open_folder_chip.py

folder_entry_state
req: R-CHIP-001.1, R-CHIP-001.2, R-CHIP-001.4, R-CHIP-001.6, R-CHIP-001.12, R-CHIP-001.13, R-CHIP-001.14, R-CHIP-001.23
in: S19TuiApp app; str family
out: FolderEntryState state
func: resolves the family's chip target from the app's project, work area and base folder (`resolve_chip_target`); name is `chip_label` without the glyph and its space; dimmed when the target is None or missing; tooltip `TOOLTIP_NO_TARGET` when None, `project folder is missing` for a missing session target, `no project — files are in the common folders` for a missing target with no project, `folder does not exist yet` for a missing target in a project, None when present; an `OSError` from the existence check (E5 F-12) counts as missing, through `_target_exists`
examples: (T-12) family `flows`, no project -> name `Open flows/`, target `None`, dimmed `True`, tooltip `Load or save a project to open its folder`
examples: (T-13) family `patch`, project `proj1` with `patches` present -> name `Open patches/`, dimmed `False`, tooltip `None`
examples: (T-14) family `patch`, project `proj1` without `patches` -> dimmed `True`, tooltip `folder does not exist yet`
examples: (T-15) family `checks`, no project, no common `patches` folder -> name `Open patches/`, dimmed `True`, tooltip `no project — files are in the common folders`
examples: (T-16) family `session`, the folder of project `proj1` removed -> name `Open session`, dimmed `True`, tooltip `project folder is missing`
examples: (T-66) family `flows`, project `proj1`, the existence check raises `PermissionError` or `OSError(EIO)` -> dimmed `True`, tooltip `folder does not exist yet`, nothing raised
module: s19_app/tui/open_folder_chip.py

open_chip_target
req: R-CHIP-001.3, R-CHIP-001.7, R-CHIP-001.8, R-CHIP-001.9, R-CHIP-001.10, R-CHIP-001.11, R-CHIP-001.19, R-CHIP-001.22, R-CHIP-001.24, R-CHIP-001.25
in: S19TuiApp app; str family
out: int opens
func: the press path moved out of the chip: resolve the target, create a missing one (never for session), refuse a target that is not a real folder inside the chip root, then make one call of `folder_open_service.open_folder_in_file_manager` with the resolved path the check accepted and a sink that writes the status line and posts the same text as a toast with markup off (E3 F-1: the status line is cut at the terminal width, the toast is not); a refusal is posted the same way as a warning toast; every failure lands on the status line; a None target returns `0` and opens nothing (the caller answers)
modify: [I/O: file manager] (append)
examples: (T-17) family `flows`, project `proj1` without `flows` -> `proj1/flows` created, opens `1`, toast text whole `Opened folder: <resolved>/proj1/flows`, markup off
examples: (T-18) family `flows`, `proj1/flows` is a file -> opens `0`, warning toast text whole `Refused to open <resolved>/proj1/flows: not a real folder inside proj1/`, markup off
examples: (T-59) family `flows`, `proj1/flows` a link to `proj1/other` inside the project -> opens `0`, warning toast starts `Refused to open`
examples: (T-60) family `flows`, project folder named `[b]x[/]` -> opens `1`, toast text shows `[b]x[/]` literally
examples: (T-61) family `flows`, app base folder reached through a link above the chip root's parent -> opens `1`, the one launch argument equals `proj1/flows` resolved
examples: (T-19) family `flows`, folder creation raises `PermissionError("denied")` -> opens `0`, status `Failed to create folder: denied`
examples: (T-20) family `patch`, the launcher raises `OSError("no file manager")` -> status `Failed to open folder: no file manager`, no traceback
examples: (T-21) family `session`, project `proj1` -> opens `1` with the folder of `proj1`
examples: (T-67) family `flows`, project folder `proj1` unsearchable (mode 000) -> the existence check counts as missing, creation raises, opens `0`, status starts `Failed to create folder:`, nothing raised
examples: (T-68) family `flows`, `proj1/flows` a link to `proj1/evil\x1b]52;c;SEVMTE8=\x07\x1b[2J` -> opens `0`, the toast and status text equal the refusal format with the 0x1b and 0x07 characters removed; `_toast` scrubs with `safe_text(text).plain` (E5 F-13)
module: s19_app/tui/open_folder_chip.py

open_folder_in_file_manager
req: R-CHIP-001.21
in: Path path; Optional[Callable[[str], None]] set_status; str label
out: bool opened
func: the one open seam (E3 F-2): one `subprocess.Popen` in argv-list form with the opener and `str(path)`, now with standard input, output and error set to the null device so the file manager writes nothing to the terminal under the TUI; the caught failure status and the success status are unchanged; the `o` key work area open keeps its status text
modify: [I/O: file manager] (append)
examples: (T-63) a stand-in opener -> `Popen` receives `stdin`, `stdout` and `stderr` equal to `subprocess.DEVNULL`, returns `True`
examples: (T-64) a stand-in opener script that prints to its own output and error -> 0 bytes reach the app's error stream
examples: (T-65) `Popen` raises `OSError("no file manager")` -> returns `False`, status `Failed to open folder: no file manager`
module: s19_app/tui/services/folder_open_service.py

announce_no_target
req: R-CHIP-001.16, R-CHIP-001.18, R-CHIP-001.19
in: S19TuiApp app; str name
out: None
func: shows the toast `<name>: no active project — load a project first (p).` with severity warning and markup off (E3 F-6: the posted markup flag is asserted), then the same text on the status line; the text is scrubbed with `safe_text(text).plain` first (E5 F-13)
examples: (T-22) name `Open flows/` -> toast and last status `Open flows/: no active project — load a project first (p).`
examples: (T-23) name `Open project folder` -> toast and last status `Open project folder: no active project — load a project first (p).`
examples: (T-62) name `Open [b]x[/]` -> toast posted with markup `False`, text shows `[b]x[/]` literally
module: s19_app/tui/open_folder_chip.py

OpenFolderChip.refresh_target
req: R-CHIP-001.4, R-CHIP-001.14
in: OpenFolderChip self
out: None
func: the Reports dialog chip reads `folder_entry_state`: label `📂 ` plus the name, the `-dimmed` class and the tooltip; it is never `disabled`, so a press with no target reaches `announce_no_target`
examples: (T-24) the Reports chip of project `proj1` with `reports` present -> label `📂 Open reports/`, disabled `False`, no `-dimmed`
module: s19_app/tui/open_folder_chip.py

OpenFolderChip._open_target
req: R-CHIP-001.3, R-CHIP-001.16
in: OpenFolderChip self
out: None
func: a target -> `open_chip_target(app, family)`; no target -> `announce_no_target(app, name)`; then `refresh_target`
examples: (T-25) the Reports chip of project `proj1` -> 1 open call with `proj1/reports`
module: s19_app/tui/open_folder_chip.py

TopMenuBar.set_folder_state
req: R-CHIP-001.4, R-CHIP-001.14
in: bool dimmed; str? tooltip
out: None
func: sets or clears the `-dimmed` class and the tooltip of `#n1_folder`; `sync` leaves both alone, so a resize re-sync keeps them
examples: (T-26) dimmed `True`, tooltip `Load or save a project to open its folder` -> `#n1_folder` has class `-dimmed` and that tooltip
examples: (T-27) dimmed `False`, tooltip `None` -> no `-dimmed`, tooltip `None`
module: s19_app/tui/top_menu.py

TopMenuBar.note_folder_targets
req: R-CHIP-001.5
in: dict[str, bool] has_target
out: tuple[str, ...] lost
func: keeps the last mapping on the widget and gives the families whose target was there on the last call and is gone now; the first call gives an empty tuple
examples: (T-28) first call `{"flows": True, "session": True}` -> `()`; next `{"flows": False, "session": False}` -> `("flows", "session")`; same again -> `()`
examples: (T-29) first call `{"flows": False, "session": False}` (a start with no project) -> `()`
module: s19_app/tui/top_menu.py

NavigationMixin._n1_folder_state
req: R-NAV-N1.10
in: str screen_key
out: FolderEntryState? state
func: replaces `_n1_folder_label`; `_N1_FOLDER_CHIPS` now maps a screen key to a family (patch -> patch, check_editor -> checks, checks -> checks, crc_designer -> templates, flow -> flows, flow_execution -> session) and the state is `folder_entry_state(self, family)`; None for any other screen
examples: (T-30) screen_key `flow`, no project -> state name `Open flows/`, dimmed `True`
examples: (T-31) screen_key `workspace` -> `None`
module: s19_app/tui/app/navigation.py

NavigationMixin._sync_top_menu
req: R-NAV-N1.10, R-CHIP-001.1, R-CHIP-001.2, R-CHIP-001.4, R-CHIP-001.6, R-CHIP-001.12, R-CHIP-001.13, R-CHIP-001.14
in: bool rehome_subview = True
out: None
func: folder_label is the state's name (None on the Reports Hub and on a window with no state); after `bar.sync` it calls `bar.set_folder_state(state.dimmed, state.tooltip)`, or `(False, None)` with no state
examples: (T-32) active `flow`, no project, 120 x 34 -> `#n1_folder` displayed, label `Open flows/`, class `-dimmed`
examples: (T-33) active `flow`, no project, 80 x 24 -> label `flows/`
examples: (T-34) active `workspace` -> `#n1_folder` not displayed
examples: (T-35) active `flow_execution` in project `proj1` -> label `Open session`, no `-dimmed`
module: s19_app/tui/app/navigation.py

NavigationMixin.on_top_menu_bar_folder_requested
req: R-CHIP-001.3, R-CHIP-001.15, R-CHIP-001.16, R-CRC-TEMPLATE-001.17
in: TopMenuBar.FolderRequested event
out: None
func: closes the dropdown; no state -> nothing; a state with no target -> `announce_no_target(self, state.name)`; otherwise exactly one `open_chip_target(self, family)`; then `_sync_top_menu`; it presses no chip widget
examples: (T-36, root on_top_menu_bar_folder_requested) active `flow`, no project -> opens `0`, toast `Open flows/: no active project — load a project first (p).`
examples: (T-37, root on_top_menu_bar_folder_requested) active `flow_execution`, no project -> opens `0`, toast `Open session: no active project — load a project first (p).`
examples: (T-38, root on_top_menu_bar_folder_requested) active `patch`, project `proj1` with `patches` -> exactly `1` open call with `proj1/patches`
examples: (T-58, root on_top_menu_bar_folder_requested) active `crc_designer`, project `proj1` with `templates` -> exactly `1` open call with `proj1/templates`
module: s19_app/tui/app/navigation.py

NavigationMixin.action_open_project_folder
req: R-CHIP-001.17, R-CHIP-001.18
in: (none)
out: None
func: no project -> `announce_no_target(self, "Open project folder")`; otherwise `open_chip_target(self, "session")`, so the real-folder refusal of R-CHIP-001.9 applies to the project folder too
examples: (T-39, root action_open_project_folder) no project -> opens `0`, toast `Open project folder: no active project — load a project first (p).`
examples: (T-40, root action_open_project_folder) project `proj1` -> `1` open call with the folder of `proj1`
module: s19_app/tui/app/navigation.py

NavigationMixin._refresh_folder_entry
req: R-CHIP-001.5
in: (none)
out: None
func: reads `folder_entry_state` for `flows` and `session`, passes whether each has a target to `TopMenuBar.note_folder_targets`, shows `no_project_reason(family)` on the status line for each family it gives back, then `_sync_top_menu(rehome_subview=False)`
examples: (T-41) project `proj1` closed -> two statuses, ending `Open flows/: no active project — load a project first.` and `Open session: no active project — load a project first.`
examples: (T-42) a start with no project -> no status containing `no active project`
module: s19_app/tui/app/navigation.py

NavigationMixin.on_top_menu_bar_help_requested
req: R-WHELP.2, R-WHELP.4.1
in: TopMenuBar.HelpRequested event
out: None
func: unchanged (R-U1.21); with the window help chips gone it is the only click route to a main window's help
examples: (T-43, root on_top_menu_bar_help_requested) active `flow`, a click on `#n1_help` -> the help window of section `flow`; the same for `patch`, `check_editor` and `flow_execution`
examples: (T-44) each of the 13 main windows -> `#n1_help` painted width at least `1`
module: s19_app/tui/app/navigation.py

S19TuiApp.EXTRA_PALETTE_ENTRIES
req: R-CHIP-001.20
in: (none)
out: tuple[tuple[str, str], ...] entries
func: appends `("Open project folder", "open_project_folder")`; the label is distinct from every other palette label (R-U1.14)
examples: (T-45) palette filtered by `folder` -> labels `["Open project folder"]` (R7_facts.json A arm)
module: s19_app/tui/app/core.py

WorkspaceViewMixin.update_project_labels
req: R-CHIP-001.5
in: (none)
out: None
func: keeps its refresh of every mounted `OpenFolderChip` (now only the Reports dialog chip can be one) and then calls `self._refresh_folder_entry()` once
examples: (T-46) project `proj1` unloaded -> `_refresh_folder_entry` runs once and both statuses of T-41 appear
module: s19_app/tui/app/workspace_view.py

ComposeScreensMixin._compose_screen_workspace
req: R-NAV-N1.14
in: (none)
out: Container screen
func: `titled_header("Workspace")` with no help chip; the title row stays hidden by the shipped rule
examples: (T-47) `#screen_workspace` -> `0` help chips, `0` folder chips
module: s19_app/tui/app/compose_screens.py

ComposeScreensMixin._compose_screen_checks
req: R-NAV-N1.14
in: (none)
out: Container screen
func: `titled_header` with no folder chip and no help chip
examples: (T-48) `#screen_checks` -> `0` help chips, `0` folder chips
module: s19_app/tui/app/compose_screens.py

ComposeScreensMixin._compose_screen_map
req: R-NAV-N1.14
in: (none)
out: Container screen
func: `titled_header("Memory Map")` with no help chip
examples: (T-49) `#screen_map` -> `0` help chips
module: s19_app/tui/app/compose_screens.py

ComposeScreensMixin._compose_screen_flow
req: R-NAV-N1.14
in: (none)
out: Container screen
func: `titled_header` with no folder chip and no help chip
examples: (T-50) `#screen_flow` -> `0` help chips, `0` folder chips
module: s19_app/tui/app/compose_screens.py

ComposeScreensMixin._compose_screen_flow_execution
req: R-NAV-N1.14
in: (none)
out: Container screen
func: `titled_header` with no folder chip and no help chip
examples: (T-51) `#screen_flow_execution` -> `0` help chips, `0` folder chips
module: s19_app/tui/app/compose_screens.py

ComposeScreensMixin._compose_screen_crc_designer
req: R-NAV-N1.14
in: (none)
out: Container screen
func: `titled_header` with no folder chip and no help chip
examples: (T-52) `#screen_crc_designer` -> `0` help chips, `0` folder chips
module: s19_app/tui/app/compose_screens.py

ComposeScreensMixin._compose_screen_patch
req: R-NAV-N1.14
in: (none)
out: Container screen
func: `titled_header` with no folder chip and no help chip
examples: (T-53) `#screen_patch` -> `0` help chips, `0` folder chips
module: s19_app/tui/app/compose_screens.py

ComposeScreensMixin._compose_screen_check_editor
req: R-NAV-N1.14
in: (none)
out: WindowSection screen
func: `titled_header` with no folder chip and no help chip
examples: (T-54) `#screen_check_editor` -> `0` help chips, `0` folder chips
module: s19_app/tui/app/compose_screens.py

ComposeScreensMixin._compose_screen_a2l
req: R-NAV-N1.14
in: (none)
out: Container screen
func: `titled_header("A2L Explorer")` with no help chip
examples: (T-55) `#screen_a2l` -> `0` help chips
module: s19_app/tui/app/compose_screens.py

SplitJoinWindow.compose
req: R-NAV-N1.14
in: (none)
out: ComposeResult children
func: `titled_header("Split / Join / Export")` with no help chip; its help stays reachable from the help entry (R-U1.21)
examples: (T-56) the Split / Join / Export window -> `0` help chips
module: s19_app/tui/segment_split_view.py

flow_help_section
req: R-WHELP.27
in: str window_key
out: list[str] lines
func: the `flow` entry of `WINDOW_HELP_SECTIONS`: its line `copy block # — …` becomes `block # — …`, matching the label of `#flow_clip_row`; the rest of the line is unchanged
examples: (T-57) window_key `flow` -> 1 line starting `block # — `, 0 lines starting `copy block #`
module: s19_app/tui/window_help.py

## Entities

[Interface: top menu bar]
desc: the one-row menu bar; its folder entry is the chip of the active chip window
offers: (T-36) "Open flows/" → NavigationMixin.on_top_menu_bar_folder_requested
offers: (T-43) "? Help" → NavigationMixin.on_top_menu_bar_help_requested

[Interface: command palette]
desc: the unified palette (ctrl+k)
offers: (T-39) "Open project folder" → NavigationMixin.action_open_project_folder

[I/O: file manager]
desc: the system file manager, reached only through `folder_open_service.open_folder_in_file_manager`
