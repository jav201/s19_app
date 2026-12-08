# Code-Wire Graph — INC 2b Compare Hub & M3 MAC Compare Panel

Batch `2026-12-07-compare-cdfx-reports`, increment 2b.

## Nodes

DiffHubHeader
req: R-MAC-CMP.9
in: str initial_mode
out: Message ModeSelected
func: 1-row `#diff_hub_header` container carrying title and three `TabChip` buttons (`images`, `a2l`, `mac`) preserving `AbDiffPanel` row budget.
module: s19_app/tui/screens_directionb/mac_compare.py
examples: (R-MAC-CMP.9/1) clicking `#diff_mode_mac` emits `ModeSelected("mac")` while header height stays `1`

MacComparePanel
req: R-MAC-CMP.10, R-MAC-CMP.11, R-MAC-CMP.12, R-MAC-CMP.13, R-MAC-CMP.14
in: MacCompareResult result
out: Message CompareRequested; Message ReportRequested; Message CopyRequested
func: presentational M3 side-by-side MAC Compare workbench with `OsClipboardInput` fields, proportional status bar, filter chips, lockstep-synced `DataTable`s, `safe_text` escaping, and narrow responsive class at `<85` cols; imports zero services (C-7).
module: s19_app/tui/screens_directionb/mac_compare.py
examples: (R-MAC-CMP.10/1) moving Table A to row 2 moves Table B to row 2
examples: (R-MAC-CMP.14/1) `[bold red]PWNED[/]` renders literally; both tables non-zero at `80x24` & `120x34`

_compose_screen_diff
req: R-MAC-CMP.9
in: S19TuiApp self
out: ComposeResult widgets
func: composes `#screen_diff` with `DiffHubHeader(initial_mode="images")`, `AbDiffPanel`, `#a2l_compare_placeholder`, and `MacComparePanel`.
module: s19_app/tui/app/compose_screens.py
examples: (R-MAC-CMP.9/1) initial screen mounts `#ab_diff_panel` visible and `#mac_compare_panel` hidden

_set_diff_hub_mode
req: R-MAC-CMP.9
in: str mode
out: None
func: toggles `.hidden` across `#ab_diff_panel`, `#a2l_compare_placeholder`, and `#mac_compare_panel`, updates `DiffHubHeader`, and prefills MAC A when a `.mac` file is active.
module: s19_app/tui/app/checks_diff.py
examples: (R-MAC-CMP.9/1) `_set_diff_hub_mode("mac")` reveals `#mac_compare_panel` and hides `#ab_diff_panel`

on_mac_compare_panel_compare_requested
req: R-MAC-CMP.10, R-MAC-CMP.13
in: MacComparePanel.CompareRequested event
out: None
func: runs `compare_mac_files` with active A2L/image context; renders comparison or updates status with refusal.
module: s19_app/tui/app/checks_diff.py
examples: (R-MAC-CMP.13/1) identical MAC A/B path updates status with `"Refused:"`

on_mac_compare_panel_report_requested
req: R-MAC-CMP.12
in: MacComparePanel.ReportRequested event
out: None
func: writes MD and HTML MAC reports via `artifact_diff_report_service` and logs report events with `ok=True/False`.
module: s19_app/tui/app/checks_diff.py
examples: (R-MAC-CMP.12/1) explicit directory receives both `.md` and `.html` reports

on_mac_compare_panel_copy_requested
req: R-MAC-CMP.12
in: MacComparePanel.CopyRequested event
out: None
func: forwards copied TSV row through `deps._mirror_and_write_os_clipboard`.
module: s19_app/tui/app/checks_diff.py
examples: (R-MAC-CMP.12/1) row copy reaches `_mirror_and_write_os_clipboard` with tab-separated fields

## Edges

_compose_screen_diff ──▶ DiffHubHeader
_compose_screen_diff ──▶ MacComparePanel
DiffHubHeader ──▶ _set_diff_hub_mode
MacComparePanel ──▶ on_mac_compare_panel_compare_requested
MacComparePanel ──▶ on_mac_compare_panel_report_requested
MacComparePanel ──▶ on_mac_compare_panel_copy_requested
