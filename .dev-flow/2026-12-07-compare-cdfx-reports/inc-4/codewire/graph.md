# Code-Wire Graph — INC 4 A2L Compare A3 TUI Panel

Batch `2026-12-07-compare-cdfx-reports`, increment 4.

## Nodes

A2lComparePanel
req: R-A2L-CMP.12, R-A2L-CMP.13, R-A2L-CMP.14, R-A2L-CMP.15, R-A2L-CMP.16, R-A2L-CMP.17, R-A2L-CMP.18
in: A2lCompareResult result
out: Message CompareRequested; Message ReportRequested; Message CopyRequested
func: presentational A3 Address-Space Map + Dual Mirror workbench using `OsClipboardInput`, half-block ECU address map strip, risk-tier filter chips + search box, symbol picker `DataTable`, synchronized Baseline A & Candidate B attribute mirror panes, `safe_text` escaping, narrow class below 85 cols; zero service imports (C-7).
module: s19_app/tui/screens_directionb/a2l_compare.py
examples: (R-A2L-CMP.13/1) V161 vs V171 → renders shift map, picker rows, and A/B mirrors
examples: (R-A2L-CMP.17/1) `[bold red]PWNED[/]` renders literally; non-zero geometry at `80x24` & `120x34`

_compose_screen_diff
req: R-A2L-CMP.12
in: S19TuiApp self
out: ComposeResult widgets
func: composes `#screen_diff` with `DiffHubHeader`, `AbDiffPanel`, `A2lComparePanel`, and `MacComparePanel`.
module: s19_app/tui/app/compose_screens.py
examples: (R-A2L-CMP.12/1) mounts `#a2l_compare_panel` hidden until `A2L` tab is selected

_set_diff_hub_mode
req: R-A2L-CMP.12
in: str mode
out: None
func: toggles `.hidden` across `#ab_diff_panel`, `#a2l_compare_panel`, and `#mac_compare_panel`, prefills A2L A from loaded A2L when blank.
module: s19_app/tui/app/checks_diff.py
examples: (R-A2L-CMP.12/1) mode `"a2l"` displays `#a2l_compare_panel` exclusively

on_a2l_compare_panel_compare_requested
req: R-A2L-CMP.13, R-A2L-CMP.16
in: A2lComparePanel.CompareRequested event
out: None
func: calls `compare_a2l_files`; renders comparison on panel or sets refusal status without clearing prior comparison.
module: s19_app/tui/app/checks_diff.py
examples: (R-A2L-CMP.16/1) identical paths set status `"A2L compare refused: ..."`

on_a2l_compare_panel_report_requested
req: R-A2L-CMP.15
in: A2lComparePanel.ReportRequested event
out: None
func: calls `generate_a2l_diff_report` + `generate_a2l_diff_report_html`, logs metadata-only event via `_log_report_event(ok=...)`, updates panel status.
module: s19_app/tui/app/checks_diff.py
examples: (R-A2L-CMP.15/1) explicit directory receives `.md` and `.html` files

on_a2l_compare_panel_copy_requested
req: R-A2L-CMP.15
in: A2lComparePanel.CopyRequested event
out: None
func: forwards copied TSV row through `self.copy_to_clipboard`.
module: s19_app/tui/app/checks_diff.py
examples: (R-A2L-CMP.15/1) row copy reaches OS clipboard seam

## Edges

_compose_screen_diff ──▶ A2lComparePanel
_set_diff_hub_mode ──▶ A2lComparePanel
A2lComparePanel ──▶ on_a2l_compare_panel_compare_requested
A2lComparePanel ──▶ on_a2l_compare_panel_report_requested
A2lComparePanel ──▶ on_a2l_compare_panel_copy_requested
