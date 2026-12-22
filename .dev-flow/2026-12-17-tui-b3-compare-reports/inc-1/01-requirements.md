# Requirements, TUI Design 0.8.0 Batch 3, increment 1

## User stories

**US-TB3-1.** As a maintainer evolving `s19_app` toward Light and High-Contrast themes, I want all 82 remaining `TUI-COL-04` raw hex literals across `cdfx_import.py`, `report_hub.py`, and `mac_compare.py` tokenized through `CALM_DARK_THEME` `$` variables and dead code removed, so that the entire 138-file `s19_app/tui/` tree passes `tui_lint --strict` with zero errors and zero warnings.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB3.1 | When the TUI static linter checks every module under the TUI package, the system shall report zero raw hexadecimal color literal warnings across CDFX Import, Reports Hub, MAC Compare, and the full TUI stylesheet by resolving all panel, input, chip, border, and severity colors through active Calm Dark theme variables. [US-TB3-1] | 4/4 repo-wide TUI token hygiene and stylesheet parity checks pass | a mutant that reintroduces a raw hexadecimal literal into CDFX Import, Reports Hub, or MAC Compare widget CSS |
| R-TB3.2 | When CDFX Import, Reports Hub, and MAC Compare render under the active Calm Dark theme, the system shall paint panel surfaces, inputs, focus states, selected chips, borders, and severity status styles from the centralized stylesheet with WCAG AA foreground contrast of at least 4.5 to 1 across all interactive and status states. [US-TB3-1] | 6/6 live rendered Calm Dark surface, focus, border, and contrast checks pass | a mutant that removes centralized tokenized rules leaving CDFX Import, Reports Hub, or MAC Compare panels unstyled |
| R-TB3.3 | When the MAC Compare search input changes, the system shall handle live filtering solely inside the MAC Compare panel without retaining any dead input-change handler on the Compare Hub header widget. [US-TB3-1] | 3/3 dead handler removal and live MAC search filtering checks pass | a mutant that restores the dead input-change handler on the Compare Hub header class |

## Slice

| Function | File | Requirements |
|---|---|---|
| `CdfxImportPanel` | `s19_app/tui/screens_directionb/cdfx_import.py` | R-TB3.1, R-TB3.2 |
| `ReportHubPanel` | `s19_app/tui/screens_directionb/report_hub.py` | R-TB3.1, R-TB3.2 |
| `MacComparePanel` | `s19_app/tui/screens_directionb/mac_compare.py` | R-TB3.1, R-TB3.2, R-TB3.3 |
| `DiffHubHeader` | `s19_app/tui/screens_directionb/mac_compare.py` | R-TB3.3 |
| `b3_tokenized_panels_css` | `s19_app/tui/styles.tcss` | R-TB3.1, R-TB3.2 |
