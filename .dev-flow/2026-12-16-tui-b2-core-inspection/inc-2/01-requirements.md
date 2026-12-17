# Requirements, TUI Design 0.8.0 Batch 2, increment 2

## User stories

**US-TB2-1.** As an automotive calibration engineer inspecting MAC files over `80x24` SSH splits and `120x34` desktops, I want the MAC View to stack cleanly at narrow widths without crushing the records table, adapt hex lines cleanly between 8 and 16 bytes with zero wrapping, and render WCAG AA Calm Dark status styles and honest non-zero coverage bars, so that every MAC record and memory byte is readable at any terminal width.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB2.5 | When rendering validation severities and MAC status glyphs in dark workbench tables, the system shall map OK, error, info, neutral, parse-error, in-image, and unchecked states to Calm Dark palette tokens and paint fixed table columns on the dark surface token so every state achieves at least 4.5 to 1 WCAG AA contrast across all live table surfaces, preserving the orange warning cue on warning rows and out-of-image MAC records and the white info cue matching the legend. [US-TB2-1] | 9/9 severity and MAC glyph contrast checks pass | a mutant that reverts error or OK severity styles to raw ANSI red or green or leaves fixed table columns on the light secondary-muted background failing WCAG AA contrast |
| R-TB2.6 | When rendering the MAC coverage strip for non-zero in-image coverage below one half cell, the system shall paint at least one filled microbar cell and keep zero coverage strictly empty. [US-TB2-1] | 8/8 MAC coverage strip microbar floor and boundary checks pass | a mutant that omits the non-zero microbar floor causing 1 of 100 coverage to render as an empty bar |

## Slice

| Function | File | Requirements |
|---|---|---|
| `_severity_style` | `s19_app/tui/app/shared.py` | R-TB2.5 |
| `datatable_fixed_surface_css` | `s19_app/tui/styles.tcss` | R-TB2.5 |
| `build_mac_coverage_strip` | `s19_app/tui/services/validation_service.py` | R-TB2.6 |
