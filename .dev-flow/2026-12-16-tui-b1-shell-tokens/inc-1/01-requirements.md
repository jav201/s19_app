# Requirements, TUI Design 0.8.0 Batch 1, increment 1

## User stories

**US-TB1-1.** As an operator working long calibration sessions, I want every stylesheet color, cursor highlight, and input placeholder to resolve through one canonical Calm Dark Textual `Theme` and WCAG AA compliant token layer with zero raw hex literals, so that every surface stays readable and ready for mirrored Light and High-Contrast themes.

**US-TB1-2.** As a maintainer evolving the TUI across batches, I want the legacy stylesheet byte-prefix locks replaced by a semantic rendered-color parity guard plus a fast static and runtime TUI quality gate, so that token refactors stay safe while visual regressions fail fast.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB1.1 | When the TUI application initializes, the system shall register and activate the dark theme `calm-dark` before stylesheet parsing with all Calm Dark structural and semantic variables resolved. [US-TB1-1] | 10/10 theme variables resolved on startup | a mutant that omits theme registration or activation during initialization |
| R-TB1.2 | The system shall declare every selector color value in the application stylesheet through named variables with zero raw hexadecimal color literals outside top-level variable declarations. [US-TB1-1] | 61/61 selector raw hexes tokenized | a mutant that reintroduces a raw hex literal inside a stylesheet selector rule |
| R-TB1.3 | The system shall assign the CRC-family accent a luminance contrast ratio of at least 4.5:1 against all three Calm Dark surface steps with at least 20.0 degrees of hue separation from the waiting-human accent. [US-TB1-1] | 3/3 surfaces >= 4.5:1 | a mutant that reverts the CRC-family accent to the sub-AA hex value |
| R-TB1.4 | The system shall assign secondary muted stylesheet text a luminance contrast ratio of at least 4.5:1 against all three Calm Dark surface steps. [US-TB1-1] | 3/3 surfaces >= 4.5:1 | a mutant that reverts muted stylesheet selectors to the sub-AA `#6b7280` literal |
| R-TB1.5 | While a data table cursor, list-item highlight, or input placeholder is painted in the active Calm Dark theme, the system shall render it with Calm Dark surface and foreground tokens achieving at least 4.5:1 contrast across all 10 semantic foreground cues. [US-TB1-1] | 10/10 foreground cues >= 4.5:1 | a mutant that removes the Calm Dark cursor, list-highlight, or placeholder rules |
| R-TB1.6 | When the tokenized stylesheet is checked against the pre-tokenization Calm Dark baseline, the system shall preserve every pre-existing selector's resolved color verbatim except the lifted WCAG AA contrast tokens. [US-TB1-2] | 1/1 baseline selector parity check passes | a mutant that alters a pre-existing selector color to an unapproved hex |
| R-TB1.7 | If a stylesheet selector contains a raw hexadecimal literal or an unknown theme name is requested during initialization, then the system shall fail the static quality check or reject the unknown theme. [US-TB1-2] | 2/2 failure probes rejected | a mutant that suppresses raw-hex detection or ignores unknown theme lookup errors |

## Slice

| Function | File | Requirements |
|---|---|---|
| `CALM_DARK_TOKENS` | `s19_app/tui/insight_style.py` | R-TB1.1, R-TB1.3, R-TB1.4 |
| `CRC_FAMILY` | `s19_app/tui/insight_style.py` | R-TB1.3 |
| `CALM_DARK_THEME` | `s19_app/tui/app/core.py` | R-TB1.1, R-TB1.5 |
| `_init_app_theme` | `s19_app/tui/app/core.py` | R-TB1.1, R-TB1.7 |
| `styles.tcss` token declarations and selector rules | `s19_app/tui/styles.tcss` | R-TB1.2, R-TB1.3, R-TB1.4, R-TB1.5, R-TB1.6, R-TB1.7 |
