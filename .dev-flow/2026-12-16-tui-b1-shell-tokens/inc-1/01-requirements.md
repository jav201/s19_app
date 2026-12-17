# Requirements, TUI Design 0.8.0 Batch 1, increment 1

## User stories

**US-TB1-1.** As an operator working long calibration sessions, I want every stylesheet color, cursor highlight, and input placeholder to resolve through one canonical Calm Dark Textual `Theme` and WCAG AA compliant token layer with zero raw hex literals, so that every surface stays readable and ready for mirrored Light and High-Contrast themes.

**US-TB1-2.** As a maintainer evolving the TUI across batches, I want the legacy stylesheet byte-prefix locks replaced by a semantic rendered-color parity guard plus a self-contained static stylesheet quality gate, so that token refactors stay safe while visual regressions fail fast in CI.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB1.1 | When the TUI application initializes, the system shall register and activate the dark theme `calm-dark` before stylesheet parsing with all 18 Calm Dark structural and semantic variables driven by the active theme rather than shadowed by top-level stylesheet declarations. [US-TB1-1] | 18/18 theme variables resolved live from the active theme | a mutant that omits theme activation or reintroduces a shadowing top-level `$bg-base` declaration |
| R-TB1.2 | The system shall express every color declaration in the application stylesheet through theme variables with zero raw hexadecimal color literals anywhere outside stylesheet comments. [US-TB1-1] | 83/83 selector raw hex literals tokenized (0 remaining outside comments) | a mutant that leaves or reintroduces a raw hex literal in a selector or border-title rule |
| R-TB1.3 | The system shall assign the CRC-family accent `#e66332` a luminance contrast ratio of at least 4.5:1 against all three Calm Dark surface steps with at least 20.0 degrees of hue separation from the waiting-human accent `#e8ad3d`. [US-TB1-1] | 3/3 surfaces >= 4.5:1 | a mutant that reverts the CRC-family accent to `#c9562b` |
| R-TB1.4 | The system shall assign secondary muted stylesheet text `$text-muted` (`#969aad`) a luminance contrast ratio of at least 4.5:1 against all three Calm Dark surface steps across all former `#6b7280` stylesheet rules. [US-TB1-1] | 3/3 surfaces >= 4.5:1 | a mutant that reverts `.band-constant`, `.issue-related`, or `.check-linkage` to `#6b7280` |
| R-TB1.5 | While a data table cursor, list-item highlight, unfocused input border, input placeholder, or key-bar key cap is painted in the active `calm-dark` theme, the system shall paint it using Calm Dark theme variables (`block-cursor-background` `#1b233a`, `block-cursor-foreground` `#e9e9e9`, `text-disabled` `#969aad`, `border-blurred` `#1b233a`, `footer-key-foreground` `#7dd3fc`) achieving at least 4.5:1 contrast across all 13 non-surface Calm Dark foreground cues (`accent-calm`, `fg-base`, `text-muted`, `ok`, `info`, `warn`, `err`, `purple`, `mac-warn`, `band-low`, `band-high`, `crc-family`, `waiting-human`). [US-TB1-1] | 13/13 foreground cues >= 4.5:1 | a mutant that drops `block-cursor-*`, `text-disabled`, `border-blurred`, or `footer-key-foreground` from the theme variables |
| R-TB1.6 | When the tokenized stylesheet is checked against the pre-tokenization Calm Dark baseline, the system shall preserve every pre-existing local variable and raw-hex selector's resolved color verbatim except the two lifted WCAG AA tokens (`#c9562b` to `#e66332` and `#6b7280` to `#969aad`) without relying on legacy byte-prefix locks. [US-TB1-2] | 1/1 semantic selector parity check passes | a mutant that alters an existing selector's resolved color to an unapproved hex |
| R-TB1.7 | If a stylesheet contains a raw hexadecimal literal outside comments or an unknown, empty, whitespace, or non-string theme name is requested during initialization, then the system shall fail the in-repo static stylesheet check or raise a bounded error without silently falling back. [US-TB1-2] | 2/2 failure probes rejected | a mutant that ignores unknown theme names or skips raw-hex detection in comments-stripped CSS |

## Slice

| Function | File | Requirements |
|---|---|---|
| `calm_dark_tokens` | `s19_app/tui/insight_style.py` | R-TB1.1, R-TB1.2, R-TB1.3, R-TB1.4, R-TB1.6 |
| `build_calm_dark_theme` | `s19_app/tui/app/core.py` | R-TB1.1, R-TB1.5 |
| `_init_app_theme` | `s19_app/tui/app/core.py` | R-TB1.1, R-TB1.7 |
| `styles_tcss_tokens` | `s19_app/tui/styles.tcss` | R-TB1.1, R-TB1.2, R-TB1.4, R-TB1.6 |
