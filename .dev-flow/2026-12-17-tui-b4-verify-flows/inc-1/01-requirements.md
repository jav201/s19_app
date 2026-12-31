# Requirements, TUI Design 0.8.0 Batch 4, increment 1

## User stories

**US-TB4-1.** As an automotive engineer splitting and joining firmware segments across `80x24` through `200x44` terminals, I want zero hardcoded Python hexes with WCAG AA contrast on every visor glyph and Select caret, an honest address ruler and shared-scale Gantt waterfall, inline keyboard-focusable chip controls, and balanced narrow/wide layout density, so that the SJE preview never misleads or clips.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB4.1 | When Split/Join/Export and Flow Builder import palette constants and style Select dropdown carets under the Calm Dark theme, the system shall centralize PATCH_TEAL, SJE_FILL, and SJE_CTX in the shared insight style module leaving zero raw hexadecimal literals in segment_split_view and flow_screens and achieving at least 4.5 to 1 WCAG AA foreground contrast on the visor fill glyph, visor context glyph, and Select dropdown caret. [US-TB4-1] | 6/6 zero-raw-hex, centralized constant, hue-census parity, visor fill/ctx AA contrast, and Select caret AA contrast checks pass | a mutant that reintroduces a raw hex literal into segment_split_view or flow_screens, lowers SJE fill or ctx contrast below 4.5 to 1, or omits the Select caret contrast override |
| R-TB4.2 | When Split/Join/Export renders its address ruler and per-file split Gantt preview across 80x24, 104x30, 120x34, and 200x44 viewports, the system shall render both start and end addresses on the narrow 80x24 ruler once space admits them without a midpoint and project each non-empty split file onto the shared union address axis with unlit context track cells so unequal segment sizes render proportionally with zero line wrapping. [US-TB4-1] | 6/6 narrow ruler end-address, wide midpoint ruler, shared union-axis Gantt alignment, proportional unequal bar widths, empty-file row, and zero-wrap checks pass | a mutant that drops the right end address on width 26 or draws identical unprojected Gantt bars for unequal 34B, 16B, and 32B segments |
| R-TB4.3 | When Split/Join/Export renders its interactive setting strips across narrow and desktop widths, the system shall provide keyboard-focusable clickable chip rows preserving exact chassis DOM order, display inline shortcut tags for tab, mode, gap, pad, format, and destination controls without wrapping, and invoke the corresponding state toggle on click or Enter/Space activation with visible focus styling. [US-TB4-1] | 6/6 focusable chip rows, DOM order parity, inline key hints, click/Enter/Space activation, focus visual delta, and zero-wrap checks pass | a mutant that leaves chip strips non-focusable, omits inline key hints, or ignores Enter/Space/click activation |
| R-TB4.4 | When Split/Join/Export lays out its preview pane across 80x24, 104x30, 120x34, 160x48, and 200x44 viewports, the system shall preserve left padding on the stats block across all regimes, display a compact one-line summary at 80x24 without clipping the Export button, expand the preview pane proportionally at 170 columns or wider keeping the standing 160x48 wide pane width exact, and pass repo-wide strict TUI lint with zero errors and zero warnings. [US-TB4-1] | 6/6 stats left-padding, narrow 1-line summary visibility, Export button visibility, proportional 200x44 expansion, 160x48 regime preservation, and strict zero-hex lint checks pass | a mutant that clobbers stats left padding to zero, hides the narrow summary leaving a void, or breaks 160x48/200x44 preview pane geometry |

E1-5: no outside input in R-TB4.2 — pure in-memory preview projection of already loaded firmware segments.

## Slice

| Function | File | Requirements |
|---|---|---|
| `PATCH_TEAL` | `s19_app/tui/insight_style.py` | R-TB4.1 |
| `SJE_FILL` | `s19_app/tui/insight_style.py` | R-TB4.1 |
| `SJE_CTX` | `s19_app/tui/insight_style.py` | R-TB4.1 |
| `_KIND_LOOK` | `s19_app/tui/flow_screens.py` | R-TB4.1 |
| `BAND_STYLES` | `s19_app/tui/segment_split_view.py` | R-TB4.1 |
| `OutFile` | `s19_app/tui/segment_split_view.py` | R-TB4.2 |
| `build_plan` | `s19_app/tui/segment_split_view.py` | R-TB4.2 |
| `ruler_text` | `s19_app/tui/segment_split_view.py` | R-TB4.2 |
| `gantt_text` | `s19_app/tui/segment_split_view.py` | R-TB4.2 |
| `_ChipRow` | `s19_app/tui/segment_split_view.py` | R-TB4.3 |
| `_chips_tabs` | `s19_app/tui/segment_split_view.py` | R-TB4.3 |
| `_chips_mode` | `s19_app/tui/segment_split_view.py` | R-TB4.3 |
| `_chips_gap` | `s19_app/tui/segment_split_view.py` | R-TB4.3 |
| `_chips_fmt` | `s19_app/tui/segment_split_view.py` | R-TB4.3 |
| `_chips_dest` | `s19_app/tui/segment_split_view.py` | R-TB4.3 |
| `SplitJoinWindow.compose` | `s19_app/tui/segment_split_view.py` | R-TB4.3 |
| `SplitJoinWindow._apply_regime` | `s19_app/tui/segment_split_view.py` | R-TB4.4 |
| `SplitJoinWindow._sync` | `s19_app/tui/segment_split_view.py` | R-TB4.3, R-TB4.4 |
| `b4_sje_and_select_caret_css` | `s19_app/tui/styles.tcss` | R-TB4.1, R-TB4.3, R-TB4.4 |
