# Requirements, TUI Design 0.8.0 Batch 2, increment 5

## User stories

**US-TB2-5.** As an engineer reading Memory Map and empty workbench states, I want single-border framing that keeps the region inspector visible at `80x24`, proportionally aligned `MapRuler` address ticks, live keyboard-driven region inspection with a keyboard-focusable Open-in-Hex action, and guided 3-part empty state cards with focusable actions, so that every map region and empty screen is actionable by keyboard.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB2.15 | When Memory Map displays a loaded image at 80x24 or 120x34, the system shall render single-border cockpit panes without a double outer host border, format the header mapped byte total with human-readable units, keep the region inspector pane visible in the initial 80x24 viewport, floor positive region microbars to at least one filled cell, and separate the region band label from the open-in-hex glyph with a space. [US-TB2-5] | 6/6 single-border map framing, 80x24 inspector visibility, microbar floor, and glyph-spacing checks pass | a mutant that restores the outer host border or omits the microbar floor on small non-zero regions |
| R-TB2.16 | When Memory Map renders the address ruler beneath an unequal-width entropy band bar, the system shall position retained tick columns proportionally to the band allocator segment offsets without label overlap and preserve the address bounds and elision ceiling. [US-TB2-5] | 5/5 proportional ruler tick alignment, bounds, and legibility checks pass | a mutant that spaces ruler ticks uniformly instead of matching proportional band segment offsets |
| R-TB2.17 | When a region is selected in Memory Map, the system shall show a compact keyboard-focusable Open in Hex button inside the inspector pane that opens the selected address in Workspace Hex View and preserve empty region-row bindings, arrow focus-only traversal, and single-click inspect versus double-click navigate semantics. [US-TB2-5] | 6/6 keyboard Open-in-Hex CTA, binding preservation, and click-chain checks pass | a mutant that hides or disconnects the Open in Hex button or adds widget bindings to region rows |
| R-TB2.18 | When any file-dependent screen renders without a loaded firmware image, the system shall display a framed three-part empty-state card with a title, guidance prompt, and class-keyed compact Load Firmware and Open Project buttons that remain focusable with visible focus cues and trigger the load and project dialogs without duplicate widget identifiers. [US-TB2-5] | 6/6 three-part empty-state card, CTA action, focus delta, and duplicate-id checks pass | a mutant that renders an unframed single-line empty state without focusable Load Firmware and Open Project actions |

## Slice

| Function | File | Requirements |
|---|---|---|
| `MemoryMapPanel.compose` | `s19_app/tui/screens_directionb/memory_map.py` | R-TB2.17 |
| `MemoryMapPanel.render_ranges` | `s19_app/tui/screens_directionb/memory_map.py` | R-TB2.15 |
| `MemoryMapPanel._build_band_widgets` | `s19_app/tui/screens_directionb/memory_map.py` | R-TB2.16 |
| `MemoryMapPanel._build_region_row` | `s19_app/tui/screens_directionb/memory_map.py` | R-TB2.15 |
| `MemoryMapPanel._reset_detail` | `s19_app/tui/screens_directionb/memory_map.py` | R-TB2.17 |
| `MemoryMapPanel._select_region` | `s19_app/tui/screens_directionb/memory_map.py` | R-TB2.17 |
| `MemoryMapPanel._reapportion_width_surfaces` | `s19_app/tui/screens_directionb/memory_map.py` | R-TB2.17 |
| `MemoryMapPanel._rebuild_rows_for_width` | `s19_app/tui/screens_directionb/memory_map.py` | R-TB2.17 |
| `MemoryMapPanel._apply_auto_selection` | `s19_app/tui/screens_directionb/memory_map.py` | R-TB2.17 |
| `MemoryMapPanel._inspector_peek_rows` | `s19_app/tui/screens_directionb/memory_map.py` | R-TB2.15, R-TB2.17 |
| `MemoryMapPanel.on_button_pressed` | `s19_app/tui/screens_directionb/memory_map.py` | R-TB2.17 |
| `_compute_proportional_tick_layout` | `s19_app/tui/screens_directionb/map_parts.py` | R-TB2.16 |
| `MapRuler.__init__` | `s19_app/tui/screens_directionb/map_parts.py` | R-TB2.16 |
| `MapRuler._apply_tick_layout` | `s19_app/tui/screens_directionb/map_parts.py` | R-TB2.16 |
| `MapRuler._reflow_ticks` | `s19_app/tui/screens_directionb/map_parts.py` | R-TB2.16 |
| `EmptyStatePanel` | `s19_app/tui/screens_directionb/shared.py` | R-TB2.18 |
| `memory_map_and_empty_state_css` | `s19_app/tui/styles.tcss` | R-TB2.15, R-TB2.16, R-TB2.17, R-TB2.18 |
